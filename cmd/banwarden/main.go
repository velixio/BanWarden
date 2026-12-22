package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"banwarden/core"
)

// Every platform (main_windows.go, platform_linux.go, platform_darwin.go
// and the files next to them) provides:
//
//	exeName, platformUsage, adminHint, accessHint   texts
//	platformMain()                         start-up special cases (Windows service, double click)
//	elevate                                get Administrator rights when needed (Windows)
//	installService, uninstallService, startService, stopService, serviceState
//	dataDir, ensureDataDir                 where config.xml and state.json live
//	defaultConfig                          the rules written to a new config.xml
//	readEvents, explainLogError, scanNote  the log source
//	firewall (sync), removeAllRules        the firewall
//	openBrowser                            for the web UI (webui.go)
//	keepWindowOpen                         the own window of an elevated "admin" command (Windows)
//	readPassword (term_*.go)               a line from the terminal without echo
//	restrictFile (secretfile_*.go)         a file only administrators can read

const (
	version = "1.0.0"

	maxEventsPerLog  = 50000
	forceSyncEvery   = 20 // cycles between full firewall rewrites
	maxLogFileBytes  = 5 << 20
	requestsFileName = "requests.txt"
)

func usage() string {
	text := `BanWarden ` + version + ` - bans IP addresses that brute force this computer

` + adminHint + `

  NAME install      install and start the service
  NAME uninstall    stop and remove the service and its firewall rules
  NAME start        start the service
  NAME stop         stop the service (bans stay in the firewall)
  NAME status       show service state and all banned addresses
  NAME scan [min]   diagnose: show what every rule finds in the last
                    [min] minutes (default 60). Changes nothing.
  NAME ban <ip>     ban an address permanently
  NAME unban <ip>   remove an address from all ban lists
  NAME whitelist    show the addresses that are never banned; change them
                    with: whitelist add <entry>, whitelist remove <entry>
  NAME run          run in this window instead of as a service
  NAME ui           open the web UI in the browser
  NAME remote       show whether the web UI can be opened from other
                    computers; change it with: remote on [port], remote off
  NAME link         make a link that opens the web UI from another computer
                    (works once, 15 minutes); end all with: link revoke
  NAME server       show whether this computer is a server that other
                    machines connect to; change it with: server on [port],
                    server off. Add a machine: server invite [address].
                    server list, server remove <name>
  NAME join <address> <code>
                    connect this machine to a server (the server prints
                    the whole command with: server invite)
  NAME leave        disconnect this machine from its server
  NAME admin        show the admin login of the web UI (a password and a code
                    of an authenticator app). Set it up in the web UI (Account), or with: admin setup.
                    admin password, admin reset-2fa, admin signout,
                    admin remove
  NAME update       install the newest version, from the server this machine
                    joined or from <UpdateURL>. update check only looks.
                    On a server: update publish <folder> offers a release
                    to its machines

` + platformUsage
	return strings.ReplaceAll(text, "NAME", exeName)
}

func main() {
	if platformMain() {
		return
	}
	if len(os.Args) < 2 {
		fmt.Print(usage())
		return
	}
	// Windows: commands that need Administrator rights ask for them
	// themselves (the permission prompt), no special terminal is needed.
	if code, handled := elevate(false); handled {
		os.Exit(code)
	}
	var err error
	switch strings.ToLower(os.Args[1]) {
	case "install":
		err = installService()
	case "uninstall", "remove":
		err = uninstallService()
	case "remove-rules":
		// for installers that remove the service themselves (MSI)
		removeAllRules()
	case "start":
		err = startService()
	case "stop":
		err = stopService()
	case "status":
		err = showStatus()
	case "scan":
		minutes := 60
		if len(os.Args) > 2 {
			if n, convErr := strconv.Atoi(os.Args[2]); convErr == nil && n > 0 {
				minutes = n
			}
		}
		err = scan(minutes)
	case "ban", "unban":
		err = queueRequest(os.Args[1:])
	case "run":
		err = runForeground()
	case "whitelist":
		err = whitelistCommand(os.Args[2:])
	case "ui", "web":
		err = openUI()
	case "remote":
		err = remoteCommand(os.Args[2:])
	case "link":
		err = linkCommand(os.Args[2:])
	case "server":
		err = serverCommand(os.Args[2:])
	case "join":
		err = joinCommand(os.Args[2:])
	case "leave":
		err = leaveCommand()
	case "admin":
		err = adminCommand(os.Args[2:])
	case "update":
		err = updateCommand(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
	default:
		fmt.Print(usage())
	}
	if err != nil {
		if isAccessDenied(err) {
			if code, handled := elevate(true); handled {
				os.Exit(code)
			}
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		if isAccessDenied(err) {
			fmt.Fprintln(os.Stderr, accessHint)
		}
		keepWindowOpen()
		os.Exit(1)
	}
	keepWindowOpen()
}

// ---------------------------------------------------------------- app

type app struct {
	dir         string
	interactive bool
	stop        context.Context // cancelled when the service is asked to stop

	cfg    *core.Config
	cfgMod time.Time
	envMod time.Time // of the .env file, zero when there is none
	eng    *core.Engine
	fw     firewall

	started  time.Time
	lastSeen map[string]time.Time // newest event already handled, per log
	logErr   map[string]string    // last error per log, to report each problem once
	cycle    int

	attempts *attemptLog // what the rules found, for the web UI
	hub      *hub        // tells the open web UI pages that something changed

	remote    *remoteServer // remote viewing, nil when off
	auth      *remoteAuth   // sessions and the admin login of both web UIs (auth.go)
	remoteKey string        // the remote settings it was started with

	fleet      *fleet       // machines that joined this server (fleet.go)
	server     *http.Server // the port they connect to, nil when off
	serverPort int          // the port it was started with
	selfTried  string       // the release this server last tried to install on itself
	agent      *agentLink   // the connection to a server this machine joined (agent.go)

	logMu sync.Mutex
	wake  chan struct{} // the web UI asks for a check right now
}

func (a *app) path(name string) string { return filepath.Join(a.dir, name) }

func newApp(interactive bool) (*app, error) {
	dir, dirErr := ensureDataDir()
	a := &app{
		dir:         dir,
		interactive: interactive,
		stop:        context.Background(),
		started:     time.Now(),
		lastSeen:    map[string]time.Time{},
		logErr:      map[string]string{},
		wake:        make(chan struct{}, 1),
		attempts:    newAttemptLog(),
		hub:         &hub{},
	}
	if dirErr != nil {
		a.logf("data folder: %v", dirErr)
	}
	secretLog = a.logf
	a.auth = loadRemoteAuth(dir)
	a.fleet = newFleet(dir, a.logf, a.hub, a.wakeUp)
	a.agent = &agentLink{dir: dir, logf: a.logf, hub: a.hub, wake: a.wakeUp, attempts: a.attempts}
	if err := ensureConfig(a.path("config.xml")); err != nil {
		a.logf("cannot create config.xml: %v", err)
		return nil, err
	}
	a.eng = core.NewEngine(nil, a.logf)
	if err := a.loadConfig(); err != nil {
		a.logf("cannot load config.xml: %v", err)
		return nil, err
	}
	if err := a.eng.LoadState(a.path("state.json")); err != nil {
		a.logf("state.json is unreadable, starting with empty ban lists: %v", err)
	}
	a.eng.ImportConfigBans(a.cfg.Banlist, time.Now())
	return a, nil
}

func ensureConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return os.WriteFile(path, defaultConfig(), 0o644)
}

func (a *app) loadConfig() error {
	p := a.path("config.xml")
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	cfg, err := core.LoadConfig(p)
	a.cfgMod = st.ModTime() // remember also on failure, so a broken file is reported once
	a.envMod = modTime(a.path(core.EnvFile))
	if err != nil {
		return err
	}
	for _, w := range cfg.Warnings {
		a.logf("config.xml: %s", w)
	}
	a.cfg = cfg
	a.eng.Whitelist = cfg.Whitelist
	a.eng.StrikeExpiry = cfg.StrikeExpiry
	active := 0
	for _, t := range cfg.Tasks {
		if t.Active {
			active++
		}
	}
	a.logf("config loaded: %d active rules, check every %d s", active, cfg.CheckInterval)
	switch {
	case accountExists(a.dir):
		if cfg.DevMode {
			a.logf("<DevMode> is on, but the admin login exists, so the web UI still asks for it")
		}
	case cfg.DevMode:
		a.logf("Development mode: no login. Do not use on a real server.")
	case cfg.ServerPort != 0:
		a.logf("the web UI is locked: a server needs an admin login. Set it up in the web UI with the code of \"%s admin code\", or with: %s admin setup", exeName, exeName)
	}
	return nil
}

func (a *app) logf(format string, args ...any) {
	line := time.Now().Format("2006-01-02 15:04:05") + " " + fmt.Sprintf(format, args...)
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if a.interactive {
		fmt.Println(line)
	}
	p := filepath.Join(a.dir, "banwarden.log")
	if st, err := os.Stat(p); err == nil && st.Size() > maxLogFileBytes {
		os.Remove(p + ".old")
		os.Rename(p, p+".old")
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	fmt.Fprintln(f, line)
	f.Close()
}

// loop runs scan cycles until the context is cancelled.
func (a *app) loop(ctx context.Context) {
	a.stop = ctx
	a.logf("BanWarden %s started, data folder %s, %d address(es) on the ban list", version, a.dir, len(a.eng.BanList()))
	a.startWeb(ctx)
	a.syncRemote(ctx)
	a.syncServer(ctx)
	for {
		a.safeCycle()
		select {
		case <-ctx.Done():
			a.agent.stop()
			a.fleet.closeAll()
			a.eng.SaveState(a.path("state.json"))
			a.logf("BanWarden stopped, firewall rules stay active")
			return
		case <-time.After(time.Duration(a.cfg.CheckInterval) * time.Second):
		case <-a.wake:
		}
	}
}

// wakeUp makes the loop run a check now instead of at the next interval.
func (a *app) wakeUp() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// safeCycle keeps the service alive if one cycle hits an unexpected bug.
func (a *app) safeCycle() {
	defer func() {
		if r := recover(); r != nil {
			a.logf("internal error in scan cycle (service keeps running): %v", r)
		}
	}()
	a.runCycle(time.Now())
}

// autoUpdate: a server with a newer release in its updates folder tells
// the machines (they fetch it themselves) and installs it on itself, once
// per release. Only a higher version: a package of the same version that
// was installed by hand is not swapped for the published build.
func (a *app) autoUpdate() {
	if a.server == nil {
		return
	}
	release := publishedManifest(a.dir)
	if release == nil {
		return
	}
	a.fleet.offerUpdates(release)
	if key := release.key(); key != a.selfTried && versionLess(version, release.Version) {
		a.selfTried = key
		go func() {
			if _, err := updateSelf(a.dir, a.logf); err != nil {
				a.logf("update: version %s was not installed on this server: %v", release.Version, err)
			}
		}()
	}
}

func (a *app) runCycle(now time.Time) {
	defer a.hub.poke()
	first := a.cycle == 0
	a.cycle++

	if st, err := os.Stat(a.path("config.xml")); err == nil && (!st.ModTime().Equal(a.cfgMod) || !modTime(a.path(core.EnvFile)).Equal(a.envMod)) {
		if err := a.loadConfig(); err != nil {
			a.logf("config.xml or .env changed but is invalid, keeping the previous settings: %v", err)
		} else {
			a.eng.ImportConfigBans(a.cfg.Banlist, now)
			a.syncRemote(a.stop)
			a.syncServer(a.stop)
		}
	}

	a.processRequests(now)
	a.fleet.applyRequests(now)
	a.fleet.tick(now)
	a.agent.sync(a.stop)
	a.autoUpdate()

	// how far back each log has to be read
	spans := core.LogSpans(a.cfg.Tasks, a.cfg.CheckInterval, a.lastSeen, a.started, now)
	if first {
		// The slow limit counts over a longer time than one check reads.
		// Later checks add to the attempt list; the first one reads the
		// whole time, so that a restart does not let a slow attack start over.
		for _, t := range a.cfg.Tasks {
			if !t.Active || t.SlowTriggerCount <= 0 {
				continue
			}
			for _, p := range t.EventPaths {
				if w := time.Duration(t.SlowEventAge) * time.Second; w > spans[p] {
					spans[p] = w
				}
			}
		}
	}

	// a failing log must never stop the other logs from being read
	events := map[string][]core.Event{}
	for p, w := range spans {
		if a.stop.Err() != nil {
			return // service stop requested; loop saves the state
		}
		evs, err := readEvents(p, w, maxEventsPerLog)
		msg := ""
		if err != nil {
			msg = explainLogError(err)
		}
		if msg != a.logErr[p] {
			if msg != "" {
				a.logf("log %q: %s", p, msg)
			} else {
				a.logf("log %q: readable again", p)
			}
			a.logErr[p] = msg
		}
		events[p] = evs
	}

	for _, t := range a.cfg.Tasks {
		if !t.Active {
			continue
		}
		// every event that was read goes to the attempt list (it counts
		// each event once), the rule itself gets the events of its window
		for _, p := range t.EventPaths {
			for _, ev := range events[p] {
				if ip, ok := t.ExtractIP(ev.XML); ok {
					a.attempts.add(t.Name, ip, ev.Time)
				}
			}
		}
		if mine := core.SelectEvents(t, events, a.lastSeen, a.started, now); len(mine) > 0 {
			a.eng.Process(t, mine, now)
		}
		if t.SlowTriggerCount > 0 {
			since := now.Add(-time.Duration(t.SlowEventAge) * time.Second)
			a.eng.ProcessSlow(t, a.attempts.since(t.Name, since), now)
		}
	}
	core.UpdateLastSeen(a.lastSeen, events)

	a.attempts.prune(now)
	a.eng.Expire(now)
	if err := a.eng.SaveState(a.path("state.json")); err != nil {
		a.logf("cannot save state.json: %v", err)
	}

	list := a.eng.BanList()
	force := first || a.cycle%forceSyncEvery == 0
	changed, err := a.fw.sync(list, force)
	if err != nil {
		a.logf("FIREWALL ERROR, bans are not applied: %v", err)
	} else if changed && !force {
		a.logf("firewall updated, %d address(es) blocked", len(list))
	} else if first {
		a.logf("firewall in sync, %d address(es) blocked", len(list))
	}
}

// processRequests applies the ban/unban commands queued by the command line.
//
// The command line appends to requests.txt; the service renames it to
// requests.txt.work and then reads it. Go opens files without
// FILE_SHARE_DELETE, so the rename fails while the command line still has
// the file open and is simply retried at the next cycle.
func (a *app) processRequests(now time.Time) {
	src := a.path(requestsFileName)
	work := src + ".work"
	// a .work file left over from a crash is applied first, a rename would replace it
	if _, err := os.Stat(work); err != nil {
		if err := os.Rename(src, work); err != nil {
			return
		}
	}
	data, err := os.ReadFile(work)
	if err != nil {
		return
	}
	for _, r := range core.ParseRequests(string(data)) {
		switch r.Action {
		case "ban":
			if a.eng.Whitelist.Contains(r.IP) {
				a.logf("%s is whitelisted in config.xml, not banned", r.IP)
				continue
			}
			a.eng.Ban(r.IP, now)
		case "unban":
			a.eng.Unban(r.IP, now)
		}
	}
	if err := os.Remove(work); err != nil {
		a.logf("cannot remove %s, its requests may be applied again: %v", work, err)
	}
}

func runForeground() error {
	a, err := newApp(true)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println("Running in this window. Press Ctrl+C to stop.")
	a.loop(ctx)
	return nil
}

// ---------------------------------------------------------------- commands

func queueRequest(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: %s %s <ip address>", exeName, args[0])
	}
	ip, err := netip.ParseAddr(args[1])
	if err != nil {
		return fmt.Errorf("%q is not an IP address", args[1])
	}
	dir, err := ensureDataDir()
	if _, statErr := os.Stat(dir); statErr != nil {
		return err
	}
	if err := appendRequest(dir, strings.ToLower(args[0]), ip.Unmap().WithZone("")); err != nil {
		return err
	}
	fmt.Printf("Queued: %s %s. The running service applies it at its next check (about 30 seconds).\n", strings.ToLower(args[0]), ip.Unmap())
	if serviceState() != "RUNNING" {
		fmt.Printf("Note: the service is not running. The request is applied when it starts (%s start).\n", exeName)
	}
	return nil
}

// serviceState returns the service state in words.

func showStatus() error {
	fmt.Println("Service:    ", serviceState())
	fmt.Println("Data folder:", dataDir())
	if l, err := readServerLink(dataDir()); err == nil {
		changes := core.DefaultServerChanges
		if cfg, err := core.LoadConfig(filepath.Join(dataDir(), "config.xml")); err == nil {
			changes = cfg.ServerChanges
		}
		fmt.Printf("Server:      joined %s as %q (ServerChanges: %s). Leave it with: %s leave\n", l.URL, l.Name, changes, exeName)
	}
	if cfg, err := core.LoadConfig(filepath.Join(dataDir(), "config.xml")); err == nil && cfg.ServerPort != 0 {
		fmt.Printf("Server:      this computer is a server on port %d. Show the machines with: %s server list\n", cfg.ServerPort, exeName)
	}

	eng := core.NewEngine(nil, nil)
	if err := eng.LoadState(filepath.Join(dataDir(), "state.json")); err != nil {
		return fmt.Errorf("cannot read state.json: %w", err)
	}
	now := time.Now()

	fmt.Printf("\nTemporary bans: %d\n", len(eng.State.Temp))
	for _, ip := range sortedKeys(eng.State.Temp) {
		b := eng.State.Temp[ip]
		fmt.Printf("  %-40s %3d min left   rule %s\n", ip, int(b.Until.Sub(now).Minutes())+1, b.Rule)
	}
	fmt.Printf("\nPermanent bans: %d\n", len(eng.State.Perma))
	for _, ip := range sortedKeys(eng.State.Perma) {
		b := eng.State.Perma[ip]
		fmt.Printf("  %-40s since %s   %s\n", ip, b.Since.Format("2006-01-02"), b.Reason)
	}
	return nil
}

func sortedKeys[V any](m map[netip.Addr]V) []netip.Addr {
	keys := make([]netip.Addr, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	return keys
}

// scan reads the logs once and reports what every rule sees. It bans nothing.
func scan(minutes int) error {
	// Without a config.xml (not installed yet, or no right to create the
	// data folder) the scan uses the default rules.
	dir, _ := ensureDataDir()
	cfgPath := filepath.Join(dir, "config.xml")
	ensureConfig(cfgPath)
	cfg, err := core.LoadConfig(cfgPath)
	usingDefaults := os.IsNotExist(err)
	if usingDefaults {
		cfg, err = core.ParseConfig(defaultConfig())
	}
	if err != nil {
		return err
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	fmt.Fprintf(out, "Scanning the last %d minutes. Nothing is banned by this command.\n", minutes)
	if usingDefaults {
		fmt.Fprintln(out, "No config.xml yet, using the default rules.")
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintln(out, "config.xml:", w)
	}

	window := time.Duration(minutes) * time.Minute
	cache := map[string][]core.Event{}
	cacheErr := map[string]error{}
	totalWouldBan := 0

	for _, t := range cfg.Tasks {
		fmt.Fprintf(out, "\nRule %s", t.Name)
		if !t.Active {
			fmt.Fprintln(out, "  (inactive, skipped)")
			continue
		}
		fmt.Fprintf(out, "  (ban at %d hits within %d s", t.TriggerCount, t.EventAge)
		if t.SlowTriggerCount > 0 {
			fmt.Fprintf(out, ", or %d hits within %d s", t.SlowTriggerCount, t.SlowEventAge)
		}
		fmt.Fprintln(out, ")")

		hits := map[netip.Addr][]time.Time{}
		for _, p := range t.EventPaths {
			if _, done := cache[p]; !done {
				cache[p], cacheErr[p] = readEvents(p, window, maxEventsPerLog)
			}
			if err := cacheErr[p]; err != nil {
				fmt.Fprintf(out, "  log %-60s %s\n", p, explainLogError(err))
				continue
			}
			matched := 0
			for _, ev := range cache[p] {
				if ip, ok := t.ExtractIP(ev.XML); ok {
					hits[ip] = append(hits[ip], ev.Time)
					matched++
				}
			}
			fmt.Fprintf(out, "  log %-60s %d events read, %d matched this rule\n", p, len(cache[p]), matched)
		}

		ips := sortedKeys(hits)
		sort.SliceStable(ips, func(i, j int) bool { return len(hits[ips[i]]) > len(hits[ips[j]]) })
		for i, ip := range ips {
			if i == 15 {
				fmt.Fprintf(out, "    ... and %d more addresses\n", len(ips)-15)
				break
			}
			peak := core.MaxInWindow(hits[ip], time.Duration(t.EventAge)*time.Second)
			verdict := "below the limit"
			switch {
			case cfg.Whitelist.Contains(ip):
				verdict = "whitelisted, never banned"
			case peak >= t.TriggerCount:
				verdict = "WOULD BE BANNED"
				totalWouldBan++
			case t.SlowTriggerCount > 0 && core.MaxInWindow(hits[ip], time.Duration(t.SlowEventAge)*time.Second) >= t.SlowTriggerCount:
				verdict = "WOULD BE BANNED (slow attack)"
				totalWouldBan++
			}
			fmt.Fprintf(out, "    %-40s %5d hits, peak %d in %d s -> %s\n", ip, len(hits[ip]), peak, t.EventAge, verdict)
		}
	}

	fmt.Fprintf(out, "\nSummary: %d address(es) reached a ban limit in the last %d minutes.\n", totalWouldBan, minutes)
	scanNote(out, cache, cacheErr)
	return nil
}

// modTime returns when a file was last changed, the zero time if it is missing.
func modTime(path string) time.Time {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}
