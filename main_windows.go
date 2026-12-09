package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	version     = "1.0.0"
	serviceName = "BanWarden"
	displayName = "BanWarden brute force protection"
	description = "Reads the Windows event log for failed logins and blocks the attacking IP addresses in Windows Firewall."

	maxEventsPerLog  = 50000
	forceSyncEvery   = 20 // cycles between full firewall rewrites
	maxLogFileBytes  = 5 << 20
	requestsFileName = "requests.txt"
)

const usage = `BanWarden ` + version + ` - bans IP addresses that brute force this computer

Run these in a terminal started "as Administrator":

  banwarden.exe install      install and start the Windows service
  banwarden.exe uninstall    stop and remove the service and its firewall rules
  banwarden.exe start        start the service
  banwarden.exe stop         stop the service (bans stay in the firewall)
  banwarden.exe status       show service state and all banned addresses
  banwarden.exe scan [min]   diagnose: show what every rule finds in the last
                              [min] minutes (default 60). Changes nothing.
  banwarden.exe ban <ip>     ban an address permanently
  banwarden.exe unban <ip>   remove an address from all ban lists
  banwarden.exe run          run in this window instead of as a service

Rules and the whitelist are in config.xml in the data folder: next to the
exe, or %ProgramData%\BanWarden when the exe folder is read-only (Store
version). "status" shows the folder. config.xml is reloaded automatically
when you save it. Activity is written to banwarden.log in the same folder.
`

func main() {
	isService, err := svc.IsWindowsService()
	if err == nil && isService {
		// The service must talk to the service manager even when it cannot
		// start, otherwise Windows only reports a timeout (error 1053).
		if err := svc.Run(serviceName, service{}); err != nil {
			(&app{dir: dataDir()}).logf("service failed: %v", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	switch strings.ToLower(os.Args[1]) {
	case "install":
		err = installService()
	case "uninstall", "remove":
		err = uninstallService()
	case "remove-rules":
		// for installers: the MSI removes the service itself
		removeRulesFrom(0)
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
	case "version", "-v", "--version":
		fmt.Println(version)
	default:
		fmt.Print(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			fmt.Fprintln(os.Stderr, `Open the terminal with "Run as administrator" and try again.`)
		}
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- app

type app struct {
	dir         string
	interactive bool
	stop        context.Context // cancelled when the service is asked to stop

	cfg    *core.Config
	cfgMod time.Time
	eng    *core.Engine
	fw     firewall

	started  time.Time
	lastSeen map[string]time.Time // newest event already handled, per log
	logErr   map[string]string    // last error per log, to report each problem once
	cycle    int

	logMu sync.Mutex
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
	}
	if dirErr != nil {
		a.logf("data folder: %v", dirErr)
	}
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
	return os.WriteFile(path, core.DefaultConfigXML, 0o644)
}

func (a *app) loadConfig() error {
	p := a.path("config.xml")
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	cfg, err := core.LoadConfig(p)
	a.cfgMod = st.ModTime() // remember also on failure, so a broken file is reported once
	if err != nil {
		return err
	}
	for _, w := range cfg.Warnings {
		a.logf("config.xml: %s", w)
	}
	a.cfg = cfg
	a.eng.Whitelist = cfg.Whitelist
	active := 0
	for _, t := range cfg.Tasks {
		if t.Active {
			active++
		}
	}
	a.logf("config loaded: %d active rules, check every %d s", active, cfg.CheckInterval)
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
	for {
		a.safeCycle()
		select {
		case <-ctx.Done():
			a.eng.SaveState(a.path("state.json"))
			a.logf("BanWarden stopped, firewall rules stay active")
			return
		case <-time.After(time.Duration(a.cfg.CheckInterval) * time.Second):
		}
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

func (a *app) runCycle(now time.Time) {
	first := a.cycle == 0
	a.cycle++

	if st, err := os.Stat(a.path("config.xml")); err == nil && !st.ModTime().Equal(a.cfgMod) {
		if err := a.loadConfig(); err != nil {
			a.logf("config.xml changed but is invalid, keeping the previous rules: %v", err)
		} else {
			a.eng.ImportConfigBans(a.cfg.Banlist, now)
		}
	}

	a.processRequests(now)

	// how far back each log has to be read
	spans := core.LogSpans(a.cfg.Tasks, a.cfg.CheckInterval, a.lastSeen, a.started, now)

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
		if mine := core.SelectEvents(t, events, a.lastSeen, a.started, now); len(mine) > 0 {
			a.eng.Process(t, mine, now)
		}
	}
	core.UpdateLastSeen(a.lastSeen, events)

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

// ---------------------------------------------------------------- service

// Service exit codes (service specific, shown by "sc query BanWarden").
const (
	exitStartFailed = 1 // config.xml or the data folder unusable, see banwarden.log
	exitLoopEnded   = 2 // the scan loop ended without a stop request
)

type service struct{}

// Execute is called by the Windows service manager.
func (service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	a, err := newApp(false)
	if err != nil {
		// newApp has written the reason to banwarden.log
		return true, exitStartFailed
	}
	if isPackaged() {
		a.ensureRecoveryActions()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.loop(ctx)
		close(done)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				// a running cycle may still be reading a log or calling netsh
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				<-done
				return false, 0
			}
		case <-done:
			return true, exitLoopEnded
		}
	}
}

// restartActions restart the service if it crashes or stops with an error.
var restartActions = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: time.Minute},
	{Type: mgr.ServiceRestart, Delay: time.Minute},
	{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
}

func setRecovery(s *mgr.Service) error {
	if err := s.SetRecoveryActions(restartActions, 86400); err != nil {
		return err
	}
	// also restart after a stop with an exit code, not only after a crash
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

// ensureRecoveryActions sets the restart actions on a packaged service,
// whose registration (from the MSIX manifest) cannot declare them.
func (a *app) ensureRecoveryActions() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return
	}
	defer s.Close()
	if acts, err := s.RecoveryActions(); err == nil && len(acts) > 0 {
		return
	}
	if err := setRecovery(s); err != nil {
		a.logf("cannot set the service restart actions: %v", err)
	}
}

func runForeground() error {
	a, err := newApp(true)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Println("Running in this window. Press Ctrl+C to stop.")
	a.loop(ctx)
	return nil
}

// reuseService makes an existing service registration use this exe and starts it.
func reuseService(s *mgr.Service, exe string) error {
	if c, err := s.Config(); err == nil {
		want := syscall.EscapeArg(exe)
		if !strings.EqualFold(c.BinaryPathName, want) {
			c.BinaryPathName = want
			if err := s.UpdateConfig(c); err != nil {
				return fmt.Errorf("the service is installed from another folder and could not be changed: %w", err)
			}
		}
	}
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		fmt.Println("The service is already installed and running.")
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("the service is already installed but could not be started: %w", err)
	}
	fmt.Println("The service was already installed and is started now.")
	return nil
}

var errPackaged = errors.New("this is the Store (MSIX) version: its service is installed together with the app")

func installService() error {
	if isPackaged() {
		return errPackaged
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := ensureDataDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Warning:", err)
	}
	if err := ensureConfig(filepath.Join(dir, "config.xml")); err != nil {
		return err
	}
	if _, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		// Already installed, for example when an installer runs again for an
		// update: point the service at this exe and make sure it runs.
		defer s.Close()
		return reuseService(s, exe)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  displayName,
		Description:  description,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal, // a failed start is written to the System log
	})
	if err != nil {
		return err
	}
	defer s.Close()
	// restart automatically if the process dies or stops with an error
	if err := setRecovery(s); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: could not set the automatic restart of the service:", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("service installed but could not be started: %w", err)
	}
	fmt.Println("Service installed and started. It starts automatically with Windows.")
	fmt.Println("Data folder:", dir)
	fmt.Println("If the original EvlWatcher service is still installed, stop or uninstall it.")
	return nil
}

func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("the service is not installed (%w)", err)
	}
	defer s.Close()
	return fn(s)
}

func startService() error {
	return withService(func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Println("Service started.")
		return nil
	})
}

func stopAndWait(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	switch {
	case err == nil:
	case errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE):
		return nil
	case errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) && st.State == svc.StopPending:
		// already stopping, wait for it
	default:
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for st.State != svc.Stopped {
		if time.Now().After(deadline) {
			return fmt.Errorf("the service did not stop within 30 seconds")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

func stopService() error {
	return withService(func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		fmt.Println("Service stopped. Existing bans stay in the firewall.")
		return nil
	})
}

func uninstallService() error {
	if isPackaged() {
		// the package owns the service registration; prepare the removal of
		// the app, which runs no code of ours and would leave the rules
		if err := withService(stopAndWait); err != nil {
			return err
		}
		removeRulesFrom(0)
		fmt.Println("Service stopped and firewall rules removed. Now uninstall the app in Settings > Apps.")
		fmt.Println("The data folder", dataDir(), "is kept.")
		return nil
	}
	err := withService(func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		return s.Delete()
	})
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	removeRulesFrom(0)
	fmt.Println("Service and firewall rules removed. config.xml, state.json and the log were kept.")
	return nil
}

// ---------------------------------------------------------------- commands

func queueRequest(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: banwarden.exe %s <ip address>", args[0])
	}
	ip, err := netip.ParseAddr(args[1])
	if err != nil {
		return fmt.Errorf("%q is not an IP address", args[1])
	}
	dir, err := ensureDataDir()
	if _, statErr := os.Stat(dir); statErr != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, requestsFileName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %s\n", strings.ToLower(args[0]), ip.Unmap())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	fmt.Printf("Queued: %s %s. The running service applies it at its next check (about 30 seconds).\n", strings.ToLower(args[0]), ip.Unmap())
	if serviceState() != "RUNNING" {
		fmt.Println("Note: the service is not running. The request is applied when it starts (banwarden.exe start).")
	}
	return nil
}

// serviceState returns the service state in words.
func serviceState() string {
	state := "not installed"
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(serviceName); err == nil {
			state = "installed, state unknown"
			if st, err := s.Query(); err == nil {
				switch st.State {
				case svc.Running:
					state = "RUNNING"
				case svc.Stopped:
					state = "STOPPED"
				default:
					state = "changing state"
				}
			}
			s.Close()
		}
		m.Disconnect()
	} else {
		state = "unknown (" + err.Error() + ")"
	}
	return state
}

func showStatus() error {
	fmt.Println("Service:    ", serviceState())
	fmt.Println("Data folder:", dataDir())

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
	dir, err := ensureDataDir()
	if _, statErr := os.Stat(dir); statErr != nil {
		return err
	}
	if err := ensureConfig(filepath.Join(dir, "config.xml")); err != nil {
		return err
	}
	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil {
		return err
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	fmt.Fprintf(out, "Scanning the last %d minutes. Nothing is banned by this command.\n", minutes)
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
		fmt.Fprintf(out, "  (ban at %d hits within %d s)\n", t.TriggerCount, t.EventAge)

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
			}
			fmt.Fprintf(out, "    %-40s %5d hits, peak %d in %d s -> %s\n", ip, len(hits[ip]), peak, t.EventAge, verdict)
		}
	}

	fmt.Fprintf(out, "\nSummary: %d address(es) reached a ban limit in the last %d minutes.\n", totalWouldBan, minutes)
	if evs, ok := cache["Security"]; ok && cacheErr["Security"] == nil {
		failed := 0
		for _, ev := range evs {
			if strings.Contains(ev.XML, "<EventID>4625</EventID>") {
				failed++
			}
		}
		if failed == 0 {
			fmt.Fprintln(out, `Note: the Security log has no failed logon events (4625) in this period. If you`)
			fmt.Fprintln(out, `are under attack, failed logon auditing is probably off. Turn it on with:`)
			fmt.Fprintln(out, `  auditpol /set /subcategory:"Logon" /failure:enable`)
		}
	}
	return nil
}
