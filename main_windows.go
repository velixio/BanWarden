package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"banwarden/core"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	exeName     = "banwarden.exe"
	serviceName = "BanWarden"
	displayName = "BanWarden brute force protection"
	description = "Reads the Windows event log for failed logins and blocks the attacking IP addresses in Windows Firewall."

	adminHint  = `Run these in a terminal started "as Administrator":`
	accessHint = `Open the terminal with "Run as administrator" and try again.`

	platformUsage = `Double-clicking banwarden.exe installs the service (Windows asks for
permission first).

Rules and the whitelist are in config.xml in the data folder: next to the
exe, or %ProgramData%\BanWarden when the exe folder is read-only (Store
version). "status" shows the folder. config.xml is reloaded automatically
when you save it. Activity is written to banwarden.log in the same folder.
`
)

func defaultConfig() []byte { return core.DefaultConfigXML }

func removeAllRules() { removeRulesFrom(0) }

func isAccessDenied(err error) bool { return errors.Is(err, windows.ERROR_ACCESS_DENIED) }

// platformMain handles the two Windows start-up special cases: running as
// a service, and a double click in Explorer.
func platformMain() bool {
	isService, err := svc.IsWindowsService()
	if err == nil && isService {
		// The service must talk to the service manager even when it cannot
		// start, otherwise Windows only reports a timeout (error 1053).
		if err := svc.Run(serviceName, service{}); err != nil {
			(&app{dir: dataDir()}).logf("service failed: %v", err)
			os.Exit(1)
		}
		return true
	}
	if len(os.Args) == 2 && os.Args[1] == setupArg {
		setup()
		return true
	}
	if len(os.Args) < 2 && ownConsole() && !isPackaged() {
		doubleClicked()
		return true
	}
	return false
}

// ---------------------------------------------------------------- double click

// setupArg is passed to the elevated copy that a double click starts.
const setupArg = "setup-from-double-click"

var procGetConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// ownConsole reports whether this process is the only one attached to its
// console. That is the case after a double click in Explorer, and not when
// the exe is started from a terminal.
func ownConsole() bool {
	if procGetConsoleProcessList.Find() != nil {
		return false
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n == 1
}

func pause() {
	fmt.Print("\nPress Enter to close this window.")
	fmt.Scanln()
}

// relaunchElevated starts this exe again with Administrator rights, which
// shows the Windows permission prompt.
func relaunchElevated(arg string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(arg)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, args, dir, windows.SW_SHOWNORMAL)
}

// doubleClicked installs the service and opens the web UI. Without
// Administrator rights it starts itself again elevated.
func doubleClicked() {
	if windows.GetCurrentProcessToken().IsElevated() {
		setup()
		return
	}
	if err := relaunchElevated(setupArg); err != nil {
		fmt.Println("BanWarden could not ask for Administrator rights:", err)
		fmt.Println(`Right-click banwarden.exe, choose "Run as administrator" and try again.`)
		pause()
	}
}

// setup is the double-click installation: install, report, keep the window open.
func setup() {
	fmt.Println("BanWarden", version, "- installing the Windows service")
	fmt.Println()
	if err := installService(); err != nil {
		fmt.Println("Error:", err)
	} else {
		fmt.Println()
		fmt.Println("BanWarden now runs in the background and starts with Windows.")
		fmt.Println(`To remove it, run "banwarden.exe uninstall" in an Administrator terminal.`)
		fmt.Println()
		// the service needs a moment until the web UI answers
		for i := 0; i < 20 && !webReachable(core.DefaultWebPort); i++ {
			time.Sleep(500 * time.Millisecond)
		}
		if err := openUI(); err != nil {
			fmt.Println("The web UI could not be opened:", err)
		}
	}
	pause()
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

// reuseService handles an install over an existing installation: the
// service is stopped, pointed at this exe and started again, so that a new
// version (or a changed config) is really the one that runs afterwards.
func reuseService(s *mgr.Service, exe string) error {
	wasRunning := false
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		wasRunning = true
	}
	if err := stopAndWait(s); err != nil {
		return fmt.Errorf("the installed service could not be stopped: %w", err)
	}
	moved := false
	if c, err := s.Config(); err == nil {
		want := syscall.EscapeArg(exe)
		if !strings.EqualFold(c.BinaryPathName, want) {
			c.BinaryPathName = want
			if err := s.UpdateConfig(c); err != nil {
				return fmt.Errorf("the service is installed from another folder and could not be changed: %w", err)
			}
			moved = true
		}
	}
	if err := setRecovery(s); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: could not set the automatic restart of the service:", err)
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("the service is installed but could not be started: %w", err)
	}
	switch {
	case moved:
		fmt.Println("BanWarden was already installed. The service now uses this exe and was restarted:")
		fmt.Println(" ", exe)
	case wasRunning:
		fmt.Println("BanWarden was already installed. The service was restarted.")
	default:
		fmt.Println("BanWarden was already installed. The service is started now.")
	}
	fmt.Println("Bans, config.xml and the log were kept.")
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

// scanNote adds a hint to the scan report when failed logons are not audited.
func scanNote(out io.Writer, cache map[string][]core.Event, cacheErr map[string]error) {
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
}

// ---------------------------------------------------------------- web UI

func openBrowser(url string) error {
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url).Start()
}
