//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"banwarden/core"
)

// Shared by Linux and macOS. The system log reader, the firewall commands
// and the service manager are in platform_linux.go and platform_darwin.go.

const (
	exeName    = "banwarden"
	adminHint  = "Run these as root (with sudo):"
	accessHint = "Run the command again with sudo."

	// a text log file is read from this far before its end at most
	maxLogFileRead = 64 << 20
)

func defaultConfig() []byte { return core.UnixConfigXML }

func platformMain() bool { return false }

// elevate does nothing here: use sudo.
func elevate(bool) (int, bool) { return 0, false }

// keepWindowOpen is for the own window of an elevated command on Windows.
func keepWindowOpen() {}

func isRoot() bool { return os.Geteuid() == 0 }

var errNeedRoot = fmt.Errorf("this needs root: %w", os.ErrPermission)

func isAccessDenied(err error) bool { return errors.Is(err, os.ErrPermission) }

func dataDir() string { return dataDirPath }

// ensureDataDir returns the data folder. Only root creates it; it is
// writable by root only, because whoever can write there can ban and unban.
func ensureDataDir() (string, error) {
	if !isRoot() {
		if _, err := os.Stat(dataDirPath); err != nil {
			return dataDirPath, fmt.Errorf("the data folder %s does not exist yet: %w", dataDirPath, os.ErrPermission)
		}
		return dataDirPath, nil
	}
	if err := os.MkdirAll(dataDirPath, 0o755); err != nil {
		return dataDirPath, err
	}
	return dataDirPath, os.Chmod(dataDirPath, 0o755)
}

// run executes a command and returns its output. On failure the error
// holds what the command printed.
func run(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		if msg == "" {
			return out.String(), fmt.Errorf("%s: %w", name, err)
		}
		return out.String(), fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return out.String(), nil
}

// ---------------------------------------------------------------- logs

// readEvents returns the lines of one log that are at most maxAge old.
// source is a file (it starts with "/") or a program name in the system log.
func readEvents(source string, maxAge time.Duration, limit int) ([]core.Event, error) {
	now := time.Now()
	since := now.Add(-maxAge - time.Minute) // slack for clock steps
	if strings.HasPrefix(source, "/") {
		return readLogFile(source, since, now, limit)
	}
	return readSystemLog(source, since, limit)
}

// readLogFile reads the end of a text log file such as /var/log/auth.log.
func readLogFile(path string, since, now time.Time, limit int) ([]core.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxLogFileRead {
		if _, err := f.Seek(-maxLogFileRead, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return core.ParseLogLines(string(data), since, limit, func(line string) (core.Event, bool) {
		return core.ParseSyslogLine(line, now)
	}), nil
}

func explainLogError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "not found: " + err.Error()
	case errors.Is(err, os.ErrPermission):
		return "no permission, run as root: " + err.Error()
	}
	return err.Error()
}

func scanNote(io.Writer, map[string][]core.Event, map[string]error) {}

// ---------------------------------------------------------------- firewall

type firewall struct {
	applied string
	valid   bool
}

// sync makes the firewall block exactly the ban list. With force it is
// written again even if nothing changed, which repairs outside changes
// (a firewall reload, for example).
func (f *firewall) sync(ips []netip.Addr, force bool) (changed bool, err error) {
	var v4, v6 []string
	for _, ip := range ips {
		// one address with a zone (fe80::1%eth0) makes nft refuse all bans
		ip = ip.Unmap().WithZone("")
		if ip.Is4() {
			v4 = append(v4, ip.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	key := strings.Join(v4, ",") + "|" + strings.Join(v6, ",")
	if !force && f.valid && key == f.applied {
		return false, nil
	}
	if err := applyBans(v4, v6); err != nil {
		f.valid = false
		return true, err
	}
	f.applied, f.valid = key, true
	return true, nil
}

// ---------------------------------------------------------------- service

// prepareInstall does what install needs on every platform and returns the
// path of this program and the data folder.
func prepareInstall() (exe, dir string, err error) {
	if !isRoot() {
		return "", "", errNeedRoot
	}
	if exe, err = os.Executable(); err != nil {
		return "", "", err
	}
	if dir, err = ensureDataDir(); err != nil {
		return "", "", err
	}
	if err = ensureConfig(dir + "/config.xml"); err != nil {
		return "", "", err
	}
	if _, err = core.LoadConfig(dir + "/config.xml"); err != nil {
		return "", "", err
	}
	return exe, dir, nil
}

// ---------------------------------------------------------------- web UI

// openBrowser opens the address in the browser of the person at this
// computer. A browser is never started as root.
func openBrowser(url string) error {
	if runtime.GOOS == "darwin" {
		if user := os.Getenv("SUDO_USER"); isRoot() && user != "" {
			return exec.Command("/usr/bin/sudo", "-u", user, "/usr/bin/open", url).Run()
		}
		return exec.Command("/usr/bin/open", url).Run()
	}
	if isRoot() || (os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "") {
		return errors.New("no browser to open here")
	}
	return exec.Command("xdg-open", url).Start()
}

// openPortHint is the command that opens the remote viewing port.
func openPortHint(port int) string {
	if runtime.GOOS == "darwin" {
		return "System Settings > Network > Firewall (pf lets it through by default)"
	}
	return fmt.Sprintf("sudo ufw allow %d/tcp", port)
}
