package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"banwarden/core"

	"golang.org/x/sys/windows"
)

// The data folder holds config.xml, state.json, banwarden.log and
// requests.txt. It is next to the exe for the plain exe, and
// %ProgramData%\BanWarden when the exe folder is read-only, for example
// inside an MSIX package. See core.ChooseDataDir for the exact rules.

var (
	dataDirOnce   sync.Once
	dataDirPath   string
	dataDirShared bool
)

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

// dataDir returns the data folder. It does not create it.
func dataDir() string {
	dataDirOnce.Do(func() {
		programData := os.Getenv("ProgramData")
		if programData == "" {
			if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
				programData = p
			}
		}
		dataDirPath, dataDirShared = core.ChooseDataDir(exeDir(), programData, isPackaged(), hasData, dirWritable)
	})
	return dataDirPath
}

func hasData(dir string) bool {
	for _, name := range []string{"config.xml", "state.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".banwarden-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

var procGetCurrentPackageFullName = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentPackageFullName")

// isPackaged reports whether this process runs with MSIX package identity.
// GetCurrentPackageFullName returns its result code directly (not through
// GetLastError): APPMODEL_ERROR_NO_PACKAGE (15700) without identity,
// ERROR_INSUFFICIENT_BUFFER for a zero length buffer with identity.
func isPackaged() bool {
	if procGetCurrentPackageFullName.Find() != nil {
		return false
	}
	var n uint32
	r, _, _ := procGetCurrentPackageFullName.Call(uintptr(unsafe.Pointer(&n)), 0)
	return r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER)
}

// dataDirSDDL: owner Administrators; full control for SYSTEM and
// Administrators; read for Users; not inherited from %ProgramData%, whose
// default ACL lets every user create files (which would let any user queue
// ban/unban requests or replace config.xml).
const dataDirSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// isAdmin reports whether this process runs elevated or as LocalSystem.
func isAdmin() bool {
	tok := windows.GetCurrentProcessToken()
	if tok.IsElevated() {
		return true
	}
	u, err := tok.GetTokenUser()
	return err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// ensureDataDir returns the data folder and creates it if needed. The
// shared ProgramData folder is only created by an Administrator or the
// service, and gets a restrictive ACL (applied again at every call, which
// also repairs a folder that someone else created first). A non-nil error
// with an existing folder only means the ACL could not be set.
func ensureDataDir() (string, error) {
	dir := dataDir()
	if !dataDirShared {
		return dir, nil
	}
	if !isAdmin() {
		if _, err := os.Stat(dir); err != nil {
			return dir, fmt.Errorf("the data folder %s does not exist yet: %w", dir, windows.ERROR_ACCESS_DENIED)
		}
		return dir, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return dir, err
	}
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL)
	if err != nil {
		return dir, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return dir, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return dir, err
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
	if err != nil {
		return dir, fmt.Errorf("cannot set the permissions of %s: %w", dir, err)
	}
	return dir, nil
}
