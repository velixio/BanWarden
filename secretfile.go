package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Secret files hold passwords, tokens, session hashes or the private key of
// the certificate: admin.json, server-link.json, machines.json,
// remote-cert.pem, remote-sessions.json and remote-links.json. They are
// written in one piece (a reader never sees half a file) and only the
// system administrator may read them: mode 0600 on Linux and macOS, and on
// Windows only Administrators and SYSTEM (restrictFile in
// secretfile_windows.go). The data folder itself is readable by every user
// there, so the file needs its own lock.

// secretLog reports that a file could not be restricted. The service sets
// it to its log; the command line prints to the terminal.
var secretLog = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Warning: "+format+"\n", args...)
}

var secretWarnOnce sync.Once

// writeSecretFile writes data to path atomically, readable by
// administrators only.
func writeSecretFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*") // mode 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return err
	}
	// The lock is put on the new file before it gets its name, so the
	// secret is never readable under that name, not even for a moment.
	if err := restrictFile(name); err != nil {
		secretWarnOnce.Do(func() {
			secretLog("cannot limit the access to %s to administrators: %v", filepath.Base(path), err)
		})
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// writeJSONFile writes v as a secret file.
func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeSecretFile(path, data)
}
