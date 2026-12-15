package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"banwarden/core"
)

// Updates. A release is a folder with the program for every system, a
// list of them (manifest.json: version, sizes, SHA-256) and a signature of
// that list (manifest.sig, Ed25519). The key that checks the signature is
// built into the program (update.pub); the key that signs stays with
// whoever makes the releases. So it does not matter where an update comes
// from, a server or a web address: a program that was not signed with
// that key is never installed, and neither is an older version.

//go:embed update.pub
var updatePubText string

// updatePub is the key that checks releases, nil if this build has none.
var updatePub = func() ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(updatePubText))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}()

const (
	updatesFolder   = "updates"
	manifestName    = "manifest.json"
	signatureName   = "manifest.sig"
	maxManifestSize = 64 << 10
	maxProgramSize  = 128 << 20
)

type updateFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type updateManifest struct {
	Version string                `json:"version"`
	Files   map[string]updateFile `json:"files"`
}

var updateFileRE = regexp.MustCompile(`^banwarden-[a-z0-9]+-[a-z0-9]+(\.exe)?$`)

// updateFileName is the name of the program of one system in a release.
func updateFileName(goos, goarch string) string {
	name := "banwarden-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// readManifest checks the signature of a manifest and reads it.
func readManifest(manifest, sig []byte) (*updateManifest, error) {
	if updatePub == nil {
		return nil, errors.New("this build of BanWarden has no key to check updates with, so it cannot update itself")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(updatePub, manifest, raw) {
		return nil, errors.New("the signature of the update is not valid: it was not made by the makers of this BanWarden")
	}
	var m updateManifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("the update list cannot be read: %w", err)
	}
	if _, ok := parseVersion(m.Version); !ok {
		return nil, fmt.Errorf("the update has no usable version (%q)", m.Version)
	}
	return &m, nil
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// versionLess reports whether version a is older than b.
func versionLess(a, b string) bool {
	x, _ := parseVersion(a)
	y, _ := parseVersion(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

// ---- where an update comes from

type updateSource interface {
	get(name string, limit int64) ([]byte, error)
	String() string
}

type dirSource string

func (d dirSource) String() string { return "the folder " + string(d) }
func (d dirSource) get(name string, limit int64) ([]byte, error) {
	f, err := os.Open(filepath.Join(string(d), name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

type httpSource struct {
	base   string
	client *http.Client
}

func (h httpSource) String() string { return h.base }
func (h httpSource) get(name string, limit int64) ([]byte, error) {
	resp, err := h.client.Get(h.base + "/" + name)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", h.base, resp.Status)
	}
	return readLimited(resp.Body, limit)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("the file is larger than expected")
	}
	return data, nil
}

// pickSource finds where to take an update from: what was given, else the
// UpdateURL setting, else the server this machine joined, else the
// releases published on this computer itself (a server).
func pickSource(dir, given string) (updateSource, error) {
	web := func(u string) (updateSource, error) {
		if !strings.HasPrefix(u, "https://") {
			return nil, errors.New("an update address must start with https://")
		}
		return httpSource{strings.TrimRight(u, "/"), &http.Client{Timeout: 5 * time.Minute}}, nil
	}
	if given != "" {
		if strings.Contains(given, "://") {
			return web(given)
		}
		return dirSource(given), nil
	}
	if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && cfg.UpdateURL != "" {
		return web(cfg.UpdateURL)
	}
	if l, err := readServerLink(dir); err == nil && l != nil {
		// the same connection the machine trusts already: the key of the server is pinned
		tr := &http.Transport{TLSClientConfig: pinnedTLS(l.KeyPin)}
		u := "https://" + strings.TrimPrefix(strings.TrimPrefix(l.URL, "wss://"), "https://")
		return httpSource{u + "/update", &http.Client{Timeout: 5 * time.Minute, Transport: tr}}, nil
	}
	if _, err := os.Stat(filepath.Join(dir, updatesFolder, manifestName)); err == nil {
		return dirSource(filepath.Join(dir, updatesFolder)), nil
	}
	return nil, fmt.Errorf("there is no place to take updates from. Give an address or a folder (%s update https://...), set <UpdateURL> in config.xml, or join a server", exeName)
}

// ownBuild is the SHA-256 of the running program.
var ownBuild = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

var errUpToDate = errors.New("up to date")

// fetchUpdate reads and checks a release for this system. It returns
// errUpToDate if the running program is that release already.
func fetchUpdate(src updateSource, goos, goarch, have, haveBuild string) (*updateManifest, []byte, error) {
	manifest, err := src.get(manifestName, maxManifestSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%s has no update", src)
	}
	if err != nil {
		return nil, nil, err
	}
	sig, err := src.get(signatureName, 1<<10)
	if err != nil {
		return nil, nil, fmt.Errorf("the update has no signature: %w", err)
	}
	m, err := readManifest(manifest, sig)
	if err != nil {
		return nil, nil, err
	}
	if versionLess(m.Version, have) {
		return m, nil, fmt.Errorf("the update is version %s, older than this version %s. An older version is never installed", m.Version, have)
	}
	name := updateFileName(goos, goarch)
	f, ok := m.Files[name]
	if !ok {
		return m, nil, fmt.Errorf("the update %s has no program for this system (%s)", m.Version, name)
	}
	if f.SHA256 == haveBuild {
		return m, nil, errUpToDate
	}
	if f.Size <= 0 || f.Size > maxProgramSize {
		return m, nil, errors.New("the update list has a wrong size")
	}
	bin, err := src.get(name, f.Size)
	if err != nil {
		return m, nil, err
	}
	sum := sha256.Sum256(bin)
	if int64(len(bin)) != f.Size || hex.EncodeToString(sum[:]) != f.SHA256 {
		return m, nil, errors.New("the downloaded program is not the one in the signed list. Nothing was installed")
	}
	return m, bin, nil
}

// installProgram puts a new program in the place of the running one. The
// running process goes on with the old one until it is restarted.
func installProgram(bin []byte) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return replaceFile(exe, bin)
}

func replaceFile(exe string, bin []byte) error {
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		if isAccessDenied(err) {
			return fmt.Errorf("the program folder cannot be written (%v). Run this as root or Administrator; a version from a package store is updated by the store", err)
		}
		return err
	}
	os.Chmod(tmp, 0o755)
	if err := swapProgram(tmp, exe); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// update does it all: fetch, check, install. It returns the new version.
func update(dir, given string) (string, error) {
	src, err := pickSource(dir, given)
	if err != nil {
		return "", err
	}
	m, bin, err := fetchUpdate(src, runtime.GOOS, runtime.GOARCH, version, ownBuild())
	if err != nil {
		if m != nil && errors.Is(err, errUpToDate) {
			return m.Version, err
		}
		return "", err
	}
	return m.Version, installProgram(bin)
}

// ---- published releases (a server)

// publishedManifest reads the release in the updates folder, nil if there
// is none or it is not valid.
func publishedManifest(dir string) *updateManifest {
	d := dirSource(filepath.Join(dir, updatesFolder))
	manifest, err := d.get(manifestName, maxManifestSize)
	if err != nil {
		return nil
	}
	sig, err := d.get(signatureName, 1<<10)
	if err != nil {
		return nil
	}
	m, err := readManifest(manifest, sig)
	if err != nil {
		return nil
	}
	return m
}

// key tells releases apart: the same version can be built again.
func (m *updateManifest) key() string {
	names := make([]string, 0, len(m.Files))
	for n, f := range m.Files {
		names = append(names, n+"="+f.SHA256)
	}
	sort.Strings(names)
	return m.Version + " " + strings.Join(names, " ")
}

// hasBuild reports whether a program with this SHA-256 is part of the release.
func (m *updateManifest) hasBuild(build string) bool {
	for _, f := range m.Files {
		if f.SHA256 == build {
			return true
		}
	}
	return false
}

// publish checks a release folder completely and copies it to the updates
// folder, from where the machines of this server take it.
func publish(dir, from string) (*updateManifest, error) {
	src := dirSource(from)
	manifest, err := src.get(manifestName, maxManifestSize)
	if err != nil {
		return nil, fmt.Errorf("%s is not a release folder: %w", from, err)
	}
	sig, err := src.get(signatureName, 1<<10)
	if err != nil {
		return nil, err
	}
	m, err := readManifest(manifest, sig)
	if err != nil {
		return nil, err
	}
	if old := publishedManifest(dir); old != nil && versionLess(m.Version, old.Version) {
		return nil, fmt.Errorf("version %s is published already, %s is older", old.Version, m.Version)
	}
	to := filepath.Join(dir, updatesFolder)
	if err := os.MkdirAll(to, 0o755); err != nil {
		return nil, err
	}
	// the list last: it is the switch to the new release
	os.Remove(filepath.Join(to, manifestName))
	for name, f := range m.Files {
		if !updateFileRE.MatchString(name) {
			return nil, fmt.Errorf("unexpected file name %q in the release", name)
		}
		bin, err := src.get(name, maxProgramSize)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(bin)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, fmt.Errorf("%s is not the file in the signed list", name)
		}
		if err := os.WriteFile(filepath.Join(to, name), bin, 0o644); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(to, signatureName), sig, 0o644); err != nil {
		return nil, err
	}
	return m, os.WriteFile(filepath.Join(to, manifestName), manifest, 0o644)
}

// serveUpdate answers GET /update/<name> from the updates folder. The
// files are public: they are the signed programs and nothing else.
func serveUpdate(dir string, w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/update/")
	if r.Method != http.MethodGet || !(name == manifestName || name == signatureName || updateFileRE.MatchString(name)) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(dir, updatesFolder, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	io.Copy(w, f)
}

// ---- making releases

// signRelease writes manifest.json and manifest.sig for the programs in a folder.
func signRelease(folder string, key ed25519.PrivateKey, ver string) (*updateManifest, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	m := &updateManifest{Version: ver, Files: map[string]updateFile{}}
	for _, e := range entries {
		if !updateFileRE.MatchString(e.Name()) {
			continue
		}
		bin, err := os.ReadFile(filepath.Join(folder, e.Name()))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(bin)
		m.Files[e.Name()] = updateFile{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(bin))}
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("%s has no programs (banwarden-<system>-<processor>)", folder)
	}
	manifest, _ := json.MarshalIndent(m, "", "  ")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest))
	if err := os.WriteFile(filepath.Join(folder, manifestName), manifest, 0o644); err != nil {
		return nil, err
	}
	return m, os.WriteFile(filepath.Join(folder, signatureName), []byte(sig+"\n"), 0o644)
}

func readSigningKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a signing key", path)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// ---- command line

const updateUsage = `use: %[1]s update                      install the newest version (from the server this machine joined,
                                       or from <UpdateURL> in config.xml)
     %[1]s update <https address>      install from a web address
     %[1]s update <folder>             install from a release folder
     %[1]s update check                only say whether there is a newer version
     %[1]s update publish <folder>     on a server: offer a release to its machines`

// updateCommand is "banwarden update ...".
func updateCommand(args []string) error {
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	switch first {
	case "help", "-h", "--help":
		return fmt.Errorf(updateUsage, exeName)
	case "keygen": // for whoever makes releases: update keygen <private key file>
		if len(args) != 2 {
			return fmt.Errorf("use: %s update keygen <file for the signing key>", exeName)
		}
		if _, err := os.Stat(args[1]); err == nil {
			return fmt.Errorf("%s exists already. A new key would make every installed BanWarden refuse your updates", args[1])
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.WriteFile(args[1], []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	case "sign": // update sign <folder> <private key file>
		if len(args) != 3 {
			return fmt.Errorf("use: %s update sign <release folder> <signing key file>", exeName)
		}
		key, err := readSigningKey(args[2])
		if err != nil {
			return err
		}
		if updatePub != nil && !updatePub.Equal(key.Public()) {
			return errors.New("this signing key does not belong to the key built into BanWarden (cmd/banwarden/update.pub)")
		}
		m, err := signRelease(args[1], key, version)
		if err != nil {
			return err
		}
		fmt.Printf("Release %s signed: %d programs in %s\n", m.Version, len(m.Files), args[1])
		return nil
	}
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	switch first {
	case "publish":
		if len(args) != 2 {
			return fmt.Errorf("use: %s update publish <release folder>", exeName)
		}
		m, err := publish(dir, args[1])
		if err != nil {
			return err
		}
		fmt.Printf("Version %s is published for the machines of this server (%d systems).\n", m.Version, len(m.Files))
		fmt.Printf("Update them on the Machines page of the web UI, or on a machine with: %s update\n", exeName)
		return nil
	case "restart-service": // the helper a Windows service starts to restart itself
		time.Sleep(time.Second)
		if err := stopService(); err != nil {
			return err
		}
		return startService()
	case "check":
		given := ""
		if len(args) > 1 {
			given = args[1]
		}
		src, err := pickSource(dir, given)
		if err != nil {
			return err
		}
		m, _, err := fetchUpdate(src, runtime.GOOS, runtime.GOARCH, version, ownBuild())
		switch {
		case errors.Is(err, errUpToDate):
			fmt.Printf("This is the newest version (%s).\n", version)
		case err != nil:
			return err
		default:
			fmt.Printf("Version %s is available (this is %s). Install it with: %s update\n", m.Version, version, exeName)
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf(updateUsage, exeName)
	}
	newVersion, err := update(dir, first)
	if errors.Is(err, errUpToDate) {
		fmt.Printf("This is the newest version (%s). Nothing to do.\n", newVersion)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("Version %s is installed (it was %s).\n", newVersion, version)
	if serviceState() == "RUNNING" {
		if err := stopService(); err != nil {
			return fmt.Errorf("the new program is in place, but the service could not be stopped: %w. Restart it: %s stop, %s start", err, exeName, exeName)
		}
		if err := startService(); err != nil {
			return fmt.Errorf("the new program is in place, but the service did not start: %w", err)
		}
		fmt.Println("The service was restarted with the new version.")
	} else {
		fmt.Printf("The service is not running. Start it with: %s start\n", exeName)
	}
	return nil
}

// updateSelf is the update that the running service does on itself (asked
// by its server or in the web UI). After it, the service restarts.
func updateSelf(dir string, logf func(string, ...any)) (string, error) {
	newVersion, err := update(dir, "")
	if errors.Is(err, errUpToDate) {
		return newVersion, nil
	}
	if err != nil {
		return "", err
	}
	logf("update: version %s is installed (this was %s), restarting", newVersion, version)
	go func() {
		time.Sleep(2 * time.Second) // let the answer go out
		if err := restartSelf(); err != nil {
			logf("update: the service could not restart itself: %v. Restart it by hand: %s stop, %s start", err, exeName, exeName)
		}
	}()
	return newVersion, nil
}
