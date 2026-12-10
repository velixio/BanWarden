package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"banwarden/core"
)

// changeWhitelist adds or removes one whitelist entry in config.xml and
// returns the new list. The running service reloads config.xml by itself.
// An address that is banned right now and matches a new entry is unbanned.
func changeWhitelist(dir, action, entry string) ([]string, error) {
	path := filepath.Join(dir, "config.xml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := core.ParseConfig(data)
	if err != nil {
		return nil, err
	}
	list := cfg.WhitelistEntries

	switch action {
	case "add":
		clean, err := core.CheckWhitelistEntry(entry)
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			if strings.EqualFold(e, clean) {
				return list, nil
			}
		}
		list = append(list, clean)
		entry = clean
	case "remove":
		want := strings.TrimSpace(entry)
		if clean, err := core.CheckWhitelistEntry(entry); err == nil {
			want = clean
		}
		var kept []string
		for _, e := range list {
			if !strings.EqualFold(e, want) && !strings.EqualFold(e, strings.TrimSpace(entry)) {
				kept = append(kept, e)
			}
		}
		if len(kept) == len(list) {
			return nil, fmt.Errorf("%q is not on the whitelist", strings.TrimSpace(entry))
		}
		list = kept
	default:
		return nil, fmt.Errorf("unknown action %q", action)
	}

	out, err := core.SetWhitelist(data, list)
	if err != nil {
		return nil, err
	}
	// write a complete new file and swap it in, so a crash cannot leave half a config
	tmp := path + ".new"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return nil, err
	}

	if action == "add" {
		unbanWhitelisted(dir, entry)
	}
	if list == nil {
		list = []string{}
	}
	return list, nil
}

// unbanWhitelisted queues an unban for every banned address that the new
// whitelist entry covers.
func unbanWhitelisted(dir, entry string) {
	wl, bad := core.NewWhitelist([]string{entry})
	if len(bad) > 0 {
		return
	}
	eng := core.NewEngine(nil, nil)
	if eng.LoadState(filepath.Join(dir, "state.json")) != nil {
		return
	}
	banned := map[netip.Addr]bool{}
	for ip := range eng.State.Temp {
		banned[ip] = true
	}
	for ip := range eng.State.Perma {
		banned[ip] = true
	}
	for _, ip := range sortedKeys(banned) {
		if wl.Contains(ip) {
			appendRequest(dir, "unban", ip)
		}
	}
}

// whitelistCommand is "banwarden whitelist [add|remove <entry>]".
func whitelistCommand(args []string) error {
	dir := dataDir()
	if len(args) == 0 {
		cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
		if os.IsNotExist(err) {
			cfg, err = core.ParseConfig(defaultConfig())
		}
		if err != nil {
			return err
		}
		fmt.Printf("Whitelist (never banned): %d\n", len(cfg.WhitelistEntries))
		for _, e := range cfg.WhitelistEntries {
			fmt.Println(" ", e)
		}
		fmt.Printf("\nChange it with: %s whitelist add <entry>   or   %s whitelist remove <entry>\n", exeName, exeName)
		fmt.Println("An entry is an address (203.0.113.5), a range (10.0.0.0/8) or a pattern (192.168.*).")
		return nil
	}
	action := strings.ToLower(args[0])
	if action == "delete" || action == "rm" {
		action = "remove"
	}
	if (action != "add" && action != "remove") || len(args) != 2 {
		return fmt.Errorf("usage: %s whitelist [add|remove <address, range or pattern>]", exeName)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.xml")); err != nil {
		if _, err := ensureDataDir(); err != nil {
			return err
		}
		if err := ensureConfig(filepath.Join(dir, "config.xml")); err != nil {
			return err
		}
	}
	list, err := changeWhitelist(dir, action, args[1])
	if err != nil {
		return err
	}
	if action == "add" {
		fmt.Println("Added. The running service uses the new whitelist at its next check (about 30 seconds).")
	} else {
		fmt.Println("Removed. The running service uses the new whitelist at its next check (about 30 seconds).")
	}
	fmt.Println("Whitelist now:", strings.Join(list, "  "))
	return nil
}
