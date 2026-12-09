package core

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	whitelistTag   = regexp.MustCompile(`(?s)<WhiteList\s*/>|<WhiteList>.*?</WhiteList>`)
	globalTag      = regexp.MustCompile(`<Global>`)
	whitelistChars = regexp.MustCompile(`^[0-9a-fA-F:.*?]+$`)
)

// CheckWhitelistEntry returns a whitelist entry in its clean form, or an
// error that says what is wrong with it. Allowed are an address
// ("203.0.113.5"), a range ("10.0.0.0/8") and a pattern with * or ?
// ("192.168.*").
func CheckWhitelistEntry(entry string) (string, error) {
	e := strings.TrimSpace(entry)
	switch {
	case e == "":
		return "", fmt.Errorf("enter an address, a range like 10.0.0.0/8 or a pattern like 192.168.*")
	case strings.Contains(e, "/"):
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return "", fmt.Errorf("%q is not a range like 10.0.0.0/8", e)
		}
		if p.Bits() == 0 {
			return "", fmt.Errorf("%q would whitelist every address", e)
		}
		return p.Masked().String(), nil
	case strings.ContainsAny(e, "*?"):
		if !whitelistChars.MatchString(e) {
			return "", fmt.Errorf("%q is not a pattern like 192.168.*", e)
		}
		if strings.Trim(e, "*?.:") == "" {
			return "", fmt.Errorf("%q would whitelist every address", e)
		}
		return e, nil
	}
	ip, err := netip.ParseAddr(e)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address, a range like 10.0.0.0/8 or a pattern like 192.168.*", e)
	}
	return ip.Unmap().WithZone("").String(), nil
}

// SetWhitelist returns config.xml content with the whitelist replaced.
// Everything else in the file, comments included, stays as it is.
func SetWhitelist(config []byte, entries []string) ([]byte, error) {
	value := strings.Join(entries, ";")
	if value != "" {
		value += ";"
	}
	element := []byte("<WhiteList>" + value + "</WhiteList>")

	var out []byte
	if loc := whitelistTag.FindIndex(config); loc != nil {
		out = append(append(append(out, config[:loc[0]]...), element...), config[loc[1]:]...)
	} else if loc := globalTag.FindIndex(config); loc != nil {
		out = append(append(append(out, config[:loc[1]]...), append([]byte("\n\t\t"), element...)...), config[loc[1]:]...)
	} else {
		return nil, fmt.Errorf("config.xml has no <Global> section")
	}

	// the result must be read back exactly as intended
	cfg, err := ParseConfig(out)
	if err != nil {
		return nil, err
	}
	if strings.Join(cfg.WhitelistEntries, ";") != strings.Join(entries, ";") {
		return nil, fmt.Errorf("config.xml could not be changed safely, edit the WhiteList line by hand")
	}
	if bytes.Equal(out, config) {
		return config, nil
	}
	return out, nil
}
