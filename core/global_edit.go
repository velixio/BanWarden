package core

import (
	"fmt"
	"regexp"
	"strings"
)

var globalClose = regexp.MustCompile(`[ \t]*</Global>`)

// SetGlobalValue returns config.xml content with one simple value of the
// Global section set, for example RemotePort. Everything else in the file,
// comments included, stays as it is. name must be a plain element name and
// value must not need XML escaping.
func SetGlobalValue(config []byte, name, value string) ([]byte, error) {
	if strings.ContainsAny(value, "<>&") {
		return nil, fmt.Errorf("value %q cannot be written to config.xml", value)
	}
	element := "<" + name + ">" + value + "</" + name + ">"
	tag := regexp.MustCompile(`(?s)<` + regexp.QuoteMeta(name) + `>.*?</` + regexp.QuoteMeta(name) + `>|<` + regexp.QuoteMeta(name) + `\s*/>`)
	global := globalClose.FindIndex(config)
	if global == nil {
		return nil, fmt.Errorf("config.xml has no <Global> section")
	}
	var out string
	if loc := tag.FindIndex(config[:global[0]]); loc != nil {
		out = string(config[:loc[0]]) + element + string(config[loc[1]:])
	} else {
		out = string(config[:global[0]]) + "\t\t" + element + "\n" + string(config[global[0]:])
	}
	if _, err := ParseConfig([]byte(out)); err != nil {
		return nil, err
	}
	return []byte(out), nil
}
