package core

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EnvFile is the name of the optional file next to config.xml whose values
// replace settings of the Global section. It is for values that differ from
// one computer to the next, such as the address of a proxy.
const EnvFile = ".env"

// envNames maps the names allowed in the .env file to Global settings.
var envNames = map[string]string{
	"BANWARDEN_CHECK_INTERVAL": "CheckInterval",
	"BANWARDEN_WEB_PORT":       "WebPort",
	"BANWARDEN_REMOTE_PORT":    "RemotePort",
	"BANWARDEN_REMOTE_ALLOW":   "RemoteAllow",
	"BANWARDEN_REMOTE_CHANGES": "RemoteChanges",
	"BANWARDEN_REMOTE_PROXY":   "RemoteProxy",
	"BANWARDEN_SERVER_PORT":    "ServerPort",
	"BANWARDEN_SERVER_ADDRESS": "ServerAddress",
	"BANWARDEN_SERVER_CHANGES": "ServerChanges",
	"BANWARDEN_DEV_MODE":       "DevMode",
	"BANWARDEN_UPDATE_URL":     "UpdateURL",
}

// EnvName returns the .env name of a Global setting, "" if it has none.
func EnvName(global string) string {
	for k, v := range envNames {
		if v == global {
			return k
		}
	}
	return ""
}

// ParseEnv reads NAME=value lines. Empty lines and lines starting with # are
// skipped, "export " in front and quotes around the value are allowed.
func ParseEnv(data []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("%s line %d: expected NAME=value", EnvFile, n)
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		out[name] = value
	}
	return out, sc.Err()
}

// ApplyEnv parses config.xml content with the values of a .env file put over
// its Global settings. Config.EnvSet lists the settings that were replaced.
func ApplyEnv(config []byte, env map[string]string) (*Config, error) {
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	set := map[string]string{}
	var unknown []string
	for _, k := range names {
		global, ok := envNames[k]
		if !ok {
			unknown = append(unknown, k)
			continue
		}
		out, err := SetGlobalValue(config, global, env[k])
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", EnvFile, k, err)
		}
		config, set[global] = out, env[k]
	}
	c, err := ParseConfig(config)
	if err != nil {
		return nil, err
	}
	c.EnvSet = set
	for _, k := range unknown {
		c.Warnings = append(c.Warnings, fmt.Sprintf("%s: %s is not a known setting, it is ignored", EnvFile, k))
	}
	return c, nil
}

// LoadConfig reads config.xml and, if there is one, the .env file next to it.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), EnvFile))
	if os.IsNotExist(err) {
		return ParseConfig(data)
	}
	if err != nil {
		return nil, err
	}
	env, err := ParseEnv(raw)
	if err != nil {
		return nil, err
	}
	return ApplyEnv(data, env)
}
