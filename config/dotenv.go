package config

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
)

var requiredSecretVariables = []string{
	"AUTHX_SESSION_PEPPER",
	"AUTHX_CSRF_PEPPER",
	"AUTHX_DEVICE_PEPPER",
	"AUTHX_TOKEN_AUTH_KEY",
	"AUTHX_API_KEY_PEPPER",
	"AUTHX_PASSWORD_PEPPER",
	"AUTHX_RECOVERY_PEPPER",
	"AUTHX_TOTP_KEY",
}

// Environment contains values loaded from a dotenv file. Process environment
// values are intentionally resolved first when expanding the JSON config so
// production secret injection can override local files.
type Environment map[string]string

var activeEnvironment atomic.Pointer[Environment]

func (e Environment) Lookup(name string) string {
	if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
		return value
	}
	return e[name]
}

// PrepareEnvironment loads a dotenv file and atomically generates any missing
// cryptographic secrets. The file is created with mode 0600 and never logs
// secret values.
func PrepareEnvironment(path string) (Environment, error) {
	if path == "" {
		path = ".env"
	}
	values, lines, err := readDotEnv(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if values == nil {
		values = Environment{}
	}
	// A missing dotenv file is not itself a reason to write one. This keeps
	// production deployments with read-only filesystems compatible when every
	// required secret is injected through the process environment. A file is
	// created only when at least one required secret must be generated.
	changed := false
	for _, name := range requiredSecretVariables {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			continue
		}
		if validGeneratedSecret(values[name]) {
			continue
		}
		value, genErr := randomSecret()
		if genErr != nil {
			return nil, fmt.Errorf("generate %s: %w", name, genErr)
		}
		values[name] = value
		changed = true
	}
	if changed {
		if err := writeDotEnv(path, values, lines); err != nil {
			return nil, err
		}
	}
	// Keep dotenv values in an immutable process-local snapshot rather than
	// copying them into os.Environ. This lets a later config reload observe an
	// edited dotenv file while still preserving explicit process-environment
	// precedence.
	snapshot := make(Environment, len(values))
	for name, value := range values {
		snapshot[name] = value
	}
	activeEnvironment.Store(&snapshot)
	return snapshot, nil
}

func lookupActiveEnvironment(name string) string {
	if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
		return value
	}
	if current := activeEnvironment.Load(); current != nil {
		return (*current)[name]
	}
	return ""
}

func readDotEnv(path string) (Environment, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	values := Environment{}
	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		name, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !validEnvName(name) {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 {
			if value[0] == '\'' && value[len(value)-1] == '\'' {
				value = value[1 : len(value)-1]
			} else if value[0] == '"' && value[len(value)-1] == '"' {
				value = strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`)
			}
		}
		values[name] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return values, lines, nil
}

func writeDotEnv(path string, values Environment, original []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(original)+len(values)+4)
	for _, line := range original {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		name, _, ok := strings.Cut(trimmed, "=")
		name = strings.TrimSpace(name)
		if ok && validEnvName(name) {
			if value, exists := values[name]; exists {
				out = append(out, name+"="+quoteDotEnv(value))
				seen[name] = true
				continue
			}
		}
		out = append(out, line)
	}
	var missing []string
	for name := range values {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 && len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
		out = append(out, "")
	}
	for _, name := range missing {
		out = append(out, name+"="+quoteDotEnv(values[name]))
	}
	body := strings.Join(out, "\n") + "\n"
	tmp, err := os.CreateTemp(filepath.Dir(path), ".authx-env-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func validGeneratedSecret(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	return err == nil && len(decoded) >= 32
}

func randomSecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func quoteDotEnv(value string) string {
	if value == "" {
		return ""
	}
	if strings.ContainsAny(value, " \t#\"'") {
		return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
	}
	return value
}
