package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type authProfile struct {
	Headers     []string `json:"headers" yaml:"headers"`
	Cookie      string   `json:"cookie" yaml:"cookie"`
	CookieFile  string   `json:"cookie_file" yaml:"cookie_file"`
	BearerToken string   `json:"bearer_token" yaml:"bearer_token"`
	UserAgent   string   `json:"user_agent" yaml:"user_agent"`
}

func loadAuthProfile(spec string) (authProfile, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return authProfile{}, nil
	}
	switch strings.ToLower(spec) {
	case "api":
		return authProfile{
			Headers: []string{"Accept: application/json"},
		}, nil
	case "browser-session":
		return authProfile{
			UserAgent: "Mozilla/5.0 (compatible; TachyonScanner/1.0)",
		}, nil
	}

	b, err := os.ReadFile(spec)
	if err != nil {
		return authProfile{}, err
	}
	var p authProfile
	ext := strings.ToLower(filepath.Ext(spec))
	switch ext {
	case ".json":
		if err := json.Unmarshal(b, &p); err != nil {
			return authProfile{}, fmt.Errorf("invalid auth profile json: %w", err)
		}
	default:
		if err := yaml.Unmarshal(b, &p); err != nil {
			return authProfile{}, fmt.Errorf("invalid auth profile yaml: %w", err)
		}
	}
	return p, nil
}

func parseHeaderKV(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("empty header")
	}
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("expected 'Key: Value'")
	}
	k := strings.TrimSpace(parts[0])
	v := strings.TrimSpace(parts[1])
	if k == "" {
		return "", "", fmt.Errorf("empty header key")
	}
	return k, v, nil
}

func cookieHeaderFromNetscapeFile(path string) (string, error) {
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return "", err
	}
	defer f.Close()

	var pairs []string
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "#HttpOnly_") {
			line = strings.TrimPrefix(line, "#HttpOnly_")
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 7 {
			return "", fmt.Errorf("invalid cookie file format at line %d", lineNo)
		}
		name := strings.TrimSpace(parts[5])
		value := strings.TrimSpace(parts[6])
		if name == "" {
			return "", fmt.Errorf("invalid cookie name at line %d", lineNo)
		}
		pairs = append(pairs, name+"="+value)
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if len(pairs) == 0 {
		return "", nil
	}
	return strings.Join(pairs, "; "), nil
}

func hasAuthHeader(rawHeaders []string) bool {
	for _, h := range rawHeaders {
		k, _, err := parseHeaderKV(h)
		if err != nil {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "authorization" || kl == "cookie" || kl == "proxy-authorization" {
			return true
		}
	}
	return false
}

func redactHeaderForError(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "<empty>"
	}
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) < 2 {
		return "<invalid>"
	}
	k := strings.TrimSpace(parts[0])
	if k == "" {
		return "<invalid>"
	}
	return k + ": <redacted>"
}
