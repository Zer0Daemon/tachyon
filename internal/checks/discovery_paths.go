package checks

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var niktoPathRx = regexp.MustCompile(`/[A-Za-z0-9._~!$&'()*+,;=:@%/-]+`)

// LoadDiscoveryPaths loads additional discovery paths from a comma-separated list
// of files/directories/globs. It supports plain wordlists and Nikto-style DB lines.
func LoadDiscoveryPaths(spec string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}

	files, err := resolvePathInputs(spec)
	if err != nil {
		return nil, err
	}

	seen := map[string]struct{}{}
	out := make([]string, 0, 256)
	add := func(p string) {
		p = normalizeDiscoPath(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	for _, f := range files {
		entries, err := parsePathSourceFile(f)
		if err != nil {
			return nil, err
		}
		for _, p := range entries {
			add(p)
		}
	}

	sort.Strings(out)
	return out, nil
}

func resolvePathInputs(spec string) ([]string, error) {
	parts := strings.Split(spec, ",")
	seen := map[string]struct{}{}
	out := make([]string, 0, len(parts))

	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}

		matches, err := filepath.Glob(p)
		if err == nil && len(matches) > 0 {
			for _, m := range matches {
				if err := collectRegularFiles(m, seen, &out); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := collectRegularFiles(p, seen, &out); err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func collectRegularFiles(path string, seen map[string]struct{}, out *[]string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if _, ok := seen[path]; !ok {
			seen[path] = struct{}{}
			*out = append(*out, path)
		}
		return nil
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(path, e.Name())
		if _, ok := seen[full]; !ok {
			seen[full] = struct{}{}
			*out = append(*out, full)
		}
	}
	return nil
}

func parsePathSourceFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Plain wordlist style: "/admin" or "admin".
		if strings.HasPrefix(line, "/") || !strings.ContainsAny(line, ",;\t ") {
			out = append(out, line)
			continue
		}

		// Nikto-like DB lines: extract all path-ish segments from record fields.
		for _, m := range niktoPathRx.FindAllString(line, -1) {
			out = append(out, m)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func normalizeDiscoPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"'`)
	if p == "" {
		return ""
	}
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSpace(p)
	if p == "" || strings.Contains(p, "://") {
		return ""
	}
	return p
}
