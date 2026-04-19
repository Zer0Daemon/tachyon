package checks

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDiscoveryPaths_PlainAndNiktoStyle(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	nikto := filepath.Join(dir, "db_tests")

	if err := os.WriteFile(plain, []byte("admin\n/login\n# comment\n"), 0o644); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	niktoLine := `1234,1234,"GET","/phpinfo.php","Nikto-like record"`
	if err := os.WriteFile(nikto, []byte(niktoLine+"\n"), 0o644); err != nil {
		t.Fatalf("write nikto: %v", err)
	}

	paths, err := LoadDiscoveryPaths(plain + "," + nikto)
	if err != nil {
		t.Fatalf("LoadDiscoveryPaths error: %v", err)
	}

	got := map[string]bool{}
	for _, p := range paths {
		got[p] = true
	}
	for _, want := range []string{"admin", "login", "phpinfo.php"} {
		if !got[want] {
			t.Fatalf("missing path %q in %#v", want, paths)
		}
	}
}
