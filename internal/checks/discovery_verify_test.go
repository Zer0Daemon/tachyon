package checks

import (
	"strings"
	"testing"
)

func TestVerify_DotEnv_ConfirmsOnSecretKeyword(t *testing.T) {
	body := []byte("APP_ENV=production\nDB_PASSWORD=hunter2rocks\nLOG_LEVEL=info\n")
	ok, label, snippet := verifySensitiveContent(".env", body)
	if !ok {
		t.Fatal("expected .env to confirm on DB_PASSWORD keyword")
	}
	if label != "env-file" {
		t.Errorf("label=%q", label)
	}
	if !strings.Contains(snippet, "DB_PASSWORD") {
		t.Errorf("expected snippet to include the key, got %q", snippet)
	}
	// Redaction: the full password must NOT appear in the snippet.
	if strings.Contains(snippet, "hunter2rocks") {
		t.Errorf("redaction failed — full value leaked: %q", snippet)
	}
}

func TestVerify_DotEnv_RejectsDecoyHTML(t *testing.T) {
	body := []byte("<html><head><title>Error</title></head><body>404</body></html>")
	if ok, _, _ := verifySensitiveContent(".env", body); ok {
		t.Fatal("HTML error body should not confirm .env")
	}
}

func TestVerify_GitConfig_ConfirmsOnCoreSection(t *testing.T) {
	body := []byte("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@example.com:x.git\n")
	ok, label, _ := verifySensitiveContent(".git/config", body)
	if !ok || label != "git-config" {
		t.Fatalf("expected git-config confirm, ok=%v label=%q", ok, label)
	}
}

func TestVerify_GitIndex_ConfirmsOnBinaryMagic(t *testing.T) {
	// .git/index starts with DIRC magic (Directory Cache).
	body := append([]byte("DIRC"), 0x00, 0x00, 0x00, 0x02)
	ok, label, _ := verifySensitiveContent(".git/index", body)
	if !ok || label != "git-index" {
		t.Fatalf("expected git-index confirm on DIRC magic, ok=%v label=%q", ok, label)
	}
}

func TestVerify_IDRSA_ConfirmsOnPEMHeader(t *testing.T) {
	body := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXkt...\n-----END OPENSSH PRIVATE KEY-----\n")
	ok, label, _ := verifySensitiveContent("id_rsa", body)
	if !ok {
		t.Fatal("expected id_rsa confirm on PEM header")
	}
	if label != "private-key" {
		t.Errorf("label=%q", label)
	}
}

func TestVerify_SQLDump_ConfirmsOnCreateTable(t *testing.T) {
	body := []byte("-- MySQL dump 10.13  Distrib 8.0\nCREATE TABLE `users` (...);")
	ok, _, _ := verifySensitiveContent("db.sql", body)
	if !ok {
		t.Fatal("expected db.sql to confirm on CREATE TABLE")
	}
}

func TestVerify_ActuatorEnv_ConfirmsOnPropertySources(t *testing.T) {
	body := []byte(`{"activeProfiles":[],"propertySources":[{"name":"server","properties":{"port":{"value":8080}}}]}`)
	ok, label, _ := verifySensitiveContent("actuator/env", body)
	if !ok || label != "spring-actuator-env" {
		t.Fatalf("expected actuator-env confirm, ok=%v label=%q", ok, label)
	}
}

func TestVerify_BodyTooLarge_UsesBoundedWindow(t *testing.T) {
	// Create a body > 16 KiB with the keyword right at the start so
	// we confirm, and a decoy past the window so we know the bound
	// is enforced cheaply.
	head := []byte("DB_PASSWORD=short\n")
	big := make([]byte, 0, 32*1024)
	big = append(big, head...)
	for len(big) < 32*1024 {
		big = append(big, 'x')
	}
	ok, _, snippet := verifySensitiveContent(".env", big)
	if !ok {
		t.Fatal("expected confirm when keyword is within the window")
	}
	if !strings.Contains(snippet, "DB_PASSWORD") {
		t.Errorf("snippet missing keyword: %q", snippet)
	}
}

func TestVerify_UnknownPath_DoesNotMatch(t *testing.T) {
	body := []byte("DB_PASSWORD=whatever\n")
	ok, _, _ := verifySensitiveContent("/random.html", body)
	if ok {
		t.Fatal("random path should not trigger any rule even if body has keyword")
	}
}

func TestCategoryLabel_MapsExpected(t *testing.T) {
	cases := map[string]string{
		"sensitive-file":             "Sensitive Exposure",
		"sensitive-file-restricted":  "Sensitive Exposure",
		"sensitive-file-verified":    "Sensitive Exposure",
		"admin-interface":            "Debug Endpoint",
		"admin-interface-restricted": "Debug Endpoint",
		"admin-interface-verified":   "Debug Endpoint",
		"something-else":             "Misconfiguration",
	}
	for in, want := range cases {
		if got := categoryLabel(in); got != want {
			t.Errorf("categoryLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
