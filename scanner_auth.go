// tachyon/scanner_auth.go
package main

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

// verifyAuthIfConfigured probes the target URL with the client's
// configured credentials before Phase 1 so a broken session shows up
// as a single line at the top of the scan instead of a report full of
// anonymous 302s. No-op when the run has no auth material (no
// --login-url, no cookie, no bearer token, no Authorization header).
// --auth-required upgrades a failed verification from a warning to a
// fatal error — consistent with the rest of the flag's semantics.
func verifyAuthIfConfigured(ctx context.Context, client *httpx.Client, cfg config.RuntimeConfig) error {
        if !authConfigured(cfg) {
                return nil
        }
        status, err := client.VerifyAuth(ctx, cfg.Target)
        if err != nil {
                log.Printf("Auth: verification FAILED - %s", err)
                if cfg.AuthRequired {
                        return fmt.Errorf("auth verification failed: %w", err)
                }
                return nil
        }
        if status.OK {
                log.Printf("Auth: verified - %s on %s", status.Reason, status.URL)
                return nil
        }
        log.Printf("Auth: verification FAILED - %s on %s", status.Reason, status.URL)
        if cfg.AuthRequired {
                return fmt.Errorf("auth verification failed: %s", status.Reason)
        }
        return nil
}

// authConfigured returns true if anything in cfg implies the scan
// expects an authenticated session: a form-login trio, or any
// Cookie/Authorization/Proxy-Authorization in the merged headers.
func authConfigured(cfg config.RuntimeConfig) bool {
        if strings.TrimSpace(cfg.LoginURL) != "" {
                return true
        }
        for _, h := range cfg.AddHeaders {
                i := strings.Index(h, ":")
                if i <= 0 {
                        continue
                }
                switch strings.ToLower(strings.TrimSpace(h[:i])) {
                case "cookie", "authorization", "proxy-authorization":
                        return true
                }
        }
        return false
}

func buildLoginConfig(cfg config.RuntimeConfig) *httpx.LoginConfig {
        if strings.TrimSpace(cfg.LoginURL) == "" {
                return nil
        }
        lc := &httpx.LoginConfig{
                URL:       strings.TrimSpace(cfg.LoginURL),
                Username:  cfg.LoginUser,
                Password:  cfg.LoginPass,
                UserField: cfg.LoginUserField,
                PassField: cfg.LoginPassField,
                CSRF:      cfg.LoginCSRF,
                CSRFField: strings.TrimSpace(cfg.LoginCSRFField),
        }
        switch {
        case strings.TrimSpace(cfg.LoginJSON) != "":
                lc.BodyType = "json"
                lc.BodyTemplate = cfg.LoginJSON
        case strings.TrimSpace(cfg.LoginData) != "":
                lc.BodyType = "form"
                lc.BodyTemplate = cfg.LoginData
        }
        return lc
}

func buildHeaderMap(cfg config.RuntimeConfig) map[string]string {
        h := map[string]string{}
        for _, raw := range cfg.AddHeaders {
                if strings.TrimSpace(raw) == "" {
                        continue
                }
                parts := strings.SplitN(raw, ":", 2)
                if len(parts) != 2 {
                        continue
                }
                k := strings.TrimSpace(parts[0])
                v := strings.TrimSpace(parts[1])
                if k != "" {
                        h[k] = v
                }
        }
        if cfg.VHost != "" {
                h["Host"] = strings.TrimSpace(cfg.VHost)
        }
        return h
}
