package checks

import (
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/types"
)

func mk(id, sev, u string) types.Finding {
	return types.Finding{
		VulnerabilityID: id,
		Severity:        sev,
		Description:     id + " at " + u,
		Request:         types.ScanRequest{URL: u},
	}
}

func hasID(chains []types.Finding, id string) bool {
	for _, c := range chains {
		if c.VulnerabilityID == id {
			return true
		}
	}
	return false
}

func TestChain_GitPlusInjection(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("G-001", "HIGH", "https://target.com/.git/config"),
		mk("S-001", "CRITICAL", "https://target.com/search?q=1"),
	})
	if !hasID(chains, "CH-001") {
		t.Fatalf("expected CH-001 in chains, got %+v", chains)
	}
}

func TestChain_AdminPlusXSS(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("D-001", "INFO", "https://target.com/admin"),
		mk("X-001", "HIGH", "https://target.com/?q=x"),
	})
	if !hasID(chains, "CH-002") {
		t.Fatalf("expected CH-002, got %+v", chains)
	}
}

func TestChain_SQLiPlusVersion(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("S-001", "CRITICAL", "https://target.com/api"),
		mk("V-001", "INFO", "https://target.com/"),
	})
	if !hasID(chains, "CH-003") {
		t.Fatalf("expected CH-003, got %+v", chains)
	}
}

func TestChain_TraversalPlusConfigLeak(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("T-001", "CRITICAL", "https://target.com/view?file=x"),
		mk("D-001", "MEDIUM", "https://target.com/.env"),
	})
	if !hasID(chains, "CH-005") {
		t.Fatalf("expected CH-005, got %+v", chains)
	}
}

func TestChain_OpenRedirectPlusLogin(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("R-001", "MEDIUM", "https://target.com/go?u=x"),
		mk("D-001", "INFO", "https://target.com/login"),
	})
	if !hasID(chains, "CH-006") {
		t.Fatalf("expected CH-006, got %+v", chains)
	}
}

func TestChain_NoChainsWhenNoMatches(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("D-001", "INFO", "https://target.com/public"),
	})
	if len(chains) != 0 {
		t.Errorf("expected no chains, got %+v", chains)
	}
}

func TestChain_DifferentHostsDoNotChain(t *testing.T) {
	// Git on host A, injection on host B — should NOT chain.
	chains := DiscoverChains([]types.Finding{
		mk("G-001", "HIGH", "https://a.com/.git/config"),
		mk("S-001", "CRITICAL", "https://b.com/search?q=1"),
	})
	if hasID(chains, "CH-001") {
		t.Error("expected no CH-001 when components are on different hosts")
	}
}

func TestChain_EvidenceReferencesComponents(t *testing.T) {
	chains := DiscoverChains([]types.Finding{
		mk("G-001", "HIGH", "https://target.com/.git/config"),
		mk("S-001", "CRITICAL", "https://target.com/search?q=1"),
	})
	if len(chains) == 0 {
		t.Fatal("expected a chain")
	}
	var ch types.Finding
	for _, c := range chains {
		if c.VulnerabilityID == "CH-001" {
			ch = c
			break
		}
	}
	// First evidence is overview, the rest reference components.
	foundG := false
	foundS := false
	for _, ev := range ch.Evidence {
		if strings.Contains(ev.Notes, "component_id=G-001") {
			foundG = true
		}
		if strings.Contains(ev.Notes, "component_id=S-001") {
			foundS = true
		}
	}
	if !foundG || !foundS {
		t.Errorf("chain evidence missing component references: %+v", ch.Evidence)
	}
}
