package report

import (
	"encoding/json"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

// Minimal SARIF 2.1.0 writer sufficient for GitHub/GitLab ingestion.

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string       `json:"name"`
	InformationURI string       `json:"informationUri,omitempty"`
	Version        string       `json:"version,omitempty"`
	Rules          []sarifRule   `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string      `json:"id"`
	Name             string      `json:"name,omitempty"`
	ShortDescription sarifText   `json:"shortDescription,omitempty"`
	FullDescription  sarifText   `json:"fullDescription,omitempty"`
	Help             sarifText   `json:"help,omitempty"`
	DefaultConfig    sarifConfig `json:"defaultConfiguration,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level,omitempty"`
}

type sarifText struct {
	Text string `json:"text,omitempty"`
}

type sarifResult struct {
	RuleID    string        `json:"ruleId,omitempty"`
	Level     string        `json:"level,omitempty"`
	Message   sarifMessage  `json:"message"`
	Locations []sarifLoc    `json:"locations,omitempty"`
	Props     sarifProps    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLoc struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifProps struct {
	Severity     string  `json:"severity,omitempty"`
	Confidence   float64 `json:"confidence,omitempty"`
	Verified     string  `json:"verified,omitempty"`
	DiscoveredAt string  `json:"discovered_at,omitempty"`
}

func ToSARIF(results types.Results) ([]byte, error) {
	rulesByID := map[string]sarifRule{}
	var sarifResults []sarifResult

	for _, f := range results.Findings {
		if f.VulnerabilityID == "" {
			continue
		}
		if _, ok := rulesByID[f.VulnerabilityID]; !ok {
			rulesByID[f.VulnerabilityID] = sarifRule{
				ID:               f.VulnerabilityID,
				Name:             f.VulnerabilityID,
				ShortDescription: sarifText{Text: f.Description},
				Help:             sarifText{Text: f.Remediation},
				DefaultConfig:    sarifConfig{Level: sarifLevel(f.Severity)},
			}
		}

		locURI := ""
		if f.Request.URL != "" {
			locURI = f.Request.URL
		} else {
			locURI = results.ScanTarget
		}

		discovered := ""
		if !f.TimeDiscovered.IsZero() {
			discovered = f.TimeDiscovered.Format(time.RFC3339)
		}

		sarifResults = append(sarifResults, sarifResult{
			RuleID:  f.VulnerabilityID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Description},
			Locations: []sarifLoc{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: locURI},
				},
			}},
			Props: sarifProps{
				Severity:     f.Severity,
				Confidence:   f.Verification.Confidence,
				Verified:     f.Verification.Status,
				DiscoveredAt: discovered,
			},
		})
	}

	rules := make([]sarifRule, 0, len(rulesByID))
	for _, r := range rulesByID {
		rules = append(rules, r)
	}

	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    "Tachyon",
				Version: "1.0",
				Rules:   rules,
			}},
			Results: sarifResults,
		}},
	}

	return json.MarshalIndent(log, "", "  ")
}

func sarifLevel(sev string) string {
	switch stringsUpper(sev) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW":
		return "note"
	default:
		return "note"
	}
}

func stringsUpper(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 32
		}
	}
	return string(b)
}

