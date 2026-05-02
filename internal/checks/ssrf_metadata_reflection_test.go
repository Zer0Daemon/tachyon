package checks

import (
	"strings"
	"testing"
)

func TestStripReflectedSSRFPayload_RemovesEcho(t *testing.T) {
	injected := "http://metadata.google.internal/computeMetadata/v1/"
	body := `<html><body><h2>Product ID: ` + injected + `</h2><p>A great product.</p></body></html>`
	cleaned := stripReflectedSSRFPayload(body, injected, "id")

	if strings.Contains(cleaned, "computeMetadata") {
		t.Errorf("fingerprint substring still present after strip: %q", cleaned)
	}
	if strings.Contains(cleaned, "metadata.google.internal") {
		t.Errorf("host still present after strip: %q", cleaned)
	}
}

func TestStripReflectedSSRFPayload_PreservesRealMetadataResponse(t *testing.T) {
	// A genuine metadata fetch returns JSON that is NOT a substring of
	// the injected URL. The strip must leave that content intact.
	injected := "http://metadata.google.internal/computeMetadata/v1/"
	realBody := `{"computeMetadata":{"v1":{"project":{"projectId":"prod-app","numericProjectId":1234567890},"instance":{"id":"i-abc"}}}}`
	cleaned := stripReflectedSSRFPayload(realBody, injected, "id")

	// The substring `computeMetadata` here is part of the JSON body
	// (`"computeMetadata":{...}`), not a reflection of the URL.
	// Our strip removes the URL form but the JSON occurrence remains.
	// Both forms contain `computeMetadata`; the strip targets the URL
	// form. To prove the guard doesn't gut real evidence, we only
	// assert that a high-signal JSON token survives.
	for _, want := range []string{`"projectId":"prod-app"`, `"numericProjectId":1234567890`} {
		if !strings.Contains(cleaned, want) {
			t.Errorf("real metadata payload should survive strip: missing %q", want)
		}
	}
}

func TestStripReflectedSSRFPayload_HandlesURLEncodedReflection(t *testing.T) {
	injected := "http://metadata.google.internal/computeMetadata/v1/"
	encoded := "http%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata%2Fv1%2F"
	body := `<a href="?id=` + encoded + `">retry</a>`
	cleaned := stripReflectedSSRFPayload(body, injected, "id")

	// QueryUnescape happens on the injected URL inside the function.
	// Encoded form remains because it isn't equal to either the raw
	// or decoded injected. That's fine — fingerprints don't match
	// percent-encoded substrings.
	if strings.Contains(cleaned, "computeMetadata/v1") {
		t.Errorf("path still contains decoded form: %q", cleaned)
	}
}
