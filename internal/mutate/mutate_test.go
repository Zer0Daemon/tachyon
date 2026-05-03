package mutate

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/internal/engine"
)

func TestMutate_SeedsCommonParams_WhenEndpointHasNone(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/"}}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal})

	if len(out) == 0 {
		t.Fatal("expected mutations, got none")
	}
	// Input is preserved as the first entry.
	if out[0].URL != in[0].URL {
		t.Fatalf("expected input preserved first, got %q", out[0].URL)
	}

	// Every common param should have appeared as a mutation.
	sawAdmin, sawDebug, sawID := false, false, false
	for _, ep := range out[1:] {
		if strings.Contains(ep.URL, "admin=true") {
			sawAdmin = true
		}
		if strings.Contains(ep.URL, "debug=1") {
			sawDebug = true
		}
		if strings.Contains(ep.URL, "id=1") {
			sawID = true
		}
	}
	if !sawAdmin || !sawDebug || !sawID {
		t.Fatalf("missing seed params: admin=%v debug=%v id=%v", sawAdmin, sawDebug, sawID)
	}
	// All mutations are tagged.
	for _, ep := range out[1:] {
		if _, ok := mutated[ep.URL]; !ok {
			t.Errorf("expected %q in mutated set", ep.URL)
		}
	}
}

func TestMutate_FlipsBooleanOnExistingParam(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/p?admin=hello"}}
	out, _ := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 50})

	sawTrue, sawFalse := false, false
	for _, ep := range out {
		if strings.Contains(ep.URL, "admin=true") {
			sawTrue = true
		}
		if strings.Contains(ep.URL, "admin=false") {
			sawFalse = true
		}
	}
	if !sawTrue || !sawFalse {
		t.Fatalf("expected admin=true and admin=false variants, got true=%v false=%v", sawTrue, sawFalse)
	}
}

func TestMutate_NumericVariantsOnNumericParam(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/p?id=42"}}
	out, _ := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 50})

	want := []string{"id=0", "id=-1", "id=999999"}
	for _, w := range want {
		found := false
		for _, ep := range out {
			if strings.Contains(ep.URL, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing numeric variant %q", w)
		}
	}
}

func TestMutate_LevelLow_SkipsNumericVariants(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/p?id=42"}}
	out, _ := MutateEndpoints(in, Options{Level: LevelLow, PerEndpointCap: 50})
	for _, ep := range out {
		if strings.Contains(ep.URL, "id=-1") || strings.Contains(ep.URL, "id=999999") {
			t.Fatalf("level=low should not produce numeric variants, saw %q", ep.URL)
		}
	}
}

func TestMutate_PerEndpointCap_IsHonored(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/"}}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 3})

	if len(mutated) != 3 {
		t.Fatalf("expected exactly 3 mutations, got %d", len(mutated))
	}
	if len(out) != 1+3 {
		t.Fatalf("expected 1 input + 3 mutations, got %d entries", len(out))
	}
}

func TestMutate_GlobalCap_IsHonored(t *testing.T) {
	in := []engine.Endpoint{
		{URL: "http://target.test/a"},
		{URL: "http://target.test/b"},
		{URL: "http://target.test/c"},
	}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 10, GlobalCap: 5})
	if len(mutated) != 5 {
		t.Fatalf("expected exactly 5 mutations globally, got %d", len(mutated))
	}
	if len(out) != 3+5 {
		t.Fatalf("expected 3 inputs + 5 mutations, got %d", len(out))
	}
}

func TestMutate_ScopeAllowed_Filters(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/"}}
	blocked := map[string]bool{}
	opts := Options{
		Level:          LevelNormal,
		PerEndpointCap: 50,
		ScopeAllowed: func(u string) bool {
			if strings.Contains(u, "admin=") || strings.Contains(u, "debug=") {
				blocked[u] = true
				return false
			}
			return true
		},
	}
	out, mutated := MutateEndpoints(in, opts)
	for _, ep := range out {
		if strings.Contains(ep.URL, "admin=") || strings.Contains(ep.URL, "debug=") {
			t.Fatalf("scope filter leaked: %q", ep.URL)
		}
	}
	if len(blocked) == 0 {
		t.Fatal("expected scope filter to reject at least one candidate")
	}
	if len(mutated) == 0 {
		t.Fatal("expected some surviving mutations")
	}
}

func TestMutate_Deterministic(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/p?id=7&admin=yes"}}
	a, _ := MutateEndpoints(in, Options{Level: LevelHigh, PerEndpointCap: 50})
	b, _ := MutateEndpoints(in, Options{Level: LevelHigh, PerEndpointCap: 50})

	if len(a) != len(b) {
		t.Fatalf("nondeterministic length %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].URL != b[i].URL {
			t.Fatalf("nondeterministic at %d: %q vs %q", i, a[i].URL, b[i].URL)
		}
	}
}

func TestMutate_InputsPreserved(t *testing.T) {
	in := []engine.Endpoint{
		{URL: "http://target.test/a"},
		{URL: "http://target.test/b?x=1"},
	}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal})
	var gotInputs []string
	for _, ep := range out {
		if _, isMut := mutated[ep.URL]; !isMut {
			gotInputs = append(gotInputs, ep.URL)
		}
	}
	sort.Strings(gotInputs)
	want := []string{"http://target.test/a", "http://target.test/b?x=1"}
	if len(gotInputs) != len(want) {
		t.Fatalf("expected %d inputs back, got %d: %v", len(want), len(gotInputs), gotInputs)
	}
	for i, w := range want {
		if gotInputs[i] != w {
			t.Errorf("input %d: got %q want %q", i, gotInputs[i], w)
		}
	}
}

func TestMutate_Dedupe_AcrossInputs(t *testing.T) {
	// Two inputs that would produce overlapping mutations shouldn't
	// produce duplicates.
	in := []engine.Endpoint{
		{URL: "http://target.test/p"},
		{URL: "http://target.test/p"}, // duplicate input
	}
	out, _ := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 50})
	seen := map[string]int{}
	for _, ep := range out {
		seen[ep.URL]++
	}
	for u, n := range seen {
		if n != 1 {
			t.Errorf("duplicate %q appeared %d times", u, n)
		}
	}
}

func TestMutate_CollapsesInputsWithSamePathAndNames(t *testing.T) {
	// /search?q=a and /search?q=b share (path=/search, names=[q]).
	// We expect ONE mutation set, not two — but both inputs preserved.
	in := []engine.Endpoint{
		{URL: "http://target.test/search?q=apple"},
		{URL: "http://target.test/search?q=banana"},
	}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 8})

	// Both inputs kept in the output.
	var gotInputs []string
	for _, ep := range out {
		if _, isMut := mutated[ep.URL]; !isMut {
			gotInputs = append(gotInputs, ep.URL)
		}
	}
	if len(gotInputs) != 2 {
		t.Fatalf("expected both inputs preserved, got %d: %v", len(gotInputs), gotInputs)
	}

	// All mutations should be rooted in ONE of the two representatives
	// (we can't know which — order matters but the count cap is
	// the same either way). Assert: total mutations <= PerEndpointCap,
	// not 2×PerEndpointCap.
	if len(mutated) > 8 {
		t.Fatalf("expected <= 8 mutations (one representative group), got %d: %v", len(mutated), keys(mutated))
	}
	if len(mutated) == 0 {
		t.Fatal("expected at least some mutations")
	}
}

func TestMutate_DistinctPathsGenerateSeparateMutationSets(t *testing.T) {
	in := []engine.Endpoint{
		{URL: "http://target.test/a"},
		{URL: "http://target.test/b"},
	}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 4})
	// Two distinct (path+names) groups → two sets of mutations
	// (up to PerEndpointCap each).
	if len(mutated) < 5 {
		t.Fatalf("expected mutations for both groups, got %d total: %v", len(mutated), keys(mutated))
	}
	// And both inputs are preserved.
	gotInputs := 0
	for _, ep := range out {
		if _, isMut := mutated[ep.URL]; !isMut {
			gotInputs++
		}
	}
	if gotInputs != 2 {
		t.Fatalf("expected 2 inputs preserved, got %d", gotInputs)
	}
}

func TestMutate_DifferentNamesNotCollapsed(t *testing.T) {
	// Same path, different param names → different groups.
	in := []engine.Endpoint{
		{URL: "http://target.test/p?id=1"},
		{URL: "http://target.test/p?user=alice"},
	}
	_, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 4})
	// Two groups × PerEndpointCap → more mutations than one group alone.
	if len(mutated) < 5 {
		t.Fatalf("expected distinct names to NOT collapse, got %d mutations", len(mutated))
	}
}

func TestMutate_StaticAssetsNotMutated(t *testing.T) {
	in := []engine.Endpoint{
		{URL: "http://target.test/app.js"},
		{URL: "http://target.test/style.css"},
		{URL: "http://target.test/img/logo.png"},
		{URL: "http://target.test/real-page"},
	}
	out, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 8})

	// All inputs preserved (caller might still want checks to see them).
	inputCount := 0
	for _, ep := range out {
		if _, isMut := mutated[ep.URL]; !isMut {
			inputCount++
		}
	}
	if inputCount != 4 {
		t.Fatalf("expected 4 inputs preserved, got %d", inputCount)
	}

	// No mutation should have come from a static asset source: nothing
	// like /app.js?admin=true.
	for u := range mutated {
		if strings.HasSuffix(strings.SplitN(u, "?", 2)[0], ".js") ||
			strings.HasSuffix(strings.SplitN(u, "?", 2)[0], ".css") ||
			strings.HasSuffix(strings.SplitN(u, "?", 2)[0], ".png") {
			t.Errorf("static asset was mutated: %q", u)
		}
	}
	// And real-page should still get mutations.
	realMutated := false
	for u := range mutated {
		if strings.HasPrefix(u, "http://target.test/real-page") {
			realMutated = true
			break
		}
	}
	if !realMutated {
		t.Fatalf("expected non-static input to be mutated; mutations: %v", keys(mutated))
	}
}

func TestMutate_StaticAssetWithQueryStillSkipped(t *testing.T) {
	in := []engine.Endpoint{{URL: "http://target.test/bundle.js?v=1"}}
	_, mutated := MutateEndpoints(in, Options{Level: LevelNormal, PerEndpointCap: 8})
	if len(mutated) != 0 {
		t.Fatalf("expected 0 mutations on a query-parameterized .js, got %d: %v", len(mutated), keys(mutated))
	}
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- Body mutation tests (POST forms + JSON bodies) ---

func TestMutate_POSTForm_GeneratesSyntheticURLs(t *testing.T) {
	ResetBodyMetadata()
	in := []engine.Endpoint{}
	opts := Options{
		Level: LevelNormal,
		Forms: []Form{{
			Action: "http://target.test/login",
			Method: "POST",
			Fields: []string{"username", "password"},
		}},
	}
	out, mutated := MutateEndpoints(in, opts)

	if len(mutated) == 0 {
		t.Fatal("expected POST mutations, got none")
	}
	for _, ep := range out {
		if !strings.Contains(ep.URL, "#__POST__?") {
			t.Errorf("expected synthetic POST marker, got %q", ep.URL)
		}
		if !strings.Contains(ep.URL, "username=") || !strings.Contains(ep.URL, "password=") {
			t.Errorf("expected baseline fields in fragment, got %q", ep.URL)
		}
		meta, ok := LookupBodyMetadata(ep.URL)
		if !ok {
			t.Errorf("missing body metadata for %q", ep.URL)
			continue
		}
		if meta.Method != "POST" {
			t.Errorf("expected method=POST, got %q for %q", meta.Method, ep.URL)
		}
		if meta.ContentType != "application/x-www-form-urlencoded" {
			t.Errorf("expected form content-type, got %q for %q", meta.ContentType, ep.URL)
		}
		if meta.Fields["username"] == "" || meta.Fields["password"] == "" {
			t.Errorf("baseline fields missing in metadata: %+v", meta.Fields)
		}
	}
}

func TestMutate_POSTForm_BoolFlipOnAdminField(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level:      LevelNormal,
		PerBodyCap: 50,
		Forms: []Form{{
			Action: "http://target.test/account",
			Method: "POST",
			Fields: []string{"admin"},
		}},
	}
	out, _ := MutateEndpoints(nil, opts)

	sawTrue, sawFalse := false, false
	for _, ep := range out {
		meta, ok := LookupBodyMetadata(ep.URL)
		if !ok {
			continue
		}
		switch meta.Fields["admin"] {
		case "true":
			sawTrue = true
		case "false":
			sawFalse = true
		}
	}
	if !sawTrue || !sawFalse {
		t.Fatalf("expected admin true/false flips, got true=%v false=%v", sawTrue, sawFalse)
	}
}

func TestMutate_POSTForm_GETFormSkipped(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level: LevelNormal,
		Forms: []Form{{
			Action: "http://target.test/search",
			Method: "GET",
			Fields: []string{"q"},
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)
	for u := range mutated {
		if strings.Contains(u, "#__POST__") {
			t.Fatalf("GET form should not produce POST mutation: %q", u)
		}
	}
}

func TestMutate_JSONBody_GeneratesSyntheticURLs(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level: LevelNormal,
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/user",
			Keys: []string{"id", "role"},
		}},
	}
	out, mutated := MutateEndpoints(nil, opts)
	if len(mutated) == 0 {
		t.Fatal("expected JSON mutations, got none")
	}
	for _, ep := range out {
		if !strings.Contains(ep.URL, "#__JSON__?") {
			t.Errorf("expected synthetic JSON marker, got %q", ep.URL)
		}
		meta, ok := LookupBodyMetadata(ep.URL)
		if !ok {
			t.Errorf("missing metadata for %q", ep.URL)
			continue
		}
		if meta.ContentType != "application/json" {
			t.Errorf("expected json content-type, got %q", meta.ContentType)
		}
	}
}

func TestMutate_JSONBody_NumericVariantsOnNumericKey(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level:      LevelNormal,
		PerBodyCap: 50,
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/item",
			Keys: []string{"id"}, // id baseline = "1" → numeric
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)

	want := []string{"id=0", "id=-1", "id=999999"}
	for _, w := range want {
		found := false
		for u := range mutated {
			if strings.Contains(u, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing JSON numeric variant %q in %v", w, keys(mutated))
		}
	}
}

func TestMutate_JSONBody_KeyCapTruncates(t *testing.T) {
	ResetBodyMetadata()
	manyKeys := make([]string, 25)
	for i := range manyKeys {
		manyKeys[i] = fmt.Sprintf("k%d", i)
	}
	opts := Options{
		Level:       LevelNormal,
		MaxJSONKeys: 5,
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/big",
			Keys: manyKeys,
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)
	for u := range mutated {
		meta, _ := LookupBodyMetadata(u)
		if len(meta.Fields) > 5+1 { // +1 for the seeded common param under test
			t.Errorf("expected ≤6 fields after key cap, got %d in %q", len(meta.Fields), u)
		}
	}
}

func TestMutate_JSONBody_OversizedSkipped(t *testing.T) {
	ResetBodyMetadata()
	bigVal := strings.Repeat("x", 4000)
	opts := Options{
		Level:            LevelNormal,
		MaxJSONBodyBytes: 100, // smaller than even one big key string
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/huge",
			Keys: []string{bigVal},
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)
	for u := range mutated {
		if strings.Contains(u, "#__JSON__") {
			t.Fatalf("expected oversize JSON to be skipped, got %q", u)
		}
	}
}

func TestMutate_DedupGETvsPOSTvsJSON(t *testing.T) {
	ResetBodyMetadata()
	in := []engine.Endpoint{
		{URL: "http://target.test/path?id=1"},
	}
	opts := Options{
		Level: LevelNormal,
		Forms: []Form{{
			Action: "http://target.test/path",
			Method: "POST",
			Fields: []string{"id"},
		}},
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/path",
			Keys: []string{"id"},
		}},
	}
	out, mutated := MutateEndpoints(in, opts)

	// All three method-shapes produce mutations and they're disjoint.
	gotGET, gotPOST, gotJSON := 0, 0, 0
	for u := range mutated {
		switch {
		case strings.Contains(u, "#__POST__"):
			gotPOST++
		case strings.Contains(u, "#__JSON__"):
			gotJSON++
		default:
			gotGET++
		}
	}
	if gotGET == 0 || gotPOST == 0 || gotJSON == 0 {
		t.Fatalf("expected mutations from all three method groups: GET=%d POST=%d JSON=%d", gotGET, gotPOST, gotJSON)
	}
	// And no URL appears twice.
	seen := map[string]int{}
	for _, ep := range out {
		seen[ep.URL]++
	}
	for u, n := range seen {
		if n != 1 {
			t.Errorf("duplicate URL across method groups: %q ×%d", u, n)
		}
	}
}

func TestMutate_BodyCap_LimitsPerForm(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level:      LevelNormal,
		PerBodyCap: 3,
		Forms: []Form{{
			Action: "http://target.test/a",
			Method: "POST",
			Fields: []string{"id", "isAdmin"}, // would generate many variants
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)
	count := 0
	for u := range mutated {
		if strings.Contains(u, "#__POST__") {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("expected exactly 3 POST mutations from cap, got %d", count)
	}
}

func TestMutate_GlobalCap_AppliesToBodyMutations(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level:      LevelNormal,
		GlobalCap:  4,
		PerBodyCap: 50,
		Forms: []Form{{
			Action: "http://target.test/a",
			Method: "POST",
			Fields: []string{"id", "isAdmin"},
		}},
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/b",
			Keys: []string{"id", "role"},
		}},
	}
	_, mutated := MutateEndpoints(nil, opts)
	if len(mutated) > 4 {
		t.Fatalf("expected ≤4 mutations under global cap, got %d", len(mutated))
	}
}

func TestMutate_BodyMutations_ScopeFilterApplies(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level: LevelNormal,
		ScopeAllowed: func(u string) bool {
			return !strings.Contains(u, "blocked.test")
		},
		Forms: []Form{
			{Action: "http://blocked.test/x", Method: "POST", Fields: []string{"q"}},
			{Action: "http://target.test/y", Method: "POST", Fields: []string{"q"}},
		},
	}
	_, mutated := MutateEndpoints(nil, opts)
	for u := range mutated {
		if strings.Contains(u, "blocked.test") {
			t.Fatalf("scope filter leaked: %q", u)
		}
	}
	if len(mutated) == 0 {
		t.Fatal("expected scope-allowed mutations to survive")
	}
}

func TestMutate_BodyMutations_StaticAssetSkipped(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level: LevelNormal,
		Forms: []Form{
			{Action: "http://target.test/app.js", Method: "POST", Fields: []string{"q"}},
		},
		JSONBodies: []JSONBody{
			{URL: "http://target.test/style.css", Keys: []string{"id"}},
		},
	}
	_, mutated := MutateEndpoints(nil, opts)
	if len(mutated) != 0 {
		t.Fatalf("expected no mutations for static-asset bodies, got %d", len(mutated))
	}
}

func TestMutate_BodyMutations_Deterministic(t *testing.T) {
	ResetBodyMetadata()
	opts := Options{
		Level:      LevelHigh,
		PerBodyCap: 50,
		Forms: []Form{{
			Action: "http://target.test/login",
			Method: "POST",
			Fields: []string{"username", "password", "id"},
		}},
		JSONBodies: []JSONBody{{
			URL:  "http://target.test/api/item",
			Keys: []string{"id", "role", "name"},
		}},
	}
	a, _ := MutateEndpoints(nil, opts)
	ResetBodyMetadata()
	b, _ := MutateEndpoints(nil, opts)
	if len(a) != len(b) {
		t.Fatalf("nondeterministic length %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].URL != b[i].URL {
			t.Fatalf("nondeterministic at %d: %q vs %q", i, a[i].URL, b[i].URL)
		}
	}
}

func TestMutate_BodyMutations_DedupSameFormShape(t *testing.T) {
	ResetBodyMetadata()
	// Two forms with identical (action, method, field-name set) collapse
	// to one mutation source.
	opts := Options{
		Level:      LevelNormal,
		PerBodyCap: 4,
		Forms: []Form{
			{Action: "http://target.test/login", Method: "POST", Fields: []string{"u", "p"}},
			{Action: "http://target.test/login", Method: "POST", Fields: []string{"p", "u"}}, // same shape
		},
	}
	_, mutated := MutateEndpoints(nil, opts)
	if len(mutated) > 4 {
		t.Fatalf("expected ≤PerBodyCap mutations from collapsed group, got %d", len(mutated))
	}
}

func TestMutate_NoBodyInputs_NoBodyMutations(t *testing.T) {
	// Compatibility: existing call sites that don't supply Forms/JSON
	// see identical behaviour to before (verified by existing tests
	// passing).
	ResetBodyMetadata()
	in := []engine.Endpoint{{URL: "http://target.test/p?id=1"}}
	_, mutated := MutateEndpoints(in, Options{Level: LevelNormal})
	for u := range mutated {
		if strings.Contains(u, "#__POST__") || strings.Contains(u, "#__JSON__") {
			t.Fatalf("unexpected body mutation %q", u)
		}
	}
}

func TestLookupBodyMetadata_MissReturnsFalse(t *testing.T) {
	ResetBodyMetadata()
	if _, ok := LookupBodyMetadata("http://target.test/never-emitted"); ok {
		t.Fatal("expected miss on unregistered URL")
	}
}

func TestParseLevel(t *testing.T) {
	cases := map[string]Level{
		"":       LevelNormal,
		"low":    LevelLow,
		"LOW":    LevelLow,
		"normal": LevelNormal,
		"high":   LevelHigh,
		"H":      LevelHigh,
		"weird":  LevelNormal,
	}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Errorf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
}
