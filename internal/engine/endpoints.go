package engine

import (
	"net/url"
	"sort"
	"strings"
	"sync"
)

type Endpoint struct {
	URL string
}

type EndpointStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func NewEndpointStore() *EndpointStore {
	return &EndpointStore{seen: make(map[string]struct{})}
}

func (s *EndpointStore) Add(raw string) (Endpoint, bool) {
	norm := normalizeURL(raw)
	if norm == "" {
		return Endpoint{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[norm]; ok {
		return Endpoint{URL: norm}, false
	}
	s.seen[norm] = struct{}{}
	return Endpoint{URL: norm}, true
}

func (s *EndpointStore) List() []Endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Endpoint, 0, len(s.seen))
	for u := range s.seen {
		out = append(out, Endpoint{URL: u})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	u.Path = strings.ReplaceAll(u.Path, "//", "/")
	// Normalize query ordering for dedupe.
	if u.RawQuery != "" {
		q := u.Query()
		u.RawQuery = q.Encode()
	}
	return u.String()
}

