package checks

import (
	"net/url"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

func attackParams(u *url.URL) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(types.GlobalParameters)+8)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	for _, p := range types.GlobalParameters {
		add(p)
	}
	if u != nil {
		q := u.Query()
		for k := range q {
			add(k)
		}
	}
	sort.Strings(out)
	return out
}
