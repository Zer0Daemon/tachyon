package oob

// MintFor is a convenience wrapper checks call to mint a payload.
// A nil or disabled provider returns (Payload{}, false) so the check
// can skip injection cleanly.
//
// Typical usage:
//
//	if p, ok := oob.MintFor(client.OOB(), oob.Context{
//	    CheckID: "C-002", URL: u, Param: param,
//	}); ok {
//	    payload = fmt.Sprintf("curl http://%s", p.Domain)
//	}
func MintFor(p Provider, ctx Context) (Payload, bool) {
	if p == nil || !p.Enabled() {
		return Payload{}, false
	}
	pl, err := p.NewPayload(ctx)
	if err != nil {
		return Payload{}, false
	}
	return pl, true
}
