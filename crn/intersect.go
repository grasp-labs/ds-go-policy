package crn

import (
	"errors"
	"slices"
	"strings"
)

// ErrIntersectionTooComplex means two resource paths hold too many "**" to
// intersect within the work bound. The work grows exponentially with them, so
// a policy author must not be able to make every request pay for it.
var ErrIntersectionTooComplex = errors.New("crn: pattern intersection too complex")

// maxIntersectSteps bounds the work of one Intersect. Realistic paths, with a
// few "**", take tens of steps.
const maxIntersectSteps = 4096

// Intersect returns patterns that together match exactly the CRNs matched by
// both p and q; none means the two are disjoint. Tenants compare literally, so
// resolve the PlatformTenant token with WithTenant first: unresolved, the token
// and a UUID count as different tenants.
func (p Pattern) Intersect(q Pattern) ([]Pattern, error) {
	if p.crn.Tenant != q.crn.Tenant {
		return nil, nil
	}
	c := p.crn
	for _, f := range []struct {
		dst  *string
		a, b string
	}{
		{&c.Scope, p.crn.Scope, q.crn.Scope},
		{&c.Service, p.crn.Service, q.crn.Service},
		{&c.Region, p.crn.Region, q.crn.Region},
		{&c.Type, p.crn.Type, q.crn.Type},
	} {
		v, ok := meet(f.a, f.b)
		if !ok {
			return nil, nil
		}
		*f.dst = v
	}

	m := pathMeeter{steps: maxIntersectSteps}
	paths := m.meet(strings.Split(p.crn.Resource, "/"), strings.Split(q.crn.Resource, "/"))
	if m.steps < 0 {
		return nil, ErrIntersectionTooComplex
	}
	var out []Pattern
	seen := map[string]bool{}
	for _, segs := range paths {
		segs = slices.CompactFunc(segs, func(x, y string) bool { return x == DeepWildcard && y == DeepWildcard })
		// A concrete resource always has at least one segment.
		if len(segs) == 0 {
			continue
		}
		c.Resource = strings.Join(segs, "/")
		if !seen[c.Resource] {
			seen[c.Resource] = true
			out = append(out, Pattern{crn: c})
		}
	}
	return out, nil
}

// meet intersects two single-segment tokens, each a literal or "*".
func meet(a, b string) (string, bool) {
	switch {
	case a == Wildcard:
		return b, true
	case b == Wildcard, a == b:
		return a, true
	}
	return "", false
}

// pathMeeter intersects segment globs within a step budget; a negative budget
// means the result is incomplete and must be discarded.
type pathMeeter struct{ steps int }

// meet returns segment globs whose union matches exactly the paths both a and
// b match. Every branch consumes a token from at least one side.
func (m *pathMeeter) meet(a, b []string) [][]string {
	if m.steps--; m.steps < 0 {
		return nil
	}
	switch {
	case len(a) == 0:
		return matchesEmpty(b)
	case len(b) == 0:
		return matchesEmpty(a)
	}
	switch aDeep, bDeep := a[0] == DeepWildcard, b[0] == DeepWildcard; {
	case aDeep && bDeep:
		// Whichever "**" consumes fewer segments leads; the other is still open.
		return append(prepend(DeepWildcard, m.meet(a, b[1:])), prepend(DeepWildcard, m.meet(a[1:], b))...)
	case aDeep:
		// "**" consumes nothing, or consumes the segment b[0] matches.
		return append(m.meet(a[1:], b), prepend(b[0], m.meet(a, b[1:]))...)
	case bDeep:
		return append(m.meet(a, b[1:]), prepend(a[0], m.meet(a[1:], b))...)
	}
	head, ok := meet(a[0], b[0])
	if !ok {
		return nil
	}
	return prepend(head, m.meet(a[1:], b[1:]))
}

// matchesEmpty reports, as meet does, whether glob matches zero segments.
func matchesEmpty(glob []string) [][]string {
	for _, s := range glob {
		if s != DeepWildcard {
			return nil
		}
	}
	return [][]string{{}}
}

func prepend(head string, tails [][]string) [][]string {
	out := make([][]string, len(tails))
	for i, t := range tails {
		out[i] = append([]string{head}, t...)
	}
	return out
}
