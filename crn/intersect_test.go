package crn

import (
	"errors"
	"strings"
	"testing"
)

const tenantB = "6f1c1f43-3c55-4f0e-9a43-0b2a4fb3c1de"

// Exactness: for every pair of globs, a path matches some intersection result
// if and only if it matches both inputs.
func TestIntersectResourceExact(t *testing.T) {
	globs := []string{
		"**", "*", "a", "a/b", "*/*", "a/**", "b/**", "**/b", "**/a/**",
		"a/*/c", "*/b/**", "**/a/**/b", "a/**/c", "**/**", "a/**/**/b",
	}
	var paths []string
	var grow func(prefix string, depth int)
	grow = func(prefix string, depth int) {
		if depth == 0 {
			return
		}
		for _, s := range []string{"a", "b", "c"} {
			p := s
			if prefix != "" {
				p = prefix + "/" + s
			}
			paths = append(paths, p)
			grow(p, depth-1)
		}
	}
	grow("", 5)

	for _, x := range globs {
		for _, y := range globs {
			px, py := mustPattern(t, "crn:"+tenant+":*:file::*:"+x), mustPattern(t, "crn:"+tenant+":*:file::*:"+y)
			got, err := px.Intersect(py)
			if err != nil {
				t.Fatalf("%q ∩ %q: %v", x, y, err)
			}
			for _, path := range paths {
				c := CRN{Tenant: tenant, Service: "file", Type: "doc", Resource: path}
				want := px.Matches(c, tenant) && py.Matches(c, tenant)
				if hit := matchesAny(got, c); hit != want {
					t.Errorf("%q ∩ %q = %v: path %q matched %v, want %v", x, y, resources(got), path, hit, want)
				}
			}
		}
	}
}

func TestIntersectFlatFields(t *testing.T) {
	tests := []struct {
		name, a, b, want string // want "" means disjoint
	}{
		{"wildcard yields the literal", "crn:" + tenant + ":*:file::*:**", "crn:" + tenant + ":o1:file::doc:**", "crn:" + tenant + ":o1:file::doc:**"},
		{"wildcard service", "crn:" + tenant + ":*:*::*:x", "crn:" + tenant + ":*:file::*:x", "crn:" + tenant + ":*:file::*:x"},
		{"empty region is a literal", "crn:" + tenant + ":*:file:*:*:x", "crn:" + tenant + ":*:file::*:x", "crn:" + tenant + ":*:file::*:x"},
		{"service mismatch", "crn:" + tenant + ":*:file::*:**", "crn:" + tenant + ":*:state::*:**", ""},
		{"scope mismatch", "crn:" + tenant + ":o1:file::*:**", "crn:" + tenant + ":o2:file::*:**", ""},
		{"tenant mismatch", "crn:" + tenant + ":*:file::*:**", "crn:" + tenantB + ":*:file::*:**", ""},
		{"unresolved token", "crn:" + PlatformTenant + ":*:file::*:**", "crn:" + tenant + ":*:file::*:**", ""},
		{"resource mismatch", "crn:" + tenant + ":*:file::*:a/**", "crn:" + tenant + ":*:file::*:b/**", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mustPattern(t, tc.a).Intersect(mustPattern(t, tc.b))
			switch {
			case err != nil:
				t.Fatal(err)
			case tc.want == "" && len(got) != 0:
				t.Fatalf("got %v, want disjoint", got)
			case tc.want != "" && (len(got) != 1 || got[0].String() != tc.want):
				t.Fatalf("got %v, want %s", got, tc.want)
			}
		})
	}
}

// The work grows exponentially with "**", so a pathological pair fails fast
// instead of stalling every request that intersects it.
func TestIntersectBoundsWork(t *testing.T) {
	deep := func(seg string, n int) Pattern {
		return mustPattern(t, "crn:"+tenant+":*:file::*:"+strings.Repeat("**/"+seg+"/", n)+"**")
	}
	if _, err := deep("a", 4).Intersect(deep("b", 4)); err != nil {
		t.Fatalf("four ** each: %v, want a result", err)
	}
	if _, err := deep("a", 12).Intersect(deep("b", 12)); !errors.Is(err, ErrIntersectionTooComplex) {
		t.Fatalf("twelve ** each: err = %v, want ErrIntersectionTooComplex", err)
	}
}

func mustPattern(t *testing.T, s string) Pattern {
	t.Helper()
	p, err := ParsePattern(s)
	if err != nil {
		t.Fatalf("ParsePattern(%q): %v", s, err)
	}
	return p
}

func matchesAny(ps []Pattern, c CRN) bool {
	for _, p := range ps {
		if p.Matches(c, c.Tenant) {
			return true
		}
	}
	return false
}

func resources(ps []Pattern) string {
	rs := make([]string, len(ps))
	for i, p := range ps {
		rs[i] = p.Resource()
	}
	return strings.Join(rs, " | ")
}
