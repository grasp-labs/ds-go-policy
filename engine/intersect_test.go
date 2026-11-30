package engine_test

import (
	"errors"
	"testing"

	"github.com/grasp-labs/ds-go-policy/conditionoperator"
	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/grasp-labs/ds-go-policy/engine"
	"github.com/grasp-labs/ds-go-policy/policy"
)

// Intersect agrees with Decide: a resource is selected exactly when both
// policy sets allow it.
func TestIntersectAgreesWithDecide(t *testing.T) {
	eq := func(key string, vals ...string) policy.Conditions {
		return policy.Conditions{conditionoperator.StringEquals: {key: vals}}
	}
	a := compileStatements(t,
		policy.Statement{Effect: policy.Allow, Resources: []string{res("projects/**")}},
		policy.Statement{Effect: policy.Allow, Resources: []string{res("a/*/c")}, Conditions: eq("dept", "eng", "ops")},
		policy.Statement{Effect: policy.Deny, Resources: []string{res("projects/secret/**")}},
	)
	b := compileStatements(t,
		policy.Statement{Effect: policy.Allow, Resources: []string{res("**/report")}},
		policy.Statement{Effect: policy.Allow, Resources: []string{res("**")}, Conditions: eq("dept", "eng")},
		policy.Statement{Effect: policy.Deny, Resources: []string{res("**/draft/**")}},
	)

	got, err := engine.Intersect(a.Constrain(action, constrainTenant, nil), b.Constrain(action, constrainTenant, nil))
	if err != nil {
		t.Fatal(err)
	}

	segments := []string{"projects", "secret", "a", "b", "c", "report", "draft"}
	var paths []string
	var grow func(prefix string, depth int)
	grow = func(prefix string, depth int) {
		for _, s := range segments {
			p := s
			if prefix != "" {
				p = prefix + "/" + s
			}
			paths = append(paths, p)
			if depth > 1 {
				grow(p, depth-1)
			}
		}
	}
	grow("", 4)

	for _, dept := range []string{"", "eng", "ops"} {
		ctx := map[string]string{}
		if dept != "" {
			ctx["dept"] = dept
		}
		for _, path := range paths {
			r := engine.Request{Action: action, Resource: crn.CRN{Tenant: constrainTenant, Service: "file", Type: "file", Resource: path}, Tenant: constrainTenant, Context: ctx}
			want := a.Decide(r).Allowed && b.Decide(r).Allowed
			if selected := selects(t, got, r); selected != want {
				t.Errorf("dept %q, path %q: selected %v, want %v", dept, path, selected, want)
			}
		}
	}
}

func TestIntersectConditions(t *testing.T) {
	match := func(conds policy.Conditions) engine.ResourceMatch {
		m := constraintMatch(t, "file", "**")
		m.Conditions = conds
		return m
	}
	both := func(x, y policy.Conditions) (engine.Constraints, error) {
		return engine.Intersect(
			engine.Constraints{Allow: []engine.ResourceMatch{match(x)}},
			engine.Constraints{Allow: []engine.ResourceMatch{match(y)}},
		)
	}

	got, err := both(
		policy.Conditions{conditionoperator.StringEquals: {"dept": {"eng", "ops"}}},
		policy.Conditions{conditionoperator.StringEquals: {"dept": {"ops", "hr"}}, conditionoperator.Bool: {"mfa": {"true"}}},
	)
	if err != nil || len(got.Allow) != 1 {
		t.Fatalf("got %+v, %v; want one allow", got, err)
	}
	if c := got.Allow[0].Conditions; len(c[conditionoperator.StringEquals]["dept"]) != 1 || c[conditionoperator.StringEquals]["dept"][0] != "ops" || c[conditionoperator.Bool]["mfa"][0] != "true" {
		t.Errorf("conditions = %v, want dept=ops AND mfa=true", c)
	}

	if got, err := both(
		policy.Conditions{conditionoperator.StringEquals: {"dept": {"eng"}}},
		policy.Conditions{conditionoperator.StringEquals: {"dept": {"hr"}}},
	); err != nil || len(got.Allow) != 0 {
		t.Errorf("disjoint StringEquals: got %+v, %v; want no allow", got, err)
	}

	if _, err := both(
		policy.Conditions{conditionoperator.StringLike: {"dept": {"e*"}}},
		policy.Conditions{conditionoperator.StringLike: {"dept": {"*g"}}},
	); !errors.Is(err, engine.ErrUnsupportedIntersection) {
		t.Errorf("StringLike conjunction: err = %v, want ErrUnsupportedIntersection", err)
	}
}

const action = "file:getFile"

func compileStatements(t *testing.T, statements ...policy.Statement) engine.Compiled {
	t.Helper()
	for i := range statements {
		statements[i].Actions = []string{action}
	}
	c, err := engine.Compile([]policy.Policy{{ID: "p", Statements: statements}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// selects evaluates constraints against one resource the way an adapter
// would: some allow matches and no deny does.
func selects(t *testing.T, c engine.Constraints, r engine.Request) bool {
	t.Helper()
	matches := func(m engine.ResourceMatch) bool {
		return compileStatements(t, policy.Statement{
			Effect: policy.Allow, Resources: []string{m.Pattern.String()}, Conditions: m.Conditions,
		}).Decide(r).Allowed
	}
	for _, d := range c.Deny {
		if matches(d) {
			return false
		}
	}
	for _, a := range c.Allow {
		if matches(a) {
			return true
		}
	}
	return false
}
