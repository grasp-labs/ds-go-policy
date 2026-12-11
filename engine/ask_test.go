package engine_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/grasp-labs/ds-go-policy/conditionoperator"
	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/grasp-labs/ds-go-policy/engine"
	"github.com/grasp-labs/ds-go-policy/policy"
)

// toolPattern is the resource shape of a tool call: the tool is the CRN type
// and the path it acts on is the resource.
func toolPattern(tool, path string) string {
	return "crn:" + crn.PlatformTenant + ":*:tools:*:" + tool + ":" + path
}

func toolCall(t *testing.T, tool, path string) engine.Request {
	t.Helper()
	resource, err := crn.Build(constrainTenant, "", "tools", "", tool, path)
	if err != nil {
		t.Fatalf("Build(%q, %q): %v", tool, path, err)
	}
	return engine.Request{Action: "tools:invokeTool", Resource: resource, Tenant: constrainTenant}
}

func toolStatement(sid string, effect policy.Effect, tool, path string) policy.Statement {
	return policy.Statement{
		Sid:       sid,
		Effect:    effect,
		Actions:   []string{"tools:invokeTool"},
		Resources: []string{toolPattern(tool, path)},
	}
}

// Deny beats ask, ask beats allow, and ask grants nothing on its own.
func TestDecideAsk(t *testing.T) {
	policies := []policy.Policy{
		{ID: "grants", Statements: []policy.Statement{
			toolStatement("read", policy.Allow, "cat", "**"),
			toolStatement("draw", policy.Allow, "generate_image", "**"),
			toolStatement("write-config", policy.Allow, "write", "config/**"),
		}},
		{ID: "asks", Statements: []policy.Statement{
			toolStatement("ask-config", policy.Ask, "write", "config/**"),
			toolStatement("ask-ai-config", policy.Ask, "write", "config/llm/**"),
			toolStatement("ask-image", policy.Ask, "generate_image", "**"),
			toolStatement("ask-state", policy.Ask, "write", "state/**"),
		}},
		{ID: "guards", Statements: []policy.Statement{
			toolStatement("no-billing", policy.Deny, "write", "config/billing/**"),
		}},
	}
	c, err := engine.Compile(policies)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		tool string
		path string
		want engine.Decision
	}{
		{"allow only", "cat", "config/llm/profiles/a",
			engine.Decision{Allowed: true, Reason: "read", PolicyID: "grants"}},
		{"allow and ask", "write", "config/workflows/a",
			engine.Decision{Ask: true, Reason: "ask-config", PolicyID: "asks"}},
		{"first matching ask is reported", "write", "config/llm/profiles/a",
			engine.Decision{Ask: true, Reason: "ask-config", PolicyID: "asks"}},
		{"ask and deny", "write", "config/billing/tenant/a",
			engine.Decision{Reason: "no-billing", Cause: engine.CauseExplicitDeny, PolicyID: "guards"}},
		{"ask without allow", "write", "state/working/a",
			engine.Decision{Reason: "implicit deny", Cause: engine.CauseResourceNotMatched}},
		{"tool call without a path", "generate_image", "",
			engine.Decision{Ask: true, Reason: "ask-image", PolicyID: "asks"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := c.Decide(toolCall(t, tc.tool, tc.path))
			if got != tc.want {
				t.Errorf("Decide = %+v, want %+v", got, tc.want)
			}
			if got.Ask && got.Allowed {
				t.Error("an ask must not read as allowed")
			}
		})
	}
}

// A conditional ask applies only when its conditions hold, exactly like a deny.
// A key the caller did not supply fails a positive operator, so an ask that
// must not be skipped is written with a negated one.
func TestDecideAskConditions(t *testing.T) {
	const key = "tools:effect"
	ask := func(operator, value string) engine.Compiled {
		t.Helper()
		s := toolStatement("ask-write", policy.Ask, "*", "**")
		s.Conditions = policy.Conditions{operator: {key: {value}}}
		c, err := engine.Compile([]policy.Policy{{ID: "p", Statements: []policy.Statement{
			toolStatement("use-tools", policy.Allow, "*", "**"), s,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	onWrite := ask(conditionoperator.StringEquals, "write")
	unlessRead := ask(conditionoperator.StringNotEquals, "read")

	tests := []struct {
		name    string
		set     engine.Compiled
		context map[string]string
		wantAsk bool
	}{
		{"equals: condition holds", onWrite, map[string]string{key: "write"}, true},
		{"equals: condition fails", onWrite, map[string]string{key: "read"}, false},
		{"equals: key missing skips the ask", onWrite, nil, false},
		{"not equals: condition holds", unlessRead, map[string]string{key: "write"}, true},
		{"not equals: condition fails", unlessRead, map[string]string{key: "read"}, false},
		{"not equals: key missing still asks", unlessRead, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := toolCall(t, "write", "config/a")
			r.Context = tc.context
			got := tc.set.Decide(r)
			if got.Ask != tc.wantAsk || got.Allowed == tc.wantAsk {
				t.Errorf("Decide = %+v, want ask=%v", got, tc.wantAsk)
			}
		})
	}
}

// Publication widens an allow only. An ask, like a deny, still has to name the
// resource.
func TestDecideAskOnPublishedResource(t *testing.T) {
	c, err := engine.Compile([]policy.Policy{{ID: "p", Statements: []policy.Statement{
		toolStatement("read-own", policy.Allow, "cat", "own/**"),
		toolStatement("ask-secret", policy.Ask, "cat", "shared/secret/**"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for path, wantAsk := range map[string]bool{"shared/open/a": false, "shared/secret/a": true} {
		r := toolCall(t, "cat", path)
		r.ResourcePublished = true
		if got := c.Decide(r); got.Ask != wantAsk || got.Allowed == wantAsk {
			t.Errorf("Decide(%s) = %+v, want ask=%v", path, got, wantAsk)
		}
	}
}

// A policy document with an ask statement survives JSON unchanged.
func TestAskJSONRoundTrip(t *testing.T) {
	in := policy.Policy{ID: "p", Statements: []policy.Statement{toolStatement("ask-write", policy.Ask, "write", "**")}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out policy.Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip = %+v, want %+v", out, in)
	}
	if err := out.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

// A list has no single call to approve, so ask statements leave it untouched.
func TestConstrainIgnoresAsk(t *testing.T) {
	policies := []policy.Policy{{ID: "p", Statements: []policy.Statement{
		toolStatement("use-tools", policy.Allow, "*", "**"),
		toolStatement("ask-write", policy.Ask, "write", "**"),
	}}}
	got := engine.Constrain(policies, "tools:invokeTool", constrainTenant, nil)
	if len(got.Allow) != 1 || len(got.Deny) != 0 {
		t.Errorf("Constrain = %d allow, %d deny; want 1 allow, 0 deny", len(got.Allow), len(got.Deny))
	}
}
