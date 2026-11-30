package engine_test

import (
	"testing"

	"github.com/grasp-labs/ds-go-policy/conditionoperator"
	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/grasp-labs/ds-go-policy/engine"
	"github.com/grasp-labs/ds-go-policy/policy"
)

// Cause and PolicyID explain a decision without changing Allowed or Reason.
func TestDecideCause(t *testing.T) {
	policies := []policy.Policy{
		{ID: "grants", Statements: []policy.Statement{
			{Sid: "read-projects", Effect: policy.Allow, Actions: []string{"file:getFile"}, Resources: []string{res("projects/**")}},
			{Sid: "write-active", Effect: policy.Allow, Actions: []string{"file:updateFile"}, Resources: []string{res("projects/**")},
				Conditions: policy.Conditions{conditionoperator.StringEquals: {"status": {"active"}}}},
		}},
		{ID: "guards", Statements: []policy.Statement{
			{Sid: "protect", Effect: policy.Deny, Actions: []string{"*"}, Resources: []string{res("projects/secret/**")}},
		}},
	}
	c, err := engine.Compile(policies)
	if err != nil {
		t.Fatal(err)
	}
	request := func(action, path string, ctx map[string]string) engine.Request {
		return engine.Request{
			Action:   action,
			Resource: crn.CRN{Tenant: constrainTenant, Service: "file", Type: "file", Resource: path},
			Tenant:   constrainTenant,
			Context:  ctx,
		}
	}

	tests := []struct {
		name string
		req  engine.Request
		want engine.Decision
	}{
		{"allow", request("file:getFile", "projects/a", nil),
			engine.Decision{Allowed: true, Reason: "read-projects", PolicyID: "grants"}},
		{"explicit deny", request("file:getFile", "projects/secret/k", nil),
			engine.Decision{Reason: "protect", Cause: engine.CauseExplicitDeny, PolicyID: "guards"}},
		{"no action grant", request("file:deleteFile", "projects/a", nil),
			engine.Decision{Reason: "implicit deny", Cause: engine.CauseNoActionGrant}},
		{"resource not matched", request("file:getFile", "other/a", nil),
			engine.Decision{Reason: "implicit deny", Cause: engine.CauseResourceNotMatched}},
		{"condition failed", request("file:updateFile", "projects/a", map[string]string{"status": "archived"}),
			engine.Decision{Reason: "implicit deny", Cause: engine.CauseConditionFailed}},
		{"invalid request", request("file:*", "projects/a", nil),
			engine.Decision{Reason: "implicit deny", Cause: engine.CauseInvalidRequest}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.Decide(tc.req); got != tc.want {
				t.Errorf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}

	invalid := []policy.Policy{{ID: "bad", Statements: []policy.Statement{{Effect: "maybe"}}}}
	if got := engine.Decide(invalid, request("file:getFile", "projects/a", nil)); got.Cause != engine.CauseInvalidPolicy || got.Reason != "invalid policy" {
		t.Errorf("invalid policy = %+v, want CauseInvalidPolicy", got)
	}
}
