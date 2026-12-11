package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/grasp-labs/ds-go-policy/conditionoperator"
	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/grasp-labs/ds-go-policy/policy"
)

// Request context for a concrete operation.
type Request struct {
	Action   string // concrete "{service}:{operation}"
	Resource crn.CRN
	// Tenant is the requesting (caller's) tenant, taken from the verified claims.
	// It is what the PlatformTenant token resolves to, and it bounds every
	// pattern: a pattern naming any other tenant cannot match. It is distinct
	// from Resource.Tenant, the tenant owning the resource being acted on, and it
	// is required — an empty Tenant matches no resource.
	Tenant string
	// ResourcePublished reports that the resource carries the platform's published
	// marker, which the service reads off the row (see sqlfilter.Published). The
	// platform published it for every tenant, so an allow need not name it: this
	// widens an allow the caller already holds for the action, exactly as the
	// query filter ORs the marker onto an existing allow clause. It never widens a
	// deny and never creates a grant. Leave it false on write actions, so a
	// published row is writable only by the tenant that owns it.
	ResourcePublished bool
	Context           map[string]string // attributes the service supplies for conditions
}

type Decision struct {
	Allowed bool

	// Ask reports that the request may run only after a person approves it: an
	// allow and an ask both apply and no deny does. Allowed is then false, so a
	// caller that does not handle approval refuses the request.
	Ask bool

	Reason string // matched Sid or a fallback reason

	// Cause classifies a denial and is empty for an allow or an ask. It adds
	// detail without changing Reason.
	Cause Cause

	// PolicyID is the ID of the policy holding the deciding statement: the
	// matching deny, else the first matching ask, else the first matching
	// allow. Empty for an implicit deny.
	PolicyID string
}

// Cause says why a request was denied.
type Cause string

const (
	CauseExplicitDeny       Cause = "explicit_deny"        // a deny statement applies
	CauseNoActionGrant      Cause = "no_action_grant"      // no allow names the action
	CauseResourceNotMatched Cause = "resource_not_matched" // allows name the action, none covers the resource
	CauseConditionFailed    Cause = "condition_failed"     // an allow covers action and resource, its conditions fail
	CauseInvalidRequest     Cause = "invalid_request"      // the action is malformed or a wildcard
	CauseInvalidPolicy      Cause = "invalid_policy"       // the policies do not compile
)

// Compiled contains policies validated by Compile with pre-parsed resource
// patterns. Action slices are cloned; condition data must not be mutated after
// compilation.
type Compiled struct {
	statements []compiledStatement
}

type compiledStatement struct {
	policyID   string
	sid        string
	effect     policy.Effect
	actions    []string
	patterns   []crn.Pattern
	conditions policy.Conditions
}

// Compile validates policies and action patterns and pre-parses resource
// patterns. Validation errors are returned rather than silently skipped.
func Compile(policies []policy.Policy) (Compiled, error) {
	var c Compiled
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return Compiled{}, &ParseError{
				Kind:  ErrInvalidPolicy,
				Field: "policy",
				Value: p.ID,
				Cause: err,
			}
		}
		for _, s := range p.Statements {
			cs, err := compileStatement(s)
			if err != nil {
				return Compiled{}, err
			}
			cs.policyID = p.ID
			c.statements = append(c.statements, cs)
		}
	}
	return c, nil
}

func compileStatement(s policy.Statement) (compiledStatement, error) {
	if err := validateConditions(s.Conditions); err != nil {
		return compiledStatement{}, &ParseError{
			Kind:  ErrInvalidConditions,
			Field: "conditions",
			Value: s.Sid,
			Cause: err,
		}
	}

	cs := compiledStatement{
		sid:        s.Sid,
		effect:     s.Effect,
		actions:    slices.Clone(s.Actions),
		conditions: s.Conditions,
	}
	for _, value := range s.Actions {
		if !ValidActionPattern(value) {
			return compiledStatement{}, &ParseError{
				Kind:  ErrInvalidAction,
				Field: "action",
				Value: value,
			}
		}
	}
	for _, value := range s.Resources {
		pattern, err := crn.ParsePattern(value)
		if err != nil {
			return compiledStatement{}, &ParseError{
				Kind:  ErrInvalidPattern,
				Field: "resource",
				Value: value,
				Cause: err,
			}
		}
		cs.patterns = append(cs.patterns, pattern)
	}
	return cs, nil
}

// --- Mode 1: full evaluation (PEP for request gating) ---

// Decide is the pure-function entry point: it compiles the policies and
// evaluates the request. On a compile error it fails closed (denies). For hot
// paths, compile once with Compile and call Compiled.Decide to reuse the work
// and to surface policy errors explicitly.
func Decide(policies []policy.Policy, r Request) Decision {
	c, err := Compile(policies)
	if err != nil {
		return Decision{Allowed: false, Reason: "invalid policy", Cause: CauseInvalidPolicy}
	}
	return c.Decide(r)
}

// Decide evaluates a request against the compiled policies. Deny beats ask,
// ask beats allow, default-deny: any applicable deny short-circuits to a
// denial, and a request is allowed only if some statement explicitly allows it
// and none denies it. An applicable ask turns that allow into Decision.Ask; it
// restricts and never grants, so an ask with no allow is an implicit deny. A
// malformed or wildcard request action is implicitly denied.
func (c Compiled) Decide(r Request) Decision {
	if !isConcreteAction(r.Action) {
		return Decision{Allowed: false, Reason: "implicit deny", Cause: CauseInvalidRequest}
	}

	var allow, ask Decision
	for _, s := range c.statements {
		if !s.applies(r) {
			continue
		}
		switch s.effect {
		case policy.Deny:
			return Decision{Allowed: false, Reason: reason(s.sid, "explicit deny"), Cause: CauseExplicitDeny, PolicyID: s.policyID}
		case policy.Ask:
			if !ask.Ask { // remember first ask; a later deny may still override
				ask = Decision{Ask: true, Reason: reason(s.sid, "ask"), PolicyID: s.policyID}
			}
		case policy.Allow:
			if !allow.Allowed { // remember first allow; a later deny or ask may still override
				allow = Decision{Allowed: true, Reason: reason(s.sid, "allow"), PolicyID: s.policyID}
			}
		}
	}
	if !allow.Allowed {
		return Decision{Allowed: false, Reason: "implicit deny", Cause: c.implicitCause(r)}
	}
	if ask.Ask {
		return ask
	}
	return allow
}

// implicitCause explains an implicit deny by how far the nearest allow got.
// An allow covering both action and resource that did not apply must have
// failed its conditions.
func (c Compiled) implicitCause(r Request) Cause {
	cause := CauseNoActionGrant
	for _, s := range c.statements {
		if s.effect != policy.Allow || !actionMatches(s.actions, r.Action) {
			continue
		}
		if !r.ResourcePublished && !s.matchesResource(r.Resource, r.Tenant) {
			cause = CauseResourceNotMatched
			continue
		}
		return CauseConditionFailed
	}
	return cause
}

func (s compiledStatement) applies(r Request) bool {
	if !actionMatches(s.actions, r.Action) {
		return false
	}
	if !evalConditions(s.conditions, r.Context, strings.Split(r.Resource.Resource, "/")) {
		return false
	}
	// A published resource is readable by every principal holding the action, so an
	// allow does not have to name it. The action check above still stands, so this
	// widens a grant and never creates one, and it deliberately does not apply to a
	// deny or an ask — the marker is all-or-nothing, and withholding published rows
	// means withholding the action.
	if r.ResourcePublished && s.effect == policy.Allow {
		return true
	}
	return s.matchesResource(r.Resource, r.Tenant)
}

// matchesResource reports whether any of the statement's patterns covers the
// requested resource.
//
// A pattern bound to a concrete tenant other than the requesting one is skipped
// before matching, the same rule Constrain applies when it reduces a policy to
// query constraints. Both paths therefore share one invariant: a policy can only
// ever reach resources of the tenant the request is made for. Without it a
// document naming another tenant would grant that tenant's resources to whoever
// held the document, so the check must not depend on which tenant the resource
// happens to belong to.
func (s compiledStatement) matchesResource(c crn.CRN, requestTenant string) bool {
	for _, pat := range s.patterns {
		if pat.Tenant() != crn.PlatformTenant && pat.Tenant() != requestTenant {
			continue
		}
		if pat.Matches(c, requestTenant) {
			return true
		}
	}
	return false
}

// actionMatches supports exact ("file:getFile"), service-wildcard ("file:*"),
// and the global wildcard ("*").
func actionMatches(actions []string, action string) bool {
	for _, a := range actions {
		switch {
		case a == "*" || a == action:
			return true
		case strings.HasSuffix(a, ":*") && strings.HasPrefix(action, strings.TrimSuffix(a, "*")):
			return true
		}
	}
	return false
}

func reason(sid, fallback string) string {
	if sid != "" {
		return sid
	}
	return fallback
}

// --- Mode 2: partial evaluation (emit a filter for list/query paths) ---
// No concrete resource: given an action and the requesting tenant, reduce the
// policy set to the allow/deny resource patterns (+ conditions) that survive
// for this principal.
type ResourceMatch struct {
	Pattern    crn.Pattern
	Conditions policy.Conditions
}

type Constraints struct {
	Allow []ResourceMatch
	Deny  []ResourceMatch // must be subtracted by the adapter or caller (deny-wins)
}

// Filter keeps matches for which keep returns true, applying keep to Allow and
// Deny. keep must reject only matches that cannot select resources in the target
// projection. Order is preserved and neither input slice is reused. For
// example, keep file and wildcard-service patterns:
//
//	fileConstraints := constraints.Filter(func(m ResourceMatch) bool {
//		service := m.Pattern.Service()
//		return service == "file" || service == crn.Wildcard
//	})
func (c Constraints) Filter(keep func(ResourceMatch) bool) Constraints {
	return Constraints{
		Allow: filterResourceMatches(c.Allow, keep),
		Deny:  filterResourceMatches(c.Deny, keep),
	}
}

// Intersect returns the constraints reaching only resources both a and b reach:
// allowed by both and denied by neither. Use it to hold one principal to
// another's policies, with both sides from Constrain for the same action and
// tenant. Conditions on paired allows are ANDed. A pair whose conjunction cannot
// be expressed exactly, or whose paths are too complex to intersect
// (crn.ErrIntersectionTooComplex), fails with ErrUnsupportedIntersection rather
// than widening.
//
// An adapter widening allows with a publication marker sees only the paired
// allows, so published rows open only where the two grants overlap.
func Intersect(a, b Constraints) (Constraints, error) {
	out := Constraints{Deny: slices.Concat(a.Deny, b.Deny)}
	for _, x := range a.Allow {
		for _, y := range b.Allow {
			conds, ok, err := andConditions(x.Conditions, y.Conditions)
			if err != nil {
				return Constraints{}, err
			}
			if !ok {
				continue
			}
			patterns, err := x.Pattern.Intersect(y.Pattern)
			if err != nil {
				return Constraints{}, fmt.Errorf("%w: %w", ErrUnsupportedIntersection, err)
			}
			for _, p := range patterns {
				out.Allow = append(out.Allow, ResourceMatch{Pattern: p, Conditions: conds})
			}
		}
	}
	return out, nil
}

// andConditions merges two condition blocks into one that holds exactly when
// both do. ok is false when no resource can satisfy both.
func andConditions(x, y policy.Conditions) (_ policy.Conditions, ok bool, _ error) {
	if len(x) == 0 {
		return y, true, nil
	}
	if len(y) == 0 {
		return x, true, nil
	}
	out := policy.Conditions{}
	for _, c := range []policy.Conditions{x, y} {
		for op, keyVals := range c {
			if out[op] == nil {
				out[op] = map[string]policy.Values{}
			}
			for key, vals := range keyVals {
				prev, dup := out[op][key]
				if !dup {
					out[op][key] = vals
					continue
				}
				merged, err := andValues(op, key, prev, vals)
				if err != nil {
					return nil, false, err
				}
				if len(merged) == 0 {
					return nil, false, nil
				}
				out[op][key] = merged
			}
		}
	}
	return out, true, nil
}

// andValues conjoins two value sets for one operator and key. Values OR within
// a set, so only equal sets, or equality operators (whose conjunction is the
// common values), stay a single set.
func andValues(op, key string, a, b policy.Values) (policy.Values, error) {
	if slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))) {
		return a, nil
	}
	if op != conditionoperator.StringEquals {
		return nil, fmt.Errorf("%w: operator %q on key %q", ErrUnsupportedIntersection, op, key)
	}
	var common policy.Values
	for _, v := range a {
		if slices.Contains(b, v) {
			common = append(common, v)
		}
	}
	return common, nil
}

func filterResourceMatches(matches []ResourceMatch, keep func(ResourceMatch) bool) []ResourceMatch {
	var filtered []ResourceMatch
	for _, match := range matches {
		if keep(match) {
			filtered = append(filtered, match)
		}
	}
	return filtered
}

// Constrain compiles policies and derives constraints. Invalid policies or
// non-concrete actions return empty constraints. Use Compile and
// Compiled.Constrain to surface policy compilation errors.
func Constrain(policies []policy.Policy, action, tenant string, context map[string]string) Constraints {
	c, err := Compile(policies)
	if err != nil {
		return Constraints{}
	}
	return c.Constrain(action, tenant, context)
}

// Constrain collects the allow/deny resource patterns whose action matches, for
// the adapter to turn into a storage filter. The action must be concrete;
// malformed or wildcard actions produce no constraints. Action and resource
// service names are independent.
//
// tenant must be the trusted, concrete tenant UUID for the list/query. Patterns
// are matched against it exactly as Decide would: a PlatformTenant token is
// resolved to this tenant, and a concrete pattern naming another tenant is
// dropped. Adapters therefore only ever see a concrete tenant equal to this one,
// and never interpret policy.
//
// context supplies the principal/request attributes known at list time.
// Keys present in context are resolved immediately; a failing condition drops
// the statement. Keys absent from context stay attached as residual conditions
// for the adapter. Reserved resource.path[N] keys always remain residual, even
// if context contains a value with the same key.
//
// Ask statements are ignored: approval belongs to one concrete call, which a
// list does not have, so a resource that would ask is still listed.
func (c Compiled) Constrain(action, tenant string, context map[string]string) Constraints {
	var out Constraints
	if !isConcreteAction(action) {
		return out
	}
	for _, s := range c.statements {
		if !actionMatches(s.actions, action) {
			continue
		}
		residual, ok := resolveConditions(s.conditions, context)
		if !ok {
			continue
		}
		for _, pat := range s.patterns {
			switch pat.Tenant() {
			case tenant: // concrete UUID equal to the request tenant → keep
			case crn.PlatformTenant: // the token → resolve to the request tenant
				pat = pat.WithTenant(tenant)
			default:
				continue // another tenant: can never match this request
			}
			rm := ResourceMatch{Pattern: pat, Conditions: residual}
			switch s.effect {
			case policy.Deny:
				out.Deny = append(out.Deny, rm)
			case policy.Allow:
				out.Allow = append(out.Allow, rm)
			}
		}
	}
	return out
}
