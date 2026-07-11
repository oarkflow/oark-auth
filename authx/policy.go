package authx

import (
	"context"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"
)

type CheckResult struct {
	Code        DecisionCode
	Reason      string
	Obligations []Obligation
	Attributes  map[string]any
}

type ContextCheck interface {
	Name() string
	Cost() uint16
	Evaluate(context.Context, *RequestContext) (CheckResult, error)
}

type PolicySpec struct {
	ID                       string
	Actions                  []string
	Resources                []string
	RequiredRoles            []string
	AnyRoles                 []string
	RequiredScopes           []string
	AnyScopes                []string
	RequiredPermissions      []string
	AnyPermissions           []string
	AllowedCIDRs             []string
	DeniedCIDRs              []string
	MinAssurance             AssuranceLevel
	RequirePhishingResistant bool
	MaxAuthenticationAge     time.Duration
	CheckNames               []string
	DenyByDefault            bool
	FailureMode              DecisionCode
	Obligations              []Obligation
}

type CompiledPolicy struct {
	id                       string
	actions                  map[string]struct{}
	resources                map[string]struct{}
	requiredRoles            map[string]struct{}
	anyRoles                 map[string]struct{}
	requiredScopes           map[string]struct{}
	anyScopes                map[string]struct{}
	requiredPermissions      map[string]struct{}
	anyPermissions           map[string]struct{}
	allowedCIDRs             []netip.Prefix
	deniedCIDRs              []netip.Prefix
	minAssurance             AssuranceLevel
	requirePhishingResistant bool
	maxAuthAge               time.Duration
	checks                   []ContextCheck
	denyByDefault            bool
	failureMode              DecisionCode
	obligations              []Obligation
}

func (p *CompiledPolicy) ID() string {
	if p == nil {
		return ""
	}
	return p.id
}

type policySnapshot struct {
	byID map[string]*CompiledPolicy
}

type Authorizer struct {
	checks   map[string]ContextCheck
	snapshot atomic.Pointer[policySnapshot]
}

func NewAuthorizer(checks ...ContextCheck) *Authorizer {
	a := &Authorizer{checks: make(map[string]ContextCheck)}
	for _, c := range checks {
		if c != nil && c.Name() != "" {
			a.checks[c.Name()] = c
		}
	}
	a.snapshot.Store(&policySnapshot{byID: map[string]*CompiledPolicy{}})
	return a
}

func (a *Authorizer) RegisterCheck(check ContextCheck) error {
	if a == nil || check == nil || check.Name() == "" {
		return ErrInvalidInput
	}
	if _, exists := a.checks[check.Name()]; exists {
		return ErrConflict
	}
	a.checks[check.Name()] = check
	return nil
}

func (a *Authorizer) Compile(spec PolicySpec) (*CompiledPolicy, error) {
	if spec.ID == "" {
		return nil, ErrInvalidInput
	}
	p := &CompiledPolicy{
		id:      spec.ID,
		actions: stringSet(spec.Actions), resources: stringSet(spec.Resources),
		requiredRoles: stringSet(spec.RequiredRoles), anyRoles: stringSet(spec.AnyRoles),
		requiredScopes: stringSet(spec.RequiredScopes), anyScopes: stringSet(spec.AnyScopes),
		requiredPermissions: stringSet(spec.RequiredPermissions), anyPermissions: stringSet(spec.AnyPermissions),
		minAssurance: spec.MinAssurance, requirePhishingResistant: spec.RequirePhishingResistant,
		maxAuthAge: spec.MaxAuthenticationAge, denyByDefault: spec.DenyByDefault, failureMode: spec.FailureMode,
		obligations: cloneObligations(spec.Obligations),
	}
	if p.failureMode == 0 {
		p.failureMode = DecisionDeny
	}
	var err error
	if p.allowedCIDRs, err = parseCIDRs(spec.AllowedCIDRs); err != nil {
		return nil, err
	}
	if p.deniedCIDRs, err = parseCIDRs(spec.DeniedCIDRs); err != nil {
		return nil, err
	}
	for _, name := range spec.CheckNames {
		check, ok := a.checks[name]
		if !ok {
			return nil, ErrInvalidInput
		}
		p.checks = append(p.checks, check)
	}
	sort.SliceStable(p.checks, func(i, j int) bool { return p.checks[i].Cost() < p.checks[j].Cost() })
	return p, nil
}

func (a *Authorizer) Publish(specs []PolicySpec) error {
	if a == nil {
		return ErrInvalidInput
	}
	byID := make(map[string]*CompiledPolicy, len(specs))
	for _, spec := range specs {
		p, err := a.Compile(spec)
		if err != nil {
			return err
		}
		if _, exists := byID[p.id]; exists {
			return ErrConflict
		}
		byID[p.id] = p
	}
	a.snapshot.Store(&policySnapshot{byID: byID})
	return nil
}

func (a *Authorizer) Policy(id string) (*CompiledPolicy, bool) {
	if a == nil {
		return nil, false
	}
	p, ok := a.snapshot.Load().byID[id]
	return p, ok
}

func (a *Authorizer) Authorize(ctx context.Context, policyID string, req *RequestContext) Decision {
	p, ok := a.Policy(policyID)
	if !ok {
		return Decision{Code: DecisionDeny, Reason: "policy_not_found", PolicyID: policyID}
	}
	return p.Evaluate(ctx, req)
}

func (p *CompiledPolicy) Evaluate(ctx context.Context, req *RequestContext) Decision {
	deny := func(reason string) Decision { return Decision{Code: DecisionDeny, Reason: reason, PolicyID: p.id} }
	if req == nil || !req.Principal.Authenticated() {
		return deny("authentication_required")
	}
	if len(p.actions) > 0 {
		if _, ok := p.actions[req.Action]; !ok {
			return deny("action_denied")
		}
	}
	if len(p.resources) > 0 {
		if _, ok := p.resources[req.Resource]; !ok {
			return deny("resource_denied")
		}
	}
	if p.minAssurance > req.Principal.Assurance {
		return Decision{Code: DecisionStepUp, Reason: "assurance_too_low", PolicyID: p.id, Obligations: []Obligation{{Kind: ObligationRequireMFA, Parameters: map[string]any{"min_aal": p.minAssurance}}}}
	}
	if p.requirePhishingResistant && !req.Principal.PhishingResistant {
		return Decision{Code: DecisionStepUp, Reason: "phishing_resistant_auth_required", PolicyID: p.id, Obligations: []Obligation{{Kind: ObligationRequireMFA, Parameters: map[string]any{"phishing_resistant": true}}}}
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	if p.maxAuthAge > 0 && (req.Principal.AuthenticatedAt.IsZero() || now.Sub(req.Principal.AuthenticatedAt) > p.maxAuthAge) {
		return Decision{Code: DecisionStepUp, Reason: "recent_authentication_required", PolicyID: p.id, Obligations: []Obligation{{Kind: ObligationRequireMFA, Parameters: map[string]any{"max_age_seconds": int64(p.maxAuthAge / time.Second)}}}}
	}
	if !containsAll(req.Principal.Roles, p.requiredRoles) || !containsAnyWhenRequired(req.Principal.Roles, p.anyRoles) {
		return deny("role_denied")
	}
	if !containsAll(req.Principal.Scopes, p.requiredScopes) || !containsAnyWhenRequired(req.Principal.Scopes, p.anyScopes) {
		return deny("scope_denied")
	}
	if !containsAll(req.Principal.Permissions, p.requiredPermissions) || !containsAnyWhenRequired(req.Principal.Permissions, p.anyPermissions) {
		return deny("permission_denied")
	}
	for _, prefix := range p.deniedCIDRs {
		if req.IP.IsValid() && prefix.Contains(req.IP) {
			return deny("ip_denied")
		}
	}
	if len(p.allowedCIDRs) > 0 {
		allowed := false
		for _, prefix := range p.allowedCIDRs {
			if req.IP.IsValid() && prefix.Contains(req.IP) {
				allowed = true
				break
			}
		}
		if !allowed {
			return deny("ip_not_allowed")
		}
	}
	obligations := cloneObligations(p.obligations)
	for _, check := range p.checks {
		result, err := check.Evaluate(ctx, req)
		if err != nil {
			code := p.failureMode
			if code == DecisionAllow {
				continue
			}
			return Decision{Code: code, Reason: check.Name() + "_unavailable", PolicyID: p.id}
		}
		if len(result.Attributes) > 0 {
			if req.Resolved == nil {
				req.Resolved = make(map[string]any, len(result.Attributes))
			}
			for k, v := range result.Attributes {
				req.Resolved[k] = v
			}
		}
		obligations = append(obligations, cloneObligations(result.Obligations)...)
		if result.Code != DecisionAllow {
			return Decision{Code: result.Code, Reason: result.Reason, PolicyID: p.id, Obligations: obligations}
		}
	}
	return Decision{Code: DecisionAllow, Reason: "allowed", PolicyID: p.id, Obligations: obligations}
}

func stringSet(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		if v != "" {
			m[v] = struct{}{}
		}
	}
	return m
}
func containsAll(values []string, required map[string]struct{}) bool {
	if len(required) == 0 {
		return true
	}
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		seen[v] = struct{}{}
	}
	for v := range required {
		if _, ok := seen[v]; !ok {
			return false
		}
	}
	return true
}
func containsAnyWhenRequired(values []string, required map[string]struct{}) bool {
	if len(required) == 0 {
		return true
	}
	for _, v := range values {
		if _, ok := required[v]; ok {
			return true
		}
	}
	return false
}
func parseCIDRs(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, ErrInvalidInput
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
func cloneObligations(in []Obligation) []Obligation {
	if len(in) == 0 {
		return nil
	}
	out := make([]Obligation, len(in))
	for i := range in {
		out[i].Kind = in[i].Kind
		if in[i].Parameters != nil {
			out[i].Parameters = make(map[string]any, len(in[i].Parameters))
			for k, v := range in[i].Parameters {
				out[i].Parameters[k] = v
			}
		}
	}
	return out
}
