package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	ErrUnknownRole    = errors.New("insufficient amount for any role tier")
	ErrPolicyDenied   = errors.New("access denied by policy")
	ErrInvalidPolicy  = errors.New("invalid policy configuration")
)

type Conditions struct {
	MaxChallengeAgeSeconds *int64 `yaml:"max_challenge_age_seconds,omitempty"`
	RequireKeyBinding      *bool  `yaml:"require_key_binding,omitempty"`
	TLSClientPresent       *bool  `yaml:"tls_client_present,omitempty"`
}

type Rule struct {
	ID         string     `yaml:"id"`
	Effect     string     `yaml:"effect"` // "allow" or "deny"
	Roles      []string   `yaml:"roles"`
	Resources  []string   `yaml:"resources"`
	Actions    []string   `yaml:"actions"`
	Conditions Conditions `yaml:"conditions,omitempty"`
}

type Tier struct {
	Role         string `yaml:"role"`
	MinAmountZat uint64 `yaml:"min_amount_zat"`
}

type Policy struct {
	Version int    `yaml:"version"`
	Tiers   []Tier `yaml:"tiers"`
	Rules   []Rule `yaml:"rules"`
	Hash    string `yaml:"-"`
}

type EvalContext struct {
	Role              string
	Resource          string
	Actions           []string
	ChallengeAgeSec   int64
	HasKeyBinding     bool
	TLSClientPresent  bool
}

type EvalResult struct {
	Decision string // "ALLOW" or "DENY"
	RuleID   string
}

func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read policy file: %w", err)
	}

	h := sha256.Sum256(data)
	hashHex := hex.EncodeToString(h[:])

	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	p.Hash = hashHex
	return p, nil
}

func Parse(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // MUST reject unknown keys, fail-closed

	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}

	if p.Version <= 0 {
		return nil, fmt.Errorf("%w: missing or invalid version", ErrInvalidPolicy)
	}
	if len(p.Tiers) == 0 {
		return nil, fmt.Errorf("%w: tiers cannot be empty", ErrInvalidPolicy)
	}

	// Validate tiers: sort ascending by min_amount_zat for internal consistency
	sort.Slice(p.Tiers, func(i, j int) bool {
		return p.Tiers[i].MinAmountZat < p.Tiers[j].MinAmountZat
	})

	for _, r := range p.Rules {
		if r.ID == "" {
			return nil, fmt.Errorf("%w: rule missing id", ErrInvalidPolicy)
		}
		eff := strings.ToLower(r.Effect)
		if eff != "allow" && eff != "deny" {
			return nil, fmt.Errorf("%w: rule %s invalid effect %q", ErrInvalidPolicy, r.ID, r.Effect)
		}
	}

	return &p, nil
}

// RoleForAmount returns highest role tier satisfied by amountZat.
func (p *Policy) RoleForAmount(amountZat uint64) (string, error) {
	var matchedRole string
	var maxAmount uint64

	found := false
	for _, tier := range p.Tiers {
		if amountZat >= tier.MinAmountZat {
			if !found || tier.MinAmountZat >= maxAmount {
				matchedRole = tier.Role
				maxAmount = tier.MinAmountZat
				found = true
			}
		}
	}
	if !found {
		return "", ErrUnknownRole
	}
	return matchedRole, nil
}

// MinAmountFor returns minimum amount needed to satisfy actions on resource.
func (p *Policy) MinAmountFor(resource string, actions []string) (uint64, error) {
	// Candidate roles that satisfy all actions under some allow rule without being denied
	var candidateAmounts []uint64

	for _, tier := range p.Tiers {
		ctx := EvalContext{
			Role:              tier.Role,
			Resource:          resource,
			Actions:           actions,
			ChallengeAgeSec:   0,
			HasKeyBinding:     true,
			TLSClientPresent:  false,
		}
		res := p.Evaluate(ctx)
		if res.Decision == "ALLOW" {
			candidateAmounts = append(candidateAmounts, tier.MinAmountZat)
		}
	}

	if len(candidateAmounts) == 0 {
		return 0, fmt.Errorf("no role allows resource %q with actions %v", resource, actions)
	}

	sort.Slice(candidateAmounts, func(i, j int) bool {
		return candidateAmounts[i] < candidateAmounts[j]
	})
	return candidateAmounts[0], nil
}

// Evaluate evaluates context against policy using deny-overrides.
func (p *Policy) Evaluate(ctx EvalContext) EvalResult {
	var matchedAllowRule *Rule

	for i := range p.Rules {
		rule := &p.Rules[i]
		if !matchRule(rule, ctx) {
			continue
		}

		if strings.ToLower(rule.Effect) == "deny" {
			// Deny-overrides: immediate deny
			return EvalResult{
				Decision: "DENY",
				RuleID:   rule.ID,
			}
		}

		if strings.ToLower(rule.Effect) == "allow" && matchedAllowRule == nil {
			matchedAllowRule = rule
		}
	}

	if matchedAllowRule != nil {
		return EvalResult{
			Decision: "ALLOW",
			RuleID:   matchedAllowRule.ID,
		}
	}

	// Default deny
	return EvalResult{
		Decision: "DENY",
		RuleID:   "default-deny",
	}
}

func matchRule(r *Rule, ctx EvalContext) bool {
	// 1. Role match
	if !matchesAny(r.Roles, ctx.Role) {
		return false
	}

	// 2. Resource match
	if !matchesPatternAny(r.Resources, ctx.Resource) {
		return false
	}

	// 3. Action match (all requested actions must match at least one action pattern in the rule)
	if len(ctx.Actions) == 0 {
		return false
	}
	for _, act := range ctx.Actions {
		if !matchesPatternAny(r.Actions, act) {
			return false
		}
	}

	// 4. Conditions match
	if r.Conditions.MaxChallengeAgeSeconds != nil {
		if ctx.ChallengeAgeSec > *r.Conditions.MaxChallengeAgeSeconds {
			return false
		}
	}
	if r.Conditions.RequireKeyBinding != nil {
		if *r.Conditions.RequireKeyBinding && !ctx.HasKeyBinding {
			return false
		}
	}
	if r.Conditions.TLSClientPresent != nil {
		if *r.Conditions.TLSClientPresent && !ctx.TLSClientPresent {
			return false
		}
	}

	return true
}

func matchesAny(patterns []string, val string) bool {
	for _, p := range patterns {
		if p == "*" || p == val {
			return true
		}
	}
	return false
}

func matchesPatternAny(patterns []string, val string) bool {
	for _, p := range patterns {
		if p == "*" || p == val {
			return true
		}
		// glob pattern match like "device:*" or "device:valve-*"
		matched, err := filepath.Match(p, val)
		if err == nil && matched {
			return true
		}
	}
	return false
}
