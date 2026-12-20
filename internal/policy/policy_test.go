package policy

import (
	"testing"
)

func TestPolicyLoadAndEvaluate(t *testing.T) {
	p, err := Load("../../policy/policy.yaml")
	if err != nil {
		t.Fatalf("failed to load policy: %v", err)
	}

	if p.Hash == "" {
		t.Fatal("expected non-empty policy hash")
	}

	// Test roles for amounts
	r, err := p.RoleForAmount(50000)
	if err != nil || r != "operator" {
		t.Fatalf("expected operator for 50000, got %s, err: %v", r, err)
	}

	r, err = p.RoleForAmount(10000)
	if err != nil || r != "guest" {
		t.Fatalf("expected guest for 10000, got %s, err: %v", r, err)
	}

	r, err = p.RoleForAmount(250000)
	if err != nil || r != "admin" {
		t.Fatalf("expected admin for 250000, got %s, err: %v", r, err)
	}

	_, err = p.RoleForAmount(5000)
	if err == nil {
		t.Fatal("expected error for amount below lowest tier")
	}

	// Test MinAmountFor
	minAmt, err := p.MinAmountFor("device:valve-1", []string{"cmd:open"})
	if err != nil {
		t.Fatalf("MinAmountFor error: %v", err)
	}
	if minAmt != 50000 {
		t.Fatalf("expected 50000 for cmd:open, got %d", minAmt)
	}

	minAmt, err = p.MinAmountFor("device:sensor-1", []string{"telemetry:read"})
	if err != nil {
		t.Fatalf("MinAmountFor error: %v", err)
	}
	if minAmt != 10000 {
		t.Fatalf("expected 10000 for telemetry:read, got %d", minAmt)
	}

	// Test Evaluate
	// 1. operator on valve cmd:open -> ALLOW
	res := p.Evaluate(EvalContext{
		Role:            "operator",
		Resource:        "device:valve-1",
		Actions:         []string{"cmd:open"},
		ChallengeAgeSec: 10,
		HasKeyBinding:   true,
	})
	if res.Decision != "ALLOW" || res.RuleID != "actuate-device" {
		t.Fatalf("expected ALLOW actuate-device, got %s %s", res.Decision, res.RuleID)
	}

	// 2. guest on valve cmd:open -> DENY
	res = p.Evaluate(EvalContext{
		Role:            "guest",
		Resource:        "device:valve-1",
		Actions:         []string{"cmd:open"},
		ChallengeAgeSec: 10,
		HasKeyBinding:   true,
	})
	if res.Decision != "DENY" {
		t.Fatalf("expected DENY for guest on valve cmd:open, got %s", res.Decision)
	}

	// 3. admin on valve firmware:flash -> DENY (no-firmware)
	res = p.Evaluate(EvalContext{
		Role:            "admin",
		Resource:        "device:valve-1",
		Actions:         []string{"firmware:flash"},
		ChallengeAgeSec: 10,
		HasKeyBinding:   true,
	})
	if res.Decision != "DENY" || res.RuleID != "no-firmware" {
		t.Fatalf("expected DENY no-firmware, got %s %s", res.Decision, res.RuleID)
	}
}

func TestPolicyUnknownKeyRejection(t *testing.T) {
	yamlWithUnknownKey := `
version: 1
token_ttl_seconds: 60
tiers:
  - {role: guest, min_amount_zat: 10000}
rules:
  - id: r1
    effect: allow
    roles: [guest]
    resources: ["*"]
    actions: ["*"]
`
	_, err := Parse([]byte(yamlWithUnknownKey))
	if err == nil {
		t.Fatal("expected failure on unknown key 'token_ttl_seconds', but parsing succeeded")
	}
}
