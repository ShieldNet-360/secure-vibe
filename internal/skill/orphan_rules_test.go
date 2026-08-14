package skill

import "testing"

// Text under `## Rules` but outside the three subsections is collected by
// nothing and rendered by nothing, so Validate must reject it rather than
// let a skill's organising statement vanish.
func TestValidateRejectsOrphanedRulesProse(t *testing.T) {
	src := `---
id: t
version: "1.0.0"
title: "T"
description: "d"
category: prevention
severity: high
applies_to: ["when x"]
languages: ["*"]
token_budget: {minimal: 10, compact: 20, full: 30}
last_updated: "2026-01-01"
sources: ["s"]
---

# T

## Rules (for AI agents)

The unifying principle: treat everything as untrusted.

### ALWAYS
- Do the thing.

### NEVER
- Do not do the other thing.
`
	s, err := ParseBytes("t/SKILL.md", []byte(src))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(s.Body.Always) != 1 || len(s.Body.Never) != 1 {
		t.Fatalf("rules mis-parsed: always=%v never=%v", s.Body.Always, s.Body.Never)
	}
	err = s.Validate()
	if err == nil {
		t.Fatal("expected Validate to reject prose orphaned under `## Rules`")
	}
	if got := err.Error(); !contains(got, "outside ALWAYS") {
		t.Errorf("unexpected error text: %s", got)
	}
}

func contains(h, n string) bool {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}
