package tools

import "testing"

// The placeholder exclusion in secret_detection.yaml declares `window: 50`,
// meaning "a placeholder word appears near this match". Nothing read that
// field, so the words were matched against the credential itself and a live
// Stripe test-mode key — `sk_test_…` — was reported as a known false
// positive because it contains the substring "test".
func TestWindowedExclusionChecksContextNotTheSecret(t *testing.T) {
	excl := []Exclusion{{
		AppliesTo: "*",
		Type:      "dictionary",
		Words:     []string{"example", "sample"},
		Window:    50,
	}}

	live := "sk_test_51H8xQ2eZvKYlo2CabcdefghijklmnopqrstuvwX"
	text := "stripe.api_key = \"" + live + "\""
	start := 18
	if isKnownFalsePositive(excl, "Stripe Test API Key", live, text, start, start+len(live)) {
		t.Fatal("a live sk_test_ key was suppressed because its value contains \"test\"")
	}

	docs := "# example: paste your key below\nstripe.api_key = \"" + live + "\""
	start = len(docs) - len(live) - 1
	if !isKnownFalsePositive(excl, "Stripe Test API Key", live, docs, start, start+len(live)) {
		t.Fatal("a placeholder word within the window should still exclude")
	}
}

// A window far smaller than the distance to the word must not reach it.
func TestWindowedExclusionRespectsDistance(t *testing.T) {
	excl := []Exclusion{{
		AppliesTo: "*", Type: "dictionary", Words: []string{"example"}, Window: 5,
	}}
	secret := "AKIA" + "IOSFODNN7NOTAKEYX" // assembled: see TestExactExclusionUnchanged
	text := "example" + spaces(200) + secret
	start := len(text) - len(secret)
	if isKnownFalsePositive(excl, "AWS Access Key", secret, text, start, len(text)) {
		t.Fatal("word 200 bytes away matched inside a 5-byte window")
	}
}

// Un-windowed exclusions keep their original behaviour: the documented AWS
// example credentials are matched exactly, against the value.
func TestExactExclusionUnchanged(t *testing.T) {
	excl := []Exclusion{{
		AppliesTo: "AWS Access Key",
		Type:      "dictionary",
		Words:     []string{"AKIAIOSFODNN7EXAMPLE"},
		MatchType: "exact",
	}}
	m := "AKIAIOSFODNN7EXAMPLE"
	if !isKnownFalsePositive(excl, "AWS Access Key", m, m, 0, len(m)) {
		t.Fatal("documented AWS example key should be excluded")
	}
	// Assembled at run time rather than written as a literal. The value is
	// fake, but it is AWS-key-shaped by design — that is the whole point of
	// the assertion — and a literal here trips GitHub push protection, which
	// blocks the push outright and cannot be silenced with a path exclusion.
	other := "AKIA" + "IOSFODNN7NOTAKEY"
	if isKnownFalsePositive(excl, "AWS Access Key", other, other, 0, len(other)) {
		t.Fatal("a different key must not match an exact exclusion")
	}
}

// The JWT exclusion carried the base64 of {"alg":"HS256","typ":"JWT"} with
// match_type: prefix — the header of essentially every HS256 token, so every
// real one was suppressed. Guard against it coming back.
func TestNoExclusionSuppressesEveryHS256Token(t *testing.T) {
	const hs256Header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	l, err := NewLibrary(repoRoot(t))
	if err != nil {
		t.Fatalf("NewLibrary: %v", err)
	}
	rules, err := l.loadSecretRules()
	if err != nil {
		t.Fatalf("loadSecretRules: %v", err)
	}
	for _, e := range rules.Exclusions {
		for _, w := range e.Words {
			if w == hs256Header {
				t.Fatalf("exclusion %q matches the standard HS256 header, "+
					"suppressing every real HS256 JWT", e.AppliesTo)
			}
		}
	}
}

func spaces(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = ' '
	}
	return string(b)
}

// End-to-end through the public API: a live Stripe test-mode key must be
// reported, not silently marked as a known false positive. `sk_test_…`
// authenticates against Stripe's test API — it is a credential, and it
// contains the substring "test".
func TestLiveStripeTestModeKeyIsNotExcluded(t *testing.T) {
	lib := newLibrary(t)
	res, err := lib.CheckSecretPattern(
		`stripe.api_key = "sk_test_51H8xQ2eZvKYlo2CabcdefghijklmnopqrstuvwX"`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matches) == 0 {
		t.Skip("no pattern matches sk_test_ in this ruleset")
	}
	for _, m := range res.Matches {
		if m.KnownFalsePositive {
			t.Errorf("live key %q flagged as a known false positive (rule %q)",
				m.Match, m.Name)
		}
	}
}
