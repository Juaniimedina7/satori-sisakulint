package rules

import (
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// TestPrivateKeys: a finding of a rule whose Threat has GainReadSecrets in
// a job that passes APP_PRIVATE_KEY to the input private-key of
// actions/create-github-app-token names it in PrivateKeys, and a finding
// of another rule does not; the same job without that step has no
// finding that names a private key, and the severity is the same.
func TestPrivateKeys(t *testing.T) {
	reads := map[lint.RuleID]bool{}
	for _, r := range All() {
		m := r.Meta()
		reads[m.ID] = slices.ContainsFunc(m.Threat.Actors, func(a lint.Actor) bool { return slices.Contains(a.Gains, lint.GainReadSecrets) })
	}
	severities := map[string]lint.Severity{}
	for _, c := range []struct {
		path string
		want []string
	}{
		{"true-positive/untrusted-checkout/executed.private-key-app-token.yml", []string{"APP_PRIVATE_KEY"}},
		{"true-positive/untrusted-checkout/executed.private-key-none.yml", nil},
	} {
		rep := exampleReport(t, c.path, All()...)
		marked := map[string]bool{}
		for _, f := range rep.Findings {
			want := c.want
			if !reads[f.Rule] {
				want = nil
			}
			if !slices.Equal(f.PrivateKeys, want) {
				t.Errorf("%s: %s at %s: private keys %v, want %v", c.path, f.KindText(), f.KeyPath, f.PrivateKeys, want)
			}
			if f.PrivateKeys != nil {
				marked[f.KindText()] = true
			}
			if s, ok := severities[f.KindText()]; ok && s != f.Severity {
				t.Errorf("%s: %s: severity %v, without the private key %v", c.path, f.KindText(), f.Severity, s)
			}
			severities[f.KindText()] = f.Severity
		}
		if c.want != nil {
			for _, k := range []string{"untrusted-checkout.executed", "dangerous-triggers.secrets"} {
				if !marked[k] {
					t.Errorf("%s: no finding %s names the private key", c.path, k)
				}
			}
		}
	}
}
