package rules

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// TestAgentStepReportedOnce: an agent step in a ./ callee that is among the
// inputs is read in the callee's file and reached through its caller's
// call; each agent rule reports it once.
func TestAgentStepReportedOnce(t *testing.T) {
	const step = "uses: openai/codex-action@v1\n        with: {safety-strategy: unsafe, prompt: '${{ github.event.issue.body }}'}"
	for _, c := range []struct {
		name  string
		files map[string]string
	}{
		{"reusable workflow", map[string]string{
			".github/workflows/caller.yml": "on: issues\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n",
			".github/workflows/called.yml": "on: workflow_call\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - " + step + "\n",
		}},
		{"composite action", map[string]string{
			".github/workflows/caller.yml": "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./agent\n",
			"agent/action.yml":             "runs:\n  using: composite\n  steps:\n    - uses: openai/codex-action@v1\n      with: {safety-strategy: unsafe, prompt: '${{ github.event.issue.body }}'}\n",
		}},
	} {
		for _, r := range []lint.Rule{AIActionExcessiveTools, AIActionExecutionOrder, AIActionPromptInjection, AIActionUnrestrictedTrigger, AIActionUnsafeSandbox} {
			rep, _, _ := checkRules(t, []lint.Rule{r}, c.files, exposureFacts{})
			seen := map[string]int{}
			for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional, lint.CertaintyInconclusive) {
				seen[fmt.Sprintf("%s %s %d-%d", f.KindText(), f.Location.File.Input, f.Location.Span.Start, f.Location.Span.End)]++
			}
			for k, n := range seen {
				if n != 1 {
					t.Errorf("%s: %s: %s reported %d times", c.name, r.Meta().ID, k, n)
				}
			}
			if r.Meta().ID == AIActionUnsafeSandboxID && len(seen) == 0 {
				t.Errorf("%s: %s reports nothing", c.name, r.Meta().ID)
			}
		}
	}
}

// TestRemoteAgentThroughLocalReportedOnce: an agent step in a composite
// action of another repository that a ./ composite action of the inputs
// runs is reported once, at the step of the ./ action that runs it, not
// also at the step of the workflow that runs the ./ action.
func TestRemoteAgentThroughLocalReportedOnce(t *testing.T) {
	files := map[string]string{
		".github/workflows/a.yml": "on:\n  issues:\n    types: [opened]\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: ./wrap\n",
		"wrap/action.yml":         "name: wrap\nruns:\n  using: composite\n  steps:\n    - uses: example-org/claude-tools-composite@v1\n",
	}
	content := "runs:\n  using: composite\n  steps:\n    - uses: anthropics/claude-code-action@v1\n      with:\n        allowed_non_write_users: \"*\"\n        claude_args: --allowedTools \"Bash,Read\"\n"
	def := `{"commit":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","file":"action.yml","content":` + strconv.Quote(content) + `,"archive_substituted":false}`
	r := storeOf(t, `{"query":{"kind":"action.definition","repo":"example-org/claude-tools-composite","ref":"v1"},"state":"found","value":`+def+`}`)
	for _, rule := range []lint.Rule{AIActionExcessiveTools, AIActionUnrestrictedTrigger} {
		rep, _, _ := checkRules(t, []lint.Rule{rule}, files, r)
		seen := map[string]int{}
		for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional, lint.CertaintyInconclusive) {
			if f.Location.File.Input.String() != "wrap/action.yml" {
				t.Errorf("%s: %s reported at %s, want wrap/action.yml", rule.Meta().ID, f.KindText(), f.Location.File.Input)
			}
			seen[fmt.Sprintf("%s %s %d", f.KindText(), f.Detected(), f.Location.Span.Start)]++
		}
		for k, n := range seen {
			if n != 1 {
				t.Errorf("%s: %s reported %d times", rule.Meta().ID, k, n)
			}
		}
		if rule == AIActionExcessiveTools && len(seen) == 0 {
			t.Errorf("%s reports nothing", rule.Meta().ID)
		}
	}
}
