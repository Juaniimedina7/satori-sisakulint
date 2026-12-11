package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOnEvents(t *testing.T) {
	cases := map[string]struct {
		wf   string
		want []string
	}{
		"inline-list": {"on: [issues, pull_request_target]\njobs: {}\n", []string{"issues", "pull_request_target"}},
		"scalar":      {"on: issue_comment\njobs: {}\n", []string{"issue_comment"}},
		"block": {"on:\n  issues:\n    types: [opened]\n  push:\njobs:\n  x: {}\n",
			[]string{"issues", "push"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "ci.yml")
			if err := os.WriteFile(p, []byte(c.wf), 0o600); err != nil {
				t.Fatal(err)
			}
			got := onEvents(p)
			for _, w := range c.want {
				if !got[w] {
					t.Errorf("missing event %q in %v", w, got)
				}
			}
			// block form must not leak the `types:` sub-option as an event
			if got["types"] {
				t.Errorf("leaked sub-option as event: %v", got)
			}
		})
	}
}

func TestCandidatesExtractsEventSource(t *testing.T) {
	root := t.TempDir()
	wfDir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wf := "on: [issues]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n"
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := report{Findings: []finding{{
		Rule:     "code-injection",
		SpanText: `run: echo "${{ github.event.issue.title }}"`,
	}}}
	rep.Findings[0].Location.File.Input = ".github/workflows/ci.yml"

	got := candidates(rep, root)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d", len(got))
	}
	if got[0].Source != "github.event.issue.title" {
		t.Errorf("source = %q", got[0].Source)
	}
	if got[0].Event != "issues" {
		t.Errorf("event = %q", got[0].Event)
	}
}

func TestAttackerControllable(t *testing.T) {
	keep := []string{"github.event.issue.title", "github.event.issue.body",
		"github.event.comment.body", "github.event.pull_request.title",
		"github.event.pull_request.head.ref"}
	drop := []string{"github.event.issue.labels.*.name", "github.event.issue.user.login",
		"github.event.issue.assignee.login", "github.event.issue.number",
		"github.event.issue.html_url"}
	for _, s := range keep {
		if !attackerControllable(s) {
			t.Errorf("should keep %s", s)
		}
	}
	for _, s := range drop {
		if attackerControllable(s) {
			t.Errorf("should drop %s", s)
		}
	}
}
