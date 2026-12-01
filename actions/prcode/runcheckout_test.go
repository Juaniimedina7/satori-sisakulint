package prcode

import (
	"testing"

	"github.com/gh-intel/sisakulint/actions/calls"
)

// TestRunCheckouts: gh pr checkout of the number of a pull request, and
// the near misses.
func TestRunCheckouts(t *testing.T) {
	for _, c := range []struct {
		run  string
		want string // the ${{ }} found; "" for none
	}{
		{"gh pr checkout ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout \"${{ github.event.number }}\"", "${{ github.event.number }}"},
		{"gh pr checkout ${{ github.event.issue.number }}", "${{ github.event.issue.number }}"},
		{"gh pr checkout ${{ github.event.workflow_run.pull_requests[0].number }}", "${{ github.event.workflow_run.pull_requests[0].number }}"},
		{"gh pr checkout -b pr --repo o/r --force ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout -R o/r -- ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"echo a && gh pr checkout ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout-x ${{ github.event.pull_request.number }}", ""},
		{"gh pr view ${{ github.event.pull_request.number }}", ""},
		{"gh pr checkout ${{ github.event.pull_request.title }}", ""},
		{"gh pr checkout ${{ inputs.pr }}", ""},
		{"gh pr checkout 42", ""},
		{"gh pr checkout \"$PR\"", ""},
		{"gh pr checkout x${{ github.event.pull_request.number }}", ""},
		{"gh pr checkout -b ${{ github.event.pull_request.number }}", ""},
	} {
		w := mustWorkflow(t, "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: '"+c.run+"'\n")
		j := w.Jobs.Value.Entries[0].Value.Value
		x := j.Steps.Value.Items[0]
		got := RunCheckouts(w, &j, x, nil)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %q; want none", c.run, got[0].Text)
		case c.want != "" && len(got) != 1:
			t.Errorf("%s: %d sites; want 1", c.run, len(got))
		case c.want != "":
			v := x.Run.Value.Text()
			if e := v[got[0].Number.Span.Start:got[0].Number.Span.End]; e != c.want {
				t.Errorf("%s: %q; want %q", c.run, e, c.want)
			}
			if len(got[0].Events) == 0 {
				t.Errorf("%s: no events", c.run)
			}
		}
	}
	// a run of pwsh is not read
	w := mustWorkflow(t, "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout ${{ github.event.pull_request.number }}\n        shell: pwsh\n")
	j := w.Jobs.Value.Entries[0].Value.Value
	if got := RunCheckouts(w, &j, j.Steps.Value.Items[0], nil); len(got) != 0 {
		t.Errorf("pwsh: %d sites", len(got))
	}
}

// TestAnalyzeRunCheckouts: the events whose payload has the number, and
// the steps after the command that run the workspace's tree.
func TestAnalyzeRunCheckouts(t *testing.T) {
	for _, c := range []struct {
		on   string
		want bool
	}{
		{"{issue_comment: {types: [created]}}", true},
		{"[pull_request_target, issue_comment]", true}, // the issue's number is in issue_comment's payload only
		{"push", false},
	} {
		w := mustWorkflow(t, "on: "+c.on+"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout ${{ github.event.issue.number }}\n      - run: npm ci\n")
		got := AnalyzeRunCheckouts(nil, calls.Node{}, w, nil)
		if !c.want {
			if len(got) != 0 {
				t.Errorf("%s: %d sites; want none", c.on, len(got))
			}
			continue
		}
		if len(got) != 1 || len(got[0].PRCodeOn) == 0 || len(got[0].CodeRunSteps) != 1 {
			t.Fatalf("%s: %d sites", c.on, len(got))
		}
		for _, e := range got[0].PRCodeOn {
			if e.Name().String() != "issue_comment" {
				t.Errorf("%s: event %s", c.on, e.Name())
			}
		}
	}
}
