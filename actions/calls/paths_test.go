package calls_test

import (
	"fmt"
	"testing"

	"github.com/gh-intel/sisakulint/actions/calls"
	"github.com/gh-intel/sisakulint/actions/internal/callerstest"
)

// pathText names the callers of each call path of n.
func pathText(g *calls.Graph, n calls.Node) ([]string, bool) {
	ps, complete := g.CallPaths(n)
	var out []string
	for _, p := range ps {
		s := ""
		for _, c := range p {
			s += c.Caller.String() + ";"
		}
		out = append(out, s)
	}
	return out, complete
}

// A middle reusable workflow that runs on an event of its own starts a
// call path, and so does the workflow that calls it; a composite action no
// workflow calls starts none.
func TestCallPaths(t *testing.T) {
	const action = ".github/actions/a/action.yml"
	g := callerstest.Graph(t, true, false,
		[2]string{action, composite},
		[2]string{".github/actions/b/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/a\n"},
		[2]string{".github/workflows/mid.yml", "on:\n  workflow_call:\n  push:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/a\n"},
		[2]string{".github/workflows/top.yml", "on: issues\njobs:\n  c:\n    uses: ./.github/workflows/mid.yml\n"})
	got, complete := pathText(g, name(action))
	want := []string{".github/workflows/mid.yml;", ".github/workflows/top.yml;.github/workflows/mid.yml;"}
	if !complete || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("call paths %q, complete %v; want %q", got, complete, want)
	}
	if got, _ := pathText(g, name(".github/workflows/top.yml")); len(got) != 0 {
		t.Errorf("call paths of a workflow nothing calls: %q", got)
	}
}

// Composite actions that call each other are followed once; a workflow
// that calls them gives one call path.
func TestCallPathsCycle(t *testing.T) {
	step := func(to string) string {
		return "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n    - uses: ./.github/actions/" + to + "\n"
	}
	g := callerstest.Graph(t, true, false,
		[2]string{".github/actions/a/action.yml", step("b")},
		[2]string{".github/actions/b/action.yml", step("a")},
		[2]string{".github/workflows/w.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/a\n"})
	got, complete := pathText(g, name(".github/actions/b/action.yml"))
	if want := []string{".github/workflows/w.yml;.github/actions/a/action.yml;"}; !complete || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("call paths %q, complete %v", got, complete)
	}
}

// Levels of composite actions, each called twice by the level above, give
// more paths than MaxCallPaths: the paths stop at the bound.
func TestCallPathsBound(t *testing.T) {
	const levels = 10
	var files [][2]string
	for i := range levels {
		uses := "    - run: echo\n      shell: bash\n"
		if i+1 < levels {
			uses = fmt.Sprintf("    - uses: ./.github/actions/l%d\n    - uses: ./.github/actions/l%d\n", i+1, i+1)
		}
		files = append(files, [2]string{fmt.Sprintf(".github/actions/l%d/action.yml", i), "runs:\n  using: composite\n  steps:\n" + uses})
	}
	files = append(files, [2]string{".github/workflows/w.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/l0\n"})
	g := callerstest.Graph(t, true, false, files...)
	ps, complete := g.CallPaths(name(fmt.Sprintf(".github/actions/l%d/action.yml", levels-1)))
	if complete || len(ps) != calls.MaxCallPaths {
		t.Errorf("%d call paths, complete %v", len(ps), complete)
	}
}
