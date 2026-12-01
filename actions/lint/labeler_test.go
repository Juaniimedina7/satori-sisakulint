package lint

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/gh-intel/sisakulint/actions/attacker"
)

func TestRunReadsLabelerConfig(t *testing.T) {
	fsys := fstest.MapFS{
		".github/labeler.yml": {Data: []byte("safe-to-test:\n  - head-branch: ['^x']\n")},
		".github/workflows/labeler.yml": {Data: []byte(`on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@v5
        with:
          repo-token: ${{ secrets.PAT }}
`)},
	}
	whole, err := Enumerate(fsys)
	if err != nil {
		t.Fatal(err)
	}
	steps := lazyLabelers(whole)().Steps()
	if len(steps) != 1 || steps[0].Unknown || len(steps[0].Labels) != 1 {
		t.Errorf("the whole repository: got %v, want one step with the label safe-to-test", steps)
	}
	files, err := Files(fsys, []string{".github/workflows/labeler.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if got := lazyLabelers(files)().Steps(); len(got) != 0 {
		t.Errorf("a file named: got %v, want no steps (the other files are not read)", got)
	}
	ex, err := ParseExclude(".github/labeler.yml")
	if err != nil {
		t.Fatal(err)
	}
	excluded, err := EnumerateExcept(fsys, []Exclude{ex})
	if err != nil {
		t.Fatal(err)
	}
	if got := lazyLabelers(excluded)().Steps(); len(got) != 1 || !got[0].Unknown {
		t.Errorf("the configuration excluded: got %v, want one step not known", got)
	}
}

// TestLabelerAfterNoFailure: a step of actions/labeler with if: failure()
// after a step with continue-on-error: true does not run when the action of
// that step has no pre step (an action.yml of the inputs with none, or a
// docker:// uses); it may run after an action with a pre step, or one whose
// action.yml is not known.
func TestLabelerAfterNoFailure(t *testing.T) {
	for _, c := range []struct {
		uses string
		want int // the steps of actions/labeler
	}{
		{"./.github/actions/plain", 0},
		{"docker://alpine:3", 0},
		{"./.github/actions/pre", 1},
		{"./.github/actions/missing", 1},
		{"other/action@v1", 1},
	} {
		t.Run(c.uses, func(t *testing.T) {
			fsys := fstest.MapFS{
				".github/labeler.yml":              {Data: []byte("safe-to-test:\n  - head-branch: ['^x']\n")},
				".github/actions/plain/action.yml": {Data: []byte("runs:\n  using: node20\n  main: index.js\n")},
				".github/actions/pre/action.yml":   {Data: []byte("runs:\n  using: node20\n  pre: pre.js\n  main: index.js\n")},
				".github/workflows/labeler.yml": {Data: []byte("on: pull_request_target\njobs:\n  label:\n    runs-on: ubuntu-latest\n    steps:\n" +
					"      - continue-on-error: true\n        uses: " + c.uses + "\n" +
					"      - uses: actions/labeler@v5\n        if: failure()\n        with:\n          repo-token: ${{ secrets.PAT }}\n")},
			}
			in, err := Enumerate(fsys)
			if err != nil {
				t.Fatal(err)
			}
			got := labelersIn(context.Background(), in, compositeReader(in, mapResolver{}), attacker.Outsider).Steps()
			if len(got) != c.want || len(got) == 1 && !got[0].MayNotRun {
				t.Errorf("got %v, want %d steps that may not run", got, c.want)
			}
		})
	}
}
