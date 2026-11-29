package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// callPathCaller is a workflow whose step at line 7 runs the composite
// action .github/actions/build.
func callPathCaller(on string) string {
	return "on: " + on + "\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/build\n"
}

const (
	callPathCheckout = "name: build\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4.2.2\n      with:\n        ref: ${{ github.event.pull_request.head.sha }}\n    - run: npm ci\n      shell: bash\n"
	callPathUpload   = "name: build\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n    - uses: actions/upload-artifact@v4\n      with:\n        name: ws\n        path: .\n        include-hidden-files: true\n"
)

// writeTree writes files, by their paths, under a new directory.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, s := range files {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type callPathPlace struct {
	Location struct {
		File struct{ Input string } `json:"file"`
		Line int                    `json:"line"`
	} `json:"location"`
	Note string `json:"note"`
}

type callPathFinding struct {
	Args struct {
		Kind string `json:"kind_id"`
	} `json:"args"`
	Location struct {
		File struct{ Input string } `json:"file"`
		Line int                    `json:"line"`
	} `json:"location"`
	Evidence  []callPathPlace   `json:"evidence"`
	CallPaths [][]callPathPlace `json:"call_paths"`
}

type callPathResult struct {
	RuleID    string `json:"ruleId"`
	CodeFlows []struct {
		ThreadFlows []struct {
			Locations []struct {
				Location struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"location"`
			} `json:"locations"`
		} `json:"threadFlows"`
	} `json:"codeFlows"`
}

// callPathOf is the finding of kind in the JSON report of a run on dir,
// and its result in the SARIF of the run, and the text of the run.
func callPathOf(t *testing.T, dir, kind string) (callPathFinding, callPathResult, string) {
	t.Helper()
	var rep struct {
		Findings []callPathFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(run(t, raw("--root", dir, "--format", "json")).stdout), &rep); err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Runs []struct {
			Results []callPathResult `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(run(t, raw("--root", dir, "--format", "sarif")).stdout), &sarif); err != nil {
		t.Fatal(err)
	}
	var f *callPathFinding
	for i := range rep.Findings {
		if rep.Findings[i].Args.Kind == kind {
			if f != nil {
				t.Fatalf("two findings of %s", kind)
			}
			f = &rep.Findings[i]
		}
	}
	if f == nil {
		t.Fatalf("no finding of %s: %+v", kind, rep.Findings)
	}
	var r *callPathResult
	for i, x := range sarif.Runs[0].Results {
		if x.RuleID == kind {
			r = &sarif.Runs[0].Results[i]
		}
	}
	if r == nil {
		t.Fatalf("no result of %s", kind)
	}
	return *f, *r, run(t, raw("--root", dir, "--format", "text")).stdout
}

// checkFlows checks that the code flows of r are the call paths of f, each
// with the evidence of f after it.
func checkFlows(t *testing.T, f callPathFinding, r callPathResult) {
	t.Helper()
	if len(r.CodeFlows) != len(f.CallPaths) {
		t.Fatalf("%d code flows, %d call paths", len(r.CodeFlows), len(f.CallPaths))
	}
	for i, cp := range f.CallPaths {
		want := append(append([]callPathPlace(nil), cp...), f.Evidence...)
		got := r.CodeFlows[i].ThreadFlows[0].Locations
		if len(got) != len(want) {
			t.Fatalf("code flow %d: %d places, want %d", i, len(got), len(want))
		}
		for k, w := range want {
			l := got[k].Location.PhysicalLocation
			if l.ArtifactLocation.URI != w.Location.File.Input || l.Region.StartLine != w.Location.Line {
				t.Errorf("code flow %d place %d: %s:%d, want %s:%d", i, k, l.ArtifactLocation.URI, l.Region.StartLine, w.Location.File.Input, w.Location.Line)
			}
		}
	}
}

// The finding of a composite action has the call path from the step of
// its caller workflow to its place, in JSON, in the text and in SARIF.
func TestCallPathComposite(t *testing.T) {
	for _, c := range []struct {
		kind, on, action string
	}{
		{"untrusted-checkout.executed", "pull_request_target\npermissions: {}", callPathCheckout},
		{"artipacked.github-token", "push\npermissions: write-all", callPathUpload},
	} {
		dir := writeTree(t, map[string]string{".github/workflows/a.yml": callPathCaller(c.on), ".github/actions/build/action.yml": c.action})
		f, r, text := callPathOf(t, dir, c.kind)
		if len(f.CallPaths) != 1 {
			t.Fatalf("%s: call paths %+v", c.kind, f.CallPaths)
		}
		cp := f.CallPaths[0]
		first, last := cp[0].Location, cp[len(cp)-1].Location
		if len(cp) != 2 || first.File.Input != ".github/workflows/a.yml" || first.Line != 7 || last.File.Input != ".github/actions/build/action.yml" || last.Line != f.Location.Line {
			t.Errorf("%s: call path %+v, finding at line %d", c.kind, cp, f.Location.Line)
		}
		if len(f.Evidence) == 0 {
			t.Errorf("%s: no evidence", c.kind)
		}
		checkFlows(t, f, r)
		if want := "call path: .github/workflows/a.yml:7:9 → .github/actions/build/action.yml:" + itoa(f.Location.Line) + ":"; !strings.Contains(text, want) {
			t.Errorf("%s: the text has no %q:\n%s", c.kind, want, text)
		}
	}
}

// Two caller workflows of one composite action give one finding with two
// call paths, and two code flows in SARIF.
func TestCallPathTwoCallers(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".github/workflows/a.yml":          callPathCaller("pull_request_target\npermissions: {}"),
		".github/workflows/b.yml":          callPathCaller("pull_request_target\npermissions: {}"),
		".github/actions/build/action.yml": callPathCheckout,
	})
	f, r, text := callPathOf(t, dir, "untrusted-checkout.executed")
	if len(f.CallPaths) != 2 || f.CallPaths[0][0].Location.File.Input != ".github/workflows/a.yml" || f.CallPaths[1][0].Location.File.Input != ".github/workflows/b.yml" {
		t.Fatalf("call paths %+v", f.CallPaths)
	}
	checkFlows(t, f, r)
	if strings.Count(text, " → .github/actions/build/action.yml:"+itoa(f.Location.Line)+":") != 2 {
		t.Errorf("the text has not two call paths:\n%s", text)
	}
}

// The call path of a local reusable workflow starts at the job of the
// caller that uses it, and goes on through a composite action it runs.
func TestCallPathReusable(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".github/workflows/ci.yml":         "on: pull_request_target\npermissions: {}\njobs:\n  c:\n    uses: ./.github/workflows/called.yml\n",
		".github/workflows/called.yml":     "on: workflow_call\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/build\n",
		".github/actions/build/action.yml": callPathCheckout,
	})
	f, r, _ := callPathOf(t, dir, "untrusted-checkout.executed")
	if len(f.CallPaths) != 1 {
		t.Fatalf("call paths %+v", f.CallPaths)
	}
	cp := f.CallPaths[0]
	if len(cp) != 3 || cp[0].Location.File.Input != ".github/workflows/ci.yml" || cp[0].Location.Line != 5 || !strings.HasPrefix(cp[0].Note, "the job ") ||
		cp[1].Location.File.Input != ".github/workflows/called.yml" || cp[1].Location.Line != 6 || cp[2].Location.Line != f.Location.Line {
		t.Errorf("call path %+v", cp)
	}
	checkFlows(t, f, r)
}

// A finding of a workflow that nothing calls has no call path, and its
// one code flow is its evidence.
func TestCallPathNone(t *testing.T) {
	dir := writeTree(t, map[string]string{".github/workflows/a.yml": "on: pull_request_target\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm ci\n"})
	f, r, text := callPathOf(t, dir, "untrusted-checkout.executed")
	if len(f.CallPaths) != 0 || len(r.CodeFlows) != 1 || len(r.CodeFlows[0].ThreadFlows[0].Locations) != len(f.Evidence) || strings.Contains(text, "call path: ") {
		t.Errorf("call paths %+v, code flows %+v", f.CallPaths, r.CodeFlows)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
