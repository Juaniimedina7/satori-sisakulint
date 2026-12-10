package verify

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestEventJSON is the cheap deterministic check: the payload maps the tainted
// source to the right nested webhook field and is valid JSON.
func TestEventJSON(t *testing.T) {
	got := eventJSON("github.event.issue.title", "X")
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatalf("not valid JSON: %q (%v)", got, err)
	}
	issue, ok := m["issue"].(map[string]any)
	if !ok || issue["title"] != "X" {
		t.Fatalf("issue.title not set: %q", got)
	}
	if m["action"] != "opened" {
		t.Fatalf("action missing: %q", got)
	}
}

const vulnWF = `name: ci
on: [issues]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "title=${{ github.event.issue.title }}"
`

const fixedWF = `name: ci
on: [issues]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "title=$TITLE"
`

// TestVerifyCodeInjection runs the real gate end to end. It needs act + a
// reachable Docker daemon; without them it skips rather than fails.
func TestVerifyCodeInjection(t *testing.T) {
	if _, err := exec.LookPath("act"); err != nil {
		t.Skip("act not on PATH")
	}
	dir := t.TempDir()
	vuln := filepath.Join(dir, "vuln", ".github", "workflows")
	fixed := filepath.Join(dir, "fixed", ".github", "workflows")
	for _, d := range []string{vuln, fixed} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(vuln, "ci.yml"), vulnWF)
	mustWrite(t, filepath.Join(fixed, "ci.yml"), fixedWF)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	r, err := Verify(ctx, Candidate{
		WorkflowPath:      filepath.Join(vuln, "ci.yml"),
		Event:             "issues",
		Source:            "github.event.issue.title",
		FixedWorkflowPath: filepath.Join(fixed, "ci.yml"),
	}, Options{})
	if err != nil {
		t.Skipf("runtime unavailable: %v", err) // docker down, image pull blocked, etc.
	}
	if r.Outcome != Verified {
		t.Fatalf("outcome = %s (%s); want verified", r.Outcome, r.Detail)
	}
	if r.ControlFerd {
		t.Fatal("canary fired on the benign control")
	}
	if !r.FixHolds {
		t.Fatal("fix did not stop the exploit")
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const envvarVulnWF = `name: ci
on: [issues]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
      - run: echo "SISAKU_OBS=$SISAKU_INJECTED"
`

const envvarFixedWF = `name: ci
on: [issues]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "TITLE<<SISAKU_EOF" >> "$GITHUB_ENV"
          echo "${{ github.event.issue.title }}" >> "$GITHUB_ENV"
          echo "SISAKU_EOF" >> "$GITHUB_ENV"
      - run: echo "SISAKU_OBS=$SISAKU_INJECTED"
`

// TestVerifyEnvvarInjection runs the real gate for the envvar-injection class.
func TestVerifyEnvvarInjection(t *testing.T) {
	if _, err := exec.LookPath("act"); err != nil {
		t.Skip("act not on PATH")
	}
	dir := t.TempDir()
	vuln := filepath.Join(dir, "vuln", ".github", "workflows")
	fixed := filepath.Join(dir, "fixed", ".github", "workflows")
	for _, d := range []string{vuln, fixed} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(vuln, "ci.yml"), envvarVulnWF)
	mustWrite(t, filepath.Join(fixed, "ci.yml"), envvarFixedWF)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := Verify(ctx, Candidate{
		WorkflowPath:      filepath.Join(vuln, "ci.yml"),
		Event:             "issues",
		Source:            "github.event.issue.title",
		Class:             "envvar-injection",
		FixedWorkflowPath: filepath.Join(fixed, "ci.yml"),
	}, Options{})
	if err != nil {
		t.Skipf("runtime unavailable: %v", err)
	}
	if r.Outcome != Verified || r.ControlFerd || !r.FixHolds {
		t.Fatalf("got outcome=%s control=%v fix=%v (%s)", r.Outcome, r.ControlFerd, r.FixHolds, r.Detail)
	}
}
