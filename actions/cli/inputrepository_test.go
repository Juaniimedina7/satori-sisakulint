package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// inputRepositoryOf is the value of input.repository in the facts of the
// report stdout, and whether the report has the fact.
func inputRepositoryOf(t *testing.T, stdout string) (string, bool) {
	t.Helper()
	var rep struct {
		Facts []struct {
			Query struct {
				Kind string `json:"kind"`
			} `json:"query"`
			State string          `json:"state"`
			Value json.RawMessage `json:"value"`
		} `json:"facts"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("not a report: %v\n%s", err, stdout)
	}
	for _, f := range rep.Facts {
		if f.Query.Kind == "input.repository" {
			var r string
			if err := json.Unmarshal(f.Value, &r); err != nil || f.State != "found" {
				t.Fatalf("input.repository: %s %s", f.State, f.Value)
			}
			return r, true
		}
	}
	return "", false
}

// TestInputRepository: --repo X, the key repo X of a configuration file
// and --fact input.repository="X" answer input.repository X, and give the
// same report, with a repo.* fact without repo of X; the report has
// input.repository, and a file of facts written by --write-facts names X
// again when read without --repo.
func TestInputRepository(t *testing.T) {
	dir := selfHostedRepo(t)
	c := configurationFile(t, t.TempDir(), "repo: \"o/r\"\n")
	byFlag := run(t, args("--root", dir, "--repo", "o/r", "--fact", "repo.public=false"))
	for name, got := range map[string]result{
		"repo key": run(t, args("--root", dir, "--config", c, "--fact", "repo.public=false")),
		"fact":     run(t, args("--root", dir, "--fact", `input.repository="O/R"`, "--fact", "repo.public=false")),
		"both":     run(t, args("--root", dir, "--repo", "o/r", "--fact", `input.repository="o/r"`, "--fact", "repo.public=false")),
		"named":    run(t, args("--root", dir, "--fact", `input.repository="o/r"`, "--fact", "repo.public[repo=o/r]=false")),
	} {
		if got.code != byFlag.code || got.stdout != byFlag.stdout || got.stderr != "" {
			t.Errorf("%s differs from --repo: exit %d and %d, stderr %q\n%s\n%s", name, got.code, byFlag.code, got.stderr, got.stdout, byFlag.stdout)
		}
	}
	if r, ok := inputRepositoryOf(t, byFlag.stdout); !ok || r != "o/r" {
		t.Errorf("the report has input.repository %q (%v), want o/r", r, ok)
	}
	if !strings.Contains(byFlag.stdout, `{"kind":"repo.public","repo":"o/r"}`) {
		t.Errorf("no fact of the repository o/r:\n%s", byFlag.stdout)
	}
	none := run(t, args("--root", dir))
	if _, ok := inputRepositoryOf(t, none.stdout); ok {
		t.Error("a run without a repository has input.repository in its report")
	}
	facts := filepath.Join(t.TempDir(), "facts.json")
	if got := run(t, args("--root", dir, "--repo", "o/r", "--write-facts", facts)); got.code >= ExitUsage {
		t.Fatalf("--write-facts: exit %d, stderr %q", got.code, got.stderr)
	}
	again := run(t, args("--root", dir, "--facts", facts))
	if r, ok := inputRepositoryOf(t, again.stdout); !ok || r != "o/r" {
		t.Errorf("read back, input.repository is %q (%v), want o/r (stderr %q)", r, ok, again.stderr)
	}
}

// TestInputRepositoryTwice: two repositories given for input.repository.
// From the same place (--repo and --fact, or repo and fact of the
// configuration file) they are an error; from both places, the command
// line wins, as for any fact.
func TestInputRepositoryTwice(t *testing.T) {
	dir := selfHostedRepo(t)
	cfg := t.TempDir()
	if got := run(t, args("--root", dir, "--repo", "o/r", "--fact", `input.repository="x/y"`)); got.code != ExitUsage || !strings.Contains(got.stderr, "input.repository is given twice") {
		t.Errorf("--repo o/r --fact input.repository=x/y: exit %d, stderr %q; want %d", got.code, got.stderr, ExitUsage)
	}
	c := configurationFile(t, cfg, "repo: \"o/r\"\nfact: ['input.repository=\"x/y\"']\n")
	if got := run(t, args("--root", dir, "--config", c)); got.code != ExitNoInput || !strings.Contains(got.stderr, "input.repository is given twice") {
		t.Errorf("repo and fact of a configuration file: exit %d, stderr %q; want %d", got.code, got.stderr, ExitNoInput)
	}
	c = configurationFile(t, cfg, "repo: \"o/r\"\n")
	got := run(t, args("--root", dir, "--config", c, "--fact", `input.repository="x/y"`, "--fact", "repo.public=false"))
	want := run(t, args("--root", dir, "--repo", "x/y", "--fact", "repo.public=false"))
	if got.code != want.code || got.stdout != want.stdout || got.stderr != "" {
		t.Errorf("--fact input.repository over the key repo: exit %d, stderr %q\n%s\n%s", got.code, got.stderr, got.stdout, want.stdout)
	}
	if got := run(t, args("--root", dir, "--repo", "o/r", "--fact", "repo.public[repo=x/y]=false")); got.code != ExitUsage || !strings.Contains(got.stderr, "not the one of input.repository (o/r)") {
		t.Errorf("a fact of another repository: exit %d, stderr %q", got.code, got.stderr)
	}
}
