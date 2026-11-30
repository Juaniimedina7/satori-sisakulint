package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// An absolute PATH under --root is read as the path relative to it; one
// outside --root is refused with a message that names --root.
func TestAbsolutePathUnderRoot(t *testing.T) {
	dir := readAllRepo(t)
	rel := run(t, args("--root", dir, ".github/workflows/other.yml"))
	abs := run(t, args("--root", dir, filepath.Join(dir, ".github/workflows/other.yml")))
	if abs.code != rel.code || abs.stdout != rel.stdout {
		t.Errorf("absolute PATH: %d %q\nrelative PATH: %d %q", abs.code, abs.stdout, rel.code, rel.stdout)
	}
	out := filepath.Join(t.TempDir(), "x.yml")
	got := run(t, args("--root", dir, out))
	if got.code != ExitUsage || !strings.Contains(got.stderr, "is not under --root") || !strings.Contains(got.stderr, "give a path relative to --root") {
		t.Errorf("outside --root: %d %q", got.code, got.stderr)
	}
	if got := run(t, args("--root", dir, dir)); got.code != ExitUsage {
		t.Errorf("--root itself: %d %q", got.code, got.stderr)
	}
}
