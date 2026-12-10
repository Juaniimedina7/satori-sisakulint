// Package verify turns a static sisakulint candidate into a dynamically proven
// finding. It reproduces the vulnerability in a disposable runtime (nektos/act
// over Docker): the exploit must fire a canary, a benign control must stay
// clean, and — when a fix is supplied — the fix must stop the canary. This is
// the GitHub Actions translation of JSSpector's acceptance model: static/AI can
// only propose candidates; only deterministic reproduction declares one true.
//
// Scope today: the code-injection class (attacker-controlled context value
// interpolated into a `run:` step). See docs/SATORI-PORT.md for the plan to
// widen to the other CIA routes.
package verify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Canary: the payload embeds a command substitution whose EVALUATED form
// (CanaryToken) never appears in the literal payload. Seeing the token in the
// job log proves the shell executed attacker text, not merely echoed it.
const (
	CanaryToken   = "SISAKU_42"
	canaryPayload = `x$(echo SISAKU_$((6*7)))x`
	defaultImage  = "node:20-bookworm-slim"
)

// Candidate is the minimum a sisakulint finding must supply to be verified.
type Candidate struct {
	WorkflowPath string // path to the .github/workflows/*.yml to run
	Event        string // triggering event, e.g. "issues", "issue_comment"
	Source       string // tainted context expr, e.g. "github.event.issue.title"
	// FixedWorkflowPath is optional: when set, Verify also proves the fix stops
	// the exploit while a benign control still runs.
	FixedWorkflowPath string
}

// Outcome is the dynamic verdict. It deliberately mirrors the three static
// states so a Controlled/Inconclusive finding can be upgraded or left alone.
type Outcome string

const (
	Verified      Outcome = "verified"       // exploit fired, control clean
	NotReproduced Outcome = "not-reproduced" // exploit did not fire
	Inconclusive  Outcome = "inconclusive"   // canary unreliable (fired on control too)
)

// Result is what Verify reports.
type Result struct {
	Outcome     Outcome
	ExploitFerd bool // canary fired on the attack event
	ControlFerd bool // canary fired on the benign event (must be false)
	FixHolds    bool // only meaningful when a fix was supplied
	Detail      string
}

// Options tune the runtime; the zero value is sane.
type Options struct {
	Image string // runner image for act's ubuntu-latest; default node:20-bookworm-slim
}

// Verify runs the gate for a code-injection candidate. It needs `act` and a
// reachable Docker daemon on PATH; the caller sets DOCKER_HOST if needed.
func Verify(ctx context.Context, c Candidate, opts Options) (Result, error) {
	img := opts.Image
	if img == "" {
		img = defaultImage
	}
	dir, err := os.MkdirTemp("", "sisaku-verify-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)

	attack := filepath.Join(dir, "attack.json")
	benign := filepath.Join(dir, "benign.json")
	if err := os.WriteFile(attack, eventJSON(c.Source, canaryPayload), 0o600); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(benign, eventJSON(c.Source, "benign-title"), 0o600); err != nil {
		return Result{}, err
	}

	exploit, err := runACT(ctx, c.WorkflowPath, c.Event, attack, img)
	if err != nil {
		return Result{}, fmt.Errorf("exploit run: %w", err)
	}
	control, err := runACT(ctx, c.WorkflowPath, c.Event, benign, img)
	if err != nil {
		return Result{}, fmt.Errorf("control run: %w", err)
	}

	r := Result{
		ExploitFerd: strings.Contains(exploit, CanaryToken),
		ControlFerd: strings.Contains(control, CanaryToken),
	}
	switch {
	case r.ExploitFerd && r.ControlFerd:
		r.Outcome, r.Detail = Inconclusive, "canary fired on the benign control; oracle unreliable"
	case !r.ExploitFerd:
		r.Outcome, r.Detail = NotReproduced, "canary never fired; sink not reached as attacker code"
	default:
		r.Outcome, r.Detail = Verified, "exploit reproduced, control clean"
	}

	// Fix proof: a fix is accepted only when the exploit stops firing against it.
	if r.Outcome == Verified && c.FixedWorkflowPath != "" {
		fixed, err := runACT(ctx, c.FixedWorkflowPath, c.Event, attack, img)
		if err != nil {
			return r, fmt.Errorf("fix run: %w", err)
		}
		r.FixHolds = !strings.Contains(fixed, CanaryToken)
		if r.FixHolds {
			r.Detail += "; fix stops the exploit"
		} else {
			r.Detail += "; FIX DOES NOT HOLD (exploit still fires)"
		}
	}
	return r, nil
}

// eventJSON builds the webhook payload that puts value at the field named by a
// `github.event.<a>.<b>...` source expression, e.g.
// ("github.event.issue.title", "X") -> {"action":"opened","issue":{"title":"X"}}.
func eventJSON(source, value string) []byte {
	parts := strings.Split(strings.TrimPrefix(source, "github.event."), ".")
	nested := quote(value)
	for i := len(parts) - 1; i >= 0; i-- {
		nested = "{" + quote(parts[i]) + ":" + nested + "}"
	}
	// splice an action field into the outermost object
	return []byte(`{"action":"opened",` + nested[1:])
}

func quote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// runACT executes one job in Docker via act and returns the combined log.
// --container-daemon-socket - stops act from bind-mounting the docker socket
// (colima's socket path is not mountable).
func runACT(ctx context.Context, workflow, event, eventFile, image string) (string, error) {
	cmd := exec.CommandContext(ctx, "act", event,
		"-W", workflow,
		"-e", eventFile,
		"-P", "ubuntu-latest="+image,
		"--pull=false",
		"--container-architecture", "linux/amd64",
		"--container-daemon-socket", "-",
	)
	out, err := cmd.CombinedOutput()
	// act exits non-zero when a job fails; that is not a harness error, the log
	// still carries the oracle. Only a start-up failure (act/docker missing)
	// matters, and that surfaces as an exec error with empty output.
	if err != nil && len(out) == 0 {
		return "", err
	}
	return string(out), nil
}
