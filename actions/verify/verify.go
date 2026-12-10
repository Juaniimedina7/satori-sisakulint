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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// CanaryToken is the evaluated marker. A payload is built so this string only
// appears in the job log when attacker input actually took effect (ran as code,
// or injected an env var observed by a later step), never from a mere echo of
// the literal payload.
const (
	CanaryToken  = "SISAKU_42"
	defaultImage = "node:20-bookworm-slim"
)

// strategy is the per-class recipe: the payloads to try for the exploit (the
// first that fires wins), the benign value for the control, and the log
// substring that proves the exploit fired.
type strategy struct {
	attacks []string
	benign  string
	oracle  string
}

// $(( )) evaluates 6*7 only if the shell ran it, and the canary is written to
// stderr (>&2) so it reaches the job log even when the sink swallows stdout
// (e.g. `grep -q <<< "…"`). Two payloads cover the sink's quoting: the bare form
// fires in double-quoted/unquoted context, the quote-breakout form ('…') fires
// inside single quotes (common: `'${{ github.event.issue.title }}'`) and inside
// double quotes too. First that fires wins.
var ciAttacks = []string{
	`x$(echo SISAKU_$((6*7)) >&2)x`,
	`x'$(echo SISAKU_$((6*7)) >&2)'x`,
}

var strategies = map[string]strategy{
	"code-injection": {ciAttacks, "benign-title", CanaryToken},
	// a newline smuggles a second KEY=VALUE line into $GITHUB_ENV; a later step
	// that reads $SISAKU_INJECTED prints the marker only if the var was injected.
	"envvar-injection": {[]string{"pad\nSISAKU_INJECTED=" + CanaryToken}, "benign-title", "SISAKU_OBS=" + CanaryToken},
	// same newline smuggle but into $GITHUB_OUTPUT; a later step reading the
	// injected step output reveals the marker.
	"output-clobbering": {[]string{"pad\nSISAKU_INJECTED=" + CanaryToken}, "benign-title", "SISAKU_OBS=" + CanaryToken},
	// the attacker value is a directory added to $GITHUB_PATH; a later step that
	// runs a bare command resolves it to a planted canary binary in that dir.
	"envpath-injection": {[]string{"/tmp/.sisaku-bin"}, "/tmp/.sisaku-none", "SISAKU_OBS=" + CanaryToken},
}

// Classes lists the vulnerability classes Verify can prove today.
func Classes() []string {
	return []string{"code-injection", "envvar-injection", "output-clobbering", "envpath-injection"}
}

// Candidate is the minimum a sisakulint finding must supply to be verified.
type Candidate struct {
	WorkflowPath string // path to the .github/workflows/*.yml to run
	Event        string // triggering event, e.g. "issues", "issue_comment"
	Source       string // tainted context expr, e.g. "github.event.issue.title"
	Class        string // vulnerability class; "" means "code-injection"
	Job          string // job id of the finding; runs only this job when set
	// FixedWorkflowPath is optional: when set, Verify also proves the fix stops
	// the exploit while a benign control still runs.
	FixedWorkflowPath string
}

func (c Candidate) class() string {
	if c.Class == "" {
		return "code-injection"
	}
	return c.Class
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
	st, ok := strategies[c.class()]
	if !ok {
		return Result{}, fmt.Errorf("verify: unknown class %q", c.class())
	}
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
	if err := os.WriteFile(benign, eventJSON(c.Source, st.benign), 0o600); err != nil {
		return Result{}, err
	}

	// Reproducibility harness: run only the finding's job and feed dummy
	// secrets/vars so secret-gated steps do not abort before the sink. We never
	// touch `if:` conditions or remove steps — those are real controls, and
	// changing them would manufacture false positives.
	// ponytail: harness handles multi-job files and secret-gated steps; it does
	// not rescue jobs that fail on checkout/setup actions — that is the long tail.
	h := harness(c.WorkflowPath, c.Job)

	// Try each payload; the first that fires the canary wins (covers different
	// sink quoting). fired holds the winning payload, for the fix re-run.
	var fired string
	for _, payload := range st.attacks {
		if err := os.WriteFile(attack, eventJSON(c.Source, payload), 0o600); err != nil {
			return Result{}, err
		}
		out, err := runACT(ctx, c.WorkflowPath, c.Event, attack, img, h)
		if err != nil {
			return Result{}, fmt.Errorf("exploit run: %w", err)
		}
		if strings.Contains(out, st.oracle) {
			fired = payload
			break
		}
	}
	control, err := runACT(ctx, c.WorkflowPath, c.Event, benign, img, h)
	if err != nil {
		return Result{}, fmt.Errorf("control run: %w", err)
	}

	r := Result{
		ExploitFerd: fired != "",
		ControlFerd: strings.Contains(control, st.oracle),
	}
	switch {
	case r.ExploitFerd && r.ControlFerd:
		r.Outcome, r.Detail = Inconclusive, "canary fired on the benign control; oracle unreliable"
	case !r.ExploitFerd:
		r.Outcome, r.Detail = NotReproduced, "canary never fired; sink not reached as attacker code"
	default:
		r.Outcome, r.Detail = Verified, "exploit reproduced, control clean"
	}

	// Fix proof: a fix is accepted only when the winning exploit stops firing.
	if r.Outcome == Verified && c.FixedWorkflowPath != "" {
		if err := os.WriteFile(attack, eventJSON(c.Source, fired), 0o600); err != nil {
			return r, err
		}
		fixed, err := runACT(ctx, c.FixedWorkflowPath, c.Event, attack, img, h)
		if err != nil {
			return r, fmt.Errorf("fix run: %w", err)
		}
		r.FixHolds = !strings.Contains(fixed, st.oracle)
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
		// a `*` filter (e.g. issue.labels.*.name) means the parent is an array;
		// wrap the accumulated value in a one-element array.
		if parts[i] == "*" {
			nested = "[" + nested + "]"
			continue
		}
		nested = "{" + quote(parts[i]) + ":" + nested + "}"
	}
	if len(nested) == 0 || nested[0] != '{' {
		return []byte(nested) // unusual root (e.g. a bare array); send as-is
	}
	// splice an action field into the outermost object
	return []byte(`{"action":"opened",` + nested[1:])
}

// quote returns a valid JSON string literal (escapes quotes, backslashes and
// newlines — the latter matters for the envvar-injection payload).
func quote(v string) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// runOpts is the reproducibility harness for an act run: the job to run and the
// dummy secret/var flags for steps gated on them.
type runOpts struct {
	job   string
	flags []string // extra act args, e.g. -s NAME=dummy
}

var ctxRe = regexp.MustCompile(`\b(secrets|vars)\.([A-Za-z_][A-Za-z0-9_]*)`)

// harness scans the workflow for referenced secrets/vars and returns the act
// flags that supply dummy values for them, plus the job to isolate.
func harness(workflow, job string) runOpts {
	o := runOpts{job: job}
	b, err := os.ReadFile(workflow)
	if err != nil {
		return o
	}
	seen := map[string]bool{}
	for _, m := range ctxRe.FindAllStringSubmatch(string(b), -1) {
		kind, name := m[1], m[2]
		if name == "GITHUB_TOKEN" || seen[kind+name] {
			continue
		}
		seen[kind+name] = true
		flag := "-s"
		if kind == "vars" {
			flag = "--var"
		}
		o.flags = append(o.flags, flag, name+"=sisaku-dummy")
	}
	return o
}

// runACT executes one job in Docker via act and returns the combined log.
// --container-daemon-socket - stops act from bind-mounting the docker socket
// (colima's socket path is not mountable).
func runACT(ctx context.Context, workflow, event, eventFile, image string, o runOpts) (string, error) {
	args := []string{event, "-W", workflow, "-e", eventFile,
		"-P", "ubuntu-latest=" + image,
		"--pull=false",
		"--container-architecture", "linux/amd64",
		"--container-daemon-socket", "-",
	}
	if o.job != "" {
		args = append(args, "-j", o.job)
	}
	args = append(args, o.flags...)
	cmd := exec.CommandContext(ctx, "act", args...)
	out, err := cmd.CombinedOutput()
	// act exits non-zero when a job fails; that is not a harness error, the log
	// still carries the oracle. Only a start-up failure (act/docker missing)
	// matters, and that surfaces as an exec error with empty output.
	if err != nil && len(out) == 0 {
		return "", err
	}
	return string(out), nil
}
