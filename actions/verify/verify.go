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
	"time"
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
	return []string{"code-injection", "envvar-injection", "output-clobbering", "envpath-injection", "secret-exfiltration"}
}

const (
	exfilCanary = "SISAKU_SECRET_42" // the secret's value in the exploit run
	exfilBenign = "SISAKU_BENIGN_99" // the secret's value in the control run
)

// verifyExfil proves a secret-exfiltration (Confidentiality): the workflow sends
// a secret to a destination. We stand up a local HTTP sink, rewrite the sink's
// destination host to it, set the secret to a canary via act, and run the job.
// The secret leaks when the canary reaches our sink; a control run with a
// different secret value proves it is the secret flowing, not a coincidence. No
// real secret ever leaves — the value is a canary and the destination is local.
func verifyExfil(ctx context.Context, c Candidate, opts Options) (Result, error) {
	if c.Secret == "" || c.Destination == "" {
		return Result{}, fmt.Errorf("secret-exfiltration needs Secret and Destination")
	}
	// the exfil command is curl/wget/gh, absent from the slim default image.
	img := opts.Image
	if img == "" {
		img = exfilImage
	}
	port, sinkID, err := startSink(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("sink: %w", err)
	}
	defer exec.Command("docker", "rm", "-f", sinkID).Run()

	wf := c.WorkflowPath
	if c.SinkLine > 0 && !opts.NoMinimize {
		if m, err := minimizeWorkflow(c.WorkflowPath, c.SinkLine, eventOr(c.Event), jobOr(c.Job)); err == nil {
			wf = m
			defer os.Remove(m)
		}
	}
	wf, err = rewriteDest(wf, c.Destination, port)
	if err != nil {
		return Result{}, err
	}
	defer os.Remove(wf)

	dir, _ := os.MkdirTemp("", "sisaku-exfil-")
	defer os.RemoveAll(dir)
	ev := filepath.Join(dir, "event.json")
	os.WriteFile(ev, []byte(`{"ref":"refs/heads/main"}`), 0o600)

	base := harness(wf, c.Job)
	run := func(secretVal string) (string, error) {
		h := runOpts{job: base.job, flags: append(append([]string{}, base.flags...), "-s", c.Secret+"="+secretVal)}
		return runACT(ctx, wf, eventOr(c.Event), ev, img, h)
	}

	if _, err := run(exfilCanary); err != nil {
		return Result{}, fmt.Errorf("exploit run: %w", err)
	}
	exLog := sinkLog(sinkID)
	if _, err := run(exfilBenign); err != nil {
		return Result{}, fmt.Errorf("control run: %w", err)
	}
	ctrlLog := strings.TrimPrefix(sinkLog(sinkID), exLog) // only the control run's new lines

	r := Result{
		ExploitFerd: strings.Contains(exLog, exfilCanary),
		ControlFerd: strings.Contains(ctrlLog, exfilCanary),
	}
	switch {
	case r.ExploitFerd && r.ControlFerd:
		r.Outcome, r.Detail = Inconclusive, "canary reached the sink on the control too; unreliable"
	case !r.ExploitFerd:
		r.Outcome, r.Detail = NotReproduced, "the secret did not reach the destination"
	default:
		r.Outcome, r.Detail = Verified, "secret exfiltrated to a controlled sink; control clean"
	}
	return r, nil
}

func eventOr(e string) string {
	if e == "" {
		return "push"
	}
	return e
}

// startSink runs a disposable HTTP sink that logs each request path+body, and
// returns the VM-side port the act job (network=host) reaches as localhost:port.
func startSink(ctx context.Context) (port, id string, err error) {
	py := `import http.server,socketserver
class H(http.server.BaseHTTPRequestHandler):
 def _h(s):
  n=int(s.headers.get("Content-Length",0)); b=s.rfile.read(n).decode("utf8","replace")
  print("REQ "+s.path+" "+b,flush=True); s.send_response(200); s.end_headers()
 do_POST=_h; do_GET=_h; do_PUT=_h
 def log_message(s,*a): pass
socketserver.TCPServer(("0.0.0.0",8799),H).serve_forever()`
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "-p", "0:8799", defaultSinkImage, "python", "-c", py).Output()
	if err != nil {
		return "", "", err
	}
	id = strings.TrimSpace(string(out))
	p, err := exec.Command("docker", "port", id, "8799").Output()
	if err != nil {
		exec.Command("docker", "rm", "-f", id).Run()
		return "", "", err
	}
	line := strings.SplitN(strings.TrimSpace(string(p)), "\n", 2)[0] // "0.0.0.0:49153"
	if i := strings.LastIndexByte(line, ':'); i >= 0 {
		port = line[i+1:]
	}
	time.Sleep(time.Second) // let the server bind
	return port, id, nil
}

const (
	defaultSinkImage = "python:3.12-slim"
	exfilImage       = "node:20-bookworm" // has curl + wget, unlike the slim default
)

func sinkLog(id string) string {
	out, _ := exec.Command("docker", "logs", id).CombinedOutput()
	return string(out)
}

// rewriteDest copies the workflow with the exfil destination host pointed at the
// local sink (and forced to http, since the sink is plain HTTP). Returns the
// path to the rewritten copy.
func rewriteDest(src, dest, port string) (string, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	local := "localhost:" + port
	s := string(b)
	s = strings.ReplaceAll(s, "https://"+dest, "http://"+local)
	s = strings.ReplaceAll(s, "http://"+dest, "http://"+local)
	s = strings.ReplaceAll(s, dest, local)
	out := filepath.Join(filepath.Dir(src), ".sisaku-exfil.yml")
	if err := os.WriteFile(out, []byte(s), 0o600); err != nil {
		return "", err
	}
	return out, nil
}

// Candidate is the minimum a sisakulint finding must supply to be verified.
type Candidate struct {
	WorkflowPath string // path to the .github/workflows/*.yml to run
	Event        string // triggering event, e.g. "issues", "issue_comment"
	Source       string // tainted context expr, e.g. "github.event.issue.title"
	Class        string // vulnerability class; "" means "code-injection"
	Job          string // job id of the finding; runs only this job when set
	SinkLine     int    // 1-based line of the sink step; enables minimization
	Secret       string // secret-exfiltration: the secret name that leaks
	Destination  string // secret-exfiltration: the destination host it leaks to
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

func jobOr(j string) string {
	if j == "" {
		return "job"
	}
	return j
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
	Image      string // runner image for act's ubuntu-latest; default node:20-bookworm-slim
	NoMinimize bool   // disable the code-injection step-minimization harness
	// ExtraPayloads are additional code-injection attack values to try after the
	// built-in ones (e.g. AI-proposed shapes). The deterministic canary still
	// decides the verdict — these only widen what is attempted, never what counts.
	ExtraPayloads []string
}

// minimizeWorkflow builds a throwaway workflow containing only the step at
// sinkLine (keeping its own `if:`/`env:`), under its job with runs-on, triggered
// by event. For a github.event-sourced code-injection the tainted value comes
// from the event, never a prior step, so dropping the other steps and jobs
// cannot create a false positive — it only removes scaffolding (checkout, setup,
// external actions) that fails under act before the sink is reached. The kept
// step's own `if:` is preserved, so a real gate still blocks reproduction.
// Returns the path to the written file.
func minimizeWorkflow(src string, sinkLine int, event, job string) (string, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(b), "\n")
	if sinkLine < 1 || sinkLine > len(lines) {
		return "", fmt.Errorf("sink line %d out of range", sinkLine)
	}
	indentOf := func(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

	// the step is the list item (`- …`) at or above the sink line
	start, stepIndent := -1, -1
	for i := sinkLine - 1; i >= 0; i-- {
		t := strings.TrimLeft(lines[i], " ")
		if strings.HasPrefix(t, "- ") || t == "-" {
			start, stepIndent = i, indentOf(lines[i])
			break
		}
	}
	if start < 0 {
		return "", fmt.Errorf("step start not found above line %d", sinkLine)
	}
	// it ends at the next non-blank line indented no deeper than the `-`
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		if indentOf(lines[i]) <= stepIndent {
			end = i
			break
		}
	}

	// Preserve a job-level `if:` — it is a real gate. Find the job's `steps:`
	// line above the sink; the job's own keys sit at that same indent, so an
	// `if:` there is the job gate. Dropping it would manufacture a false positive.
	jobIf := ""
	for i := start; i >= 0; i-- {
		t := strings.TrimLeft(lines[i], " ")
		if t == "steps:" || strings.HasPrefix(t, "steps:") {
			jobIndent := indentOf(lines[i])
			for j := i - 1; j >= 0; j-- {
				jt := strings.TrimLeft(lines[j], " ")
				ind := indentOf(lines[j])
				if strings.TrimSpace(jt) == "" {
					continue
				}
				if ind < jobIndent { // reached the `<job>:` line
					break
				}
				if ind == jobIndent && strings.HasPrefix(jt, "if:") {
					jobIf = "    " + jt + "\n"
					break
				}
			}
			break
		}
	}

	var sb strings.Builder
	sb.WriteString("name: sisaku-min\non: [" + event + "]\njobs:\n  " + job + ":\n    runs-on: ubuntu-latest\n")
	sb.WriteString(jobIf)
	sb.WriteString("    steps:\n")
	for _, l := range lines[start:end] {
		sb.WriteString(l + "\n") // verbatim; its `-` indent (> 4) stays valid under steps:
	}
	out := filepath.Join(filepath.Dir(src), ".sisaku-min.yml")
	if err := os.WriteFile(out, []byte(sb.String()), 0o600); err != nil {
		return "", err
	}
	return out, nil
}

// Verify runs the gate for a code-injection candidate. It needs `act` and a
// reachable Docker daemon on PATH; the caller sets DOCKER_HOST if needed.
func Verify(ctx context.Context, c Candidate, opts Options) (Result, error) {
	if c.class() == "secret-exfiltration" {
		return verifyExfil(ctx, c, opts)
	}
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

	// Reproducibility harness. For code-injection, minimize the workflow to the
	// single sink step so prior steps that fail under act (checkout, setup,
	// external actions) do not stop the job before the sink; the step's own `if:`
	// is kept, so real gates still block. For every class, run only the finding's
	// job and feed dummy secrets/vars so secret-gated steps do not abort first.
	// ponytail: minimization is safe only because the taint is event-sourced, not
	// produced by a prior step.
	wfPath := c.WorkflowPath
	if c.class() == "code-injection" && c.SinkLine > 0 && !opts.NoMinimize {
		if m, err := minimizeWorkflow(c.WorkflowPath, c.SinkLine, c.Event, jobOr(c.Job)); err == nil {
			wfPath = m
			defer os.Remove(m)
		}
	}
	h := harness(wfPath, c.Job)

	// Try each payload; the first that fires the canary wins (covers different
	// sink quoting). fired holds the winning payload, for the fix re-run.
	attacks := st.attacks
	if c.class() == "code-injection" {
		attacks = append(append([]string{}, st.attacks...), opts.ExtraPayloads...)
	}
	var fired string
	for _, payload := range attacks {
		if err := os.WriteFile(attack, eventJSON(c.Source, payload), 0o600); err != nil {
			return Result{}, err
		}
		out, err := runACT(ctx, wfPath, c.Event, attack, img, h)
		if err != nil {
			return Result{}, fmt.Errorf("exploit run: %w", err)
		}
		if strings.Contains(out, st.oracle) {
			fired = payload
			break
		}
	}
	control, err := runACT(ctx, wfPath, c.Event, benign, img, h)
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
