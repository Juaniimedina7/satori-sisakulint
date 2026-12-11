// Command satori-verify closes the loop: it runs sisakulint over a repository,
// takes the code-injection candidates whose source is an attacker-controlled
// webhook field, and proves each one dynamically in Docker (actions/verify).
// Static sisakulint says "this might be injectable"; satori-verify says "this
// IS injectable, here is the reproduction" — the JSSpector model for workflows.
//
// Scope today: code-injection with a github.event.* source. Other CIA routes
// and online discovery / Satori sync are the next packages (docs/SATORI-PORT.md).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gh-intel/sisakulint/actions/verify"
)

// report is the subset of sisakulint's --format json we consume.
type report struct {
	Findings []finding `json:"findings"`
}

type finding struct {
	Rule      string `json:"rule"`
	Certainty string `json:"certainty"`
	Location  struct {
		File struct {
			Input string `json:"input"`
		} `json:"file"`
		Line int `json:"line"`
	} `json:"location"`
	Args struct {
		KindID string `json:"kind_id"`
		// ExprRef is the exact tainted expression sisakulint flagged (e.g.
		// "github.event.issue.labels.*.name"), far more precise than scraping
		// the span. ControlledOn is the events where an attacker controls it.
		ExprRef      string   `json:"expr_ref"`
		ControlledOn []string `json:"controlled_on"`
		Secret       string   `json:"secret"`      // secret-exfiltration
		Destination  string   `json:"destination"` // secret-exfiltration
	} `json:"args"`
	SpanText string `json:"span_text"`
	KeyPath  string `json:"key_path"` // e.g. "jobs.triage.steps[0].run"
}

// jobID extracts the job id from a finding's key_path ("jobs.<id>.…").
func jobID(keyPath string) string {
	rest := strings.TrimPrefix(keyPath, "jobs.")
	if rest == keyPath {
		return ""
	}
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		return rest[:i]
	}
	return rest
}

var eventRe = regexp.MustCompile(`github\.event\.[A-Za-z0-9_.]+`)

func main() {
	root := flag.String("root", "", "repository root to scan (required)")
	bin := flag.String("sisakulint", "sisakulint", "path to the sisakulint binary")
	image := flag.String("image", "", "runner image for act (default node:20-bookworm-slim)")
	fix := flag.Bool("fix", false, "for each verified finding, apply sisakulint's fix and re-verify it holds")
	ai := flag.Bool("ai", false, "on a not-reproduced code-injection, ask Claude for alternative payloads and retry (propose-only; the canary still decides)")
	flag.Parse()
	if *root == "" {
		fmt.Fprintln(os.Stderr, "usage: satori-verify --root <repo> [--sisakulint PATH] [--image IMG]")
		os.Exit(2)
	}

	rep, err := scan(*bin, *root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sisakulint:", err)
		os.Exit(1)
	}

	fmt.Print(header(*root, *bin))

	cands := candidates(rep, *root)
	if len(cands) == 0 {
		fmt.Println(dim("  no reproducible candidate found — the code-injection findings here"))
		fmt.Println(dim("  have step-output/matrix sources, which cannot be driven by an event."))
		fmt.Println()
		return
	}
	fmt.Printf("  %s candidate(s) from sisakulint → reproducing in Docker (act)\n\n", bold(fmt.Sprint(len(cands))))

	var nVer, nNot, nInc int
	for _, c := range cands {
		if *fix {
			if fp, cl, err := genFixedWorkflow(*bin, *root, c.Class, c.File); err == nil {
				c.FixedWorkflowPath = fp
				defer cl()
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		r, err := verify.Verify(ctx, c.Candidate, verify.Options{Image: *image})
		cancel()
		// AI rescue lane: a not-reproduced code-injection may just need a payload
		// shaped for its sink. Claude proposes shapes; the canary still decides.
		aiUsed := false
		if err == nil && *ai && r.Outcome == verify.NotReproduced && c.Class == "code-injection" {
			if ps := aiPayloads(c.WorkflowPath, c.Source); len(ps) > 0 {
				ctx2, cancel2 := context.WithTimeout(context.Background(), 8*time.Minute)
				if r2, err2 := verify.Verify(ctx2, c.Candidate, verify.Options{Image: *image, ExtraPayloads: ps}); err2 == nil {
					r = r2
					aiUsed = true
				}
				cancel2()
			}
		}
		loc := fmt.Sprintf("%s:%d", c.File, c.Line)
		if err != nil {
			fmt.Printf("  %s  %-18s  %s\n", col(crimson, "✗ error   "), c.Class, loc)
			fmt.Printf("              %s\n\n", dim("runtime: "+oneline(err.Error())))
			continue
		}
		var tag, detail string
		switch r.Outcome {
		case verify.Verified:
			nVer++
			tag = col(green, "✓ VERIFIED")
			if aiUsed {
				tag += dim(" (ai)")
			}
			detail = col(green, "exploit fired") + dim(" · control clean")
			if c.FixedWorkflowPath != "" {
				if r.FixHolds {
					detail += dim(" · ") + col(green, "fix holds")
				} else {
					detail += dim(" · ") + col(crimson, "fix FAILS")
				}
			}
		case verify.NotReproduced:
			nNot++
			tag = col(yellow, "· not repro")
			detail = dim("exploit did not reach the sink in act")
		default:
			nInc++
			tag = col(magenta, "? inconclus")
			detail = dim(r.Detail)
		}
		what := c.Source
		if what == "" && c.Destination != "" {
			what = c.Secret + " → " + c.Destination
		}
		fmt.Printf("  %s  %-18s  %s\n", tag, c.Class, dim(loc))
		fmt.Printf("              %s\n", what)
		fmt.Printf("              %s\n\n", detail)
	}

	fmt.Println(dim("  ──────────────────────────────────────────────────────"))
	fmt.Printf("  %s · %s · %s   %s\n\n",
		col(green, fmt.Sprintf("%d verified", nVer)),
		fmt.Sprintf("%d not reproduced", nNot),
		fmt.Sprintf("%d inconclusive", nInc),
		dim(fmt.Sprintf("(%d candidates)", len(cands))))
	if nVer > 0 {
		os.Exit(0)
	}
}

// --- presentation ---------------------------------------------------------

const (
	green   = "32"
	yellow  = "33"
	magenta = "35"
	crimson = "31"
)

var useColor = func() bool {
	fi, _ := os.Stdout.Stat()
	return os.Getenv("NO_COLOR") == "" && fi.Mode()&os.ModeCharDevice != 0
}()

func col(code, s string) string {
	if !useColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
func bold(s string) string {
	if !useColor {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}
func dim(s string) string {
	if !useColor {
		return s
	}
	return "\033[2m" + s + "\033[0m"
}
func oneline(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\n", " ") }

func header(root, scanner string) string {
	return fmt.Sprintf("\n  %s · dynamic workflow verification\n  %s\n\n",
		bold("satori-verify"),
		dim("repo "+root+"  ·  scanner "+scanner))
}

// aiPayloads asks Claude for attacker values shaped for this sink's quoting.
// It is strictly propose-only: the returned strings are fed back through the
// deterministic canary gate, which alone decides the verdict. Bounded to a
// short call and at most 4 payloads; any failure returns nothing.
func aiPayloads(workflowPath, source string) []string {
	wf, err := os.ReadFile(workflowPath)
	if err != nil {
		return nil
	}
	prompt := fmt.Sprintf(`A GitHub Actions workflow interpolates the attacker-controlled value `+"`${{ %s }}`"+` into a shell step. I am testing whether it is shell-injectable in a disposable sandbox.

Workflow:
%s

Give attacker values for that field that, if interpolated unsafely, make the shell EXECUTE the command: echo SISAKU_$((6*7)) >&2
Account for the exact quoting around the interpolation (single quotes, double quotes, inside a JSON string, inside a command argument, heredoc). The evaluated marker SISAKU_42 must reach stderr only if code ran.

Output ONLY the raw payload values, one per line, at most 4, no numbering, no markdown, no commentary.`, source, wf)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "claude", "-p", prompt).Output()
	if err != nil {
		return nil
	}
	var ps []string
	for _, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "```") {
			continue
		}
		ps = append(ps, ln)
		if len(ps) >= 4 {
			break
		}
	}
	return ps
}

// genFixedWorkflow copies the checkout, applies sisakulint's fix for the class
// in place, and returns the fixed workflow path (+ a cleanup). The gate then
// proves the fix stops the exploit. This is the "build + verify + fix" recipe.
func genFixedWorkflow(bin, root, class, file string) (string, func(), error) {
	tmp, err := os.MkdirTemp("", "sisaku-fix-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	if out, err := exec.Command("cp", "-R", root+"/.", tmp).CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("copy: %v: %s", err, out)
	}
	// --fix exits non-zero when findings remain; that is fine, we only need the edits applied.
	exec.Command(bin, "--root", tmp, "--rule", class, "--fix=review").Run()
	fixed := filepath.Join(tmp, file)
	if _, err := os.Stat(fixed); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("fixed workflow missing")
	}
	return fixed, cleanup, nil
}

// scan runs sisakulint over root and returns its JSON report.
func scan(bin, root string) (report, error) {
	cmd := exec.Command(bin, "--root", root,
		"--rule", "code-injection,envvar-injection,output-clobbering,envpath-injection,secret-exfiltration",
		"--format", "json")
	out, err := cmd.Output()
	// sisakulint sets a non-zero exit code when it finds something; that is not
	// a failure as long as it produced JSON.
	if len(out) == 0 {
		if err != nil {
			return report{}, err
		}
		return report{}, fmt.Errorf("empty output")
	}
	var rep report
	if err := json.Unmarshal(out, &rep); err != nil {
		return report{}, fmt.Errorf("parse: %w", err)
	}
	return rep, nil
}

// candidates turns verifiable code-injection findings into verify.Candidates.
// A finding is verifiable here only when its sink text references a
// github.event.* field — the part an attacker controls through the webhook and
// that we can therefore craft an event for. Step-output / matrix sources are
// real findings but not reproducible through an event payload, so we skip them.
// cand is a verify.Candidate plus display location.
type cand struct {
	verify.Candidate
	File string // path relative to root, for display
	Line int
}

func candidates(rep report, root string) []cand {
	seen := map[string]bool{}
	var out []cand
	verifiable := map[string]bool{
		"code-injection": true, "envvar-injection": true,
		"output-clobbering": true, "envpath-injection": true,
	}
	for _, f := range rep.Findings {
		// secret-exfiltration is driven by (secret, destination), not an event source
		if f.Rule == "secret-exfiltration" {
			if f.Args.Secret == "" || f.Args.Destination == "" {
				continue
			}
			wf := filepath.Join(root, f.Location.File.Input)
			ev := firstEvent(wf)
			key := "exfil|" + wf + "|" + f.Args.Secret + "|" + f.Args.Destination
			if ev == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, cand{
				Candidate: verify.Candidate{WorkflowPath: wf, Event: ev, Class: f.Rule,
					Job: jobID(f.KeyPath), SinkLine: f.Location.Line,
					Secret: f.Args.Secret, Destination: f.Args.Destination},
				File: f.Location.File.Input, Line: f.Location.Line,
			})
			continue
		}
		if !verifiable[f.Rule] {
			continue
		}
		// prefer sisakulint's exact tainted expression; fall back to scraping.
		src := f.Args.ExprRef
		if src == "" {
			src = eventRe.FindString(f.SpanText)
		}
		if src == "" || !strings.HasPrefix(src, "github.event.") {
			continue // only webhook fields can be driven by a crafted event
		}
		if !attackerControllable(src) {
			continue // skip fields an outside user cannot set (labels, assignees, …)
		}
		src = strings.Trim(src, ".")
		wf := filepath.Join(root, f.Location.File.Input)
		ev := pickEvent(wf, f.Args.ControlledOn, src)
		if ev == "" {
			continue
		}
		key := f.Rule + "|" + wf + "|" + src
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cand{
			Candidate: verify.Candidate{WorkflowPath: wf, Event: ev, Source: src, Class: f.Rule, Job: jobID(f.KeyPath), SinkLine: f.Location.Line},
			File:      f.Location.File.Input,
			Line:      f.Location.Line,
		})
	}
	return out
}

// notControllable are github.event.* segments an OUTSIDE user cannot set when
// they open an issue / PR / comment: labels, assignees, milestone and derived
// identifiers need triage permission or are server-generated. sisakulint may
// flag them as controlled; the gate would still "reproduce" a crafted value, so
// we drop them here to avoid false positives. Free-text fields the attacker does
// control (title, body, comment body, a PR's head ref) are kept.
var notControllable = map[string]bool{
	"labels": true, "assignee": true, "assignees": true, "milestone": true,
	"number": true, "id": true, "node_id": true, "html_url": true, "url": true,
	"state": true, "user": true, "login": true, "created_at": true,
	"updated_at": true, "locked": true, "draft": true, "reactions": true,
}

func attackerControllable(src string) bool {
	for _, seg := range strings.Split(strings.TrimPrefix(src, "github.event."), ".") {
		if notControllable[seg] {
			return false
		}
	}
	return true
}

// firstEvent returns a trigger the workflow declares, preferring ones act runs
// cleanly. Used for secret-exfiltration, which leaks on any run.
func firstEvent(workflow string) string {
	events := onEvents(workflow)
	for _, e := range []string{"push", "pull_request", "issues", "issue_comment", "workflow_dispatch", "schedule"} {
		if events[e] {
			return e
		}
	}
	for e := range events {
		return e
	}
	return ""
}

// pickEvent chooses the event to drive act with. It trusts sisakulint's
// controlled_on first (the events where the attacker actually controls the
// field), intersected with the workflow's on:, then falls back to a heuristic
// from the field's object. Returns "" when nothing compatible is found.
func pickEvent(workflow string, controlledOn []string, src string) string {
	events := onEvents(workflow)
	for _, e := range controlledOn {
		if events[e] {
			return e
		}
	}
	if len(controlledOn) > 0 {
		return controlledOn[0] // trust sisakulint if our on: parse missed it
	}
	// which events carry which github.event.<object>
	want := map[string][]string{
		"issue":        {"issues", "issue_comment"},
		"comment":      {"issue_comment"},
		"pull_request": {"pull_request_target", "pull_request"},
		"discussion":   {"discussion", "discussion_comment"},
	}
	obj := strings.Split(strings.TrimPrefix(src, "github.event."), ".")[0]
	for _, pref := range want[obj] {
		if events[pref] {
			return pref
		}
	}
	// fall back to any attacker-triggerable event the workflow declares
	for _, e := range []string{"issues", "issue_comment", "pull_request_target", "workflow_run"} {
		if events[e] {
			return e
		}
	}
	return ""
}

// onEvents extracts the set of trigger names from a workflow's on: block.
// Handles `on: x`, `on: [a, b]`, and the block mapping form.
func onEvents(workflow string) map[string]bool {
	b, err := os.ReadFile(workflow)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	inBlock := false
	for _, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimRight(ln, " \t")
		if m := strings.TrimPrefix(t, "on:"); m != t { // line starts the on: key
			m = strings.TrimSpace(m)
			switch {
			case m == "": // block mapping form follows
				inBlock = true
			case strings.HasPrefix(m, "["): // inline list
				for _, e := range strings.Split(strings.Trim(m, "[]"), ",") {
					set[strings.TrimSpace(e)] = true
				}
			default: // single scalar
				set[m] = true
			}
			continue
		}
		if inBlock {
			if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' { // dedented: block ended
				inBlock = false
				continue
			}
			// a `  event:` or `  - event` line two spaces in
			s := strings.TrimSpace(t)
			s = strings.TrimPrefix(s, "- ")
			if i := strings.IndexByte(s, ':'); i >= 0 {
				s = s[:i]
			}
			if s != "" && !strings.HasPrefix(ln, "    ") { // top-level event key, not its sub-options
				set[s] = true
			}
		}
	}
	return set
}
