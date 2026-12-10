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
	} `json:"args"`
	SpanText string `json:"span_text"`
}

var eventRe = regexp.MustCompile(`github\.event\.[A-Za-z0-9_.]+`)

func main() {
	root := flag.String("root", "", "repository root to scan (required)")
	bin := flag.String("sisakulint", "sisakulint", "path to the sisakulint binary")
	image := flag.String("image", "", "runner image for act (default node:20-bookworm-slim)")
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

	cands := candidates(rep, *root)
	if len(cands) == 0 {
		fmt.Println("no code-injection candidate with an attacker-controlled webhook source found")
		return
	}
	fmt.Printf("found %d candidate(s); verifying in Docker…\n\n", len(cands))

	var verified int
	for _, c := range cands {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		r, err := verify.Verify(ctx, c, verify.Options{Image: *image})
		cancel()
		rel, _ := filepath.Rel(*root, c.WorkflowPath)
		if err != nil {
			fmt.Printf("  ?  %-40s %s  (runtime error: %v)\n", rel, c.Source, err)
			continue
		}
		mark := map[verify.Outcome]string{verify.Verified: "✓ VERIFIED", verify.NotReproduced: "· not-repro", verify.Inconclusive: "? inconclus"}[r.Outcome]
		fmt.Printf("  %s  %-18s  %-24s  %-26s  %s\n", mark, c.Class, rel, c.Source, r.Detail)
		if r.Outcome == verify.Verified {
			verified++
		}
	}
	fmt.Printf("\n%d/%d verified\n", verified, len(cands))
	if verified > 0 {
		os.Exit(0)
	}
}

// scan runs sisakulint over root and returns its JSON report.
func scan(bin, root string) (report, error) {
	cmd := exec.Command(bin, "--root", root,
		"--rule", "code-injection,envvar-injection,output-clobbering,envpath-injection",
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
func candidates(rep report, root string) []verify.Candidate {
	seen := map[string]bool{}
	var out []verify.Candidate
	verifiable := map[string]bool{
		"code-injection": true, "envvar-injection": true,
		"output-clobbering": true, "envpath-injection": true,
	}
	for _, f := range rep.Findings {
		if !verifiable[f.Rule] {
			continue
		}
		src := eventRe.FindString(f.SpanText)
		if src == "" {
			continue
		}
		src = strings.Trim(src, ".")
		wf := filepath.Join(root, f.Location.File.Input)
		ev := pickEvent(wf, src)
		if ev == "" {
			continue
		}
		key := f.Rule + "|" + wf + "|" + src
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, verify.Candidate{WorkflowPath: wf, Event: ev, Source: src, Class: f.Rule})
	}
	return out
}

// pickEvent reads the workflow's on: events and returns the one that carries the
// attacker field named by src, preferring the most specific attacker-triggerable
// event. Returns "" when the workflow lists no compatible event.
func pickEvent(workflow, src string) string {
	events := onEvents(workflow)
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
