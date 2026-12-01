package prcode

import (
	"slices"
	"strings"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/attacker"
	"github.com/gh-intel/sisakulint/actions/calls"
	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/job"
	"github.com/gh-intel/sisakulint/actions/shell"
	"github.com/gh-intel/sisakulint/actions/taint"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// RunCheckoutSite is a gh pr checkout <n> of a run, whose <n> is one whole
// ${{ }} of the number of a pull request (prNumbers): the number an
// attacker chooses. A literal number or a shell variable is not one.
type RunCheckoutSite struct {
	Step   workflow.Step
	Text   string     // the command as written
	Span   shell.Span // of the command in the run
	Number workflow.Part
	Events []workflow.EventName // the events whose payload has the number

	// Of AnalyzeRunCheckouts: the job, the step's path, the privileged
	// events of Events the step can run on, the approval of the job, and
	// the steps after it that run the tree it leaves in the workspace.
	Job          *workflow.Job
	Path         facts.StepPath
	PRCodeOn     []analysis.EventActivity
	Approval     analysis.Approval
	Environment  facts.EnvironmentName // when ApprovalEnvironment
	CodeRunSteps []CodeRunStep
}

// AnalyzeRunCheckouts are the gh pr checkout <n> of the runs of the jobs of
// w (RunCheckouts) that can run on a privileged event whose payload has
// the number, with the events of the input name read from its callers c
// (a nil c reads none). The tree is read as the workspace's: gh checks
// out in the repository of the directory the run starts in.
func AnalyzeRunCheckouts(c *taint.Callers, name calls.Node, w *workflow.Workflow, m *shell.Memo) []RunCheckoutSite {
	if w == nil {
		return nil
	}
	var out []RunCheckoutSite
	evs := c.EventsOr(name, prCodeEvents, true, func() []analysis.EventActivity { return taint.EventsWithAnyCaller(w, prCodeEvents) })
	for _, je := range w.Jobs.Value.Entries {
		j := je.Value.Value
		jobEvs := taint.FilterCode(c.Table(), evs, attacker.JobIfs(w, &j)...)
		steps := j.Steps.Value.Items
		for _, x := range steps {
			for _, s := range RunCheckouts(w, &j, x, m) {
				for _, e := range taint.FilterCode(c.Table(), jobEvs, attacker.StepIf(w, &j, x.If)) {
					if slices.Contains(s.Events, e.Name()) {
						s.PRCodeOn = append(s.PRCodeOn, e)
					}
				}
				if len(s.PRCodeOn) == 0 {
					continue // no event on which the attacker chooses the number
				}
				path, err := stepPath(&j, x)
				if err != nil {
					continue
				}
				s.Job, s.Path = &j, path
				s.Approval, s.Environment = job.ApprovalOf(s.PRCodeOn, &j)
				s.CodeRunSteps = WorkspaceRuns(w, &j, steps, x.Order, ".", false, m)
				out = append(out, s)
			}
		}
	}
	return out
}

// checkoutValueOptions are the options of gh pr checkout that take a value
// as the next word.
var checkoutValueOptions = []string{"-b", "--branch", "-R", "--repo"}

// RunCheckouts are the gh pr checkout <n> of the run of x. A run of bash or
// sh (or a shell not known) is read by its tree; another's is not read.
func RunCheckouts(w *workflow.Workflow, job *workflow.Job, x workflow.Step, m *shell.Memo) []RunCheckoutSite {
	if x.Run.Status != workflow.Present {
		return nil
	}
	switch taint.ShellOf(w, job, x) {
	case taint.ShellBash, taint.ShellSh, taint.ShellUnknown:
	default:
		return nil
	}
	v := x.Run.Value
	text := v.Text()
	masked := taint.Masked(v)
	var out []RunCheckoutSite
	sc := taint.ReadScript(m, v).Script
	shell.WalkSimple(sc.List, func(c *shell.Simple) {
		words := shell.WordsOf(masked, c)
		if len(words) < 4 || !isWord(words[0], "gh") || !isWord(words[1], "pr") || !isWord(words[2], "checkout") {
			return
		}
		i := 3
		for i < len(words) {
			w := words[i]
			if !w.Known || !strings.HasPrefix(w.Text, "-") || w.Text == "-" {
				break
			}
			if w.Text == "--" {
				i++
				break
			}
			i++
			for _, o := range checkoutValueOptions {
				if w.Text == o {
					i++ // its value
				}
			}
		}
		if i >= len(words) {
			return
		}
		p, ok := wholeExpr(v, c.Words[i])
		if !ok || p.Tree == nil {
			return
		}
		pth, ok := expr.AccessPath(p.Tree)
		if !ok {
			return
		}
		row, ok := numberRow(pth)
		if !ok {
			return
		}
		sp := shell.Span{Start: c.Words[0].Span.Start, End: c.Words[len(c.Words)-1].Span.End}
		out = append(out, RunCheckoutSite{Step: x, Text: text[sp.Start:sp.End], Span: sp, Number: p, Events: row.events})
	})
	return out
}

func isWord(w shell.CommandWord, s string) bool { return w.Known && w.Text == s }

// wholeExpr is the ${{ }} of v that is the whole of the word sw, quoted or
// not.
func wholeExpr(v workflow.String, sw shell.Word) (workflow.Part, bool) {
	if len(sw.Parts) != 1 {
		return workflow.Part{}, false
	}
	sp := sw.Parts[0].Span
	for _, p := range v.Parts {
		if p.Expr && p.Span.Start == sp.Start && p.Span.End == sp.End {
			return p, true
		}
	}
	return workflow.Part{}, false
}
