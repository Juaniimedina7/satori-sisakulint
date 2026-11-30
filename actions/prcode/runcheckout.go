package prcode

import (
	"strings"

	"github.com/gh-intel/sisakulint/actions/expr"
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
