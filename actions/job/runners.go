package job

import (
	"strings"

	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// RunnerLabel is a label of runs-on: as written, or a label a whole ${{ }}
// gives for a value LiteralValues reads (Matrix). At is where it is written:
// the ${{ }} for a Matrix label. A
// label no runner can have is no RunnerLabel.
//
// With are the other labels of the same runs-on that the analysis knows a
// runner of Label also has: the labels as written beside it, or the other
// items of the array a whole ${{ }} of runs-on evaluates to. A job runs
// only on a runner that has every label of its runs-on.
type RunnerLabel struct {
	Label              workflow.RunnerLabelName
	HasSelfHostedLabel bool
	Matrix             bool
	With               []workflow.RunnerLabelName
	At                 workflow.Base
}

// InconclusiveLabel is a label of runs-on that is a ${{ }} the analysis cannot read as
// values written in the matrix (LiteralValues). Dispatch is whether the
// ${{ }}, or a value of the matrix it reads, has an input of
// workflow_dispatch (DispatchValue): whoever
// dispatches the workflow chooses the label.
type InconclusiveLabel struct {
	Text     string
	At       workflow.Base
	Dispatch bool
}

// runnerLabelsOf are the labels of the runs-on of j, a job of w. A group is
// not a label: a runs-on of a group alone has none. A nil w marks no label
// Dispatch.
func runnerLabelsOf(w *workflow.Workflow, j workflow.Job) ([]RunnerLabel, []InconclusiveLabel) {
	gap := func(s workflow.String) InconclusiveLabel {
		return InconclusiveLabel{Text: s.Text(), At: s.Base, Dispatch: DispatchValue(w, j, s)}
	}
	switch j.RunsOn.Status {
	case workflow.Dynamic:
		if j.RunsOn.Expr != nil {
			if rs, ok := evaluatedLabels(w, j, *j.RunsOn.Expr); ok {
				return rs, nil
			}
			return nil, []InconclusiveLabel{gap(*j.RunsOn.Expr)}
		}
		return nil, nil
	case workflow.Present:
	default:
		return nil, nil
	}
	var rs []RunnerLabel
	var gs []InconclusiveLabel
	taken := map[string]bool{} // the labels a ${{ }} gave, with their With
	trim := j.RunsOnForm != workflow.RunsOnFormSequence
	for _, l := range j.RunsOn.Value.Items {
		if l.Parts == nil {
			r, ok := runnerLabel(l, false, trim)
			if !ok {
				return nil, nil // a label no runner has: the job runs on none
			}
			rs = append(rs, r)
			continue
		}
		if ers, ok := evaluatedLabels(w, j, l); ok {
			for _, r := range ers {
				if k := labelsKey(append([]workflow.RunnerLabelName{r.Label}, r.With...)); !taken[k] {
					taken[k] = true // another ${{ }} may give the same labels
					rs = append(rs, r)
				}
			}
			continue
		}
		gs = append(gs, gap(l))
	}
	var written []workflow.RunnerLabelName // the labels as written, which every runner of the job has
	for _, r := range rs {
		if !r.Matrix {
			written = append(written, r.Label)
		}
	}
	for i := range rs {
		rs[i].With = append(others(written, rs[i].Label), rs[i].With...)
	}
	return rs, gs
}

// others are the labels of ls but l.
func others(ls []workflow.RunnerLabelName, l workflow.RunnerLabelName) []workflow.RunnerLabelName {
	var out []workflow.RunnerLabelName
	for _, o := range ls {
		if !o.Equal(l) {
			out = append(out, o)
		}
	}
	return out
}

// maxCombinations bounds the combinations of matrix values LiteralValues
// tries: past it, the value stays inconclusive.
const maxCombinations = 256

// evaluatedLabels are the labels of s, a whole ${{ }} of runs-on of j, a
// job of w, for each of the values LiteralValues gives: a string or an
// array of strings each time. The labels are Matrix, at s; a set of labels another value gives too
// is taken once. ok
// is false when LiteralValues gives none, or a value of another type.
func evaluatedLabels(w *workflow.Workflow, j workflow.Job, s workflow.String) ([]RunnerLabel, bool) {
	vals, ok := LiteralValues(w, j, s)
	if !ok {
		return nil, false
	}
	var rs []RunnerLabel
	seen := map[string]bool{}
	for _, v := range vals {
		set, ok := labelSet(v)
		if !ok {
			return nil, false
		}
		k := labelsKey(set)
		if set == nil || seen[k] {
			continue // no runner, or another value gave the same labels
		}
		seen[k] = true
		for _, l := range set {
			rs = append(rs, RunnerLabel{Label: l, HasSelfHostedLabel: l.Equal(workflow.SelfHostedLabel), Matrix: true, With: others(set, l), At: s.Base})
		}
	}
	return rs, true
}

// labelsKey is ls as a key of a map, ignoring case.
func labelsKey(ls []workflow.RunnerLabelName) string {
	var key strings.Builder
	for _, l := range ls {
		key.WriteString(strings.ToLower(l.String()))
		key.WriteByte(0)
	}
	return key.String()
}

// labelSet is the labels of v, the value of a whole ${{ }} of runs-on: a
// string or an array of strings, not trimmed, as a value of the matrix
// a runs-on takes is not. It is nil, with ok, when no runner has a label of it.
func labelSet(v expr.Value) ([]workflow.RunnerLabelName, bool) {
	if s, ok := v.Str(); ok {
		l, err := workflow.ParseRunnerLabelName(s)
		if err != nil {
			return nil, true
		}
		return []workflow.RunnerLabelName{l}, true
	}
	elems, ok := v.Elems()
	if !ok || len(elems) == 0 {
		return nil, false
	}
	var out []workflow.RunnerLabelName
	for _, e := range elems {
		s, ok := e.Str()
		if !ok {
			return nil, false
		}
		l, err := workflow.ParseRunnerLabelName(s)
		if err != nil {
			return nil, true
		}
		out = append(out, l)
	}
	return out, true
}

// runnerLabel is the label s: trimmed when trim (a string or a mapping's
// labels); ok is false when no runner has it.
func runnerLabel(s workflow.String, matrix, trim bool) (RunnerLabel, bool) {
	text := s.AsString()
	if trim {
		text = strings.TrimSpace(text)
	}
	l, err := workflow.ParseRunnerLabelName(text)
	if err != nil {
		return RunnerLabel{}, false
	}
	return RunnerLabel{Label: l, HasSelfHostedLabel: l.Equal(workflow.SelfHostedLabel), Matrix: matrix, At: s.Base}, true
}
