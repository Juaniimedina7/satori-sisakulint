package job

import (
	"slices"

	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// DispatchInputs is whether a ${{ }} of s refers to an input of
// workflow_dispatch (inputs.<name>, github.event.inputs.<name>), anywhere in
// it, also where it is only compared: whoever dispatches the workflow then
// chooses the value. It is false unless the workflow_dispatch of w declares
// the input (workflow.On.DispatchDeclares); when w also has workflow_call, an
// input that both declare is still the dispatch's, as a run of
// workflow_dispatch takes any value (actions/taint reads them the same), and
// one that only workflow_call declares is the caller's. A nil w has none.
func DispatchInputs(w *workflow.Workflow, s workflow.String) bool {
	if w == nil || w.On.Status != workflow.Present {
		return false
	}
	if _, ok := w.On.Value.Event(workflow.EventNameWorkflowDispatch); !ok {
		return false
	}
	for _, p := range s.Parts {
		if p.Expr && p.Tree != nil && refersToInputs(w.On.Value, p.Tree) {
			return true
		}
	}
	return false
}

// refersToInputs is whether n has a reference to an input of inputs or
// github.event.inputs that the workflow_dispatch of on may have, or one in
// the index of another reference.
func refersToInputs(on workflow.On, n expr.Node) bool {
	if p, ok := expr.AccessPath(n); ok {
		switch {
		case expr.HasPrefix(p, "inputs"):
			if on.DispatchDeclares(inputName(p, 1)) {
				return true
			}
		case expr.HasPrefix(p, "github", "event", "inputs"):
			if on.DispatchDeclares(inputName(p, 3)) {
				return true
			}
		}
		return slices.ContainsFunc(p, func(e expr.PathElem) bool { return e.Dynamic != nil && refersToInputs(on, e.Dynamic) })
	}
	for _, c := range expr.Children(n) {
		if refersToInputs(on, c) {
			return true
		}
	}
	return false
}

// DispatchValue is whether s, a value of j, a job of w, refers to an input
// of workflow_dispatch (DispatchInputs), itself or through a value written
// for a key of the matrix it reads (matrix.<key>) that does.
func DispatchValue(w *workflow.Workflow, j workflow.Job, s workflow.String) bool {
	if DispatchInputs(w, s) {
		return true
	}
	found := false
	for _, p := range s.Parts {
		if !p.Expr || p.Tree == nil {
			continue
		}
		expr.Partial(p.Tree, func(path []expr.PathElem) (expr.Value, bool) {
			if len(path) < 2 || !expr.HasPrefix(path, "matrix") || path[1].Name == "" {
				return expr.Value{}, false
			}
			for _, v := range j.MatrixVariables {
				if expr.EqualName(v.Name, path[1].Name) && slices.ContainsFunc(v.Values, func(x workflow.String) bool { return DispatchInputs(w, x) }) {
					found = true
				}
			}
			return expr.Value{}, false
		})
	}
	return found
}

// inputName is the name of the input at p[i], empty when the path ends
// there or the element is not a name (a star, an index not known).
func inputName(p []expr.PathElem, i int) string {
	if i >= len(p) || p[i].Star || p[i].Dynamic != nil {
		return ""
	}
	return p[i].Name
}
