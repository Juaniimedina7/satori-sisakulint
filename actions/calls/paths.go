package calls

import (
	"slices"

	"github.com/gh-intel/sisakulint/actions/workflow"
)

// MaxCallPaths is how many call paths CallPaths gives of one node at most,
// and maxCallPathVisits how many calls it reads for them: the paths can
// grow with the number of callers to the power of the levels of calls.
const (
	MaxCallPaths      = 64
	maxCallPathVisits = 4096
)

// CallPaths are the chains of calls by which a workflow of the inputs runs
// n, each from the call the workflow makes to the call of n: one for each
// workflow that starts the chain, which is a workflow that no input calls
// or that also runs on an event of its own, through the composite actions
// and reusable workflows of the inputs between. A call of a remote called
// workflow, and a chain that starts at a composite action no workflow
// calls, is none; a chain that calls a file twice is not followed. At most
// MaxCallPaths, by the callers (CompareNodes) from the last call back to
// the first; complete is false when some were left out.
func (g *Graph) CallPaths(n Node) (paths [][]Call, complete bool) {
	complete = true
	visits := 0
	var rev []Call // the calls from n back
	seen := map[Node]bool{n: true}
	var visit func(Node)
	visit = func(called Node) {
		for _, c := range g.calls[called] {
			if !complete {
				return
			}
			if visits++; visits > maxCallPathVisits {
				complete = false
				return
			}
			if _, ok := c.Caller.Input(); !ok || seen[c.Caller] {
				continue
			}
			rev = append(rev, c)
			if f, _ := g.File(c.Caller); f.Workflow != nil && (len(g.calls[c.Caller]) == 0 || ownEvent(f.Workflow)) {
				if len(paths) == MaxCallPaths {
					complete = false
					return
				}
				p := slices.Clone(rev)
				slices.Reverse(p)
				paths = append(paths, p)
			}
			seen[c.Caller] = true
			visit(c.Caller)
			seen[c.Caller] = false
			rev = rev[:len(rev)-1]
		}
	}
	visit(n)
	return paths, complete
}

// ownEvent is whether w runs on an event other than workflow_call.
func ownEvent(w *workflow.Workflow) bool {
	if w.On.Status != workflow.Present {
		return false
	}
	for _, e := range w.On.Value.Events {
		if n, err := workflow.ParseEventName(e.Name.AsString()); err != nil || n != workflow.EventNameWorkflowCall {
			return true
		}
	}
	return false
}
