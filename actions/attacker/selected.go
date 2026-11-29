package attacker

import (
	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/expr"
)

// SelectedOn is whether the value of ref, a node of tree, may be the value
// of tree on a run of e, of github.event_name and github.event.action
// alone: an operand of && after one that is false there, or of || after
// one that is true, is never the value. As in
// github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.ref,
// whose head is not the value on pull_request_target. A ref under any
// other node may be the value.
func SelectedOn(tree, ref expr.Node, e analysis.EventActivity) bool {
	return selected(tree, ref, eventLookup(e))
}

func selected(n, ref expr.Node, lookup func([]expr.PathElem) (expr.Value, bool)) bool {
	if n == nil || n == ref {
		return true
	}
	switch x := n.(type) {
	case *expr.Group:
		return selected(x.X, ref, lookup)
	case *expr.Logical:
		for _, o := range x.Xs {
			if within(ref.Span(), o.Span()) {
				return selected(o, ref, lookup)
			}
			t := expr.PartialWith(o, lookup, nil).Truthy()
			if x.Op == expr.OpAnd && t == expr.TruthFalse || x.Op == expr.OpOr && t == expr.TruthTrue {
				return false // the operands after o are not read
			}
		}
	}
	return true
}

// within is whether s is inside of o.
func within(s, o expr.Span) bool { return o.Start <= s.Start && s.End <= o.End }
