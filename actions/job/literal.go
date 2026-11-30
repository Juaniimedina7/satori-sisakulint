package job

import (
	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// LiteralValues are the values s, a whole ${{ }} of j, a job of w, gives
// (workflow.MatrixValues of its expression).
func LiteralValues(w *workflow.Workflow, j workflow.Job, s workflow.String) (values []expr.Value, ok bool) {
	if !s.IsExpr() {
		return nil, false
	}
	for _, p := range s.Parts {
		if p.Expr {
			return workflow.MatrixValues(w, j, p.Tree)
		}
	}
	return nil, false
}
