package job

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
	cst "github.com/gh-intel/sisakulint/yaml/cst/v1"
	"github.com/gh-intel/sisakulint/yaml/cst/v1/scalar"
)

// LiteralValues are the values s, a whole ${{ }} of j, a job of w, gives:
// s reads no context but matrix.<key> and matrix.<key>.<property>..., and
// is evaluated (expr.Partial) for each combination of the values written
// for the keys it reads, at most maxCombinations of them. The values of a
// key are the items of its sequence and its values in the entries of
// include; exclude only takes combinations away, and a ${{ }} written for
// another key is not read. The values are in the order of the
// combinations, each once. ok is false when s reads anything else, a
// combination gives a value not known, or a value read is not written
// out: strategy.matrix, the key's sequence, include, or the key's value in
// an entry of include is a ${{ }} (or an alias, or a mapping where a
// scalar or an array is read).
func LiteralValues(w *workflow.Workflow, j workflow.Job, s workflow.String) (values []expr.Value, ok bool) {
	if !s.IsExpr() || j.Matrix.Status != workflow.Present {
		return nil, false
	}
	var tree expr.Node
	for _, p := range s.Parts {
		if p.Expr {
			tree = p.Tree
		}
	}
	if tree == nil {
		return nil, false
	}
	m, ok := j.Matrix.Value.Mapping()
	if !ok {
		return nil, false
	}
	dirs := scalar.DirectivesOf(documentOf(j.Matrix.Value))
	// the keys s reads, each with the nodes of its values
	var keys []string
	var nodes [][]cst.Node
	readsOther := false
	expr.Partial(tree, func(path []expr.PathElem) (expr.Value, bool) {
		if len(path) < 2 || !expr.HasPrefix(path, "matrix") || path[1].Name == "" {
			readsOther = true
			return expr.Value{}, false
		}
		for _, k := range keys {
			if expr.EqualName(k, path[1].Name) {
				return expr.Value{}, false
			}
		}
		ns, ok := matrixNodes(m, path[1].Name)
		if !ok {
			readsOther = true
			return expr.Value{}, false
		}
		keys, nodes = append(keys, path[1].Name), append(nodes, ns)
		return expr.Value{}, false
	})
	if readsOther || len(keys) == 0 {
		return nil, false
	}
	n := 1
	for _, ns := range nodes {
		n *= len(ns)
		if n > maxCombinations || n == 0 {
			return nil, false
		}
	}
	seen := map[string]bool{}
	pick := make([]int, len(keys))
	for c := 0; c < n; c++ {
		k := c
		for i := range pick {
			pick[i] = k % len(nodes[i])
			k /= len(nodes[i])
		}
		failed := false
		v := expr.Partial(tree, func(path []expr.PathElem) (expr.Value, bool) {
			for i, key := range keys {
				if len(path) >= 2 && expr.EqualName(key, path[1].Name) {
					v, ok := nodeValue(nodes[i][pick[i]], path[2:], dirs)
					if !ok {
						failed = true
					}
					return v, ok
				}
			}
			return expr.Value{}, false
		})
		if failed || !v.Known() {
			return nil, false
		}
		id := fmt.Sprintf("%#v", v)
		if seen[id] {
			continue // another combination gave the same value
		}
		seen[id] = true
		values = append(values, v)
	}
	return values, true
}

// matrixNodes are the nodes of the values of key in m, a matrix: the items
// of its sequence and its values in the entries of include. ok is false
// when one is not written out, or none is written.
func matrixNodes(m cst.Mapping, key string) ([]cst.Node, bool) {
	var out []cst.Node
	for e := range m.Entries() {
		name, ok := keyName(e.Key)
		if !ok {
			continue // a ${{ }} key gives no value GitHub keeps
		}
		switch name {
		case "exclude":
		case "include":
			seq, ok := e.Value.Sequence()
			if !ok {
				return nil, false
			}
			for item := range seq.Items() {
				im, ok := item.Mapping()
				if !ok {
					return nil, false
				}
				for x := range im.Entries() {
					xn, ok := keyName(x.Key)
					if !ok {
						return nil, false // the key may be key
					}
					if expr.EqualName(xn, key) {
						out = append(out, x.Value)
					}
				}
			}
		default:
			if !expr.EqualName(name, key) {
				continue
			}
			seq, ok := e.Value.Sequence()
			if !ok {
				return nil, false
			}
			for item := range seq.Items() {
				out = append(out, item)
			}
		}
	}
	return out, len(out) > 0
}

// keyName is the name of k, a key; ok is false when it is no plain scalar
// written out, or a merge key.
func keyName(k cst.Node) (string, bool) {
	v, ok := scalar.Decode(k)
	if !ok || strings.Contains(v.String(), "${{") || v.String() == "<<" && k.Style() == cst.Plain {
		return "", false
	}
	return v.String(), true
}

// nodeValue is the value of the properties path of n, a value of the
// matrix, as an expression reads it: a property no mapping has is null.
func nodeValue(n cst.Node, path []expr.PathElem, dirs scalar.Directives) (expr.Value, bool) {
	for _, p := range path {
		if p.Name == "" {
			return expr.Value{}, false
		}
		m, ok := n.Mapping()
		if !ok {
			if n.Kind() == cst.NodeScalar {
				return expr.Null(), true // a property of a scalar
			}
			return expr.Value{}, false
		}
		found := false
		for e := range m.Entries() {
			name, ok := keyName(e.Key)
			if !ok {
				return expr.Value{}, false
			}
			if expr.EqualName(name, p.Name) {
				n, found = e.Value, true
			}
		}
		if !found {
			return expr.Null(), true
		}
	}
	return literalValue(n, dirs)
}

// literalValue is the value of n, a scalar written out or a sequence of
// them.
func literalValue(n cst.Node, dirs scalar.Directives) (expr.Value, bool) {
	if seq, ok := n.Sequence(); ok {
		var elems []expr.Value
		for item := range seq.Items() {
			v, ok := literalValue(item, dirs)
			if !ok {
				return expr.Value{}, false
			}
			elems = append(elems, v)
		}
		return expr.Array(elems...), true
	}
	sv, ok := scalar.Decode(n)
	if !ok || strings.Contains(sv.String(), "${{") {
		return expr.Value{}, false
	}
	text := sv.String()
	switch scalar.Resolve(n, dirs) {
	case scalar.TagNull:
		return expr.Null(), true
	case scalar.TagBool:
		b, err := strconv.ParseBool(strings.ToLower(text))
		if err != nil {
			return expr.Value{}, false
		}
		return expr.Bool(b), true
	case scalar.TagInt, scalar.TagFloat:
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return expr.Value{}, false
		}
		return expr.Number(f), true
	case scalar.TagStr:
		return expr.String(text), true
	}
	return expr.Value{}, false
}

// documentOf is the document n is in.
func documentOf(n cst.Node) cst.Node {
	for n.Kind() != cst.NodeDocument {
		p, ok := n.Parent()
		if !ok {
			return n
		}
		n = p
	}
	return n
}
