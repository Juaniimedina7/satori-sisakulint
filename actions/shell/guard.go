package shell

import "strings"

// LineGuard is a command of a script's list that ends the script unless a
// variable holds no line break: an if whose condition is ! [[ $V =~ P ]]
// alone and whose commands after then end with exit (no elif, no else), or
// [[ $V =~ P ]] || exit (or || { ...; exit; }), where P is a regular
// expression written out that bash matches against the whole value, from ^
// to $, and that admits no line break. bash's =~ is regcomp's extended
// syntax without REG_NEWLINE, where ^ and $ match only at the ends of the
// whole string: for V=$'1\nX=1', [[ $V =~ ^[1-9][0-9]*$ ]] is false (bash
// 5). At is the index of the command in the list; the guard holds for the
// commands of the list after it up to Until, where the script may assign
// the variable again (LineGuardHolds).
type LineGuard struct {
	Name  VarName
	At    int
	Until int // where the script may set the variable again after the guard: a word that names it, eval, source or .
}

// LineGuards are the guards among the commands of list, a script's list.
// A guard whose variable a function or a trap may set is none: the call or
// the trap may run after it. A script that defines a function exit, or
// names alias anywhere (alias exit=true with expand_aliases), has none
// either: exit in the guard may not end the script.
func LineGuards(script string, list []Command) []LineGuard {
	var out []LineGuard
	var funcs []Span
	exitDef := false
	Walk(script, list, Enclosing{}, Visitor{Command: func(c Command, _ Enclosing) bool {
		if f, ok := c.(*FuncDef); ok {
			funcs = append(funcs, f.Span())
			if n, ok := Literal(script, f.Name); !ok || n == "exit" {
				exitDef = true
			}
		}
		return true
	}})
	trap := len(bareWords(script, "trap", 0)) > 0 || len(bareWords(script, "alias", 0)) > 0 || exitDef
	for i, c := range list {
		name, ok := guardOf(script, c)
		if !ok || trap {
			continue
		}
		g := LineGuard{Name: name, At: i, Until: len(script)}
		for _, at := range bareWords(script, name.String(), 0) {
			for _, f := range funcs {
				if at >= f.Start && at < f.End {
					g.Until = c.Span().End // a function may set it wherever it is called
				}
			}
			if at >= c.Span().End && at < g.Until {
				g.Until = at
			}
		}
		for _, w := range []string{"eval", "source", "."} {
			if at := bareWords(script, w, c.Span().End); len(at) > 0 && at[0] < g.Until {
				g.Until = at[0]
			}
		}
		out = append(out, g)
	}
	return out
}

// LineGuardHolds is whether the variable name holds no line break where
// top, a command of list, runs: a guard of it is before top in list, and
// nothing may set it again from the guard to the end of top.
func LineGuardHolds(guards []LineGuard, list []Command, name VarName, top Command) bool {
	at := -1
	for i, c := range list {
		if c == top {
			at = i
		}
	}
	for _, g := range guards {
		if g.Name == name && at > g.At && g.Until >= top.Span().End {
			return true
		}
	}
	return false
}

// bareWords are where w stands in script from from on as a word of its
// own, other than $w and ${w}: where a command may name a variable w to set
// it (w=, read w, printf -v w, declare -n r=w, for w in), or names a
// command w.
func bareWords(script, w string, from int) []int {
	var out []int
	for i := from; i < len(script); {
		j := strings.Index(script[i:], w)
		if j < 0 {
			break
		}
		at, end := i+j, i+j+len(w)
		i = end
		if at > 0 && isNameByte(script[at-1]) || end < len(script) && isNameByte(script[end]) {
			continue
		}
		if w == "." && (at > 0 && !isGuardSep(script[at-1]) || end < len(script) && !isGuardSep(script[end])) {
			continue // . as a command, with blanks around it
		}
		if at > 0 && script[at-1] == '$' {
			continue
		}
		if at > 1 && script[at-2:at] == "${" && end < len(script) && script[end] == '}' {
			continue
		}
		out = append(out, at)
	}
	return out
}

func isGuardSep(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == ';' }

// guardOf is the variable c guards, when c is a guard (LineGuard).
func guardOf(script string, c Command) (VarName, bool) {
	switch x := c.(type) {
	case *Compound:
		if x.Kind != CompoundIf || len(x.lists) != 2 || x.elseAt || x.lists[1] != 1 || len(x.Body) < 2 {
			return VarName{}, false
		}
		cond, ok := x.Body[0].(*Simple)
		if !ok || strings.TrimSpace(script[x.span.Start+len("if"):cond.span.Start]) != "!" || !isExit(script, x.Body[len(x.Body)-1]) {
			return VarName{}, false
		}
		return matchOf(script, cond)
	case *AndOr:
		if len(x.Commands) != 2 || x.Ops[0] != AndOrOr || !isExit(script, x.Commands[1]) && !braceExits(script, x.Commands[1]) {
			return VarName{}, false
		}
		cond, ok := x.Commands[0].(*Simple)
		if !ok {
			return VarName{}, false
		}
		// ! before [[ is not in the tree: the list must start at [[
		if b := strings.TrimRight(script[:cond.span.Start], " \t"); b != "" && !strings.HasSuffix(b, "\n") && !strings.HasSuffix(b, ";") {
			return VarName{}, false
		}
		return matchOf(script, cond)
	}
	return VarName{}, false
}

func braceExits(script string, c Command) bool {
	x, ok := c.(*Compound)
	return ok && x.Kind == CompoundBrace && len(x.Body) > 0 && isExit(script, x.Body[len(x.Body)-1])
}

// isExit is whether c is exit, with a status or without.
func isExit(script string, c Command) bool {
	x, ok := c.(*Simple)
	if !ok || x.isCond || len(x.Assigns) > 0 || len(x.Words) == 0 || len(x.Words) > 2 {
		return false
	}
	n, ok := Literal(script, x.Words[0])
	return ok && n == "exit"
}

// matchOf is V of [[ $V =~ P ]], alone in the [[ ]], whose P admits no line
// break (regexLineFree).
func matchOf(script string, s *Simple) (VarName, bool) {
	n := len(s.Words)
	if !s.isCond || len(s.cond) != n || n < 5 || len(s.Redirects) > 0 || len(s.Assigns) > 0 {
		return VarName{}, false
	}
	if op, ok := Literal(script, s.Words[2]); !ok || op != "=~" || s.cond[1] != condString || s.cond[2] != condOperator {
		return VarName{}, false
	}
	v := s.Words[1].Parts
	if len(v) != 1 || v[0].Kind != PartParam || v[0].Quote != QuoteNone && v[0].Quote != QuoteDouble || !isName(v[0].Name.String()) {
		return VarName{}, false
	}
	for i := 3; i < n-1; i++ {
		if s.cond[i] != condPattern {
			return VarName{}, false
		}
		for _, p := range s.Words[i].Parts {
			if p.Kind != PartLiteral || p.Quote != QuoteNone {
				return VarName{}, false
			}
		}
	}
	if !regexLineFree(script[s.Words[3].Span.Start:s.Words[n-2].Span.End]) {
		return VarName{}, false
	}
	return v[0].Name, true
}

// regexLineFree is whether every string the extended regular expression re
// matches (as regcomp without REG_NEWLINE reads it) has no line break, and
// re matches only the whole string: re is ^, then pieces that match no line
// break, then $. A piece is a byte that is not special, a backslash and a
// punctuation byte, a bracket expression that is not negated and holds only
// printable bytes and the classes that hold no line break, a group of such
// pieces (whose | is inside the group), and *, +, ? and {m,n} after one.
// Anything else (., a negated bracket expression, [[:space:]], \s, a | outside
// a group, a blank) is not read and gives false.
func regexLineFree(re string) bool {
	if len(re) < 2 || re[0] != '^' || re[len(re)-1] != '$' {
		return false
	}
	in := re[1 : len(re)-1]
	if strings.HasSuffix(in, `\`) && (len(in)-len(strings.TrimRight(in, `\`)))%2 == 1 {
		return false // the $ is escaped
	}
	depth := 0
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '\\':
			if i+1 >= len(in) || !isPunct(in[i+1]) {
				return false
			}
			i++
		case c == '[':
			end, ok := bracketLineFree(in, i)
			if !ok {
				return false
			}
			i = end
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return false
			}
		case c == '|':
			if depth == 0 {
				return false
			}
		case c == '.' || c == '^' || c == '$' || c <= ' ' || c > '~':
			return false
		}
	}
	return depth == 0
}

// lineFreeClasses are the character classes that hold no line break.
var lineFreeClasses = map[string]bool{"alpha": true, "digit": true, "alnum": true, "upper": true, "lower": true, "xdigit": true, "punct": true, "graph": true, "print": true, "blank": true}

// bracketLineFree reads the bracket expression at re[at]: where it ends (its
// ]), and whether it matches no line break.
func bracketLineFree(re string, at int) (int, bool) {
	i := at + 1
	if i < len(re) && (re[i] == '^' || re[i] == ']') {
		return 0, false
	}
	for ; i < len(re); i++ {
		c := re[i]
		switch {
		case c == ']':
			return i, i > at+1
		case c == '[':
			if i+1 >= len(re) || re[i+1] != ':' {
				return 0, false
			}
			end := strings.Index(re[i+2:], ":]")
			if end < 0 || !lineFreeClasses[re[i+2:i+2+end]] {
				return 0, false
			}
			i += 2 + end + 1
		case c <= ' ' || c > '~':
			return 0, false
		}
	}
	return 0, false
}

func isPunct(c byte) bool {
	return c > ' ' && c <= '~' && !isNameByte(c)
}
