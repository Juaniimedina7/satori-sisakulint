package shell

import "strings"

// Errexit is whether bash exits when a command fails where it stands: the
// errexit option (set -e) is on there, and the command is in no place
// where bash ignores it.
type Errexit uint8

const (
	ErrexitUnknown Errexit = iota // the tree does not tell (a set with words not written out, eval, a function called where the option may differ)
	ErrexitOn
	ErrexitOff
)

var errexitNames = [...]string{"ErrexitUnknown", "ErrexitOn", "ErrexitOff"}

func (e Errexit) String() string { return errexitNames[e] }

// join is the state after two paths that may each have run.
func (e Errexit) join(o Errexit) Errexit {
	if e == o {
		return e
	}
	return ErrexitUnknown
}

// ShellErrexit is whether the shell: of a step of GitHub Actions starts
// bash or sh with errexit on: the default bash (bash --noprofile --norc
// -eo pipefail {0}) and sh (sh -e {0}) do, a template such as bash {0}
// does not unless it writes -e or -o errexit. known is false for a shell
// that is not bash or sh (pwsh, python, a template of another program).
func ShellErrexit(shell string) (on, known bool) {
	switch shell {
	case "", "bash", "sh":
		return true, true
	}
	f := strings.Fields(shell)
	if len(f) == 0 || f[0] != "bash" && f[0] != "sh" && !strings.HasSuffix(f[0], "/bash") && !strings.HasSuffix(f[0], "/sh") {
		return false, false
	}
	for i := 1; i < len(f); i++ {
		a := f[i]
		if strings.HasPrefix(a, "--") {
			continue // --noprofile, --norc
		}
		if len(a) < 2 || a[0] != '-' && a[0] != '+' {
			break // {0}, the script's file
		}
		for _, c := range a[1:] {
			switch c {
			case 'e':
				on = a[0] == '-'
			case 'o':
				if i+1 < len(f) && f[i+1] == "errexit" {
					on = a[0] == '-'
				}
				i++
			}
		}
	}
	return on, true
}

// ErrexitReading tells, for each simple command of a script's tree, whether
// bash exits when it fails (Errexits).
type ErrexitReading struct {
	at map[*Simple]Errexit
}

// At is whether bash exits when c fails; ErrexitUnknown for a command the
// reading does not answer (one inside $( ), ` ` or <( ), whose shell
// reads errexit by its own rules, or one not in the tree).
func (r ErrexitReading) At(c *Simple) Errexit {
	if e, ok := r.at[c]; ok {
		return e
	}
	return ErrexitUnknown
}

// Errexits reads the tree s of script, which a shell started with errexit
// on (on, ShellErrexit) runs. It follows set -e, set +e, set -o errexit
// and set +o errexit in the order bash runs the commands, and the places
// where bash ignores errexit (bashref, "The Set Builtin", -e): the
// condition of if, elif, while and until, a command of an && or || list
// but the last, and a pipeline after !. A command of a pipeline runs in a
// child with the option of its parent, and the child exits when it fails
// (the parent then reads the pipeline's status). A subshell, a command of
// a pipeline and a command ended by & run in a child, whose set does not
// come back. Where the paths of
// if, case or a loop leave the option different, it is unknown after.
// set with a word not written out, eval, source, ., shopt -o and a
// command word not written out may change it, and make it unknown after.
// A function's body is read with the option and the place of its calls:
// the same at every call, or unknown.
func Errexits(script string, s *Script, on bool) ErrexitReading {
	r := &errexitReader{s: script, neg: s.negated, out: map[*Simple]Errexit{}, funcs: map[string]*FuncDef{}, calls: map[*FuncDef]errexitState{}, read: map[*FuncDef]errexitState{}}
	Walk(script, s.List, Enclosing{}, Visitor{Command: func(c Command, _ Enclosing) bool {
		if f, ok := c.(*FuncDef); ok {
			if n, ok := Literal(script, f.Name); ok {
				r.funcs[n] = f
			}
		}
		return true
	}})
	start := ErrexitOff
	if on {
		start = ErrexitOn
	}
	r.list(s.List, errexitState{opt: start})
	// a body read again at its calls: once for the place of the calls
	// found, and then until the calls it makes add nothing
	for range 3 {
		done := true
		for f, st := range r.calls {
			if r.read[f] != st {
				r.read[f] = st
				r.out = r.keep(f)
				r.command(f.Body, st)
				done = false
			}
		}
		if done {
			break
		}
	}
	for _, f := range r.funcs {
		if _, ok := r.read[f]; !ok {
			r.command(f.Body, errexitState{opt: ErrexitUnknown}) // never called where the tree shows
		}
	}
	return ErrexitReading{at: r.out}
}

// errexitState is the option where a command runs, and whether the
// command is in a place where bash ignores it.
type errexitState struct {
	opt     Errexit
	ignored bool
}

type errexitReader struct {
	s     string
	neg   map[Command]bool
	out   map[*Simple]Errexit
	funcs map[string]*FuncDef
	calls map[*FuncDef]errexitState // the state at the calls of each function, joined
	read  map[*FuncDef]errexitState // the state each body was last read with
}

// keep is out without the commands of the body of f, to be read again.
func (r *errexitReader) keep(f *FuncDef) map[*Simple]Errexit {
	sp := f.Body.Span()
	m := map[*Simple]Errexit{}
	for c, e := range r.out {
		if c.span.Start < sp.Start || c.span.End > sp.End {
			m[c] = e
		}
	}
	return m
}

func (r *errexitReader) list(cs []Command, st errexitState) Errexit {
	for _, c := range cs {
		st.opt = r.command(c, st)
	}
	return st.opt
}

// command reads c, run with st, and gives the option after it.
func (r *errexitReader) command(c Command, st errexitState) Errexit {
	if r.neg[c] {
		st.ignored = true
	}
	switch x := c.(type) {
	case *Simple:
		e := st.opt
		if st.ignored {
			e = ErrexitOff
		}
		r.out[x] = e
		return r.simple(x, st)
	case *AndOr:
		for i, d := range x.Commands {
			in := st
			if i < len(x.Commands)-1 {
				in.ignored = true
			}
			after := r.command(d, in)
			if i == 0 {
				st.opt = after
			} else {
				st.opt = st.opt.join(after) // a command after && or || may not run
			}
		}
		return st.opt
	case *Pipeline:
		for _, d := range x.Commands {
			r.command(d, st) // a child: its set does not come back
		}
		return st.opt
	case *Asynchronous:
		r.command(x.Command, st)
		return st.opt
	case *FuncDef:
		return st.opt
	case *Compound:
		return r.compound(x, st)
	}
	return ErrexitUnknown
}

func (r *errexitReader) compound(x *Compound, st errexitState) Errexit {
	switch x.Kind {
	case CompoundBrace:
		return r.list(x.Body, st)
	case CompoundSubshell, CompoundCoproc:
		r.list(x.Body, st)
		return st.opt
	case CompoundIf:
		var after Errexit
		branches := 0
		opt := st.opt
		for i := 0; i < len(x.lists); i++ {
			body := x.Body[x.lists[i]:end(x, i)]
			if x.elseAt && i == len(x.lists)-1 || i%2 == 1 {
				o := r.list(body, errexitState{opt: opt, ignored: st.ignored})
				after = joinFirst(after, o, branches)
				branches++
				continue
			}
			opt = r.list(body, errexitState{opt: opt, ignored: true}) // a condition
		}
		if !x.elseAt {
			after = joinFirst(after, opt, branches) // no condition held
		}
		return after
	case CompoundWhile, CompoundUntil:
		opt := st.opt
		for range 2 {
			c := r.list(x.Body[:end(x, 0)], errexitState{opt: opt, ignored: true})
			b := r.list(x.Body[end(x, 0):], errexitState{opt: c, ignored: st.ignored})
			opt = st.opt.join(c).join(b)
		}
		return opt
	case CompoundFor, CompoundSelect, CompoundCase:
		opt := st.opt
		for range 2 {
			opt = opt.join(r.list(x.Body, errexitState{opt: opt, ignored: st.ignored}))
		}
		return opt
	}
	return st.opt
}

// end is where the list i of the if, while or until x ends in its Body.
func end(x *Compound, i int) int {
	if i+1 < len(x.lists) {
		return x.lists[i+1]
	}
	return len(x.Body)
}

func joinFirst(acc, e Errexit, n int) Errexit {
	if n == 0 {
		return e
	}
	return acc.join(e)
}

// simple gives the option after the simple command x.
func (r *errexitReader) simple(x *Simple, st errexitState) Errexit {
	if len(x.Words) == 0 || x.isCond {
		return st.opt
	}
	name, ok := Literal(r.s, x.Words[0])
	if !ok {
		return ErrexitUnknown // it may be set
	}
	if f, ok := r.funcs[name]; ok {
		if prev, seen := r.calls[f]; seen {
			r.calls[f] = errexitState{opt: prev.opt.join(st.opt), ignored: prev.ignored || st.ignored}
			if prev.ignored != st.ignored {
				r.calls[f] = errexitState{opt: ErrexitUnknown, ignored: prev.ignored || st.ignored}
			}
		} else {
			r.calls[f] = st
		}
		if r.setsErrexit(f.Body) {
			return ErrexitUnknown
		}
		return st.opt
	}
	switch name {
	case "set":
		return r.set(x.Words[1:], st.opt)
	case "eval", "source", ".", "command", "builtin", "exec":
		return ErrexitUnknown
	case "shopt":
		for _, w := range x.Words[1:] {
			a, ok := Literal(r.s, w)
			if !ok || strings.HasPrefix(a, "-") && strings.Contains(a, "o") {
				return ErrexitUnknown
			}
		}
	}
	return st.opt
}

// set gives the option after set with the words ws.
func (r *errexitReader) set(ws []Word, opt Errexit) Errexit {
	for i := 0; i < len(ws); i++ {
		a, ok := Literal(r.s, ws[i])
		if !ok {
			return ErrexitUnknown
		}
		if a == "--" || a == "-" || len(a) < 2 || a[0] != '-' && a[0] != '+' {
			return opt // the positional parameters follow
		}
		v := ErrexitOn
		if a[0] == '+' {
			v = ErrexitOff
		}
		for _, c := range a[1:] {
			switch c {
			case 'e':
				opt = v
			case 'o':
				if i+1 >= len(ws) {
					return opt // set -o alone lists the options
				}
				i++
				n, ok := Literal(r.s, ws[i])
				if !ok {
					return ErrexitUnknown
				}
				if n == "errexit" {
					opt = v
				}
			}
		}
	}
	return opt
}

// setsErrexit is whether a command in c may change the option.
func (r *errexitReader) setsErrexit(c Command) bool {
	probe := &errexitReader{s: r.s, neg: r.neg, out: map[*Simple]Errexit{}, funcs: map[string]*FuncDef{}, calls: map[*FuncDef]errexitState{}}
	for n, f := range r.funcs {
		if f != c && !contains(c, f) {
			probe.funcs[n] = f
		}
	}
	return probe.command(c, errexitState{opt: ErrexitOn}) != ErrexitOn ||
		probe.command(c, errexitState{opt: ErrexitOff}) != ErrexitOff
}

func contains(outer Command, f *FuncDef) bool {
	o, s := outer.Span(), f.Span()
	return o.Start <= s.Start && s.End <= o.End
}
