package prcode

import (
	"path"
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

// RunCheckoutSite is a gh pr checkout <n> of a run, or a git fetch of the
// ref of a pull request (pull/<n>/head, refs/pull/<n>/head or the /merge
// of either) followed by a git checkout of the branch it fetched into or
// of FETCH_HEAD, whose <n> is one whole ${{ }} of the number of a pull
// request (prNumbers), the number an attacker chooses, or a literal
// positive number, a pull request whose author may be an attacker who
// pushes to it before any privileged event (prCodeEvents) runs the job. A
// shell variable is not one.
type RunCheckoutSite struct {
	Step       workflow.Step
	Text       string     // the command as written: gh pr checkout, or git fetch
	Span       shell.Span // of the command in the run that changes the tree: gh pr checkout, or git checkout
	Number     workflow.Part
	NumberText string               // the ${{ }} or the literal number, as written
	Events     []workflow.EventName // the events on which the number names a pull request

	// Unknown is whether the ref the git checkout switches to is one a git
	// fetch fetched by a refspec that is not known when the script is read
	// (a shell variable the script sets or no env gives, a command
	// substitution, the output of an earlier step): whether it is the ref
	// of a pull request is not determined, so it is read on every event
	// that has a pull request (prCodeEvents). NumberText is then the
	// refspec as written.
	Unknown bool

	// Of AnalyzeRunCheckouts: the job, the step's path, the privileged
	// events of Events the step can run on, the approval of the job, and
	// the commands of the same run after it and the steps after it that
	// run the tree it leaves in the workspace.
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
				s.CodeRunSteps = append(sameRunAfter(w, &j, x, s.Span, m), WorkspaceRuns(w, &j, steps, x.Order, ".", false, m)...)
				out = append(out, s)
			}
		}
	}
	return out
}

// sameRunAfter are the commands of the run of x after the command at sp
// that run the workspace's tree. The statements of a script run in the
// order of their text, so a command whose text starts after sp ends runs
// after it, and one before it does not run what it checks out. A command
// in the body of a function defined before sp and called after it, or in
// a loop around sp, is not read.
func sameRunAfter(w *workflow.Workflow, j *workflow.Job, x workflow.Step, sp shell.Span, m *shell.Memo) []CodeRunStep {
	var out []CodeRunStep
	for _, e := range runs(w, j, x, workspacePlacement(relDirOf(".")), m) {
		if e.Span.Start >= sp.End {
			e.Step, e.Name = x, StepName(x)
			out = append(out, e)
		}
	}
	return out
}

// checkoutValueOptions are the options of gh pr checkout that take a value
// as the next word.
var checkoutValueOptions = []string{"-b", "--branch", "-R", "--repo"}

// RunCheckouts are the gh pr checkout <n> of the run of x, and its git
// fetch of the ref of a pull request with the git checkout after it
// (gitCheckouts). A run of bash or sh (or a shell not known) is read by
// its tree; another's is not read.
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
	g := gitCheckouts{step: x, v: v, masked: masked, vis: m.Visibility(masked, sc), envs: []workflow.Field[workflow.Map[workflow.String]]{x.Env, job.Env, w.Env}}
	shell.WalkSimple(sc.List, func(c *shell.Simple) {
		words := shell.WordsOf(masked, c)
		if s, ok := g.read(c, words); ok {
			out = append(out, s)
			return
		}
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
		sp := shell.Span{Start: c.Words[0].Span.Start, End: c.Words[len(c.Words)-1].Span.End}
		if n := words[i]; n.Known && literalNumber(n.Text) {
			out = append(out, RunCheckoutSite{Step: x, Text: text[sp.Start:sp.End], Span: sp, NumberText: n.Text, Events: prCodeEvents})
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
		out = append(out, RunCheckoutSite{Step: x, Text: text[sp.Start:sp.End], Span: sp, Number: p, NumberText: v.Text()[p.Span.Start:p.Span.End], Events: row.events})
	})
	return oneUnknown(out)
}

// oneUnknown is out with its Unknown sites taken out when it has a site
// that is not Unknown, and with only the first Unknown site kept when it
// has none: one run whose ref is not known is one gap, and a run that
// is seen to check out a pull request's code already gives a finding.
func oneUnknown(out []RunCheckoutSite) []RunCheckoutSite {
	known := slices.ContainsFunc(out, func(s RunCheckoutSite) bool { return !s.Unknown })
	var kept []RunCheckoutSite
	seen := false
	for _, s := range out {
		if s.Unknown {
			if known || seen {
				continue
			}
			seen = true
		}
		kept = append(kept, s)
	}
	return kept
}

// literalNumber is whether s is the decimal digits of a positive number
// with no leading zero, as a pull request is numbered.
func literalNumber(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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

// gitCheckouts reads, in the order of the commands of a run, a git fetch
// of the ref of a pull request and the git checkout after it of the branch
// the fetch wrote or of FETCH_HEAD; and a git fetch of a value an attacker
// chooses (a commit or a branch of a pull request: headRow) and the git
// checkout after it of the same value or of FETCH_HEAD. Each git fetch
// writes FETCH_HEAD anew, and one into a branch writes that branch anew,
// so only the last fetch of each is read. A git with -C, --git-dir or
// --work-tree works in another repository and is not read.
type gitCheckouts struct {
	step      workflow.Step
	v         workflow.String
	masked    string
	vis       *shell.NameVisibility
	envs      []workflow.Field[workflow.Map[workflow.String]] // the step's, the job's and the workflow's
	fetchHead *fetchedRef                                     // of the last git fetch, when its one refspec is the ref of a pull request
	branches  map[string]fetchedRef                           // by the branch a git fetch wrote
	heads     map[string]fetchedRef                           // by the value an attacker chooses a git fetch fetched (headValue)
	unknown   *fetchedRef                                     // of the last git fetch that had a refspec not known
}

// fetchedRef is the ref of a pull request a git fetch fetched.
type fetchedRef struct {
	text       string        // the git fetch as written
	number     workflow.Part // the ${{ }} of the number; unset for a literal number or a head value
	numberText string        // the ${{ }} of the number or of the head value, or the literal number
	events     []workflow.EventName
	unknown    bool // the refspec is not known: numberText is the refspec as written
}

// exprMark stands for a whole ${{ }} in the text of a refspec.
const exprMark = "\x00"

// fetchValueOptions are the options of git fetch that take a value as the
// next word (commands.json).
var fetchValueOptions = []string{"--upload-pack", "--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--refmap", "--filter", "--negotiation-tip", "--jobs", "--server-option", "-j", "-o"}

// checkoutBranchOptions are the options of git checkout that take a
// branch's name as the next word.
var checkoutBranchOptions = []string{"-b", "-B", "--orphan"}

// read reads the simple command c of words: a git fetch is recorded, and a
// git checkout of what a fetch of the ref of a pull request wrote is a
// site.
func (g *gitCheckouts) read(c *shell.Simple, words []shell.CommandWord) (RunCheckoutSite, bool) {
	sub, args, ok := gitSubcommand(words)
	if !ok {
		return RunCheckoutSite{}, false
	}
	switch sub {
	case "fetch":
		g.fetch(c, words, args)
	case "checkout":
		i, ok := checkoutTarget(words, args)
		if !ok {
			return RunCheckoutSite{}, false
		}
		var f *fetchedRef
		if key, _, ok := g.headValue(c.Words[i]); ok {
			if h, ok := g.heads[key]; ok {
				f = &h
			}
		} else if !words[i].Known {
			f = g.unknown // a ref not known after a fetch of one not known
		} else if ref := words[i].Text; ref == "FETCH_HEAD" {
			f = g.fetchHead
		} else if b, ok := g.branches[strings.TrimPrefix(ref, "refs/heads/")]; ok {
			f = &b
		}
		if f == nil {
			return RunCheckoutSite{}, false
		}
		sp := shell.Span{Start: c.Words[0].Span.Start, End: c.Words[len(c.Words)-1].Span.End}
		return RunCheckoutSite{Step: g.step, Text: f.text, Span: sp, Number: f.number, NumberText: f.numberText, Events: f.events, Unknown: f.unknown}, true
	}
	return RunCheckoutSite{}, false
}

// fetch records the git fetch c whose words after fetch start at args.
func (g *gitCheckouts) fetch(c *shell.Simple, words []shell.CommandWord, args int) {
	var operands []int
	for i := args; i < len(words); i++ {
		w := words[i]
		if !w.Known {
			operands = append(operands, i) // a refspec not known, unless a head value (headValue)
			continue
		}
		if w.Text == "--" {
			for i++; i < len(words); i++ {
				operands = append(operands, i)
			}
			break
		}
		if strings.HasPrefix(w.Text, "-") && w.Text != "-" {
			if slices.Contains(fetchValueOptions, w.Text) {
				i++
			}
			continue
		}
		operands = append(operands, i)
	}
	text := g.v.Text()
	sp := shell.Span{Start: c.Words[0].Span.Start, End: c.Words[len(c.Words)-1].Span.End}
	g.fetchHead = nil
	var refs []*fetchedRef
	if len(operands) > 1 {
		for _, i := range operands[1:] {
			var f *fetchedRef
			dst, known := "", false
			if key, h, ok := g.headValue(c.Words[i]); ok {
				h.text = text[sp.Start:sp.End]
				if g.heads == nil {
					g.heads = map[string]fetchedRef{}
				}
				g.heads[key] = h
				refs = append(refs, &h)
				continue
			}
			if !words[i].Known && g.baseValue(c.Words[i]) {
				refs = append(refs, nil) // the base's ref, given by env
				continue
			}
			if !words[i].Known {
				// a shell variable, a command substitution: the ref it
				// names is not known when the script is read
				u := &fetchedRef{text: text[sp.Start:sp.End], numberText: text[c.Words[i].Span.Start:c.Words[i].Span.End], events: prCodeEvents, unknown: true}
				g.unknown = u
				refs = append(refs, u)
				continue
			}
			f, dst, known = g.refspec(c.Words[i], words[i])
			if f != nil {
				f.text = text[sp.Start:sp.End]
			}
			refs = append(refs, f)
			if !known || dst == "" {
				continue
			}
			if g.branches == nil {
				g.branches = map[string]fetchedRef{}
			}
			if f != nil {
				g.branches[dst] = *f
			} else {
				delete(g.branches, dst)
			}
		}
	}
	if len(refs) == 1 {
		g.fetchHead = refs[0]
	}
}

// refspec reads the refspec sw (cw its words' text) of a git fetch: the
// ref of a pull request it fetches, when its source is one, and the
// branch it writes, when the destination is known (dst "" for none).
func (g *gitCheckouts) refspec(sw shell.Word, cw shell.CommandWord) (f *fetchedRef, dst string, known bool) {
	t, exprs, ok := markedWord(g.v, g.masked, sw, cw)
	if !ok {
		return nil, "", false
	}
	t = strings.TrimPrefix(t, "+")
	src, dst, _ := strings.Cut(t, ":")
	known = !strings.Contains(dst, exprMark)
	dst = strings.TrimPrefix(dst, "refs/heads/")
	n, ok := pullRefNumber(src)
	if !ok {
		return nil, dst, known
	}
	switch {
	case literalNumber(n):
		return &fetchedRef{numberText: n, events: prCodeEvents}, dst, known
	case n == exprMark: // the first ${{ }} of the word, as src starts it
		p := exprs[0]
		if p.Tree == nil {
			return nil, dst, known
		}
		pth, ok := expr.AccessPath(p.Tree)
		if !ok {
			return nil, dst, known
		}
		row, ok := numberRow(pth)
		if !ok {
			return nil, dst, known
		}
		return &fetchedRef{number: p, numberText: g.v.Text()[p.Span.Start:p.Span.End], events: row.events}, dst, known
	}
	return nil, dst, known
}

// pullRefNumber is the <n> of the ref of a pull request src names in a
// refspec: pull/<n>/head, refs/pull/<n>/head, or the /merge of either.
func pullRefNumber(src string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(src, "refs/"), "pull/")
	if !ok {
		return "", false
	}
	n, kind, ok := strings.Cut(rest, "/")
	if !ok || n == "" || (kind != "head" && kind != "merge") {
		return "", false
	}
	return n, true
}

// markedWord is the text of the word sw, whose text in masked is cw, with
// each ${{ }} of v in it as exprMark, and those ${{ }} in order. A word
// with a backslash in it, whose text is not the bytes of its parts, or a
// ${{ }} split across its parts, is not read.
func markedWord(v workflow.String, masked string, sw shell.Word, cw shell.CommandWord) (string, []workflow.Part, bool) {
	if !cw.Known {
		return "", nil, false
	}
	var b strings.Builder
	var exprs []workflow.Part
	for _, sp := range sw.Parts {
		raw := masked[sp.Span.Start:sp.Span.End]
		if strings.Contains(raw, "\\") {
			return "", nil, false
		}
		at := sp.Span.Start
		for _, p := range v.Parts {
			if !p.Expr || p.Span.End <= sp.Span.Start || p.Span.Start >= sp.Span.End {
				continue
			}
			if p.Span.Start < sp.Span.Start || p.Span.End > sp.Span.End {
				return "", nil, false
			}
			b.WriteString(masked[at:p.Span.Start])
			b.WriteString(exprMark)
			exprs = append(exprs, p)
			at = p.Span.End
		}
		b.WriteString(masked[at:sp.Span.End])
	}
	return b.String(), exprs, true
}

// gitSubcommand is the subcommand of the git words run, after the wrappers
// shell.LookupCommand takes off and git's own options, and the index of
// the word after it. A git with -C, --git-dir or --work-tree is not read.
func gitSubcommand(words []shell.CommandWord) (string, int, bool) {
	m := shell.LookupCommand(words)
	i := m.Command
	if i < 0 || i >= len(words) || !words[i].Known || path.Base(words[i].Text) != "git" {
		return "", 0, false
	}
	for i++; i < len(words); i++ {
		w := words[i]
		if !w.Known {
			return "", 0, false
		}
		if !strings.HasPrefix(w.Text, "-") {
			return w.Text, i + 1, true
		}
		switch {
		case w.Text == "-C", strings.HasPrefix(w.Text, "--git-dir"), strings.HasPrefix(w.Text, "--work-tree"):
			return "", 0, false
		case w.Text == "-c", w.Text == "--config-env", w.Text == "--namespace":
			i++ // its value
		}
	}
	return "", 0, false
}

// checkoutTarget is the index of the word of the branch or commit the git
// checkout of words, whose words after checkout start at args, switches
// the work tree to: its first operand before --, when no operand follows
// it. git checkout <tree-ish> [--] <pathspec>... takes only the paths it
// names from the commit and leaves HEAD and the rest of the tree as they
// were (git-checkout(1), "git checkout [-f|--ours|--theirs|-m|--conflict=<style>]
// [<tree-ish>] [--] <pathspec>..."), so it is not one. An option not known
// before the operand is not read.
func checkoutTarget(words []shell.CommandWord, args int) (int, bool) {
	at := -1
	for i := args; i < len(words); i++ {
		w := words[i]
		if at >= 0 {
			return 0, false // a pathspec, after -- or not
		}
		if w.Known && w.Text == "--" {
			return 0, false // pathspecs only, or a pathspec after the operand
		}
		if w.Known && strings.HasPrefix(w.Text, "-") && w.Text != "-" {
			if slices.Contains(checkoutBranchOptions, w.Text) {
				i++
			}
			continue
		}
		at = i
	}
	return at, at >= 0
}

// headValue is the value an attacker chooses that the word sw of a run is
// (headRow): one whole ${{ }} of it, quoted or not, or one whole parameter
// $NAME or ${NAME} that no assignment of the script before it sets
// (shell.NameVisibility) and whose value the env of the step, of the job
// or of the workflow, the first that has NAME, gives as one whole ${{ }}
// of it. The runner passes env to the shell as environment variables,
// whose names differ in case on Linux and macOS, so NAME is looked up in
// its case. key is the row the value is, the same for each spelling.
func (g *gitCheckouts) headValue(sw shell.Word) (key string, f fetchedRef, ok bool) {
	if p, ok := wholeExpr(g.v, sw); ok {
		return headExpr(p, g.v.Text())
	}
	x, ok := g.envValue(sw)
	if !ok || len(x.Parts) != 1 || !x.Parts[0].Expr {
		return "", fetchedRef{}, false
	}
	return headExpr(x.Parts[0], x.Text())
}

// envValue is the value of env that the word sw of a run is: one whole
// parameter $NAME or ${NAME} that no assignment of the script before it
// sets (shell.NameVisibility), looked up in its case in the env of the
// step, of the job or of the workflow, the first that has NAME.
func (g *gitCheckouts) envValue(sw shell.Word) (workflow.String, bool) {
	if len(sw.Parts) != 1 || sw.Parts[0].Kind != shell.PartParam || g.vis == nil {
		return workflow.String{}, false
	}
	sp := sw.Parts[0]
	for _, a := range g.vis.Reaching(sp.Name, sp.Span) {
		if !a.Before {
			return workflow.String{}, false // the script sets it
		}
	}
	name := sp.Name.String()
	for _, e := range g.envs {
		if e.Status == workflow.Dynamic {
			return workflow.String{}, false
		}
		if e.Status != workflow.Present {
			continue
		}
		i := slices.IndexFunc(e.Value.Entries, func(x workflow.Entry[workflow.String]) bool { return x.Key.AsString() == name })
		if i < 0 {
			continue
		}
		x := e.Value.Entries[i]
		if x.Value.Status != workflow.Present {
			return workflow.String{}, false
		}
		return x.Value.Value, true
	}
	return workflow.String{}, false
}

// baseValue is whether the word sw of a run is a variable of env whose
// value is known not to name the code of a pull request: text with no
// ${{ }}, or one whole ${{ }} of a ref of the base (baseRefs), which the
// author of a pull request does not choose.
func (g *gitCheckouts) baseValue(sw shell.Word) bool {
	x, ok := g.envValue(sw)
	if !ok {
		return false
	}
	if !slices.ContainsFunc(x.Parts, func(p workflow.Part) bool { return p.Expr }) {
		return true
	}
	if len(x.Parts) != 1 || x.Parts[0].Tree == nil {
		return false
	}
	pth, ok := expr.AccessPath(x.Parts[0].Tree)
	return ok && slices.ContainsFunc(baseRefs, func(r []string) bool { return match(pth, r) })
}

// headExpr is the value an attacker chooses that the ${{ }} p, in the text
// text, is (headRow).
func headExpr(p workflow.Part, text string) (string, fetchedRef, bool) {
	if p.Tree == nil {
		return "", fetchedRef{}, false
	}
	pth, ok := expr.AccessPath(p.Tree)
	if !ok {
		return "", fetchedRef{}, false
	}
	row, ok := headRow(pth)
	if !ok {
		return "", fetchedRef{}, false
	}
	return strings.Join(row.path, "."), fetchedRef{numberText: text[p.Span.Start:p.Span.End], events: row.events}, true
}

// headRow is the row of treeRefs that path is when it names a commit or a
// branch of a pull request (github.event.pull_request.head.sha, head.ref,
// github.head_ref), which git fetch can fetch and git checkout switch to;
// the number of a pull request is not one.
func headRow(path []expr.PathElem) (treeRef, bool) {
	row, ok := matchRow(path, analysis.CheckoutInputRef)
	if !ok || isNumber(path) || (row.kind != refCommit && row.kind != refBranch) {
		return treeRef{}, false
	}
	return row, true
}
