package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// exprSpellings rewrite the inside of a ${{ }} to another spelling with the
// same meaning: the runner's lexer skips white space between tokens
// (LexicalAnalyzer.cs), a['b'] is a.b (contexts.md), and the names of
// contexts and the keys of dictionaries but env are looked up with
// OrdinalIgnoreCase (ExpressionParser.cs, DictionaryContextData.cs).
var exprSpellings = []struct {
	name string
	// quoted: the spelling writes a ', which a single-quoted YAML scalar
	// would have to double
	quoted  bool
	rewrite func(toks []exprToken) string
}{
	{"spaces", false, func(toks []exprToken) string {
		var b strings.Builder
		for i, t := range toks {
			b.WriteString(t.space)
			if i > 0 && t.space == "" && (t.text == "." || t.text == "(" && toks[i-1].ident || toks[i-1].text == ".") {
				b.WriteString(" ")
			}
			b.WriteString(t.text)
		}
		return b.String()
	}},
	{"index", true, func(toks []exprToken) string {
		var b strings.Builder
		for i := 0; i < len(toks); i++ {
			if t := toks[i]; t.text == "." && i > 0 && i+1 < len(toks) && toks[i+1].ident && (toks[i-1].ident || toks[i-1].text == "]" || toks[i-1].text == ")") {
				b.WriteString(t.space + toks[i+1].space + "['" + toks[i+1].text + "']")
				i++
				continue
			}
			b.WriteString(toks[i].space + toks[i].text)
		}
		return b.String()
	}},
	{"case", false, func(toks []exprToken) string {
		var b strings.Builder
		root := "" // the context of the keys that follow
		for i, t := range toks {
			key := i > 0 && toks[i-1].text == "."
			if t.ident && !key {
				root = t.text
			}
			// a name of a context, or a key after . but not one of env,
			// which a Linux runner reads case-sensitively
			// (CaseSensitiveDictionaryContextData); not a function or
			// true, false and null
			if t.ident && (i+1 == len(toks) || toks[i+1].text != "(") && (key && !strings.EqualFold(root, "env") || !key && !slices.Contains([]string{"true", "false", "null", "NaN", "Infinity"}, t.text)) {
				b.WriteString(t.space + strings.ToUpper(t.text))
				continue
			}
			b.WriteString(t.space + t.text)
		}
		return b.String()
	}},
}

// exprToken is a token of an expression as far as exprSpellings need: a
// name (ident), a string, a number, or one other character; white space
// is dropped.
type exprToken struct {
	space string // the white space before
	text  string
	ident bool
}

func exprTokens(s string) []exprToken {
	var out []exprToken
	space := 0
	for i := 0; i < len(s); {
		c := s[i]
		j := i + 1
		ident := false
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
			continue
		case c == '\'':
			for j < len(s) && (s[j] != '\'' || j+1 < len(s) && s[j+1] == '\'') {
				if s[j] == '\'' {
					j++
				}
				j++
			}
			j = min(j+1, len(s))
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			for j < len(s) && (isIdentByte(s[j]) || s[j] == '-') {
				j++
			}
			ident = true
		case c >= '0' && c <= '9' || c == '.' && j < len(s) && s[j] >= '0' && s[j] <= '9' && (len(out) == 0 || !out[len(out)-1].ident && out[len(out)-1].text != "]" && out[len(out)-1].text != ")"):
			for j < len(s) && (isIdentByte(s[j]) || s[j] == '.' || (s[j] == '+' || s[j] == '-') && (s[j-1] == 'e' || s[j-1] == 'E')) {
				j++
			}
		}
		out = append(out, exprToken{s[space:i], s[i:j], ident})
		i, space = j, j
	}
	return out
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// respell is text with the inside of every ${{ }} rewritten by rewrite,
// where both parse; with quoted, not inside a line that has a ' before the ${{,
// which may be a single-quoted YAML scalar. The number of lines stays.
func respell(text string, quoted bool, rewrite func([]exprToken) string) string {
	segs, _ := expr.Scan(text)
	var b strings.Builder
	for _, g := range segs {
		s := text[g.Span.Start:g.Span.End]
		inner := text[g.Inner.Start:g.Inner.End]
		if !g.Expr || g.Inner.End+2 != g.Span.End || strings.ContainsAny(inner, "\n\r") {
			b.WriteString(s)
			continue
		}
		if quoted && strings.Contains(text[strings.LastIndex(text[:g.Span.Start], "\n")+1:g.Span.Start], "'") {
			b.WriteString(s)
			continue
		}
		toks := exprTokens(inner)
		out := rewrite(toks)
		if len(toks) > 0 {
			out += inner[len(strings.TrimRightFunc(inner, unicode.IsSpace)):]
		}
		if _, errs := expr.Parse(inner); len(errs) > 0 {
			b.WriteString(s)
			continue
		}
		if _, errs := expr.Parse(out); len(errs) > 0 {
			b.WriteString(s)
			continue
		}
		b.WriteString("${{" + out + "}}")
	}
	return b.String()
}

// TestExprSpellingSameFindings rewrites every ${{ }} of every example to
// each of exprSpellings and checks that every rule and quality rule reports
// the same findings and inconclusive places (rule, kind, file, line, the
// kind of the fix): a rule reads an expression from its tree, not from its
// text. The fixed files are not compared: a fix may copy the expression.
func TestExprSpellingSameFindings(t *testing.T) {
	reg, err := lint.NewRegistry(All(), Quality()...)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	rewritten := make([]int, len(exprSpellings))
	for _, m := range allMetas() {
		for _, e := range metaExamples(m) {
			key := e.Name.String() + "\x00" + e.Text
			if seen[key] {
				continue
			}
			seen[key] = true
			var want []string
			for i, s := range exprSpellings {
				re := e
				re.Text = respell(e.Text, s.quoted, s.rewrite)
				re.Others = slices.Clone(e.Others)
				changed := re.Text != e.Text
				for j := range re.Others {
					re.Others[j].Text = respell(re.Others[j].Text, s.quoted, s.rewrite)
					changed = changed || re.Others[j].Text != e.Others[j].Text
				}
				if !changed {
					continue
				}
				rewritten[i]++
				if want == nil {
					want = spellingSummary(t, reg, e)
				}
				t.Run(e.Name.String()+"/"+s.name, func(t *testing.T) {
					if got := spellingSummary(t, reg, re); !slices.Equal(got, want) {
						t.Errorf("with the expressions spelled as %s\ngot  %q\nwant %q", s.name, got, want)
					}
				})
			}
		}
	}
	for i, s := range exprSpellings {
		if rewritten[i] == 0 {
			t.Errorf("no example has an expression to spell as %s", s.name)
		}
	}
}

// spellingSummary are the findings, quality findings and inconclusive
// places of e as in shellRunSummary, without the fixed files.
func spellingSummary(t *testing.T, reg *lint.Registry, e lint.Example) []string {
	t.Helper()
	in, err := e.Inputs()
	if err != nil {
		t.Fatal(err)
	}
	text := map[facts.InputPath]string{e.Name: e.Text}
	for _, o := range e.Others {
		text[o.Name] = o.Text
	}
	line := func(l lint.Location) string {
		return fmt.Sprintf("%s:%d", l.File.Input, strings.Count(text[l.File.Input][:min(l.Span.Start, len(text[l.File.Input]))], "\n")+1)
	}
	rep := lint.Run(context.Background(), in, reg, exampleStore(t, e))
	var out []string
	for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
		fix := ""
		if f.Fix != nil {
			fix = f.Fix.KindID.String()
		}
		out = append(out, fmt.Sprintf("finding %s %s %s %s", f.Rule, f.Args.KindID(), line(f.Location), fix))
	}
	for _, f := range rep.QualityFindings {
		out = append(out, fmt.Sprintf("quality %s %s %s", f.Rule, f.Args.KindID(), line(f.Location)))
	}
	for _, p := range rep.FindingsWith(lint.CertaintyInconclusive) {
		out = append(out, fmt.Sprintf("inconclusive %s %s %s", p.Rule, p.InconclusiveKind, line(p.Location)))
	}
	slices.Sort(out)
	return out
}

func TestRespell(t *testing.T) {
	for _, c := range []struct{ spelling, in, want string }{
		{"spaces", "x: ${{ github.event.issue.title }}", "x: ${{ github . event . issue . title }}"},
		{"spaces", "if: ${{ always() && x.y }}", "if: ${{ always () && x . y }}"},
		{"index", "run: echo ${{ github.event.issue.title }}", "run: echo ${{ github['event']['issue']['title'] }}"},
		{"index", "run: echo '${{ github.event.issue.title }}'", "run: echo '${{ github.event.issue.title }}'"},
		{"index", "x: ${{ a.b[0].c && 1.5 > 0 }}", "x: ${{ a['b'][0]['c'] && 1.5 > 0 }}"},
		{"case", "x: ${{ contains(github.event.true, 'a.b') || null }}", "x: ${{ contains(GITHUB.EVENT.TRUE, 'a.b') || null }}"},
		{"case", "x: ${{ fromJSON(env.db).password || secrets.db }}", "x: ${{ fromJSON(ENV.db).password || SECRETS.DB }}"},
	} {
		for _, s := range exprSpellings {
			if s.name == c.spelling {
				if got := respell(c.in, s.quoted, s.rewrite); got != c.want {
					t.Errorf("%s: respell(%q) = %q, want %q", s.name, c.in, got, c.want)
				}
			}
		}
	}
}
