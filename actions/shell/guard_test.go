package shell

import "testing"

// TestLineGuard reads whether $T holds no line break at the last command of
// each script, which writes it.
func TestLineGuard(t *testing.T) {
	const w = "\necho \"t=$T\" >> \"$GITHUB_OUTPUT\""
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"if ! [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then\n  echo bad >&2\n  exit 1\nfi" + w, true},
		{"if ! [[ $T =~ ^[1-9][0-9]*$ ]]; then exit; fi" + w, true},
		{"[[ \"${T}\" =~ ^([0-9]+|x[a-f0-9]{2})$ ]] || exit 1" + w, true},
		{"[[ $T =~ ^[[:alnum:]_\\-]+$ ]] || { echo bad; exit 2; }" + w, true},
		{"[[ $T =~ ^v[0-9]+\\.[0-9]+$ ]] || exit 1\necho \"$T\"; echo \"${T}\"" + w, true},
		// near misses
		{"if [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then exit 1; fi" + w, false},     // not negated
		{"if ! ! [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then exit 1; fi" + w, false}, // negated twice
		{"! [[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},
		{"[[ $T =~ ^[0-9]+$ ]] && exit 1" + w, false},
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then echo bad; fi" + w, false},                             // no exit
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then exit 1; else :; fi" + w, false},                       // an else
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then (exit 1); fi" + w, false},                             // exit in a subshell
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1 &" + w, false},                                         // in the background
		{"[[ $T =~ ^[0-9]+ ]] || exit 1" + w, false},                                            // not anchored at the end
		{"[[ $T =~ [0-9]+$ ]] || exit 1" + w, false},                                            // not anchored at the start
		{"[[ $T =~ ^a|b$ ]] || exit 1" + w, false},                                              // | outside a group
		{"[[ $T =~ ^.+$ ]] || exit 1" + w, false},                                               // . matches a line break
		{"[[ $T =~ ^[^x]+$ ]] || exit 1" + w, false},                                            // negated bracket
		{"[[ $T =~ ^[[:space:]a]+$ ]] || exit 1" + w, false},                                    // [[:space:]]
		{"[[ $T =~ ^\\s+$ ]] || exit 1" + w, false},                                             // \s
		{"[[ $T =~ ^[0-9]+\\$ ]] || exit 1" + w, false},                                         // the $ escaped
		{"[[ $T =~ \"^[0-9]+$\" ]] || exit 1" + w, false},                                       // quoted: matched as a string
		{"[[ $T =~ $re ]] || exit 1" + w, false},                                                // not written out
		{"[[ $T =~ ^[0-9]+$ && -n $U ]] || exit 1" + w, false},                                  // not alone
		{"[[ $U =~ ^[0-9]+$ ]] || exit 1" + w, false},                                           // another variable
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\nT=$'1\\nX=1'" + w, false},                             // set again
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\nread -r T < f" + w, false},                            // read again
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\neval \"$C\"" + w, false},                              // eval
		{"f() { T=$'\\n'; }\n[[ $T =~ ^[0-9]+$ ]] || exit 1\nf" + w, false},                     // a function sets it
		{"trap 'T=x' DEBUG\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},                         // a trap
		{"exit() { :; }\nif ! [[ $T =~ ^[0-9]+$ ]]; then\nexit 1\nfi" + w, false},               // exit a function
		{"function exit { :; }\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},                     // exit a function
		{"shopt -s expand_aliases\nalias exit=true\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false}, // an alias
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\necho \"t=${T:-$'\\n'}\" >> \"$GITHUB_OUTPUT\"", false},
	} {
		s := Parse(tc.script)
		gs := LineGuards(tc.script, s.List)
		name, _ := NameOf("T")
		if got := LineGuardHolds(gs, s.List, name, s.List[len(s.List)-1]); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.script, got, tc.want)
		}
	}
}

// TestRegexLineFree reads regular expressions alone.
func TestRegexLineFree(t *testing.T) {
	for re, want := range map[string]bool{
		"^[1-9][0-9]*$":       true,
		"^[a-z]{1,3}-?[0-9]$": true,
		"^(a|b)+$":            true,
		"^[[:digit:]]+$":      true,
		"^a\\.b$":             true,
		"^$":                  true,
		"^a$|^b$":             false,
		"^(a$":                false,
		"^a)$":                false,
		"^[]a]$":              false,
		"^[a$":                false,
		"^[[:cntrl:]]$":       false,
		"^a\\nb$":             false,
		"^a b$":               false,
		"^a\\\\$":             true, // a backslash, then the end
		"^a\\$":               false,
	} {
		if got := regexLineFree(re); got != want {
			t.Errorf("%q: %v, want %v", re, got, want)
		}
	}
}
