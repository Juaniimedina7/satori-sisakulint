package shell

import (
	"os/exec"
	"strings"
	"testing"
)

// errexitCases are scripts with one command cmd, whether bash exits when it
// fails there, and whether the shell starts with errexit on. TestErrexitBash
// runs each answered row with cmd as { false; echo R; }: bash prints R
// where it does not exit (bashref, "The Set Builtin", -e).
var errexitCases = []struct {
	script string
	on     bool
	want   Errexit
}{
	{"cmd", true, ErrexitOn},
	{"cmd || true", true, ErrexitOff},        // the left of ||
	{"cmd && x", true, ErrexitOff},           // the left of &&
	{"true && cmd", true, ErrexitOn},         // the last of && runs with it
	{"if cmd; then :; fi", true, ErrexitOff}, // the condition of if
	{"if :; then cmd; fi", true, ErrexitOn},  // after then
	{"if false; then :; elif cmd; then :; fi", true, ErrexitOff},
	{"while cmd; do break; done", true, ErrexitOff}, // the condition of while
	{"until cmd; do :; done", true, ErrexitOff},     // the condition of until
	{"! cmd", true, ErrexitOff},                     // after !
	{"cmd | cat", true, ErrexitOn},                  // its child exits; the pipeline's status is cat's
	{"set +e\ncmd", true, ErrexitOff},
	{"set +e; set -e\ncmd", true, ErrexitOn},
	{"set +o errexit\ncmd", true, ErrexitOff},
	{"set -o errexit\ncmd", false, ErrexitOn},
	{"set -eo pipefail\ncmd", false, ErrexitOn},
	{"set -x -- -e\ncmd", false, ErrexitOff}, // -e is a positional parameter
	{"cmd", false, ErrexitOff},               // a shell without -e (bash {0})
	{"f() { cmd; }\nf", true, ErrexitOn},     // a function's body, called with it on
	{"f() { cmd; }\nf || true", true, ErrexitOff},
	{"f() { cmd; }\nset +e\nf", true, ErrexitOff},
	{"(cmd)", true, ErrexitOn}, // a subshell
	{"(set +e; cmd)", true, ErrexitOff},
	{"(set +e); cmd", true, ErrexitOn}, // the subshell's set does not come back
	{"if (cmd); then :; fi", true, ErrexitOff},
	{"set +e | cat\ncmd", true, ErrexitOn},
	// not known
	{"set $o\ncmd", true, ErrexitUnknown},
	{"set -o $o\ncmd", true, ErrexitUnknown},
	{"eval \"$c\"\ncmd", true, ErrexitUnknown},
	{"$c\ncmd", true, ErrexitUnknown},
	{"if [ -n \"$a\" ]; then set +e; fi\ncmd", true, ErrexitUnknown},
	{"f() { set +e; }\nf\ncmd", true, ErrexitUnknown},
	{"f() { cmd; }\nf\nset +e\nf", true, ErrexitUnknown}, // called with both
	{"f() { cmd; }", true, ErrexitUnknown},               // never called
	{"echo \"$(cmd)\"", true, ErrexitUnknown},            // in $( )
}

// errexitCmd is the simple command whose command word is cmd.
func errexitCmd(script string, s *Script) *Simple {
	var out *Simple
	WalkSimple(s.List, func(x *Simple) {
		if len(x.Words) > 0 {
			if n, ok := Literal(script, x.Words[0]); ok && n == "cmd" {
				out = x
			}
		}
	})
	return out
}

func TestErrexit(t *testing.T) {
	for _, tc := range errexitCases {
		s := Parse(tc.script)
		got := Errexits(tc.script, s, tc.on).At(errexitCmd(tc.script, s))
		if got != tc.want {
			t.Errorf("%q (on %v): %v, want %v", tc.script, tc.on, got, tc.want)
		}
	}
}

// TestErrexitBash runs the answered rows of errexitCases with bash.
func TestErrexitBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	for _, tc := range errexitCases {
		if tc.want == ErrexitUnknown {
			continue
		}
		script := strings.ReplaceAll(tc.script, "cmd", "{ false; echo R; }")
		args := []string{"--noprofile", "--norc"}
		if tc.on {
			args = append(args, "-e")
		}
		out, _ := exec.Command(bash, append(args, "-c", script)...).Output()
		if exits := !strings.Contains(string(out), "R"); exits != (tc.want == ErrexitOn) {
			t.Errorf("%q (on %v): bash exits %v, want %v", tc.script, tc.on, exits, tc.want)
		}
	}
}

func TestShellErrexit(t *testing.T) {
	for _, tc := range []struct {
		shell     string
		on, known bool
	}{
		{"", true, true},
		{"bash", true, true},
		{"sh", true, true},
		{"bash {0}", false, true},
		{"bash --noprofile --norc {0}", false, true},
		{"bash --noprofile --norc -eo pipefail {0}", true, true},
		{"bash -o errexit {0}", true, true},
		{"sh -e {0}", true, true},
		{"pwsh", false, false},
		{"python {0}", false, false},
	} {
		on, known := ShellErrexit(tc.shell)
		if on != tc.on || known != tc.known {
			t.Errorf("%q: %v %v, want %v %v", tc.shell, on, known, tc.on, tc.known)
		}
	}
}
