package lint

import (
	"encoding/json"
	"slices"
	"testing"
)

type secretArgs struct {
	Secret  string   `json:"secret,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
}

func (a secretArgs) KindID() FindingKindID { return FindingKindID{} }
func (a secretArgs) Detected() string      { return "x" }
func (a secretArgs) MarshalJSON() ([]byte, error) {
	type plain secretArgs
	return json.Marshal(plain(a))
}

// TestNamedPrivateKeys: a finding about named secrets has those of them
// that are private keys, in any case; * and a finding that names none have
// every private key of the job.
func TestNamedPrivateKeys(t *testing.T) {
	keys := []string{"APP_PRIVATE_KEY", "deploy_key"}
	for _, c := range []struct {
		args FindingArgs
		want []string
	}{
		{nil, keys},
		{secretArgs{}, keys},
		{secretArgs{Secret: "NPM_TOKEN"}, nil},
		{secretArgs{Secret: "DEPLOY_KEY"}, []string{"deploy_key"}},
		{secretArgs{Secrets: []string{"APP_PRIVATE_KEY", "NPM_TOKEN"}}, []string{"APP_PRIVATE_KEY"}},
		{secretArgs{Secrets: []string{"*"}}, keys},
	} {
		if got := namedPrivateKeys(c.args, keys); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.args, got, c.want)
		}
	}
}

func TestJobOfKeyPath(t *testing.T) {
	for _, c := range []struct {
		path, job string
		ok        bool
	}{
		{"jobs.j.steps[app].with.private-key", "j", true},
		{"jobs.build_1", "build_1", true},
		{`jobs["a.b"].steps[0]`, "a.b", true},
		{"on.pull_request_target", "", false},
		{"runs.steps[0]", "", false},
	} {
		if j, ok := jobOfKeyPath(c.path); j != c.job || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.path, j, ok, c.job, c.ok)
		}
	}
}
