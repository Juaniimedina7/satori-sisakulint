package rules

import (
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

func TestPrivateKeyInSecrets(t *testing.T) {
	got := qualityKinds(t, PrivateKeyInSecretsID, `on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/create-github-app-token@v2
        with: {app-id: 1, private-key: "${{ secrets.APP_KEY }}"}
  b:
    runs-on: x
    steps:
      - uses: Actions/Create-GitHub-App-Token@v2
        with: {app-id: 1, private-key: "${{ secrets['K'] }}"}
  c:
    runs-on: x
    steps:
      - uses: actions/create-github-app-token-malicious@v2
        with: {app-id: 1, private-key: "${{ secrets.APP_KEY }}"}
      - uses: actions/create-github-app-token@v2
        with: {app-id: 1, private-key: "${{ vars.KEY }}"}
      - uses: actions/create-github-app-token@v2
        with: {app-id: 1, private-key: "${{ secrets.GITHUB_TOKEN }}"}
      - uses: actions/create-github-app-token@v2
        with: {app-id: 1, client-id: "${{ secrets.APP_KEY }}"}
      - uses: other/action@v1
        with: {private-key: "${{ secrets.APP_KEY }}"}
`)
	want := []string{
		"private-key-in-secrets.app-token: a step of the job a passes a secret to private-key of actions/create-github-app-token",
		"private-key-in-secrets.app-token: a step of the job b passes a secret to private-key of actions/create-github-app-token",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

// TestPrivateKeyInSecretsSSHKey holds ssh-key of actions/checkout and
// ssh-private-key of webfactory/ssh-agent, whose action.yml describe each
// as a private SSH key, to the kind ssh-key: the name of the action is
// compared whole, and a value that is not a secret is not reported.
func TestPrivateKeyInSecretsSSHKey(t *testing.T) {
	got := qualityKinds(t, PrivateKeyInSecretsID, `on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with: {ssh-key: "${{ secrets.DEPLOY_KEY }}"}
      - uses: webfactory/ssh-agent@v0.9.1
        with: {ssh-private-key: "${{ secrets.SSH_KEY }}"}
      - uses: actions/create-github-app-token@v2
        with: {app-id: 1, private-key: "${{ secrets.APP_KEY }}"}
  b:
    runs-on: x
    steps:
      - uses: Actions/Checkout@v4
        with: {ssh-key: "${{ secrets['DEPLOY_KEY'] }}"}
      - uses: WebFactory/SSH-Agent@v0.9.1
        with: {ssh-private-key: "${{ secrets['SSH_KEY'] }}"}
  c:
    runs-on: x
    steps:
      - uses: actions/checkout-malicious@v4
        with: {ssh-key: "${{ secrets.DEPLOY_KEY }}"}
      - uses: webfactory/ssh-agent-x@v0.9.1
        with: {ssh-private-key: "${{ secrets.SSH_KEY }}"}
      - uses: actions/checkout@v4
        with: {ssh-key: "${{ vars.DEPLOY_KEY }}"}
      - uses: webfactory/ssh-agent@v0.9.1
        with: {ssh-private-key: "-----BEGIN OPENSSH PRIVATE KEY-----"}
      - uses: actions/checkout@v4
        with: {token: "${{ secrets.PAT }}", ssh-private-key: "${{ secrets.SSH_KEY }}"}
      - uses: webfactory/ssh-agent@v0.9.1
        with: {ssh-key: "${{ secrets.SSH_KEY }}"}
`)
	want := []string{
		"private-key-in-secrets.ssh-key: a step of the job a passes a secret to ssh-key of actions/checkout",
		"private-key-in-secrets.ssh-key: a step of the job a passes a secret to ssh-private-key of webfactory/ssh-agent",
		"private-key-in-secrets.app-token: a step of the job a passes a secret to private-key of actions/create-github-app-token",
		"private-key-in-secrets.ssh-key: a step of the job b passes a secret to ssh-key of actions/checkout",
		"private-key-in-secrets.ssh-key: a step of the job b passes a secret to ssh-private-key of webfactory/ssh-agent",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

// TestPrivateKeyInSecretsUndetected holds the forms the rule declares it
// misses to their examples: each form is declared with an example, and the
// rule reports nothing on the example.
func TestPrivateKeyInSecretsUndetected(t *testing.T) {
	m := PrivateKeyInSecrets.(lint.ExampledQualityRule).ExampledQualityMeta()
	forms := map[string][]lint.Example{}
	for _, f := range m.UndetectedForms {
		forms[f.ID.String()] = f.Examples
	}
	for _, id := range []string{"key-file-run", "other-action-key", "remote-callee"} {
		exs := forms[id]
		if len(exs) == 0 {
			t.Errorf("%s: no example", id)
		}
		for _, ex := range exs {
			if got := qualityKinds(t, PrivateKeyInSecretsID, ex.Text); len(got) != 0 {
				t.Errorf("%s: %v", ex.Name, got)
			}
		}
	}
}
