package rules

import (
	"slices"
	"testing"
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
