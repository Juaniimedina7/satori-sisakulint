package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// PrivateKeyInSecrets is the quality rule private-key-in-secrets: a step
// whose private key input reads a secret, so a private key that does not
// expire sits in the repository's secrets: private-key of
// actions/create-github-app-token, ssh-key of actions/checkout and
// ssh-private-key of webfactory/ssh-agent (the table privateKeyInputs of
// the package ir).
// The name of the secret is not read: the input is the private key,
// whatever the secret is named.
var PrivateKeyInSecrets lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.PrivateKeyInSecretsReader](privateKeyInSecrets{}, ir.PrivateKeyInSecretsView))

// PrivateKeyInSecretsID is the ID of private-key-in-secrets.
var PrivateKeyInSecretsID = lint.MustRuleID("private-key-in-secrets")

type privateKeyInSecrets struct{}

func (privateKeyInSecrets) QualityMeta() lint.QualityMeta { return privateKeyInSecretsMeta }

func (privateKeyInSecrets) Check(_ context.Context, c *lint.RuleContext, v ir.PrivateKeyInSecretsReader) error {
	for _, s := range v.AppKeySecrets() {
		var args lint.FindingArgs = PrivateKeyInSecretsSSHKey{Job: s.Job(), Action: s.Action(), Input: s.Input()}
		if s.Action() == "actions/create-github-app-token" {
			args = PrivateKeyInSecretsAppToken{Job: s.Job()}
		}
		c.Report(lint.FindingDraft{Location: c.At(s.At()), Args: args})
	}
	return nil
}

var privateKeyInSecretsMeta = lint.QualityMeta{
	ID:       PrivateKeyInSecretsID,
	Problem:  "a step passes a secret to private-key of actions/create-github-app-token, ssh-key of actions/checkout or ssh-private-key of webfactory/ssh-agent, so a private key that does not expire is kept in the secrets of the repository or the organization",
	Expected: "a private key is kept where a workflow does not read it whole, such as a key management service that signs the JWT of a GitHub App, or a token that expires is used in place of an SSH key",
	Citations: []lint.Citation{
		lint.MustCitation("https://github.com/actions/create-github-app-token#private-key"),
		lint.MustCitation("https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps"),
		lint.MustCitation("https://github.com/actions/checkout/blob/main/action.yml"),
		lint.MustCitation("https://github.com/webfactory/ssh-agent/blob/master/action.yml"),
	},
	Targets: []lint.InputKind{lint.InputKindWorkflow},
	UndetectedForms: withRemoteCallee([]lint.UndetectedForm{
		{ID: lint.MustUndetectedFormID("key-file-run"), Text: "a run step that writes a secret to a key file and reads the file, such as echo \"$KEY\" > key.pem followed by openssl, ssh -i or a signer of a JWT: the rule reads only the private key inputs of the actions it knows, and does not read what a run does with a secret", Disposition: lint.Todo(lint.NeedSameFile)},
		{ID: lint.MustUndetectedFormID("other-action-key"), Text: "a secret in the private key input of an action other than actions/create-github-app-token, actions/checkout and webfactory/ssh-agent, such as key of shimataro/ssh-key-action: the rule reads only private-key, ssh-key and ssh-private-key of those three actions", Disposition: lint.Todo(lint.NeedSameFile)},
	}),
	FindingKinds: []lint.QualityFindingKind{{FindingText: textPrivateKeyInSecretsAppToken}, {FindingText: textPrivateKeyInSecretsSSHKey}},
	// Keeping the key in secrets is how the action's README shows it, and
	// a key management service is a choice of operation: the rule runs for
	// those whose policy asks for one.
	DefaultRun: lint.DefaultRunNamed(),
}
