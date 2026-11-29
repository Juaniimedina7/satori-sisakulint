package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// PrivateKeyInSecrets is the quality rule private-key-in-secrets: a step
// of actions/create-github-app-token whose private-key reads a secret, so
// the private key of the GitHub App, which does not expire, sits in the
// repository's secrets.
// The name of the secret is not read: the input is the private key,
// whatever the secret is named.
var PrivateKeyInSecrets lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.PrivateKeyInSecretsReader](privateKeyInSecrets{}, ir.PrivateKeyInSecretsView))

// PrivateKeyInSecretsID is the ID of private-key-in-secrets.
var PrivateKeyInSecretsID = lint.MustRuleID("private-key-in-secrets")

type privateKeyInSecrets struct{}

func (privateKeyInSecrets) QualityMeta() lint.QualityMeta { return privateKeyInSecretsMeta }

func (privateKeyInSecrets) Check(_ context.Context, c *lint.RuleContext, v ir.PrivateKeyInSecretsReader) error {
	for _, s := range v.AppKeySecrets() {
		c.Report(lint.FindingDraft{Location: c.At(s.At()), Args: PrivateKeyInSecretsAppToken{Job: s.Job()}})
	}
	return nil
}

var privateKeyInSecretsMeta = lint.QualityMeta{
	ID:       PrivateKeyInSecretsID,
	Problem:  "a step passes a secret to private-key of actions/create-github-app-token, so the private key of the GitHub App, which does not expire, is kept in the secrets of the repository or the organization",
	Expected: "the private key of a GitHub App is kept where a workflow does not read it whole, such as a key management service that signs the JWT of the App",
	Citations: []lint.Citation{
		lint.MustCitation("https://github.com/actions/create-github-app-token#private-key"),
		lint.MustCitation("https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps"),
	},
	Targets:         []lint.InputKind{lint.InputKindWorkflow},
	UndetectedForms: withRemoteCallee(nil),
	FindingKinds:    []lint.QualityFindingKind{{FindingText: textPrivateKeyInSecretsAppToken}},
	// Keeping the key in secrets is how the action's README shows it, and
	// a key management service is a choice of operation: the rule runs for
	// those whose policy asks for one.
	DefaultRun: lint.DefaultRunNamed(),
}
