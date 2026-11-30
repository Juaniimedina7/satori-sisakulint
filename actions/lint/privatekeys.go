package lint

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/ir"
)

// addPrivateKeys fills the PrivateKeys of the findings of rep in a job of a
// workflow of in whose rule's Threat has an actor that gains
// GainReadSecrets: the secrets of the job that are private keys
// (ir.PrivateKeySecrets). A finding about named secrets (a secret or
// secrets in its args) has those of its secrets that are private keys, all
// of them when it names * (the whole secrets context); another finding, whose
// attacker reads every secret of the job, has all of them. The severity
// does not change.
func addPrivateKeys(rep *Report, in Inputs, reg *Registry) {
	byInput := map[string]map[string][]string{}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if !readsSecrets(reg, f.Rule) {
			continue
		}
		name := f.Location.File.Input
		if name.IsZero() || f.Location.File.Query != nil {
			continue
		}
		keys, ok := byInput[name.String()]
		if !ok {
			if input, found := in.Lookup(name); found == LookupFound && input.Workflow != nil {
				keys = ir.PrivateKeySecrets(input.Workflow)
			}
			byInput[name.String()] = keys
		}
		j, ok := jobOfKeyPath(f.KeyPath.String())
		if !ok || len(keys[j]) == 0 {
			continue
		}
		f.PrivateKeys = namedPrivateKeys(f.Args, keys[j])
	}
}

// readsSecrets is whether an actor of the Threat of the rule id gains
// GainReadSecrets.
func readsSecrets(reg *Registry, id RuleID) bool {
	m, ok := reg.Meta(id)
	if !ok {
		return false
	}
	return slices.ContainsFunc(m.Threat.Actors, func(a Actor) bool { return slices.Contains(a.Gains, GainReadSecrets) })
}

// namedPrivateKeys are those of keys that the args of a finding name in a
// secret or secrets, compared by expr.FoldName, or all of keys when they
// name none of these fields or name *.
func namedPrivateKeys(args FindingArgs, keys []string) []string {
	if args == nil {
		return slices.Clone(keys)
	}
	b, err := args.MarshalJSON()
	if err != nil {
		return slices.Clone(keys)
	}
	var named struct {
		Secret  *string  `json:"secret"`
		Secrets []string `json:"secrets"`
	}
	if json.Unmarshal(b, &named) != nil {
		return slices.Clone(keys)
	}
	var names []string
	if named.Secret != nil {
		names = append(names, *named.Secret)
	}
	names = append(names, named.Secrets...)
	if (named.Secret == nil && named.Secrets == nil) || slices.Contains(names, "*") {
		return slices.Clone(keys)
	}
	var out []string
	for _, k := range keys {
		if slices.ContainsFunc(names, func(n string) bool { return expr.FoldName(n) == expr.FoldName(k) }) {
			out = append(out, k)
		}
	}
	return out
}

// jobOfKeyPath is the ID of the job of a key path of a workflow
// (Location.keyPathIn): its key after jobs; ok is false for a place not in
// a job.
func jobOfKeyPath(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, "jobs")
	if !ok {
		return "", false
	}
	if r, ok := strings.CutPrefix(rest, "."); ok {
		if m := keyPathPlain.FindString(r); m != "" {
			return m, true
		}
		return "", false
	}
	if strings.HasPrefix(rest, "[\"") {
		var id string
		dec := json.NewDecoder(strings.NewReader(rest[1:]))
		if dec.Decode(&id) == nil {
			return id, true
		}
	}
	return "", false
}
