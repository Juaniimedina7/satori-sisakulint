package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gh-intel/sisakulint/actions/facts"
)

// parseFact reads --fact KIND[ARG=VALUE,...]=VALUE: the fact of the kind
// KIND with its arguments, and its value as JSON. The brackets close at
// their last ]=, since a value such as jobs.a.steps[2] has brackets; an
// argument is split at its first =. A kind whose repository may be left
// out (facts.WithRepo) is kept as written: bindRepo gives it the
// repository of the inputs once that is known.
func parseFact(s string) (facts.Entry, error) {
	fail := func(format string, a ...any) (facts.Entry, error) {
		return facts.Entry{}, fmt.Errorf("%s: %s", s, fmt.Sprintf(format, a...))
	}
	var kind, args, value string
	eq := strings.IndexByte(s, '=')
	if br := strings.IndexByte(s, '['); br >= 0 && (eq < 0 || br < eq) {
		end := strings.LastIndex(s, "]=")
		if end < br {
			return fail("a [ without its ]=")
		}
		kind, args, value = s[:br], s[br+1:end], s[end+2:]
	} else {
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return fail("not KIND=VALUE")
		}
		kind, value = k, v
	}
	obj := map[string]string{"kind": kind}
	if args != "" {
		for _, a := range strings.Split(args, ",") {
			n, v, ok := strings.Cut(a, "=")
			switch {
			case !ok || n == "":
				return fail("the argument %q is not NAME=VALUE", a)
			case n == "kind":
				return fail("kind is not an argument")
			}
			if _, dup := obj[n]; dup {
				return fail("the argument %s is given twice", n)
			}
			obj[n] = v
		}
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return fail("%v", err)
	}
	q, err := facts.DecodeQuery(b)
	if err != nil {
		return fail("%v", err)
	}
	if !json.Valid([]byte(value)) {
		return fail("the value %q is not JSON (a string is written in double quotes)", value)
	}
	raw := facts.RawAnswer{State: facts.StateFound, Value: json.RawMessage(value)}
	if c := facts.Checked(q, raw); c.State != facts.StateFound {
		return fail("%s", c.Reason)
	}
	return facts.Entry{Query: q, RawAnswer: raw}, nil
}

// bindRepo is q of the repository of the inputs repo (the answer of
// input.repository) when its kind may leave the repository out
// (facts.WithRepo): a fact without repo is of repo. Naming another
// repository, or naming one when repo is the zero Repo, is an error, since
// the rules would never ask that fact.
func bindRepo(q facts.Query, repo facts.Repo) (facts.Query, error) {
	none, ok := facts.WithRepo(q, facts.Repo{})
	if !ok {
		return q, nil
	}
	named, _ := facts.WithRepo(q, repo)
	switch {
	case q != none && repo.IsZero():
		return nil, errors.New("names a repository, but input.repository is not given (--repo, or --fact input.repository): the rules ask the fact of no name")
	case q != none && q != named:
		return nil, fmt.Errorf("names a repository that is not the one of input.repository (%s)", repo)
	}
	return named, nil
}

// inputRepositoryEntry is the fact input.repository answered r, as --repo
// and the key repo give it.
func inputRepositoryEntry(r facts.Repo) facts.Entry {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // a parsed Repo
	}
	return facts.Entry{Query: facts.InputRepository{}, RawAnswer: facts.RawAnswer{State: facts.StateFound, Value: b}}
}

// repoOf is the repository of the answer of input.repository in e.
func repoOf(e facts.Entry) facts.Repo {
	var r facts.Repo
	if err := json.Unmarshal(e.RawAnswer.Value, &r); err != nil {
		panic(err) // checked by parseFact
	}
	return r
}
