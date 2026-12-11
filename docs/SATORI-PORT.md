# Porting JSSpector's online + evolve into sisakulint

Goal (from Fer): take what JSSpector did for the JavaScript/TypeScript ecosystem
— static taint → **dynamic exploit verification in Docker** → fix recipes →
Satori reporting — and translate it to the **verification of GitHub Actions
workflows** that affect the CIA of the repositories they run in. Find the
verifiable routes, prove them automatically in a disposable runtime to maximize
true positives, and notify owners through Satori.

## 1. Where sisakulint already is (the head start)

sisakulint is a mature **static + semantic** linter for GitHub Actions:

- taint engine (`actions/taint`): attacker-source → sink for workflows, with a
  three-valued verdict `NotControlled / Controlled / Inconclusive`
  (`actions/analysis/verdict.go`).
- ~71 rules (`actions/rules`): `code-injection`, `untrusted-checkout`,
  `secret-exfiltration`, `request-forgery`, `argument-injection`,
  `envvar-injection`, the `ai-action-*` family, etc.
- attacker/barrier modeling, CVSS v4, deterministic autofix, SARIF + HTML, and
  `--online`/`--remote` (GitHub API **fact enrichment** for one given repo).

**This is exactly JSSpector's candidate generator.** What is missing is the
layer that makes JSSpector valuable:

| JSSpector capability | sisakulint today | gap |
|---|---|---|
| static taint source→sink | ✅ (`actions/taint`) | — |
| `online`: discover repos pushed <24h | ❌ `--online` only enriches one repo | build discovery loop |
| **dynamic verification in Docker + controls** | ❌ no runtime, "verdict" is static | **core new work** |
| exploit recipes (replayable) | ❌ | recipe corpus |
| fix recipes **dynamically** verified | ⚠️ `--fix` re-lints only | upgrade verification |
| AI ranking lane (propose-only) | ❌ no LLM used by the tool | optional, bounded |
| Satori sync + owner notify | ❌ zero satori refs | publisher |
| `evolve` benchmark | ❌ rules are hand-written Go | low priority |

## 2. Architecture — new sibling packages, engine untouched

Because sisakulint already separates candidate generation from everything else,
the port is additive:

```
actions/online    discovery loop: GitHub search for repos pushed <24h with
                  .github/workflows, star-partitioned (dodge the 1000 ceiling),
                  stream each into the existing linter (reuse --remote).
actions/verify    the dynamic gate: take a Controlled/Inconclusive finding ->
                  synthesize a crafted event + canary -> run the job with
                  nektos/act in Docker -> read the oracle -> verdict
                  {verified | not-reproduced | inconclusive}, with a negative
                  control. (POC: satori/verify-poc/)
actions/recipe    anonymous, replayable corpus: {vuln class, sink family, source
                  kind, event trigger, payload shape, canary oracle}. No repo,
                  revision, path, or payload literal — reproduce on each checkout.
actions/satori    publisher: verified findings -> private Satori reports/issues,
                  mapped from the existing Report model; owner contact from
                  SECURITY.md / package metadata, like JSSpector.
```

The linter core (`actions/lint`, `actions/rules`, `actions/taint`) does not
change; `actions/verify` consumes its `Report`.

## 3. The dynamic gate (the hard, new part)

Substrate: **[nektos/act](https://github.com/nektos/act)** — runs a workflow job
in a Docker container. We reuse it instead of rebuilding a runner (the lazy,
correct choice).

For a candidate finding, `actions/verify`:

1. picks the triggering event and a **crafted payload** that carries a canary
   whose evaluated form differs from its literal (POC uses
   `$(echo SISAKU_$((6*7)))` → `SISAKU_42`);
2. runs the job with that event → **exploit** observation;
3. runs it with a **benign** event → negative control;
4. a finding is `verified` only when the canary fires on the exploit and is
   clean on the control. (`satori/verify-poc/run.sh` demonstrates 1–4 end to end,
   plus the fix check below. Status today: **VERIFIED** for `code-injection`.)

This is JSSpector's acceptance model, unchanged in spirit: **AI/static can only
propose; only deterministic reproduction with controls can declare a finding
true.**

### CIA routes to verify

- **Integrity** (done in POC): code / argument / env / output injection,
  untrusted-checkout — canary command executes / writes a marker.
- **Confidentiality**: secret & token exfiltration — plant a canary secret, prove
  it reaches an attacker-controlled destination (`secret-exfiltration`,
  `secret-in-log`, `secret-exposure`).
- **Availability**: lower priority.

## 4. Fix recipes — upgrade verification from static to dynamic

sisakulint already **generates** deterministic YAML fixes (`actions/rules`,
applied via the `yaml/cst` CST). Today `--fix` "verifies" a fix by **re-linting**
(`actions/lint/apply.go`). The port upgrades this: apply the fix, then **re-run
the `act` exploit** — the fix is accepted only when the canary stops firing and a
benign control still works (the app/job still runs). Same four-way proof
JSSpector uses for fixes. The POC already shows the canonical `code-injection`
fix (title via `env:` + quoted `"$TITLE"`) killing the exploit.

## 5. Satori sync + notify

sisakulint already emits a structured `Report` (JSON/SARIF). `actions/satori`
maps a **verified** finding to a private Satori report/issue (reuse JSSpector's
`.satori.yml` pattern and `satori-v2`), carrying CVSS, evidence, and the fix.
Owner contact (email / advisory channel) resolves from the repo's `SECURITY.md`
and package metadata, excluding dependency trees — exactly as JSSpector does.
Nothing is filed on GitHub by the scan itself.

## 6. Build order — current state

**Done and proven (real TP found + reported):**
1. ✅ `satori/verify-poc/` — bash gate POC.
2. ✅ `actions/verify` — Go gate: multi-payload, stderr canary, harness, step
   minimization (keeps `if:` gates). **5 classes**: code / envvar / output /
   envpath injection (Integrity) + **secret-exfiltration** (Confidentiality,
   local sink + canary secret).
3. ✅ `cmd/satori-verify` — wires sisakulint's exact `expr_ref`/`controlled_on`
   (and secret/destination) into the gate; `--fix` applies sisakulint's autofix
   and re-verifies it holds (**build + verify + fix**).
4. ✅ `satori/online-scan.sh` — discovery + manifest (repo ↔ verdict ↔ evidence).
5. ✅ `satori/sync-finding.sh` — pushes a verified TP to Satori as a private
   report + exploitable-TP issue (**notify owners via Satori**).

**Not built — the AI/scale pieces (genuinely large, designed here):**
6. ⏳ Full `online` — resumable passes, auto-chained discover→verify→sync, and
   the bounded AI ranking lane (Sonnet ranks/plans, Opus rescues; propose-only).
7. ⏳ `evolve` — AI scanner self-improvement gated by a deterministic benchmark.
8. ⏳ Recipe corpus — anonymous, replayable exploit/fix recipes.
9. ⏳ Availability route (rarely applicable to workflow sinks).

The dynamic engine, the CIA routes (C+I), max-TP harness, fix recipes and Satori
notify are complete. What remains is the recursive-AI machinery (evolve + the AI
online lane), which is a project in itself, not a wiring gap.

## Environment notes

- Needs Go 1.26+, Docker (colima works), `act`, and a `satori-v2` token for sync.
- This host (Apple M2, 8 GB) runs 1 Docker slot — fine for the POC and
  `actions/verify` dev, slow for a full `online` pass (JSSpector's defaults are
  tuned for ~32 GB).
