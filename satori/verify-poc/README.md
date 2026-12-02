# verify-poc — dynamic verification gate for workflow vulnerabilities

Proof-of-concept that JSSpector's **dynamic acceptance model** ports to GitHub
Actions. sisakulint today is a pure static/semantic linter: it finds *candidates*
and many land as `inconclusive` ("whether an attacker controls it is not
analyzed"). This POC shows how to turn an `inconclusive`/`conditional` candidate
into a **verified** one by reproducing it in a disposable runtime.

## What it proves

A `code-injection` finding (attacker-controlled `github.event.issue.title`
interpolated into a `run:` step) is verified only when **all three** hold:

| case | input | expected |
|---|---|---|
| exploit | vulnerable workflow + attack event | canary **FIRED** |
| control | vulnerable workflow + benign event | canary clean |
| fix | fixed workflow + attack event | canary clean |

This is the same gate JSSpector uses: exploit reproduces **and** a negative
control is clean **and** the proposed fix kills the exploit.

## The oracle (canary)

The attack title embeds `` $(echo SISAKU_$((6*7))) ``. The literal payload
never contains the string `SISAKU_42`; it appears in the job log **only if the
shell evaluated** the command substitution. That distinguishes real code
execution from the step merely echoing the payload back — the thing a static
linter cannot tell.

## Run it

```bash
# needs docker (e.g. colima start) and act (brew install act)
bash satori/verify-poc/run.sh
```

Expected tail: `VERIFIED: exploit reproduces, control clean, fix stops it`.

## Substrate

- **[nektos/act](https://github.com/nektos/act)** runs the job in Docker — the
  native "GitHub Actions runner in a container". We do **not** rebuild a runner.
- `--container-daemon-socket -` stops act from bind-mounting the docker socket
  (colima's socket path is not mountable).

## CIA mapping (next classes to port)

| route | CIA | sisakulint rule family | oracle |
|---|---|---|---|
| code/command/env/output injection, untrusted-checkout | **Integrity** | `code-injection`, `argument-injection`, `envvar-injection`, `untrusted-checkout` | canary command writes a marker / executes |
| secret & token exfiltration | **Confidentiality** | `secret-exfiltration`, `secret-in-log`, `secret-exposure` | planted canary secret reaches an attacker-controlled sink |
| availability effects | **Availability** | (lower priority) | — |

See [`docs/SATORI-PORT.md`](../../docs/SATORI-PORT.md) for the full design.
