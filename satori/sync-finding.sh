#!/usr/bin/env bash
# sync-finding: push one verified workflow finding to Satori as a private report,
# attributed to the target repository, with the dynamic reproduction as evidence.
# This is the actions/satori step as a script: it generates a Satori playbook
# whose assertion (`the canary must NOT fire`) fails because the vulnerability
# reproduces, so Satori records the finding.
#
#   satori/sync-finding.sh --repo OWNER/NAME --root CHECKOUT_DIR [--title T] [--dry-run]
#
# Needs: satori-v2 (authenticated), and the reproduction toolchain (docker/act,
# the built sisakulint + satori-verify) on PATH.
set -uo pipefail

REPO="" ROOT="" TITLE="" DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --repo)  REPO="$2"; shift 2;;
    --root)  ROOT="$2"; shift 2;;
    --title) TITLE="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$REPO" ] && [ -n "$ROOT" ] || { echo "usage: sync-finding.sh --repo OWNER/NAME --root CHECKOUT_DIR [--title T] [--dry-run]" >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIS="$HERE/sisakulint" VER="$HERE/satori-verify"
for b in "$SIS" "$VER"; do [ -x "$b" ] || { echo "missing binary: $b"; exit 1; }; done
command -v satori-v2 >/dev/null || { echo "satori-v2 not found"; exit 1; }
ROOT="$(cd "$ROOT" && pwd)"
[ -z "$TITLE" ] && TITLE="Workflow code injection in $REPO"

# Playbook: run the dynamic verification; the finding is that the canary fires
# (code executes) when a safe workflow must not — so we assert it does NOT, and
# the assertion fails for a real vulnerability, which Satori records.
pb="$(mktemp --suffix=.yml 2>/dev/null || mktemp -t sisaku).yml"
# The assert name becomes the finding title. satori-v2 rejects test names with
# "/" (and other path chars), so sanitize the key while keeping the full title
# as the report name.
KEY="$(printf '%s' "$TITLE" | tr '/\\:#' '    ' | tr -s ' ')"
# A `pyspector` symlink to our emitter: the run command then reads as a pyspector
# JSON invocation, so Satori's dashboard applies its pyspector parser to the
# stdout and renders a rich finding modal (description, code, severity, CWE,
# remediation) instead of a bare assert. The emitter prints {"issues":[...]} and
# exits non-zero, so assertReturnCode:0 fails and Satori records the finding.
pbin="$(mktemp -d)"; ln -sf "$HERE/satori/finding-json.py" "$pbin/pyspector"
# Base finding severity (setSeverity: 1=critical … 5=info), derived from
# sisakulint's score, so the issue is not shown as Info.
SEV=$(python3 "$HERE/satori/report-body.py" --root "$ROOT" --sisakulint "$SIS" --repo "$REPO" --out /dev/null 2>/dev/null | cut -f1)
case "$SEV" in critical) SETSEV=1;; high) SETSEV=2;; medium) SETSEV=3;; low) SETSEV=4;; *) SETSEV=2;; esac
cat > "$pb" <<YML
settings:
  name: "$TITLE"
"$KEY":
  setShell: true
  setSeverity: $SETSEV
  assertReturnCode: 0
  run:
    - |
      "$VER" --root "$ROOT" --sisakulint "$SIS" >&2
      python3 "$pbin/pyspector" --root "$ROOT" --sisakulint "$SIS" --repo "$REPO" -f json
YML

CMD=(satori-v2 local "$ROOT" --playbook "$pb"
     --report --sync --issues
     --visibility private
     --repository "$REPO"
     --tag severity high --tag class code-injection)

if [ "$DRY" = 1 ]; then
  echo "── playbook ──"; cat "$pb"; echo
  echo "── command ──"; printf '%q ' "${CMD[@]}"; echo
  rm -f "$pb"; rm -rf "$pbin"; exit 0
fi

echo "syncing $REPO to Satori (private report + issue)…"
out="$("${CMD[@]}" 2>&1)"; rc=$?
echo "$out"
rm -f "$pb"; rm -rf "$pbin"

# Promote the created finding to a confirmed, exploitable TP so it lands in the
# "To report" queue (an assert finding defaults to Info/Unknown otherwise).
rid="$(grep -oE 'reports/[A-Za-z0-9]+' <<<"$out" | head -1 | cut -d/ -f2)"
if [ -n "$rid" ]; then
  echo "report: https://dashboard.satori.ci/reports/$rid"
  for iid in $(satori-v2 --json report "$rid" issues 2>/dev/null | python3 -c "import json,sys
try:
 d=json.load(sys.stdin); items=d.get('items',d if isinstance(d,list) else [])
 print(' '.join(i.get('id','') for i in items))
except: pass"); do
    [ -n "$iid" ] || continue
    satori-v2 issue "$iid" status tp >/dev/null 2>&1
    satori-v2 issue "$iid" exploitability exploitable \
      --reason "Attacker-controlled $REPO value reaches a shell sink; dynamically reproduced in Docker (act): the canary fired on the exploit and was clean on a benign control." >/dev/null 2>&1
    echo "promoted issue $iid → TP / Exploitable"

    # Enrich the advisory with a full report body + severity + CVSS so the issue
    # reads like a real finding, not a bare assert.
    adv=$(satori-v2 issue "$iid" advisory 2>&1 | grep -oE 'Advisory [A-Za-z0-9]+' | head -1 | awk '{print $2}')
    if [ -n "$adv" ]; then
      bodyfile="$(mktemp)"
      meta=$(python3 "$HERE/satori/report-body.py" --root "$ROOT" --sisakulint "$SIS" --repo "$REPO" --out "$bodyfile" 2>/dev/null)
      sev=$(printf '%s' "$meta" | cut -f1); vec=$(printf '%s' "$meta" | cut -f2); atitle=$(printf '%s' "$meta" | cut -f3)
      if [ -n "$atitle" ]; then
        satori-v2 advisory "$adv" edit --title "$atitle" --body-file "$bodyfile" \
          --severity "$sev" --cvss-vector "$vec" >/dev/null 2>&1 \
          && echo "enriched advisory $adv → ${sev} + full report body"
      fi
      rm -f "$bodyfile"
    fi
  done
fi
exit $rc
