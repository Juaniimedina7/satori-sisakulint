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
cat > "$pb" <<YML
settings:
  name: "$TITLE"
verify:
  setShell: true
  assertStdoutNotContains: "VERIFIED"
  run:
    - |
      "$VER" --root "$ROOT" --sisakulint "$SIS"
YML

CMD=(satori-v2 local "$ROOT" --playbook "$pb"
     --report --sync --issues
     --visibility private
     --repository "$REPO"
     --tag severity high --tag class code-injection)

if [ "$DRY" = 1 ]; then
  echo "── playbook ──"; cat "$pb"; echo
  echo "── command ──"; printf '%q ' "${CMD[@]}"; echo
  rm -f "$pb"; exit 0
fi

echo "syncing $REPO to Satori (private report + issue)…"
"${CMD[@]}"
rc=$?
rm -f "$pb"
exit $rc
