#!/usr/bin/env bash
# Dynamic-verification gate POC for GitHub Actions workflow vulnerabilities.
#
# Translates JSSpector's acceptance model to GitHub Actions: a finding is only
# "verified" when the exploit reproduces in a disposable runtime (nektos/act +
# Docker), a benign control stays clean, and the proposed fix stops the exploit.
#
# Oracle (canary): the payload embeds `$(echo SISAKU_$((6*7)))`. The LITERAL
# string never contains "SISAKU_42"; it only appears if the shell EVALUATED the
# command substitution -> proof that attacker text ran as code. This separates
# real execution from the step merely echoing the payload back.
#
# Requirements: docker (e.g. colima), act. Run from anywhere.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${ACT_IMAGE:-node:20-bookworm-slim}"
CANARY="SISAKU_42"

run() { # <case-dir> <event.json>
  act issues -W "$1/.github/workflows/ci.yml" -e "$2" \
    -P "ubuntu-latest=$IMG" --pull=false \
    --container-architecture linux/amd64 --container-daemon-socket - 2>&1
}
fired() { grep -q "$CANARY" <<<"$1" && echo "FIRED" || echo "clean"; }

docker pull -q "$IMG" >/dev/null 2>&1 || true
O_EXPLOIT=$(run "$HERE/cases/vuln"  "$HERE/events/attack.json")
O_CONTROL=$(run "$HERE/cases/vuln"  "$HERE/events/benign.json")
O_FIX=$(run     "$HERE/cases/fixed" "$HERE/events/attack.json")

printf '%-34s canary: %s\n' "exploit (vuln  + attack)" "$(fired "$O_EXPLOIT")"
printf '%-34s canary: %s\n' "control (vuln  + benign)" "$(fired "$O_CONTROL")"
printf '%-34s canary: %s\n' "fix     (fixed + attack)" "$(fired "$O_FIX")"

if grep -q "$CANARY" <<<"$O_EXPLOIT" \
   && ! grep -q "$CANARY" <<<"$O_CONTROL" \
   && ! grep -q "$CANARY" <<<"$O_FIX"; then
  echo "VERIFIED: exploit reproduces, control clean, fix stops it"; exit 0
else
  echo "NOT VERIFIED (gate not satisfied)"; exit 1
fi
