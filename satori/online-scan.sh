#!/usr/bin/env bash
# online-scan: a scrappy discovery loop (the actions/online idea as a script).
# It searches GitHub for workflows that interpolate an attacker-controlled
# webhook field, then runs satori-verify on each to prove which are really
# exploitable in Docker. Needs: gh (authenticated), docker (e.g. colima), act.
#
#   satori/online-scan.sh [--limit N] [--per-pattern N] [--keep]
#
#   --limit N        stop after N repositories      (default 15)
#   --per-pattern N  code-search hits per pattern   (default 10)
#   --keep           keep the fetched workflow files (default: temp, cleaned)
#
# Honest note: most real workflows report `not reproduced` because the job does
# not reach the vulnerable step under act (missing checkout/secrets/conditions).
# A reliable full pass needs the job-dependency harness (docs/SATORI-PORT.md);
# this script surfaces the reproducible ones and the candidates worth a look.
set -uo pipefail

LIMIT=15 PER=30 PAGES=1 KEEP=0 SYNC=0 REPOSFILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --limit) LIMIT="$2"; shift 2;;
    --per-pattern) PER="$2"; shift 2;;
    --pages) PAGES="$2"; shift 2;;
    --keep) KEEP=1; shift;;
    --sync) SYNC=1; shift;;   # auto-push each verified TP to Satori
    --repos-file) REPOSFILE="$2"; shift 2;;  # replay a frozen "repo<TAB>path" inventory, skip discovery
    --fresh) FRESH=1; shift;;  # ignore the seen-list and re-scan from the top
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ "$SYNC" = 1 ] && KEEP=1   # syncing needs the evidence dir to survive
FRESH="${FRESH:-0}"
HERE_EARLY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEEN="$HERE_EARLY/.online-seen.txt"   # repos scanned in previous runs (one per line)
touch "$SEEN"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # repo root
SIS="$HERE/sisakulint" VER="$HERE/satori-verify"
for b in "$SIS" "$VER"; do
  [ -x "$b" ] || { echo "missing binary: $b  (run: go build -o ${b##*/} ./cmd/${b##*/})"; exit 1; }
done
command -v gh  >/dev/null || { echo "gh not found"; exit 1; }
command -v act >/dev/null || { echo "act not found"; exit 1; }

# attacker-controlled webhook fields that flow into run: steps
PATTERNS=(
  'github.event.issue.title'          'github.event.issue.body'
  'github.event.comment.body'         'github.event.pull_request.title'
  'github.event.pull_request.body'    'github.event.pull_request.head.ref'
  'github.event.discussion.title'     'github.event.discussion.body'
)

echo
echo "  online-scan · discover + verify workflow vulnerabilities"
echo "  searching GitHub for attacker-controlled sources in .github/workflows..."
echo

# 1) discover: collect "repo<TAB>path" pairs. sort=indexed biases toward
# recently-changed files (the "fresh pushes" angle); paging adds volume. Code
# search is capped at 10 req/min and ~1000 results, so pace and bound.
# --repos-file replays a frozen inventory instead (repo<TAB>path per line).
pairs_file="$(mktemp)"
if [ -n "$REPOSFILE" ]; then
  grep -E "^[A-Za-z0-9._/-]+$(printf '\t')" "$REPOSFILE" \
    | awk -F'\t' '$2 ~ /\.(yml|yaml)$/ && !seen[$1]++' > "$pairs_file"
else
for p in "${PATTERNS[@]}"; do
  for page in $(seq 1 "$PAGES"); do
    gh api -X GET search/code \
      -f q="\"$p\" path:.github/workflows" -f per_page="$PER" -f page="$page" \
      -f sort=indexed -f order=desc --jq \
      '.items[] | "\(.repository.full_name)\t\(.path)"' 2>/dev/null
    sleep 7   # stay under the ~10 req/min code-search limit
  done
done \
  | grep -E "^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$(printf '\t')" \
  | awk -F'\t' '$2 ~ /\.(yml|yaml)$/' \
  | awk -F'\t' '!seen[$1]++' > "$pairs_file"   # active .yml/.yaml only, one per repo
fi

disc=$(wc -l < "$pairs_file" | tr -d ' ')
# Skip repos scanned in previous runs (unless --fresh), then shuffle, so each run
# samples NEW repos instead of the same deterministic top of the search results.
if [ "$FRESH" != 1 ] && [ -z "$REPOSFILE" ]; then
  # read SEEN in BEGIN (robust when SEEN is empty, unlike the NR==FNR trick)
  awk -F'\t' -v sf="$SEEN" 'BEGIN{while((getline l < sf)>0) s[l]=1} !s[$1]' "$pairs_file" \
    | sort -R > "$pairs_file.u" && mv "$pairs_file.u" "$pairs_file"
fi
total=$(wc -l < "$pairs_file" | tr -d ' ')
skipped=$((disc - total))
echo "  discovered $disc candidate(s); $skipped already seen; verifying up to ${LIMIT} new"
echo

# 2) verify: fetch each workflow into an isolated root and run satori-verify.
# manifest.tsv maps every scanned index -> repo, path, verdict, local dir, so
# any result (verified or not) is traceable back to its repository.
work="$(mktemp -d)"; n=0 vrepos=()
nver=0 nnot=0 nnc=0
manifest="$work/manifest.tsv"
printf 'idx\trepo\tpath\tverdict\tdir\n' > "$manifest"
record() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$manifest"; }
while IFS=$'\t' read -r repo path; do
  [ "$n" -ge "$LIMIT" ] && break
  n=$((n+1))
  d="$work/$n/.github/workflows"; mkdir -p "$d"
  wfname="$(basename "$path")"   # keep the real filename so reports show it, not wf.yml
  # fetch the one workflow file; one gentle retry on a transient/rate-limit miss
  fetch() { gh api "repos/$repo/contents/$path" --jq '.content' 2>/dev/null | base64 -d > "$d/$wfname" 2>/dev/null; }
  fetch || { sleep 5; fetch; }
  if [ ! -s "$d/$wfname" ]; then
    printf "  [%2d/%d] %-45s skip (fetch failed / rate limit)\n" "$n" "$LIMIT" "$repo"
    record "$n" "$repo" "$path" "fetch-failed" "$work/$n"; sleep 1; continue
  fi
  sleep 1   # stay under the secondary rate limit
  echo "$repo" >> "$SEEN"   # scanned: skip it in future runs
  out="$("$VER" --root "$work/$n" --sisakulint "$SIS" 2>/dev/null)"
  if   grep -q '✓ VERIFIED' <<<"$out"; then
    v=$(grep -c '✓ VERIFIED' <<<"$out"); nver=$((nver+v))
    vrepos+=("$repo  ($path)  →  $work/$n")
    record "$n" "$repo" "$path" "verified" "$work/$n"
    printf "  [%2d/%d] %-45s \033[32m✓ %d VERIFIED\033[0m\n" "$n" "$LIMIT" "$repo" "$v"
    if [ "$SYNC" = 1 ]; then
      cls=$(grep -oE 'VERIFIED[[:space:]]+[a-z-]+' <<<"$out" | head -1 | awk '{print $2}')
      bash "$HERE/satori/sync-finding.sh" --repo "$repo" --root "$work/$n" \
        --title "${cls:-Workflow injection} in $(basename "$path")" 2>&1 \
        | grep -E 'report:|promoted' | sed 's/^/        /'
    fi
  elif grep -q 'not repro' <<<"$out"; then
    nnot=$((nnot+1)); record "$n" "$repo" "$path" "not-reproduced" "$work/$n"
    printf "  [%2d/%d] %-45s \033[33m· not reproduced\033[0m\n" "$n" "$LIMIT" "$repo"
  else
    nnc=$((nnc+1)); record "$n" "$repo" "$path" "no-candidate" "$work/$n"
    printf "  [%2d/%d] %-45s no candidate\n" "$n" "$LIMIT" "$repo"
  fi
done < "$pairs_file"

echo
echo "  ──────────────────────────────────────────────────────"
printf "  \033[32m%d verified\033[0m · %d not reproduced · %d no candidate   (%d scanned)\n" \
  "$nver" "$nnot" "$nnc" "$n"
if [ "${#vrepos[@]}" -gt 0 ]; then
  echo; echo "  VERIFIED — true positives to report:"
  printf '    • %s\n' "${vrepos[@]}"
fi
# the manifest is the reportable record (repo ↔ verdict ↔ evidence dir)
cp "$manifest" "$HERE/online-scan-manifest.tsv" 2>/dev/null \
  && echo && echo "  manifest (repo ↔ verdict ↔ evidence): $HERE/online-scan-manifest.tsv"
echo

[ "$KEEP" = 1 ] && echo "  fetched workflows kept in: $work" || rm -rf "$work"
rm -f "$pairs_file"
