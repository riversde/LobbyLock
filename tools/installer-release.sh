#!/usr/bin/env bash
# Build, test and attach the Windows installer (LobbyLock-v<x.y.z>-setup.exe) to an EXISTING, published release.
# Usage: bash tools/installer-release.sh <x.y.z>
#   Run after tools/gh-release.sh printed RELEASE OK. Requires dist/v<x.y.z>/BUILD-MANIFEST (tools/pack-release.sh),
#   a clean worktree whose HEAD is pushed to origin/main (the workflow runs installer/LobbyLock.iss from that commit),
#   and the private-terms file ($LL_PRIVATE_TERMS, default /root/build/lobbylock-tools/private-terms.txt).
# Flow: local checks (manifest, no existing output files, private terms) -> remote checks (repo identity, tag ==
# manifest commit, published release, LobbyLock.exe == manifest sha256, no installer asset yet) -> dispatch
# .github/workflows/installer.yml with a one-time request id -> find the ONE run whose name carries that id ->
# download its artifact into a new dir -> VERIFY.txt parsed strictly (request id, installed exe == manifest, real-app
# test, script commit == HEAD, all tests passed) -> copy into dist/v<x.y.z>/ (new files only) -> re-check every remote
# fact -> upload setup.exe + .sha256 -> download both back -> inventory (with asset IDs) unchanged otherwise.
# Prints INSTALLER OK on success.
set -euo pipefail
shopt -s inherit_errexit
fail() { echo "$*" >&2; exit 1; }
[ "$#" -eq 1 ] || fail "usage: installer-release.sh <x.y.z>"
VER="$1"
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version must be x.y.z: $VER"
export GH_HOST=github.com
REPO=riversde/LobbyLock
TAG="v$VER"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"   # the repo this script lives in
[ -d "$ROOT/.git" ] && [ -d "$ROOT/src/LobbyLock" ] || { echo "not a LobbyLock repo: $ROOT" >&2; exit 1; }
D="$ROOT/dist/$TAG"
SETUP="LobbyLock-$TAG-setup.exe"
TERMS="${LL_PRIVATE_TERMS:-/root/build/lobbylock-tools/private-terms.txt}"
cd "$ROOT" || exit 1
[ "$(pwd -P)" = "$ROOT" ] || fail "wrong dir"

# ---- local
[ -f "$D/BUILD-MANIFEST" ] || fail "missing $D/BUILD-MANIFEST (run tools/pack-release.sh $VER)"
for f in "$SETUP" "$SETUP.sha256" INSTALLER-MANIFEST; do   # review I-06: no existing output, not even a symlink
  [ ! -e "$D/$f" ] && [ ! -L "$D/$f" ] || fail "$D/$f already exists: never overwrite"
done
one() {   # one <key> <file>: exactly one "key=value" line, prints value
  local v n
  v="$(grep -E "^$1=" "$2")" || fail "$2: no $1="
  n="$(wc -l <<< "$v")"
  [ "$n" -eq 1 ] || fail "$2: $n lines for $1="
  printf '%s' "${v#"$1="}"
}
commit="$(one commit "$D/BUILD-MANIFEST")"
mtag="$(one tag "$D/BUILD-MANIFEST")"
mexe="$(one exe_sha256 "$D/BUILD-MANIFEST")"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] && [ "$mtag" = "$TAG" ] && [[ "$mexe" =~ ^[0-9a-f]{64}$ ]] || fail "BUILD-MANIFEST malformed or for another tag"
st="$(git status --porcelain)" || fail "git status failed"
[ -z "$st" ] || fail "worktree not clean: commit first"
HEAD_SHA="$(git rev-parse HEAD)" || fail "git rev-parse failed"
remote_main="$(git ls-remote origin refs/heads/main)" || fail "cannot read origin/main"
[ "${remote_main%%[[:space:]]*}" = "$HEAD_SHA" ] || fail "HEAD $HEAD_SHA is not origin/main: push first"

[ -f "$TERMS" ] && [ -r "$TERMS" ] || fail "private-terms file missing or unreadable: $TERMS"
raw="$(tr -d '\r' < "$TERMS")" || fail "cannot read private-terms file"
if PATTERNS="$(grep -v '^[[:space:]]*$' <<< "$raw")"; then :; else
  rc=$?; [ "$rc" -eq 1 ] && fail "private-terms file is empty"; fail "cannot filter private-terms file (grep exit $rc)"; fi
if hits="$(grep -n -i -F -e "$PATTERNS" -- installer/LobbyLock.iss)"; then
  echo "private term found in installer/LobbyLock.iss at line(s):"; printf '%s\n' "$hits" | cut -d: -f1; exit 1
else
  rc=$?; [ "$rc" -eq 1 ] || fail "privacy scan failed (grep exit $rc)"
fi

# ---- remote (run twice: before the build and again right before the upload, review I-07)
inventory() { gh api --paginate "repos/$REPO/releases/$RID/assets?per_page=100" -q '.[] | (.id|tostring) + " " + .name + " " + (.size|tostring)' | sort; }
has_asset() {   # has_asset <inventory> <name>: 0 present, 1 absent; awk must succeed AND say which (review N-02)
  local r
  r="$(awk -v n="$2" '$2 == n {found=1} END {print (found ? "present" : "absent")}' <<< "$1")" || fail "inventory scan failed"
  case "$r" in
    present) return 0 ;;
    absent) return 1 ;;
    *) fail "inventory scan gave '$r'" ;;
  esac
}
remote_check() {
  local info ref otype osha rel rid rdraft exe_id got
  info="$(gh repo view "$REPO" --json nameWithOwner,visibility -q '.nameWithOwner + " " + .visibility')" || fail "cannot read repo"
  case "$info" in "$REPO PRIVATE"|"$REPO PUBLIC") ;; *) fail "repo check failed ($info)";; esac
  ref="$(gh api "repos/$REPO/git/ref/tags/$TAG" -q '.object.type + " " + .object.sha')" || fail "tag $TAG not on GitHub"
  read -r otype osha <<< "$ref"
  if [ "$otype" = tag ]; then osha="$(gh api "repos/$REPO/git/tags/$osha" -q '.object.sha')" || fail "cannot peel tag"; fi
  [ "$osha" = "$commit" ] || fail "tag $TAG on GitHub is $osha, manifest says $commit"
  rel="$(gh api "repos/$REPO/releases/tags/$TAG" -q '(.id|tostring) + " " + (.draft|tostring)')" || fail "no release for $TAG: run tools/gh-release.sh first"
  read -r rid rdraft <<< "$rel"
  [[ "$rid" =~ ^[0-9]+$ ]] && [ "$rdraft" = false ] || fail "release for $TAG is not a published release ($rel)"
  if [ -n "${RID:-}" ] && [ "$rid" != "$RID" ]; then fail "release id changed: $RID -> $rid"; fi
  RID="$rid"
  INV="$(inventory)" || fail "cannot list release assets"
  if has_asset "$INV" "$SETUP" || has_asset "$INV" "$SETUP.sha256"; then fail "release already has an installer asset"; fi
  exe_id="$(awk '$2 == "LobbyLock.exe" {print $1}' <<< "$INV")"
  [[ "$exe_id" =~ ^[0-9]+$ ]] || fail "release has no single LobbyLock.exe asset"
  gh api -H "Accept: application/octet-stream" "repos/$REPO/releases/assets/$exe_id" > "$S/released-$exe_id.exe" || fail "cannot download the released exe"
  got="$(sha256sum < "$S/released-$exe_id.exe" | cut -d' ' -f1)" || fail "sha256 failed"
  [ "$got" = "$mexe" ] || fail "released LobbyLock.exe is $got, manifest says $mexe"
}
S="$(mktemp -d /root/build/llinst.XXXXXXXX)"   # kept for inspection; never deleted by this script
RID=""
remote_check
INV_BEFORE="$INV"
echo "release $RID ok: $TAG, LobbyLock.exe = manifest build"

# ---- dispatch with a one-time request id and find exactly that run (review I-05)
REQ="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" || fail "cannot make a request id"
[[ "$REQ" =~ ^[0-9a-f]{32}$ ]] || fail "bad request id"
gh workflow run installer.yml -R "$REPO" --ref main -f tag="$TAG" -f exe_sha256="$mexe" -f request_id="$REQ" >/dev/null || fail "workflow dispatch failed"
RUN=""
for ((i = 0; i < 36; i++)); do
  sleep 5
  runs="$(gh run list -R "$REPO" --workflow installer.yml --event workflow_dispatch -L 100 \
          --json databaseId,displayTitle,headSha -q ".[] | select(.displayTitle == \"installer $TAG $REQ\") | (.databaseId|tostring) + \" \" + .headSha")" \
    || fail "cannot list workflow runs"
  [ -z "$runs" ] && continue
  n="$(wc -l <<< "$runs")"
  [ "$n" -eq 1 ] || fail "$n runs carry request id $REQ"
  read -r RUN rsha <<< "$runs"
  [ "$rsha" = "$HEAD_SHA" ] || fail "run $RUN is on $rsha, not HEAD $HEAD_SHA"
  break
done
[[ "$RUN" =~ ^[0-9]+$ ]] || fail "dispatched run (request $REQ) not found"
echo "waiting for run $RUN (https://github.com/$REPO/actions/runs/$RUN)"
if ! gh run watch "$RUN" -R "$REPO" --exit-status >/dev/null 2>&1; then
  fail "installer run $RUN failed: gh run view $RUN -R $REPO --log-failed"
fi
concl="$(gh run view "$RUN" -R "$REPO" --json conclusion,headSha,displayTitle -q '.conclusion + " " + .headSha + " " + .displayTitle')" || fail "cannot read run $RUN"
[ "$concl" = "success $HEAD_SHA installer $TAG $REQ" ] || fail "run $RUN: $concl"

# ---- artifact checks (review I-11: one value per field)
gh run download "$RUN" -R "$REPO" -n LobbyLock-installer -D "$S/art" || fail "artifact download failed"
[ -f "$S/art/$SETUP" ] && [ -f "$S/art/$SETUP.sha256" ] && [ -f "$S/art/VERIFY.txt" ] || fail "artifact incomplete"
ssha="$(sha256sum < "$S/art/$SETUP" | cut -d' ' -f1)" || fail "sha256 failed"
printf '%s  %s\n' "$ssha" "$SETUP" | cmp -s - "$S/art/$SETUP.sha256" || fail "$SETUP.sha256 is not '<sha256>  $SETUP\\n' for the file"
tr -d '\r' < "$S/art/VERIFY.txt" > "$S/VERIFY.txt" || fail "cannot read VERIFY.txt"
[ "$(one request_id "$S/VERIFY.txt")" = "$REQ" ] || fail "VERIFY.txt: another request's artifact"
[ "$(one installed_exe_sha256 "$S/VERIFY.txt")" = "$mexe" ] || fail "VERIFY.txt: installed exe is not the manifest build"
[ "$(one setup_sha256 "$S/VERIFY.txt")" = "$ssha" ] || fail "VERIFY.txt: setup sha256 differs from the downloaded file"
[ "$(one script_commit "$S/VERIFY.txt")" = "$HEAD_SHA" ] || fail "VERIFY.txt: built from another script commit"
[ "$(one real_app_test "$S/VERIFY.txt")" = True ] || fail "VERIFY.txt: the real-app test did not run"
[ "$(one tests "$S/VERIFY.txt")" = "ALL INSTALLER TESTS PASSED" ] || fail "VERIFY.txt: Windows tests did not all pass"
echo "Windows tests passed (run $RUN)"

# ---- local copies: new files only, compared after copying (review I-06)
for f in "$SETUP" "$SETUP.sha256"; do
  cp -n "$S/art/$f" "$D/$f"
  cmp -s "$S/art/$f" "$D/$f" || fail "copy of $f to $D differs from the verified artifact"
done
built="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || fail "date failed"
manifest="tag=$TAG
exe_sha256=$mexe
setup_sha256=$ssha
script_commit=$HEAD_SHA
request_id=$REQ
run=https://github.com/$REPO/actions/runs/$RUN
built_utc=$built"
( set -o noclobber; printf '%s\n' "$manifest" > "$D/INSTALLER-MANIFEST" ) || fail "cannot create $D/INSTALLER-MANIFEST"

# ---- re-check the remote state right before attaching (review I-07)
remote_check
[ "$INV" = "$INV_BEFORE" ] || fail "release assets changed while the installer was built"
for f in "$SETUP" "$SETUP.sha256"; do
  gh api -X POST "https://uploads.github.com/repos/$REPO/releases/$RID/assets?name=$f" \
    -H "Content-Type: application/octet-stream" --input "$S/art/$f" -q '.name' >/dev/null || fail "upload of $f failed"
done
inv2="$(inventory)" || fail "cannot list release assets"
for f in "$SETUP" "$SETUP.sha256"; do
  aid="$(awk -v n="$f" '$2 == n {print $1}' <<< "$inv2")"
  [[ "$aid" =~ ^[0-9]+$ ]] || fail "uploaded asset $f not found (or not exactly once)"
  gh api -H "Accept: application/octet-stream" "repos/$REPO/releases/assets/$aid" > "$S/check-$f" || fail "download of $f failed"
  cmp -s "$S/check-$f" "$S/art/$f" || fail "CHECKSUM MISMATCH on uploaded $f"
done
rest="$(awk -v a="$SETUP" -v b="$SETUP.sha256" '$2 != a && $2 != b' <<< "$inv2")"
[ "$rest" = "$INV_BEFORE" ] || fail "other release assets (IDs, names or sizes) changed during the upload"
echo "INSTALLER OK $TAG setup sha256 $ssha (exe $mexe, script $HEAD_SHA, run $RUN)"
