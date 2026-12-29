#!/usr/bin/env bash
# Publish a packaged LobbyLock build as a GitHub pre-release and verify it.
# Usage: bash tools/gh-release.sh <x.y.z> <notes.md> [<title suffix>]
#   Requires: dist/v<x.y.z>/ made by tools/pack-release.sh (BUILD-MANIFEST: source commit + exe sha256), tag v<x.y.z>
#   pushed to GitHub and pointing at that commit, and a private-terms file (outside the repo, never committed) that the
#   notes, tester guide and title are checked against: $LL_PRIVATE_TERMS, default /root/build/lobbylock-tools/private-terms.txt.
# Flow: verify everything locally, create a DRAFT through the API (its release ID comes from the create call), upload
# every asset to that ID, download every asset back and compare checksums, re-check tag/visibility/inventory, publish
# that ID, verify the published inventory. Only then prints RELEASE OK.
# Review history for this script is kept in the private development archive.
set -euo pipefail
shopt -s inherit_errexit   # errexit also inside $(...)
fail() { echo "$*" >&2; exit 1; }   # stderr: a failure inside $(...) still shows its reason (and set -e stops)
[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || fail "usage: gh-release.sh <x.y.z> <notes.md> [<title suffix>]"
VER="$1"
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version must be x.y.z: $VER"
NOTES="$(realpath -e -- "$2")" || fail "notes file missing: $2"   # resolved before any cd
SUFFIX="${3:-test build}"
[[ "$SUFFIX" =~ ^[A-Za-z0-9\ .-]{1,40}$ ]] || fail "title suffix: letters, digits, space, dot, dash only"
TERMS="${LL_PRIVATE_TERMS:-/root/build/lobbylock-tools/private-terms.txt}"
export GH_HOST=github.com
REPO=riversde/LobbyLock
TAG="v$VER"
TITLE="LobbyLock $TAG ($SUFFIX)"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"   # the repo this script lives in
[ -d "$ROOT/.git" ] && [ -d "$ROOT/src/LobbyLock" ] || { echo "not a LobbyLock repo: $ROOT" >&2; exit 1; }
D="$ROOT/dist/$TAG"
ASSETS=(LobbyLock.exe LobbyLock.exe.sha256 "LobbyLock-$TAG-test.zip" TESTER-GUIDE.md)
cd "$ROOT" || exit 1
[ "$(pwd -P)" = "$ROOT" ] || fail "wrong dir"
for f in "${ASSETS[@]}" BUILD-MANIFEST; do [ -f "$D/$f" ] || fail "missing $D/$f (run tools/pack-release.sh $VER)"; done

# ---- privacy (fail closed: a read or scan error stops; matching text is never printed)
[ -f "$TERMS" ] && [ -r "$TERMS" ] || fail "private-terms file missing or unreadable: $TERMS"
if raw="$(tr -d '\r' < "$TERMS")"; then :; else fail "cannot read private-terms file: $TERMS"; fi   # CRLF-safe
if PATTERNS="$(grep -v '^[[:space:]]*$' <<< "$raw")"; then :; else
  rc=$?; [ "$rc" -eq 1 ] && fail "private-terms file is empty: $TERMS"; fail "cannot filter private-terms file (grep exit $rc)"; fi
[ -n "$PATTERNS" ] || fail "private-terms file is empty: $TERMS"
if hits="$(grep -n -i -F -e "$PATTERNS" -- "$NOTES" "$D/TESTER-GUIDE.md")"; then
  echo "private term found at (file:line):"; printf '%s\n' "$hits" | cut -d: -f1,2; exit 1
else
  rc=$?; [ "$rc" -eq 1 ] || fail "privacy scan failed (grep exit $rc)"
fi
if grep -q -i -F -e "$PATTERNS" <<< "$TITLE"; then fail "private term found in the release title"; else
  rc=$?; [ "$rc" -eq 1 ] || fail "privacy scan of the title failed (grep exit $rc)"; fi

# ---- local provenance: manifest <-> exe (hashed directly) <-> canonical sha256 record <-> zip members
commit="$(sed -n 's/^commit=//p' "$D/BUILD-MANIFEST")"
mtag="$(sed -n 's/^tag=//p' "$D/BUILD-MANIFEST")"
mexe="$(sed -n 's/^exe_sha256=//p' "$D/BUILD-MANIFEST")"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] && [ "$mtag" = "$TAG" ] && [[ "$mexe" =~ ^[0-9a-f]{64}$ ]] || fail "BUILD-MANIFEST malformed or for another tag"
exe_sha="$(sha256sum < "$D/LobbyLock.exe" | cut -d' ' -f1)" || fail "cannot hash $D/LobbyLock.exe"
[ "$exe_sha" = "$mexe" ] || fail "LobbyLock.exe sha256 $exe_sha is not the manifest's $mexe"
printf '%s  LobbyLock.exe\n' "$mexe" | cmp -s - "$D/LobbyLock.exe.sha256" \
  || fail "LobbyLock.exe.sha256 is not byte-for-byte '<manifest sha256>  LobbyLock.exe\\n'"
python3 -I - "$D" "$TAG" <<'PY' || fail "test zip does not match the standalone files"
import hashlib, sys, zipfile
d, tag = sys.argv[1], sys.argv[2]
want = ["LobbyLock.exe", "LobbyLock.exe.sha256", "TESTER-GUIDE.md"]
with zipfile.ZipFile(f"{d}/LobbyLock-{tag}-test.zip") as z:
    names = sorted(z.namelist())
    if names != sorted(want):
        sys.exit(f"zip members {names} != {sorted(want)}")
    for n in want:
        if hashlib.sha256(z.read(n)).digest() != hashlib.sha256(open(f"{d}/{n}", "rb").read()).digest():
            sys.exit(f"zip member {n} differs from {d}/{n}")
print("zip members match")
PY

# ---- remote checks, repeated right before publication
check_repo() {
  local info; info="$(gh repo view "$REPO" --json nameWithOwner,visibility -q '.nameWithOwner + " " + .visibility')" || fail "cannot read repo $REPO"
  case "$info" in "$REPO PRIVATE"|"$REPO PUBLIC") ;; *) fail "repo check failed ($info)";; esac
}
check_tag() {   # the remote tag (peeled) must be the commit the exe was built from
  local ref otype osha
  ref="$(gh api "repos/$REPO/git/ref/tags/$TAG" -q '.object.type + " " + .object.sha')" || fail "tag $TAG not on GitHub: push it first"
  read -r otype osha <<< "$ref"
  if [ "$otype" = tag ]; then osha="$(gh api "repos/$REPO/git/tags/$osha" -q '.object.sha')" || fail "cannot peel tag $TAG"; fi
  [ "$osha" = "$commit" ] || fail "tag $TAG on GitHub is $osha, exe was built from $commit"
}
releases_for_tag() {   # every release/draft for the tag, all pages
  gh api --paginate "repos/$REPO/releases?per_page=100" -q ".[] | select(.tag_name == \"$TAG\") | .id|tostring" || fail "cannot list releases"
}
inventory() {   # "<asset id> <name> <size>" for release $1, sorted
  gh api --paginate "repos/$REPO/releases/$1/assets?per_page=100" -q '.[] | (.id|tostring) + " " + .name + " " + (.size|tostring)' | sort \
    || fail "cannot list assets of release $1"
}
check_repo
check_tag

# ---- never touch an existing release (all pages; a lookup error stops)
existing="$(releases_for_tag)"
[ -z "$existing" ] || fail "a release (or draft) for $TAG already exists: $existing"

# ---- private temp dir; the trap removes only the files this script downloads, then the dir
S="$(mktemp -d /tmp/llrel.XXXXXXXX)"
cleanup() { for f in "${ASSETS[@]}"; do rm -f -- "$S/$f"; done; rmdir -- "$S" 2>/dev/null || true; }
trap cleanup EXIT

# ---- create the draft through the API: its ID comes from this call, not from a later lookup
RID="$(gh api -X POST "repos/$REPO/releases" -f tag_name="$TAG" -f name="$TITLE" -F body=@"$NOTES" \
        -F draft=true -F prerelease=true -q '.id|tostring')" || fail "draft creation failed"
[[ "$RID" =~ ^[0-9]+$ ]] || fail "unexpected release id: $RID"
echo "draft $RID created"
for f in "${ASSETS[@]}"; do
  gh api -X POST "https://uploads.github.com/repos/$REPO/releases/$RID/assets?name=$f" \
    -H "Content-Type: application/octet-stream" --input "$D/$f" -q '.name' >/dev/null || fail "upload of $f failed (draft $RID left unpublished)"
done
# every read is its own checked assignment: a failed call stops here (set -e), never "passes" a comparison
rel_list="$(releases_for_tag)"
[ "$rel_list" = "$RID" ] || fail "release list for $TAG is not exactly draft $RID: $rel_list (draft left unpublished)"
check_draft() {   # release $RID must still be: our tag, a draft, a pre-release
  local st; st="$(gh api "repos/$REPO/releases/$RID" -q '.tag_name + " " + (.draft|tostring) + " " + (.prerelease|tostring)')" \
    || fail "cannot read release $RID"
  [ "$st" = "$TAG true true" ] || fail "release $RID is not the expected draft pre-release for $TAG: $st"
}
check_draft

# every asset of that draft: exact names and sizes, then download each and compare (exe also against the manifest)
verified="$(inventory "$RID")"
expect="$(for f in "${ASSETS[@]}"; do printf '%s %s\n' "$f" "$(stat -c %s "$D/$f")"; done | sort)"
[ "$(awk '{print $2, $3}' <<< "$verified" | sort)" = "$expect" ] || fail "draft assets differ from the local files: $verified"
while read -r aid aname _; do
  gh api -H "Accept: application/octet-stream" "repos/$REPO/releases/assets/$aid" > "$S/$aname" || fail "download of $aname failed (draft left unpublished)"
  got="$(sha256sum < "$S/$aname" | cut -d' ' -f1)"
  [ "$got" = "$(sha256sum < "$D/$aname" | cut -d' ' -f1)" ] || fail "CHECKSUM MISMATCH on $aname (draft left unpublished)"
  if [ "$aname" = LobbyLock.exe ]; then [ "$got" = "$mexe" ] || fail "downloaded exe is not the manifest's build"; fi
done <<< "$verified"
echo "all ${#ASSETS[@]} draft assets match the local files"

# ---- immediately before publishing: nothing moved since verification (repo, tag, the release itself, its assets)
check_repo
check_tag
check_draft
rel_list="$(releases_for_tag)"
[ "$rel_list" = "$RID" ] || fail "release list for $TAG changed: $rel_list (draft left unpublished)"
now_inv="$(inventory "$RID")"
[ "$now_inv" = "$verified" ] || fail "draft assets changed after verification (draft left unpublished)"

pub="$(gh api -X PATCH "repos/$REPO/releases/$RID" -F draft=false -q '.draft|tostring')" || fail "publish failed (release $RID)"
[ "$pub" = false ] || fail "release $RID still a draft"

# ---- published state: tag, flags, and the exact verified inventory, by ID
state="$(gh api "repos/$REPO/releases/$RID" -q '.tag_name + " draft=" + (.draft|tostring) + " prerelease=" + (.prerelease|tostring) + " " + .html_url')" \
  || fail "cannot read release $RID"
[[ "$state" == "$TAG draft=false prerelease=true "* ]] || fail "unexpected release state: $state"
pub_inv="$(inventory "$RID")"
[ "$pub_inv" = "$verified" ] || fail "published assets differ from the verified draft"
check_tag
check_repo
echo "$state"
echo "RELEASE OK $TAG commit $commit sha256 $mexe"
