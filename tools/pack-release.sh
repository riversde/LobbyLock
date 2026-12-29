#!/usr/bin/env bash
# Build and package a release for testers FROM THE TAG: dist/v<version>/ with exe, sha256, tester guide, test zip and
# BUILD-MANIFEST (source commit + exe sha256), so gh-release.sh can prove the published exe is the tagged build.
# Usage: bash tools/pack-release.sh <x.y.z>
#   Requires: a clean worktree whose HEAD is tagged v<x.y.z>. The exe is built here from a fresh `git archive` export of
#   the tag (never from the dev mirror, which may hold untracked or stale files; review v0.2.0). The export directory
#   (/root/build/llrel-build.*) is kept for inspection and never deleted by this script.
set -euo pipefail
shopt -s inherit_errexit   # errexit also inside $(...)
fail() { echo "$*" >&2; exit 1; }
[ "$#" -eq 1 ] || fail "usage: pack-release.sh <x.y.z>"
VER="$1"
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version must be x.y.z: $VER"
TAG="v$VER"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"   # the repo this script lives in
[ -d "$ROOT/.git" ] && [ -d "$ROOT/src/LobbyLock" ] || { echo "not a LobbyLock repo: $ROOT" >&2; exit 1; }
cd "$ROOT" || exit 1
[ "$(pwd -P)" = "$ROOT" ] || fail "wrong dir"
st="$(git status --porcelain)" || fail "git status failed"
[ -z "$st" ] || fail "worktree not clean: commit first"
HEAD_SHA="$(git rev-parse HEAD)" || fail "git rev-parse failed"
TAG_SHA="$(git rev-parse -q --verify "refs/tags/$TAG^{commit}")" || fail "tag $TAG missing"
[ "$HEAD_SHA" = "$TAG_SHA" ] || fail "HEAD $HEAD_SHA is not tag $TAG ($TAG_SHA)"
guide="$(git show "$TAG_SHA:TESTER-GUIDE.md")" || fail "cannot read TESTER-GUIDE.md at $TAG"   # resolved SHA, not the movable tag
title="$(head -n 1 <<< "$guide")"
[[ "$title" == "# LobbyLock $TAG "* ]] || fail "TESTER-GUIDE.md title at $TAG is not '# LobbyLock $TAG ...': $title"
D="$ROOT/dist/$TAG"
[ ! -e "$D" ] || fail "$D already exists: never overwrite a build a tester may have"
mkdir -p "$ROOT/dist"

# isolated build of exactly the tagged tree
B="$(mktemp -d /root/build/llrel-build.XXXXXXXX)"
mkdir "$B/src" "$B/tmp"
git archive "$TAG_SHA" | tar -x -C "$B/src"
export TMPDIR="$B/tmp"   # /tmp is a small tmpfs in the sandbox
echo "building $TAG ($TAG_SHA) in $B"
if ! dotnet publish "$B/src/src/LobbyLock/LobbyLock.csproj" -c Release -r win-x64 --self-contained true \
     -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true \
     -p:EnableWindowsTargeting=true -p:DebugType=none -o "$B/out" -nologo -v q > "$B/publish.log" 2>&1; then
  tail -30 "$B/publish.log"; fail "publish failed (log: $B/publish.log)"
fi
if grep -qE "warning|error" "$B/publish.log"; then
  grep -E "warning|error" "$B/publish.log" | sort -u | head -20; fail "publish reported warnings/errors"
else
  rc=$?; [ "$rc" -eq 1 ] || fail "cannot read publish log (grep exit $rc)"   # only 'no match' counts as clean
fi
[ -f "$B/out/LobbyLock.exe" ] || fail "publish produced no LobbyLock.exe"

mkdir "$D"
cp "$B/out/LobbyLock.exe" "$D/LobbyLock.exe"
printf '%s\n' "$guide" > "$D/TESTER-GUIDE.md"
(cd "$D" && sha256sum LobbyLock.exe > LobbyLock.exe.sha256)
EXE_SHA="$(cut -d' ' -f1 "$D/LobbyLock.exe.sha256")"
{
  echo "commit=$TAG_SHA"
  echo "tag=$TAG"
  echo "exe_sha256=$EXE_SHA"
  echo "dotnet=$(dotnet --version)"
  echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "build_dir=$B"
} > "$D/BUILD-MANIFEST"
python3 -I - "$D" "$VER" <<'PY'
import sys, zipfile
d, ver = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(f"{d}/LobbyLock-v{ver}-test.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in ("LobbyLock.exe", "TESTER-GUIDE.md", "LobbyLock.exe.sha256"):
        z.write(f"{d}/{f}", f)
PY
ls -la "$D"
echo "PACK OK $TAG commit $TAG_SHA sha256 $EXE_SHA"
