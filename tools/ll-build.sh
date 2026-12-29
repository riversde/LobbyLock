#!/usr/bin/env bash
# Mirror the LobbyLock source into /root/build/lobbylock (never the reverse), build, run CoreCheck.
# Usage: ll-build.sh [test|app|publish|all]
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"   # the repo this script lives in
DST=/root/build/lobbylock
MODE="${1:-test}"
export XDG_RUNTIME_DIR=/tmp/xdg
mkdir -p "$XDG_RUNTIME_DIR" "$DST"
[ -d "$SRC/src" ] || { echo "source missing: $SRC"; exit 1; }
# copy only (no delete options): bin/obj/dist are build outputs and stay out of the mirror source
rsync -a --exclude bin/ --exclude obj/ --exclude dist/ "$SRC/" "$DST/"
cd "$DST" || exit 1
[ "$(pwd -P)" = "$DST" ] || { echo "wrong dir"; exit 1; }
if [ "$MODE" = test ] || [ "$MODE" = all ]; then
  dotnet build tests/CoreCheck/CoreCheck.csproj -c Release --no-incremental -v q -nologo 2>&1 | grep -E "error|warn|Build succeeded" | grep -v "^$" | sort -u | head -40
  dotnet tests/CoreCheck/bin/Release/net8.0/CoreCheck.dll | tee /tmp/ll-coretest.txt | grep -E "^(FAIL|SKIP)|passed|ALL PASSED|FAILED"
fi
if [ "$MODE" = app ] || [ "$MODE" = all ]; then
  dotnet build src/LobbyLock/LobbyLock.csproj -c Release -p:EnableWindowsTargeting=true -v q -nologo 2>&1 | grep -E "error|warn|Build succeeded" | sort -u | head -60
fi
if [ "$MODE" = publish ] || [ "$MODE" = all ]; then
  rm -f "$DST/out/LobbyLock.exe"
  dotnet publish src/LobbyLock/LobbyLock.csproj -c Release -r win-x64 --self-contained true \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true \
    -p:EnableWindowsTargeting=true -p:DebugType=none -o "$DST/out" -v q -nologo 2>&1 | grep -E "error|warn" | sort -u | head -40 || true
  ls -la "$DST/out"
fi
