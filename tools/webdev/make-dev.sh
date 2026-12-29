#!/usr/bin/env bash
# Build tools/webdev/site: the real UI files + a mock host with a realistic demo state.
# Open site/index.html in any Chromium browser to click through the UI without Windows.
set -euo pipefail
P="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"   # the repo this script lives in
B=/root/build/lobbylock
SITE="$P/tools/webdev/site"
mkdir -p "$SITE"
cp "$P"/src/LobbyLock/web/* "$SITE/"
dotnet "$B/tests/CoreCheck/bin/Release/net8.0/CoreCheck.dll" --dump-state "$SITE/mock-state.js"
cp "$P/tools/webdev/mock.js" "$SITE/mock.js"
python3 - "$SITE/index.html" <<'EOF'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
if "mock.js" not in s:
    s = s.replace('<script src="app.js"></script>', '<script src="mock-state.js"></script>\n<script src="mock.js"></script>\n<script src="app.js"></script>')
open(p, "w", encoding="utf-8").write(s)
EOF
echo "dev site ready: $SITE/index.html"
