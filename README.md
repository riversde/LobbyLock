# LobbyLock — v0.2.10 (beta)

![platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)

Keeps Call of Duty on low-ping servers **without touching your router**. LobbyLock watches the pings COD
sends to its datacenters, shows them on a live map, and blocks the far ones in **Windows Firewall** so
matchmaking has to use the close ones.

> [!WARNING]
> **Read before you install: use at your own risk.**
> - LobbyLock is an independent, unofficial tool. It is **not made, approved or endorsed by Activision**.
> - Activision's [Terms of Use](https://www.activision.com/legal/terms-of-use) (Section 3(C)) prohibit
>   unauthorized third-party software used with their games, including software that intercepts or collects
>   information from or through the game. They also prohibit interfering with how the game works and, without
>   written authorization, providing matchmaking services or intercepting, emulating or redirecting
>   Activision's communication protocols. LobbyLock measures the timing of the game's network traffic and
>   blocks connections to selected servers in Windows Firewall, so these rules may apply to it.
> - Any action Activision takes (warnings, suspensions or bans) is on **your account**. Nobody can promise that
>   LobbyLock will never be flagged, and the developer accepts no responsibility for it (see the MIT license:
>   the software is provided "as is", without warranty).
> - If you are not comfortable with that risk, do not use LobbyLock.
>
> Call of Duty is a trademark of Activision Publishing, Inc. LobbyLock is not affiliated with Activision.

LobbyLock is free. If it helps you, you can support it (optional, changes nothing in the app):

[![Buy me a coffee](docs/images/bmc-button.png)](https://buymeacoffee.com/riversde)

## Screenshots
Taken in demo mode (`LobbyLock.exe --demo`), which shows simulated traffic and never touches the firewall.

![Main screen: live map of datacenter pings and the max-ping limit](docs/images/screenshots/main.png)

![Details panel](docs/images/screenshots/details.png)

## How it works
1. **Measure.** Between matches COD pings every datacenter (about 60–70 of them, worldwide). LobbyLock's
   packet monitor (built into Windows, no driver) times those pings: probe out → reply back = your real
   ping to that datacenter. LobbyLock never sends anything to the game servers itself.
2. **Decide.** Datacenters at or above your **Max ping** are blocked. Not-measured ones follow the
   **region rule** (None / North America / Americas / Europe); the region rule also blocks datacenters COD
   has not used on your PC yet (any provider region outside the chosen continents), so new ones are blocked
   from the first scan. You can force any datacenter to *Always allow* or *Always block*.
   **Re-test:** a blocked datacenter can't be measured (Windows drops COD's ping to it), so its last result would
   never change. If that result is less than 25 ms over your Max ping and it is from an earlier LobbyLock session
   (LobbyLock was closed and opened again) or more than 3 days old, the datacenter is set back to the region rule
   until a COD server check measures that datacenter again. COD's checks are irregular and do not always include
   every datacenter, so this can take a whole session or longer, and until then COD may put you on it. The new
   result replaces the old ones (it does not average with them); if it is still too slow, it is blocked again.
   Farther datacenters stay blocked. (The ping shown is the median of a datacenter's recent checks.)
3. **Block.** Outbound **UDP only**, **only for the game's .exe** (or UDP ports 3074–3076 until the game
   has been seen once), to the official IP ranges of the far datacenters (Vultr geofeed, Google Cloud
   `cloud.json`, Azure Service Tags). Logins, store, voice, Battle.net/Steam and every other app are not
   affected.

Safety rules built in:
- The server you are playing on is not blocked: a server with match traffic is left out of every rule update, and
  the change waits until the match ends. If gameplay on another server is detected while an update is being turned
  on, LobbyLock rolls the new rules back before it retires the old ones and retries with that server protected. A
  match that starts at the exact moment of a rule update may have a brief interruption (best effort, not a guarantee).
- No blocking gap on updates: a rule update builds the new rule set next to the active one, turns it on, and only
  then retires the old one (the sets are named `... 1/N` and `... B 1/N` and take turns; `... C 1/N` is only used to
  recover from an interrupted update, or when Windows will not let LobbyLock read a set: rules LobbyLock cannot prove
  are its own are never changed, and that set is skipped when another one is free; if none is free the update stops
  with nothing changed). Retired rules are removed; if any firewall rule has an unreadable name, or another rule
  shares the name, they are turned off instead (Windows removes rules by name) and the log says so. A disabled
  leftover set is reused later only if it is readable and chosen for an update. These guarantees hold for updates
  that succeed. LobbyLock re-reads the firewall right before it retires rules, but Windows offers no way to lock it:
  another program adding a rule with a LobbyLock name in that same instant is not fully guarded against. If an update fails after it has started changing rules, LobbyLock tries to
  turn all its own rules off (allowing traffic is the safe direction) and logs whether that worked; a conflict found
  before any change leaves the existing rules untouched. Either way you get a notification and an Activity entry.
- Activision's own services (Demonware) and your ISP are never in the block list (they are not in any
  cloud-provider range).
- A server-list update that would remove a COD datacenter, or more than half of its addresses, is refused and the
  current list is kept (a provider feed glitch would otherwise quietly stop blocking it).
- **Pause 30 min** (button or tray) if matchmaking ever gets slow. **Filter OFF** removes every rule.
- Rules stay active when the window is closed (it keeps running in the tray). When you **Exit** (tray,
  Windows sign-out/shutdown or Task Manager "End task"), the setting **When LobbyLock exits** (⋯ menu)
  decides what happens: **Turn blocking off** (default — rules stay in Windows Firewall but disabled and
  are re-enabled next time LobbyLock starts with the filter on), **Keep blocking**, or **Remove the rules**.
  A hard crash or force-kill cannot run the exit code; the next start logs it and re-applies the right
  state. Uninstall/cleanup: `LobbyLock.exe --cleanup` removes every LobbyLock firewall rule.
- **Show my firewall rules** (⋯ menu) lists every LobbyLock rule in a dialog (name, direction, action,
  enabled, protocol, program, IP-range count) with a button that opens Windows Firewall (`wf.msc`).
- The feedback zip hides the Windows user folder and user name (replaced by `%USERPROFILE%` and `<user>`).
- LobbyLock gets the game's executable path and UDP ports from Windows system information without opening the
  game process, and it does not read or change game memory or game files. This does **not** guarantee that
  anti-cheat or Activision will accept LobbyLock (see the warning at the top).

## Requirements
Windows 10/11 x64, administrator rights (firewall rules + packet monitor), WebView2 runtime (built into
Windows 11), Windows Defender Firewall turned on.

## Install
- **Installer** `LobbyLock-v<x.y.z>-setup.exe` (from v0.2.8): Program Files, Start menu shortcut (desktop optional),
  English/Spanish. Always installs to `Program Files\LobbyLock` (another folder is refused). Setup and uninstall refuse
  to run while a `LobbyLock.exe` is running in any Windows account on the PC (exit it from the tray), so LobbyLock's own
  exit behaviour runs; they never close it. Uninstall runs `LobbyLock.exe --cleanup --quiet` first; if that fails, or
  it detects another running LobbyLock, it stops and LobbyLock's files stay installed (some rules may already have been
  turned off). Limit: the released app holds no machine-wide lock and the uninstaller only checks at certain moments, so
  a LobbyLock that starts and exits between two checks, starts after the last one, or was renamed, is not caught. At the end it offers to delete `%LOCALAPPDATA%\LobbyLock` of the account
  the uninstaller runs as (default No). An older setup refuses to install over a newer version, or over an install
  whose version cannot be read (uninstall first). Not signed yet: SmartScreen warns.
- **Standalone** `LobbyLock.exe` (no install) still works; both use the same data folder.

## Files and data
- `%LOCALAPPDATA%\LobbyLock\state.json` — settings, measured pings, match history
- `%LOCALAPPDATA%\LobbyLock\logs\lobbylock-YYYYMMDD.log` — English log (14 days)
- `%LOCALAPPDATA%\LobbyLock\regions-downloaded.json.gz` — refreshed server lists (optional)
- **Send feedback** (top bar) writes `LobbyLock-feedback-<time>.zip` to the Desktop (report + logs).
- Demo mode (`LobbyLock.exe --demo`, or menu → Try demo mode) simulates match traffic and never
  touches the firewall; it uses `%LOCALAPPDATA%\LobbyLock\demo`.

## Build (developers)
- Linux sandbox: `tools/ll-build.sh test|app|publish|all` (mirror in `/root/build/lobbylock`).
- CoreCheck console tests: `tests/CoreCheck` (real COD sweep data in `Fixtures/`).
- Playwright UI tests: `tools/webdev/make-dev.sh` then `tools/webdev/ui-test.js` (incl. layout).
- Mutation check of the safety rules: `tools/mutate.py`.
- Installer: `installer/LobbyLock.iss` (Inno Setup 7). After `gh-release.sh` prints `RELEASE OK`, run
  `bash tools/installer-release.sh <x.y.z>`: it starts `.github/workflows/installer.yml` on a Windows runner, which
  packs the RELEASED exe (sha256 = `BUILD-MANIFEST`), installs it for real and tests setup/uninstall (running-app and
  downgrade guards, firewall cleanup on uninstall); the script then checks the artifact and attaches
  `LobbyLock-v<x.y.z>-setup.exe` + `.sha256` to the release and writes `dist/v<x.y.z>/INSTALLER-MANIFEST`.
- Releases (order matters): bump the version, commit, `git tag v<x.y.z>`, `bash tools/pack-release.sh <x.y.z>`
  (clean tree, HEAD = tag; builds the exe from a fresh `git archive` export of the tag and writes `dist/v<x.y.z>/` with
  `BUILD-MANIFEST` = commit + exe sha256), `git push origin main --tags`, then
  `bash tools/gh-release.sh <x.y.z> <notes.md> [<title suffix>]`. It checks the notes and tester guide against a
  private-terms file kept outside the repo (fails closed), the manifest against the exe, sha256 file and test-zip
  members, the repo identity, the GitHub tag points at the built commit and no release exists; stages a draft,
  binds to its release ID, downloads every asset back and compares checksums, publishes that ID, asserts the final
  state and prints `RELEASE OK`.
- Server-list snapshot: `tools/gen_regions.py` (embedded `src/LobbyLock.Core/Data/regions.json.gz`).

## History
This public repository starts at v0.2.8. Development history, review rounds and issue notes from earlier versions
are kept in a private archive; some code comments still name those documents.

## License
MIT — see [LICENSE](LICENSE). The LobbyLock name and logo are not part of the license; you may use and modify the
code, but please don't ship a modified version as LobbyLock.
