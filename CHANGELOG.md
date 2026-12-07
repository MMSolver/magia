# Changelog (development fork)

All notable changes to this fork, relative to the upstream base commit
`4ea9b84` of SCR Terminal by sacriphanius (GPL-3.0). Dates are ISO (YYYY-MM-DD).

## [Unreleased]

### 2026-12-07 — Dashboard polish + data portability (Phase 4)

**UI polish**
- Harmonized ~140 hardcoded inline colors in `static/index.html` to the Magia
  palette: cyan `#00f3ff`/`#00e5ff`/`rgba(0,243,255,*)` → amethyst `#9d7bff`;
  green → arcane mint; magenta → enchanted pink; orange → candle gold; dark
  cyan-tinted panels → violet-tinted darks. Pure color-value swaps; no markup
  or logic changed. The UI now reads as one coherent arcane theme.

**Data portability (watchdogs_engine.py — user-approved)**
- Replaced the hardcoded author path
  `/home/sacriphanius/Masaüstü/xiaozhieyes/WatchDogsGo` with a portable root:
  `$MAGIA_DATA` if set, else `~/.magia/WatchDogsGo`. The `wdgwars.pl` sync
  protocol is unchanged; only the local data folder moved.
- `secrets.conf` writer now creates its parent directory (`mkdir -p`) so a
  fresh install works without a pre-existing data folder.
- `add_xp` default reason string rebranded to `Magia Action`.

### 2026-12-07 — Rebrand to "Magia" (Phase 3)

**Brand identity**
- Renamed the application to **Magia** — slogan *"Where signals become spells. /
  Sinyallerin büyüye dönüştüğü yer."*
- `README.md` rewritten around the Magia brand (bilingual EN/TR); upstream
  attribution kept in a Credits & License section.
- New arcane-premium color palette in `static/style.css` (`:root`): amethyst
  primary, enchanted-pink / arcane-mint / candle-gold accents on deep
  midnight-violet; brand wordmark uses the Cinzel display font. (Stray inline
  colors will be harmonized in a later polish pass.)
- Dashboard strings rebranded: `<title>`, header wordmark, mascot
  (`SCR-Pet`/BITGOTCHI → **Familiar** with magic-themed level titles), system
  log, chart labels, example SSIDs, BLE default name, mDNS name
  (`scrterminal.local` → `magia.local`), avahi service, startup banner.
- `manifest.json` name → `Magia`.
- External User-Agent strings and the forensics PDF footer rebranded to Magia.
- Default fallback username `sacriphanius` → `magia` in `hardware_detector.py`.

**Firmware flasher**
- Replaced the embedded remote GitLab-Pages flasher iframe
  (`sacriphanius.gitlab.io`) with a self-contained local
  `<esp-web-install-button>` driven by the bundled `static/manifest.json`.
  Works offline and no longer surfaces the upstream author's URL.

**Not changed (user decision / preserved):** `google_login.html`, the
`wdgwars.pl` cloud-sync module and all of `watchdogs_engine.py` (including the
hardcoded `WDG_ROOT` path — flagged to the owner), engine logic, API contracts.

### 2026-12-07 — Fork setup & security baseline

**Added**
- `NOTICE`, `CREDITS.md`, `CHANGELOG.md` — GPL-3.0 attribution, change tracking
  and license-obligation records.

**Changed (security baseline — GPL-3.0 §5a modification notice)**
- `pc-dashboard/server.py`:
  - Default bind address changed from `''` (all interfaces / `0.0.0.0`) to
    `127.0.0.1` (localhost only). This closes the critical exposure where a
    root-privileged control panel listened on the LAN without authentication.
  - Added optional `--allow-lan` flag (binds `0.0.0.0`) and `--token` flag.
  - Added token-based access control that is enforced **only** when bound to a
    non-loopback address: requests must present the token via `X-Magia-Token`
    header, `magia_token` cookie, or `?token=` query. Loopback use stays
    token-free (no change to local workflow).
  - Startup banner now reports the access mode and prints the generated token.

**Repo hygiene**
- Untracked files that `.gitignore` already excludes but were committed
  upstream: `pc-dashboard/__pycache__/*.pyc`, `index.html.backup_*`,
  `captures/*.cap`, `static/captures/*.pcap`. Files remain on disk; only
  removed from version control.

**Preserved (explicit user decision — not modified)**
- `pc-dashboard/static/portals/google_login.html` captive-portal template.
- `wdgwars.pl` cloud-sync integration.
- All 22 engine modules' functional logic.

> Reminder: this toolset is for authorized, isolated security testing only.
