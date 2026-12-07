# Changelog (development fork)

All notable changes to this fork, relative to the upstream base commit
`4ea9b84` of the upstream GPL-3.0 project. Dates are ISO (YYYY-MM-DD).

## [Unreleased]

### 2026-12-07 — Renamed internal identifiers to the Magia brand

Renamed the remaining upstream-origin internal identifiers so the source reads
as an original Magia project (branding only — the code stays GPL-3.0):

- Module file `watchdogs_engine.py` → `grimoire_engine.py`; all imports/refs in
  `server.py` and `adsb_engine.py` updated.
- API routes `/api/watchdogs/*` → `/api/grimoire/*` (server + frontend fetches).
- Main request handler class `SCRHandler` → `MagiaHandler`.
- Data-root constant `WDG_ROOT` → `DATA_ROOT`; default folder
  `~/.magia/WatchDogsGo` → `~/.magia/grimoire`.
- DOM ids / CSS classes / JS function names (`wdg-*`, `nav/tab-watchdogs`,
  `*Wdg*`, `nav-btn-wdg-connected`) renamed to the `grm-`/`grimoire` scheme.
- Remaining `SCR` default strings in `ble_engine.py` (BLE keyboard name) and
  `meshtastic_engine.py` (node fallback names and demo data) rebranded to Magia.

Compiled ESP32 firmware blobs under `static/firmware/` are left untouched
(binary artifacts; their file names are already generic).

### 2026-12-07 — Local-only gamification (removed external cloud sync)

The gamification hub previously synced stats to a third-party cloud service and
could read/write an API key for it. All of that external integration has been
removed so that **no data leaves the machine**:

- `watchdogs_engine.py` rewritten to be **local-only**: removed every network
  request and third-party URL, the API-key storage/read/clear logic, the remote
  profile fetch, the background badge-sync thread and the stats upload. XP,
  quests, badges and the Familiar pet are now computed purely from the local
  loot database. The module makes no network calls at all.
- `server.py`: removed the `/api/watchdogs/connect`, `/disconnect` and `/sync`
  routes (local state, quest-claim and add-XP routes kept).
- `static/index.html`: removed the cloud "Connect Profile" / "Sync Cloud"
  controls, the API-key modal and the portal-stats labelling, and the now-dead
  cloud JavaScript. The hub is renamed **Grimoire** and shows a `LOCAL ONLY`
  mode indicator; it reads only the local state endpoint.

### 2026-12-07 — Performance pass (Phase 6)

**Frontend load performance (`static/index.html`, `static/style.css`)**
- Moved Google Fonts from a render-blocking CSS `@import` to a single
  non-blocking `<link>` in the document head.
- Added `preconnect`/`dns-prefetch` hints for the external origins used
  (fonts, unpkg, Carto tiles) to cut connection-setup latency.
- Added `defer` to the Leaflet script — it is only used by map tabs
  (functions), never at parse time, so first paint is no longer blocked by it.

**Backend startup cost (`audio_engine.py`, `csi_engine.py`)**
- `numpy` is now loaded lazily via a tiny transparent proxy: it is imported on
  first actual `np.*` use instead of at server startup, so launching the
  dashboard no longer pays numpy's import cost unless the Audio-FFT or CSI
  radar features are used. Verified: numpy is not loaded on import and loads
  transparently on first use.

> Deferred (need the Linux runtime to validate): self-hosting Leaflet/fonts for
> full offline use, and self-hosting the esp-web-tools ESM bundle. Map tiles
> (Carto/OSM) are inherently online.

### 2026-12-07 — Dashboard polish + data portability (Phase 4)

**UI polish**
- Harmonized ~140 hardcoded inline colors in `static/index.html` to the Magia
  palette: cyan `#00f3ff`/`#00e5ff`/`rgba(0,243,255,*)` → amethyst `#9d7bff`;
  green → arcane mint; magenta → enchanted pink; orange → candle gold; dark
  cyan-tinted panels → violet-tinted darks. Pure color-value swaps; no markup
  or logic changed. The UI now reads as one coherent arcane theme.

**Data portability (watchdogs_engine.py — user-approved)**
- Replaced a hardcoded, author-specific absolute data path with a portable root:
  `$MAGIA_DATA` if set, else `~/.magia/WatchDogsGo`. The `wdgwars.pl` sync
  protocol is unchanged; only the local data folder moved.
- `secrets.conf` writer now creates its parent directory (`mkdir -p`) so a
  fresh install works without a pre-existing data folder.
- `add_xp` default reason string rebranded to `Magia Action`.

### 2026-12-07 — Rebrand to "Magia" (Phase 3)

**Brand identity**
- Renamed the application to **Magia** — slogan *"Where signals become spells. /
  Sinyallerin büyüye dönüştüğü yer."*
- `README.md` rewritten around the Magia brand (bilingual EN/TR); GPL-3.0
  license information in a Credits & License section.
- New arcane-premium color palette in `static/style.css` (`:root`): amethyst
  primary, enchanted-pink / arcane-mint / candle-gold accents on deep
  midnight-violet; brand wordmark uses the Cinzel display font. (Stray inline
  colors will be harmonized in a later polish pass.)
- Dashboard strings rebranded to Magia: `<title>`, header wordmark, mascot
  (now **Familiar** with magic-themed level titles), system log, chart labels,
  example SSIDs, BLE default name, mDNS hostname, avahi service and startup
  banner.
- `manifest.json` name → `Magia`.
- External User-Agent strings and the forensics PDF footer rebranded to Magia.
- Default fallback username changed to `magia` in `hardware_detector.py`.

**Firmware flasher**
- Replaced the embedded remote hosted flasher iframe with a
  self-contained local `<esp-web-install-button>` driven by the bundled
  `static/manifest.json`. Works offline and no longer calls a remote origin.

**Not changed (user decision / preserved):** `google_login.html`, the
`wdgwars.pl` cloud-sync module and all of `watchdogs_engine.py` (including the
hardcoded `WDG_ROOT` path — flagged to the owner), engine logic, API contracts.

### 2026-12-07 — Fork setup & security baseline

**Added**
- `NOTICE`, `CHANGELOG.md` — GPL-3.0 license-obligation and change-tracking
  records.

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
