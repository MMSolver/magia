<p align="center">
  <img src="docs/magia-banner.svg" alt="Magia — Where signals become spells" width="100%">
</p>

<p align="center">
  <strong>A local-first Linux cyberpunk dashboard for authorized wireless &amp; RF security research.</strong><br>
  <em>Sinyallerin büyüye dönüştüğü yer.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Linux%20%2F%20Kali-9d7bff?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/python-3.9%2B-9d7bff?style=for-the-badge" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/data-local--first-00e6a8?style=for-the-badge" alt="Local-first">
  <img src="https://img.shields.io/badge/license-GPL--3.0-ffd76a?style=for-the-badge" alt="License GPL-3.0">
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#modules">Modules</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#usage--access-control">Usage</a> ·
  <a href="#security--responsible-use">Security</a>
</p>

---

## Overview

**Magia** unifies network analysis, wireless research and hardware tinkering into a
single arcane-themed web dashboard for Linux. Wi-Fi recon, Bluetooth/BLE research,
SDR spectrum, ADS-B aircraft tracking, digital forensics, LoRa mesh and more — all
from one panel, in your browser.

Magia is built to be **local-first**: the server runs entirely on your machine and
makes **no outbound connections and sends no telemetry**. The only network traffic
is what a feature you open inherently needs (e.g. online map tiles). There is no
cloud account, no phone-home, no analytics.

### Why Magia?

- **One panel, many radios.** Stop juggling a dozen terminals — drive Wi-Fi, BLE, SDR and more from one UI.
- **Private by design.** Nothing leaves your machine unless a map or similar explicitly needs it.
- **Secure by default.** Binds to localhost; LAN access is opt-in and token-gated.
- **Light and fast.** A standard-library Python server and a vanilla-JS single-page dashboard; heavy libraries load lazily, only when used.

## Screenshots

<p align="center">
  <img src="docs/screenshots-placeholder.svg" alt="Screenshots — add your captures to docs/screenshots/" width="100%">
</p>

> The gallery is wired up — add your own captures to `docs/screenshots/` and this
> section switches to them (see [the capture guide](#adding-screenshots)).

## Modules

Magia ships 16+ independent feature engines, grouped below.

### 📡 Wireless &amp; Wi-Fi
| Module | Description |
|---|---|
| **Wi-Fi Recon** | Wireless scanning, channel/RSSI info, WPA handshake capture &amp; cracking |
| **Evil Twin &amp; Captive Portal** | Rogue-AP creation and a customizable HTML captive-portal test environment |
| **Packet Sniffer &amp; Deauth Detect** | Monitor-mode packet analysis, deauth-frame detection, CSV export |
| **Wi-Fi CSI Motion Radar** | Human-motion detection from Channel State Information |

### 📶 Bluetooth
| Module | Description |
|---|---|
| **BLE Sniffer &amp; HOGP** | BLE scan with vendor detection, live HCI sniffer (`btmon`/`hcidump`), BlueZ HOGP HID keyboard &amp; Ducky Script |

### 🛰️ RF &amp; SDR
| Module | Description |
|---|---|
| **Sub-GHz SDR Spectrum** | Frequency scanning, waterfall display and spectrum analysis via RTL-SDR |
| **ADS-B Sky Radar** | Live aircraft tracking via RTL-SDR (`dump1090`) or the OpenSky API — altitude, speed, squawk, map |

### 🌐 Network
| Module | Description |
|---|---|
| **ARP &amp; MITM** | LAN scanning, ARP table analysis, spoofing detection, redirection testing |
| **IP Tracer** | IP geolocation, routing trace, interactive map |

### 🔌 Devices &amp; Hardware
| Module | Description |
|---|---|
| **Meshtastic LoRa Mesh** | Two-way comms with LoRa mesh devices over USB serial or BLE |
| **Flipper Bridge** | Two-way serial control with Flipper Zero |
| **ESP32-S3 Firmware Flasher** | Flash the companion firmware from the dashboard (local Web Serial) |
| **NFC &amp; RFID** | NFC card reading, UID extraction, tag analysis |

### 🧭 Sensing &amp; Forensics
| Module | Description |
|---|---|
| **GPS &amp; Wardriving Map** | GPS/GeoIP positioning with an interactive map and WiGLE export |
| **Realtime Audio FFT** | Microphone selection, FFT spectrum, audio recording |
| **Digital Forensics** | Read-only disk imaging, file carving, hash verification, reporting |

### 🔮 Grimoire (local gamification)
| Module | Description |
|---|---|
| **Grimoire** | Fully offline XP, quests, badges and the *Familiar* companion — earned from your own recon activity, stored only on your machine |

## Quick start

> **Target:** Kali Linux (or any Debian/Ubuntu/Arch-based distro) · **Python 3.9+**

```bash
# 1 — clone
git clone https://github.com/MMSolver/magia.git
cd magia/pc-dashboard

# 2 — system dependencies
sudo apt update
sudo apt install -y \
  bluetooth bluez bluez-tools \
  aircrack-ng iw wireless-tools \
  net-tools nmap arp-scan \
  rtl-sdr dump1090-fa sox ffmpeg \
  xdotool python3-dbus python3-gi \
  libpcap-dev libbluetooth-dev

# 3 — Python dependencies
pip3 install -r requirements.txt       # on newer Kali add: --break-system-packages

# 4 — run (localhost only by default)
sudo python3 server.py
```

Then open **<http://127.0.0.1:8080>**.

> `sudo` is required for raw Bluetooth HCI sockets, D-Bus GATT registration and
> Wi-Fi monitor mode.

## Usage &amp; access control

```bash
sudo python3 server.py                                   # localhost only (secure default)
sudo python3 server.py --allow-lan                       # bind 0.0.0.0 and print a required token
sudo python3 server.py --allow-lan --token "my-secret"   # use a fixed token
```

When bound to the LAN, every request must carry the token via the `X-Magia-Token`
header, the `magia_token` cookie, or a `?token=` query parameter. Loopback use
stays token-free, so your local workflow is unchanged.

| Flag | Default | Purpose |
|---|---|---|
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8080` | Listen port |
| `--allow-lan` | off | Bind `0.0.0.0` and require a token |
| `--token` | auto | Fixed LAN token (otherwise generated) |

## Project structure

```
magia/
├── pc-dashboard/
│   ├── server.py            # stdlib HTTP server, routing, access control
│   ├── *_engine.py          # independent feature engines (Wi-Fi, BLE, SDR, …)
│   ├── grimoire_engine.py   # local-only gamification (XP / quests / Familiar)
│   ├── requirements.txt
│   └── static/              # index.html dashboard, style.css, firmware, portals
├── docs/                    # brand assets & screenshots
├── CHANGELOG.md
├── NOTICE
└── LICENSE
```

## Roadmap

- [ ] In-app TR / EN language switcher
- [ ] Fully offline mode (self-hosted map tiles, fonts and flasher assets)
- [ ] Per-module enable/disable configuration
- [ ] Dark/light theme variants

## Security &amp; responsible use

Magia is for **education and authorized security research only.** Use it solely on
systems you own or have **explicit written permission** to test, in isolated
environments. Unauthorized use may be illegal under local and international law.
You are responsible for how you use this software.

## Contributing

Issues and pull requests are welcome. Please keep changes focused, describe what
you changed and why, and remember that Magia targets Linux (Kali) with hardware
dependencies — note what you were able to test.

## License

Magia is **free software**, licensed under the **GNU General Public License v3.0**
— see [`LICENSE`](LICENSE).

It incorporates and modifies third-party components that are themselves released
under GPL-3.0; in keeping with that license Magia is distributed under the same
terms, with corresponding source available and changes recorded in
[`CHANGELOG.md`](CHANGELOG.md) (see also [`NOTICE`](NOTICE)). You are free to use,
study, modify and redistribute it under the same license.

---

### Adding screenshots

Capture these on your running instance and commit them so the gallery above fills in:

| File | Suggested view |
|---|---|
| `docs/screenshots/overview.png` | The dashboard right after it loads (header + sidebar) |
| `docs/screenshots/wifi.png` | The Wi-Fi recon tab |
| `docs/screenshots/sdr.png` | The SDR spectrum or ADS-B radar tab |
| `docs/screenshots/grimoire.png` | The Grimoire tab |

```bash
mkdir -p docs/screenshots
# save your PNGs into docs/screenshots/ with the names above, then:
git add docs/screenshots && git commit -m "Add dashboard screenshots" && git push
```

---

<details>
<summary><strong>🇹🇷 Türkçe açıklama</strong></summary>

### Magia nedir?

**Magia**, ağ analizi, kablosuz araştırma ve donanım yönetimini tek bir büyülü
temalı web panelinde toplayan, Linux için bir kontrol panelidir. Wi-Fi keşfi,
Bluetooth/BLE araştırması, SDR spektrumu, ADS-B uçuş takibi, dijital adli analiz,
LoRa mesh ve daha fazlası tek yerde.

**Yerel öncelikli** tasarlandı: sunucu tamamen kendi makinenizde çalışır, **dışarı
hiçbir bağlantı kurmaz ve telemetri göndermez.** Tek ağ trafiği, açtığınız bir
özelliğin doğası gereği ihtiyaç duyduğu şeydir (örn. çevrimiçi harita döşemeleri).
Bulut hesabı, phone-home veya analytics yoktur.

### Öne çıkanlar

- 🔒 **Varsayılan güvenli** — yalnızca `127.0.0.1` dinler; LAN erişimi bilinçli ve token korumalı.
- 🛰️ **16+ modül** — Wi-Fi, BLE/HID, SDR, ADS-B, ARP/MITM, adli analiz, LoRa, NFC, GPS ve dahası.
- 🧙 **Yerel oyunlaştırma** — XP, görevler ve *Familiar*, tamamen çevrimdışı.
- 🪶 **Hafif** — standart kütüphane sunucusu, vanilla-JS tek sayfa panel, tembel ağır importlar.

### Kurulum

Hedef: **Kali Linux** (veya Debian/Ubuntu/Arch tabanlı). Python **3.9+**.

```bash
git clone https://github.com/MMSolver/magia.git
cd magia/pc-dashboard
pip3 install -r requirements.txt       # gerekirse: --break-system-packages
sudo python3 server.py                 # yalnızca localhost (varsayılan)
```

Tarayıcıdan **<http://127.0.0.1:8080>** adresine gidin. `sudo`; ham Bluetooth HCI
soketleri, D-Bus GATT kaydı ve Wi-Fi izleme modu için gereklidir.

### Erişim denetimi

```bash
sudo python3 server.py --allow-lan     # 0.0.0.0'a bind eder, zorunlu token basar
```

LAN'a açıldığında her istek token taşımalıdır (`X-Magia-Token` başlığı,
`magia_token` çerezi veya `?token=` parametresi). Localhost kullanımı token'sızdır.

### Yasal

Magia yalnızca **eğitim ve izinli güvenlik araştırması** içindir. Yalnızca sahibi
olduğunuz veya test etmek için **açık yazılı izniniz** olan sistemlerde, izole
ortamlarda kullanın. İzinsiz kullanım yasal sorumluluk doğurur.

</details>
