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

---

## Overview

**Magia** unifies network analysis, wireless research and hardware tinkering into
a single arcane-themed web dashboard for Linux. Wi-Fi recon, Bluetooth/BLE
research, SDR spectrum, ADS-B aircraft tracking, digital forensics, LoRa mesh and
more — all from one panel.

It is built to be **local-first**: the server runs entirely on your machine and
makes **no outbound connections and sends no telemetry**. The only network traffic
is what a feature you open inherently needs (e.g. online map tiles). There is no
cloud account, no phone-home, no analytics.

## Highlights

- 🔒 **Secure by default** — binds to `127.0.0.1` only; LAN access is opt-in and token-gated.
- 🛰️ **16+ modules** — Wi-Fi, BLE/HID, SDR, ADS-B, ARP/MITM, forensics, LoRa, NFC, GPS and more.
- 🧙 **Local-only gamification** — XP, quests and the *Familiar* companion, computed entirely offline.
- 🪶 **Lightweight** — Python standard-library server, vanilla-JS single-page dashboard, lazy heavy imports.
- 🌐 **Bilingual** — English and Turkish.

## Modules

| Module | Description |
|---|---|
| **Wi-Fi Recon** | Wireless scanning, channel/RSSI info, WPA handshake capture &amp; cracking |
| **BLE Sniffer &amp; HOGP** | BLE scan with vendor detection, live HCI sniffer (`btmon`/`hcidump`), BlueZ HOGP HID keyboard &amp; Ducky Script |
| **ADS-B Sky Radar** | Live aircraft tracking via RTL-SDR (`dump1090`) or the OpenSky API — altitude, speed, squawk, map |
| **Network ARP &amp; MITM** | LAN scanning, ARP table analysis, spoofing detection, redirection testing |
| **Evil Twin &amp; Captive Portal** | Rogue-AP creation and a customizable HTML captive-portal test environment |
| **Packet Sniffer &amp; Deauth Detect** | Monitor-mode packet analysis, deauth-frame detection, CSV export |
| **Wi-Fi CSI Motion Radar** | Human-motion detection from Channel State Information |
| **IP Tracer** | IP geolocation, routing trace, interactive map |
| **Meshtastic LoRa Mesh** | Two-way comms with LoRa mesh devices over USB serial or BLE |
| **Digital Forensics** | Read-only disk imaging, file carving, hash verification, reporting |
| **Sub-GHz SDR Spectrum** | Frequency scanning, waterfall display and spectrum analysis via RTL-SDR |
| **GPS &amp; Wardriving Map** | GPS/GeoIP positioning with an interactive map and WiGLE export |
| **NFC &amp; RFID** | NFC card reading, UID extraction, tag analysis |
| **Realtime Audio FFT** | Microphone selection, FFT spectrum, audio recording |
| **Flipper Bridge** | Two-way serial control with Flipper Zero |
| **ESP32-S3 Firmware Flasher** | Flash the companion firmware from the dashboard (local Web Serial) |

## Quick start

> **Target:** Kali Linux (or any Debian/Ubuntu/Arch-based distro) · **Python 3.9+**

```bash
# 1 — system dependencies
sudo apt update
sudo apt install -y \
  bluetooth bluez bluez-tools \
  aircrack-ng iw wireless-tools \
  net-tools nmap arp-scan \
  rtl-sdr dump1090-fa sox ffmpeg \
  xdotool python3-dbus python3-gi \
  libpcap-dev libbluetooth-dev

# 2 — Python dependencies
cd pc-dashboard
pip3 install -r requirements.txt

# 3 — run (localhost only by default)
sudo python3 server.py
```

Then open **<http://127.0.0.1:8080>**.

> `sudo` is required for raw Bluetooth HCI sockets, D-Bus GATT registration and
> Wi-Fi monitor mode.

## Usage &amp; access control

```bash
sudo python3 server.py                 # localhost only (secure default)
sudo python3 server.py --allow-lan     # bind 0.0.0.0 and print a required token
sudo python3 server.py --allow-lan --token "my-secret"   # use a fixed token
```

When bound to the LAN, every request must carry the token via the
`X-Magia-Token` header, the `magia_token` cookie, or a `?token=` query parameter.
Loopback use stays token-free, so your local workflow is unchanged.

## Project structure

```
magia/
├── pc-dashboard/
│   ├── server.py            # stdlib HTTP server, routing, access control
│   ├── *_engine.py          # independent feature engines (Wi-Fi, BLE, SDR, …)
│   ├── grimoire_engine.py   # local-only gamification (XP / quests / Familiar)
│   ├── requirements.txt
│   └── static/              # index.html dashboard, style.css, firmware, portals
├── docs/                    # brand assets
├── CHANGELOG.md
├── NOTICE
└── LICENSE
```

## Security &amp; responsible use

Magia is for **education and authorized security research only.** Use it solely on
systems you own or have **explicit written permission** to test, in isolated
environments. Unauthorized use may be illegal under local and international law.
You are responsible for how you use this software.

## License

Magia is **free software**, licensed under the **GNU General Public License v3.0**
— see [`LICENSE`](LICENSE).

It incorporates and modifies third-party components that are themselves released
under GPL-3.0; in keeping with that license Magia is distributed under the same
terms, with corresponding source available and changes recorded in
[`CHANGELOG.md`](CHANGELOG.md) (see also [`NOTICE`](NOTICE)). You are free to use,
study, modify and redistribute it under the same license.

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
- 🌐 **İki dilli** — İngilizce ve Türkçe.

### Kurulum

Hedef: **Kali Linux** (veya Debian/Ubuntu/Arch tabanlı). Python **3.9+**. Sistem ve
Python bağımlılıkları için yukarıdaki İngilizce bölümdeki komutları kullanın:

```bash
cd pc-dashboard
pip3 install -r requirements.txt
sudo python3 server.py          # yalnızca localhost (varsayılan)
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
