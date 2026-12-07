<p align="center">
  <img src="pc-dashboard/static/logo.png" alt="Magia" height="96">
</p>

<h1 align="center">Magia</h1>

<p align="center">
  <strong>Where signals become spells.</strong><br>
  <em>Sinyallerin büyüye dönüştüğü yer.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-9d7bff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Backend-Python%203-9d7bff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Frontend-HTML%20%2F%20Vanilla%20JS-ff5cc8?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-ffd76a?style=flat-square"/>
</p>

---

## 🇬🇧 English

### 📖 What is Magia?

**Magia** is a unified Linux control panel for network analysis, wireless
research and hardware tinkering, wrapped in a single arcane-themed web
dashboard. Wi-Fi recon, Bluetooth/BLE research, SDR spectrum, ADS-B aircraft
tracking, digital forensics, LoRa mesh and more — all in one place. Everything
runs locally on your machine; no external connection is made unless you
explicitly ask for one (e.g. online map tiles or cloud sync).

### 🔒 Secure by default

Magia binds to **`127.0.0.1` (localhost) only** out of the box, so the
root-privileged control panel is never silently exposed to your LAN. If you
need to reach it from another device on the network, opt in explicitly and
Magia enforces a one-time access **token**:

```bash
sudo python3 server.py                 # localhost only (default)
sudo python3 server.py --allow-lan     # bind 0.0.0.0, prints a required token
```

### 🧩 Modules

| Module | Description |
|---|---|
| **Wi-Fi Recon** | Scans wireless networks, channel/RSSI info, WPA handshake capture & cracking |
| **BLE Sniffer & HOGP Workstation** | BLE scan with vendor detection, live HCI sniffer (`btmon`/`hcidump`), BlueZ D-Bus HOGP HID keyboard & Ducky Script engine |
| **ADS-B Sky Radar** | Live aircraft tracking via RTL-SDR (`dump1090`) or OpenSky API — altitude, speed, squawk, map |
| **Network ARP & MITM** | LAN scanning, ARP table analysis, spoofing detection, traffic redirection testing |
| **Evil Twin & Captive Portal** | Rogue AP creation and customizable HTML captive-portal test environment |
| **Packet Sniffer & Deauth Detect** | Monitor-mode packet analysis, deauth-frame detection, CSV export |
| **Wi-Fi CSI Motion Radar** | Human-motion detection from Channel State Information patterns |
| **IP Tracer** | IP geolocation lookup, routing trace, interactive map |
| **Meshtastic LoRa Mesh** | Two-way comms with LoRa mesh devices over USB serial or BLE |
| **Digital Forensics** | Read-only disk imaging, file carving, hash verification, reporting |
| **Sub-GHz SDR Spectrum** | Frequency scanning, waterfall display and spectrum analysis via RTL-SDR |
| **GPS & Wardriving Map** | Network positioning (GPS/GeoIP) with interactive map |
| **NFC & RFID** | NFC card reading, UID extraction, tag analysis |
| **Realtime Audio FFT** | Microphone selection, FFT spectrum, audio recording |
| **Flipper Bridge** | Two-way serial control with Flipper Zero |
| **ESP32-S3 Firmware Flasher** | Flash the companion firmware straight from the dashboard (local Web Serial) |

### 🔧 Installation

Target: **Kali Linux** (or any Debian/Ubuntu/Arch-based distro). Python **3.9+**.

```bash
# System dependencies
sudo apt update
sudo apt install -y \
  bluetooth bluez bluez-tools \
  aircrack-ng iw wireless-tools \
  net-tools nmap arp-scan \
  rtl-sdr dump1090-fa sox ffmpeg \
  xdotool python3-dbus python3-gi \
  libpcap-dev libbluetooth-dev

# Python dependencies
cd pc-dashboard
pip3 install -r requirements.txt

# Start (localhost only by default)
sudo python3 server.py
```

Then open **http://127.0.0.1:8080**.

> `sudo` is required for raw Bluetooth HCI sockets, D-Bus GATT registration and
> Wi-Fi monitor mode.

---

## 🇹🇷 Türkçe

### 📖 Magia nedir?

**Magia**, ağ analizi, kablosuz araştırma ve donanım yönetimini tek bir büyülü
temalı web panelinde toplayan bir Linux kontrol panelidir. Wi-Fi keşfi,
Bluetooth/BLE araştırması, SDR spektrumu, ADS-B uçuş takibi, dijital adli
analiz, LoRa mesh ve daha fazlası tek yerde. Her şey yerel makinenizde çalışır;
siz açıkça istemedikçe (örn. çevrimiçi harita döşemeleri veya bulut senkronu)
dış sunuculara bağlantı kurulmaz.

### 🔒 Varsayılan olarak güvenli

Magia kutudan **yalnızca `127.0.0.1` (localhost)** dinler; böylece root
yetkisiyle çalışan panel ağınıza sessizce açılmaz. Başka bir cihazdan erişmek
isterseniz bunu bilinçli olarak açarsınız ve Magia zorunlu bir erişim
**token**'ı uygular:

```bash
sudo python3 server.py                 # yalnızca localhost (varsayılan)
sudo python3 server.py --allow-lan     # 0.0.0.0'a bind eder, token basar
```

### 🧩 Modüller

| Modül | Açıklama |
|---|---|
| **Wi-Fi Keşif** | Kablosuz ağ tarama, kanal/sinyal bilgisi, WPA handshake yakalama ve kırma |
| **BLE Sniffer & HOGP** | Üretici tanımlı BLE tarama, canlı HCI sniffer, BlueZ HOGP HID klavye ve Ducky Script |
| **ADS-B Gökyüzü Radarı** | RTL-SDR veya OpenSky ile canlı uçak takibi — irtifa, hız, squawk, harita |
| **Ağ ARP & MITM** | LAN tarama, ARP analizi, spoofing tespiti, trafik yönlendirme testi |
| **Evil Twin & Captive Portal** | Sahte erişim noktası ve özelleştirilebilir HTML portal test ortamı |
| **Paket Sniffer & Deauth** | İzleme modunda paket analizi, deauth tespiti, CSV dışa aktarım |
| **Wi-Fi CSI Hareket Radarı** | CSI modelleriyle insan hareketi algılama |
| **IP İzleyici** | IP coğrafi konum, rota izleme, etkileşimli harita |
| **Meshtastic LoRa Mesh** | LoRa mesh cihazlarıyla USB seri veya BLE üzerinden iki yönlü iletişim |
| **Dijital Adli Analiz** | Salt okunur disk görüntüleme, dosya kurtarma, hash doğrulama, raporlama |
| **Sub-GHz SDR Spektrum** | RTL-SDR ile frekans tarama, şelale görünümü, spektrum analizi |
| **GPS & Wardriving** | GPS/GeoIP ile ağ konumlandırma ve harita |
| **NFC & RFID** | NFC kart okuma, UID çıkarma, etiket analizi |
| **Gerçek Zamanlı Ses FFT** | Mikrofon seçimi, FFT spektrumu, ses kaydı |
| **Flipper Köprüsü** | Flipper Zero ile seri port üzerinden iki yönlü kontrol |
| **ESP32-S3 Firmware Flasher** | Eşlik eden firmware'i doğrudan panelden yükleyin (yerel Web Serial) |

### 🔧 Kurulum

Hedef: **Kali Linux** (veya Debian/Ubuntu/Arch tabanlı dağıtım). Python **3.9+**.
Sistem ve Python bağımlılıkları için yukarıdaki İngilizce bölümdeki komutları
kullanın, ardından:

```bash
cd pc-dashboard
sudo python3 server.py
```

Tarayıcıdan **http://127.0.0.1:8080** adresine gidin.

---

## ⚠️ Legal / Yasal

Magia is for **education and authorized security research only.** Use it solely
on systems you own or have **explicit written permission** to test, in isolated
environments. Unauthorized use may be illegal under local and international law.
The author assumes no responsibility for misuse.

Magia yalnızca **eğitim ve izinli güvenlik araştırması** içindir. Yalnızca
sahibi olduğunuz veya test etmek için **açık yazılı izniniz** olan sistemlerde,
izole ortamlarda kullanın. İzinsiz kullanım yasal sorumluluk doğurur.

---

## 📜 Credits & License

Magia is **free software**, licensed under the **GNU General Public License
v3.0** — see [`LICENSE`](LICENSE).

Magia began as a fork of **SCR Terminal** by **sacriphanius**
([original project](https://gitlab.com/sacriphanius/scrterminal-linux)), also
released under GPL-3.0, and has since grown its own brand, security model and
interface. The original author's work is gratefully acknowledged and preserved
in accordance with the GPL; see [`NOTICE`](NOTICE), [`CREDITS.md`](CREDITS.md)
and [`CHANGELOG.md`](CHANGELOG.md).

Because Magia is GPL-3.0, you are free to use, study, modify and redistribute it
under the same license.
