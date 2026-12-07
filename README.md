# SCR Terminal — Linux Cyberpunk Dashboard

> **Development fork.** Based on [SCR Terminal](https://gitlab.com/sacriphanius/scrterminal-linux)
> by **sacriphanius**, licensed under **GPL-3.0**. See [`NOTICE`](NOTICE),
> [`CREDITS.md`](CREDITS.md) and [`CHANGELOG.md`](CHANGELOG.md). Branding will be
> replaced in a later phase; the GPL-3.0 license and original attribution are preserved.
> For authorized, isolated security testing only.

<p align="center">
  <strong>A comprehensive Linux network analysis and hardware management interface</strong><br>
  <em>Kapsamlı bir Linux ağ analiz ve donanım yönetim arayüzü</em>
</p>

<p align="center">
  <a href="https://hits.sh/gitlab.com/sacriphanius/scrterminal-linux/"><img src="https://hits.sh/gitlab.com/sacriphanius/scrterminal-linux.svg?label=Total%20Visitors&color=00e5ff&labelColor=00151c" alt="Total Visitors" /></a>
  <img src="https://img.shields.io/badge/Platform-Linux-00f3ff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Backend-Python%203-00f3ff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Frontend-HTML%20%2F%20Vanilla%20JS-ff7700?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-a855f7?style=flat-square"/>
</p>

---

## 🇬🇧 English

### 📖 What is it?

SCR Terminal is an advanced Linux toolset that consolidates network analysis, Bluetooth research, SDR spectrum monitoring, ADS-B aircraft tracking, digital forensics, gamification, and hardware management into a single cyberpunk-themed web interface. All operations run locally on your machine — no external connections are made unless explicitly requested (e.g. cloud sync or online APIs).

### 🧩 Modules

| Module | Description |
|---|---|
| **Wi-Fi Recon** | Scans wireless networks, shows channel/RSSI info, supports WPA handshake capture & cracking |
| **BLE Sniffer & HOGP Workstation** | Scans BLE devices with manufacturer detection (Apple, Samsung, Google, etc.), real-time HCI traffic sniffer (`btmon`/`hcidump`), D-Bus HOGP HID keyboard emulation, and Ducky Script execution engine |
| **ADS-B Sky Radar** | Live aircraft tracking via RTL-SDR (1090MHz `dump1090`) or OpenSky Network API with altitude, speed, squawk, and map positioning |
| **WatchDogsGo Gamification** | Gamified XP progression system, cyberpunk quests, loot DB tracking, and cloud sync with `wdgwars.pl` |
| **Network ARP & MITM** | LAN scanning, ARP table analysis, active spoofing detection, and traffic redirection testing |
| **Evil Twin & Captive Portal** | Rogue access point creation and customizable HTML captive portal harvester environment |
| **Packet Sniffer & Deauth Detect** | Real-time packet analysis in monitor mode, deauth frame detection, and CSV log export |
| **Wi-Fi CSI Motion Radar** | Human motion detection using Channel State Information (CSI) patterns |
| **IP Tracer** | IP address geolocation lookup, routing trace, and interactive map display |
| **Meshtastic LoRa Mesh** | Bi-directional communication with LoRa mesh devices via USB serial or BLE |
| **Digital Forensics** | Read-only disk imaging, file carving, hash verification, and automated reporting |
| **Sub-GHz SDR Spectrum** | Frequency scanning, waterfall display, and spectrum analysis via RTL-SDR |
| **GPS & Wardriving Map** | Network positioning with GPS device/GeoIP fallback and interactive map visualization |
| **NFC & RFID Cloner** | NFC card reading, UID extraction, and tag analysis |
| **Realtime Audio FFT** | Microphone selection, FFT spectrum display, and audio recording |
| **Flipper Bridge** | Bi-directional communication and serial control with Flipper Zero |

### 🔧 Installation

#### Requirements

- **OS:** Linux (Debian / Ubuntu / Kali / Arch based)
- **Python:** 3.9 or higher
- **System Dependencies:**

```bash
sudo apt update
sudo apt install -y \
  bluetooth bluez bluez-tools \
  aircrack-ng iw wireless-tools \
  net-tools nmap arp-scan \
  rtl-sdr dump1090-fa sox ffmpeg \
  xdotool python3-dbus python3-gi \
  libpcap-dev libbluetooth-dev
```

- **Python Dependencies:**

```bash
cd pc-dashboard
pip3 install -r requirements.txt
```

#### Start

```bash
cd pc-dashboard
sudo python3 server.py
```

Then open `http://localhost:8080` in your browser.

> **Note:** `sudo` is required for raw Bluetooth HCI sockets, D-Bus GATT service registration, and Wi-Fi monitor mode operations.

### 📡 BLE & HOGP Workstation Usage

1. Open the **BLE Sniffer & Spam** tab
2. Select your Bluetooth adapter (`hci0` / `hci1`)
3. **⌨️ Start HOGP Server** → registers BlueZ D-Bus GATT HID Keyboard service (`BLE Keyboard`)
4. Pair target device to `BLE Keyboard` via OS Bluetooth settings
5. **📡 BLE Traffic Sniffer** → click **Start Sniffer** or click **Sniff Traffic** next to any scanned device for real-time HCI log monitoring (`btmon`)
6. **⚡ BadBLE / Ducky Studio** → choose a payload preset or upload a `.txt` file → **▶️ RUN PAYLOAD**

---

## 🇹🇷 Türkçe

### 📖 Nedir?

SCR Terminal, Linux sistemlerde ağ analizi, Bluetooth araştırması, SDR spektrum izleme, ADS-B uçuş takibi, dijital adli analiz, oyunlaştırılmış XP/görev sistemi ve donanım yönetimini tek bir cyberpunk görünümlü web arayüzünde toplayan gelişmiş bir araç setidir. Tüm işlemler yerel makinenizde gerçekleşir; açıkça talep edilmediği sürece dış sunuculara bağlantı kurulmaz.

### 🧩 Modüller

| Modül | Açıklama |
|---|---|
| **Wi-Fi Recon** | Kablosuz ağları tarar, kanal bilgisi ve sinyal gücü gösterir, WPA el sıkışma (handshake) yakalama ve kırma desteği |
| **BLE Sniffer & HOGP Workstation** | Üretici tanımlamalı (Apple, Samsung, Google vb.) BLE tarama, canlı HCI trafik sniffer (`btmon`/`hcidump`), BlueZ D-Bus HOGP HID klavye emülasyonu ve Ducky Script yürütme motoru |
| **ADS-B Sky Radar** | RTL-SDR (1090MHz `dump1090`) veya OpenSky Network API ile canlı uçak takibi, irtifa, hız, rota, squawk ve harita konumlandırması |
| **WatchDogsGo Gamification** | Oyunlaştırılmış XP seviye ilerlemesi, cyberpunk görevleri, ganimet veritabanı takibi ve `wdgwars.pl` bulut senkronizasyonu |
| **Network ARP & MITM** | LAN taraması, ARP tablosu analizi, aktif spoofing tespiti ve trafik yönlendirme testi |
| **Evil Twin & Captive Portal** | Sahte erişim noktası oluşturma ve özelleştirilebilir HTML kimlik avı portalı test ortamı |
| **Packet Sniffer & Deauth Detect** | İzleme modunda gerçek zamanlı paket analizi, deauth çerçeve tespiti ve CSV log aktarımı |
| **Wi-Fi CSI Motion Radar** | CSI (Channel State Information) sinyal modelleriyle insan hareketi algılama |
| **IP Tracer** | IP adresi coğrafi konum sorgulama, rota izleme ve etkileşimli harita gösterimi |
| **Meshtastic LoRa Mesh** | LoRa tabanlı mesh ağ cihazlarıyla USB seri port veya BLE üzerinden iki yönlü iletişim |
| **Digital Forensics** | Salt okunur disk görüntüleme, dosya kurtarma (carving), hash doğrulama ve otomatik raporlama |
| **Sub-GHz SDR Spectrum** | RTL-SDR ile frekans tarama, şelale (waterfall) gösterimi ve spektrum analizi |
| **GPS & Wardriving Map** | GPS donanımı veya GeoIP fallback ile ağ konumlandırma ve harita üzerinde görselleştirme |
| **NFC & RFID Cloner** | NFC kart okuma, UID çıkarma ve etiket analizi |
| **Realtime Audio FFT** | Mikrofon seçimi, FFT spektrum görüntüleme ve ses kaydı |
| **Flipper Bridge** | Flipper Zero cihazı ile seri port üzerinden iki yönlü iletişim ve kontrol |

### 🔧 Kurulum

#### Gereksinimler

- **İşletim Sistemi:** Linux (Debian / Ubuntu / Kali / Arch tabanlı)
- **Python:** 3.9 veya üzeri
- **Sistem Bağımlılıkları:**

```bash
sudo apt update
sudo apt install -y \
  bluetooth bluez bluez-tools \
  aircrack-ng iw wireless-tools \
  net-tools nmap arp-scan \
  rtl-sdr dump1090-fa sox ffmpeg \
  xdotool python3-dbus python3-gi \
  libpcap-dev libbluetooth-dev
```

- **Python Bağımlılıkları:**

```bash
cd pc-dashboard
pip3 install -r requirements.txt
```

#### Başlatma

```bash
cd pc-dashboard
sudo python3 server.py
```

Tarayıcıdan `http://localhost:8080` adresine gidin.

> **Not:** Ham Bluetooth HCI soketleri, D-Bus GATT servis kaydı ve Wi-Fi izleme modüllerinin çalışması için `sudo` yetkisi gerekmektedir.

### 📡 BLE & HOGP Workstation Kullanımı

1. **BLE Sniffer & Spam** sekmesini açın
2. Adaptör seçin (`hci0` / `hci1`)
3. **⌨️ Start HOGP Server** → BlueZ D-Bus GATT HID Klavye servisini (`BLE Keyboard`) başlatın
4. Hedef cihazın Bluetooth ayarlarından `BLE Keyboard` cihazına bağlanın/eşleşin
5. **📡 BLE Traffic Sniffer** → **Start Sniffer** butonuna veya taranan cihazların yanındaki **Sniff Traffic** butonuna basarak canlı HCI loglarını (`btmon`) izleyin
6. **⚡ BadBLE / Ducky Studio** → hazır şablon seçin ya da `.txt` dosyası yükleyin → **▶️ RUN PAYLOAD**

---

## 📁 Project Structure

```
SCRterminal/
└── pc-dashboard/
    ├── server.py               # Main HTTP API server & routing
    ├── ble_engine.py           # BLE scan & manufacturer parsing
    ├── hogp_engine.py          # BlueZ D-Bus HOGP HID keyboard & Ducky executor
    ├── ble_sniffer_engine.py   # HCI traffic sniffer (btmon/hcidump) & CSV export
    ├── adsb_engine.py          # ADS-B 1090MHz flight radar (dump1090 & OpenSky API)
    ├── watchdogs_engine.py     # WatchDogsGo loot DB, XP levels, quests & cloud sync
    ├── wifi_engine.py          # Wi-Fi scan, deauth, beacon spam
    ├── handshake_engine.py     # WPA handshake capture & bruteforce
    ├── arp_engine.py           # ARP scan, spoofing & MITM
    ├── sniffer_engine.py       # Monitor mode packet sniffer & deauth detector
    ├── evil_twin_engine.py     # Rogue AP & captive portal manager
    ├── forensics_engine.py     # Digital forensics (disk imaging, carving)
    ├── sdr_engine.py           # RTL-SDR spectrum analyzer
    ├── gps_engine.py           # GPS wardriving & mapping
    ├── meshtastic_engine.py    # LoRa mesh communication
    ├── audio_engine.py         # Real-time audio FFT & recorder
    ├── nfc_engine.py           # NFC/RFID card reader & cloner
    ├── flipper_bridge.py       # Flipper Zero serial bridge
    ├── ip_tracer_engine.py     # IP geolocation & routing tracer
    ├── csi_engine.py           # Wi-Fi CSI motion radar
    ├── hardware_detector.py    # System hardware & adapter detector
    ├── requirements.txt
    └── static/
        └── index.html          # Cyberpunk web application frontend
```

---

<br>

<div align="center">

---

### ⚠️ LEGAL DISCLAIMER &nbsp;|&nbsp; YASAL UYARI

---

<table>
<tr>
<td width="50%" align="center">

**🇬🇧 English**

This project is developed **solely for educational
and research purposes.**

All tools included here are designed to understand
network protocols, evaluate the security of your own
systems, and build knowledge in cybersecurity.

> **Applying these tools to systems without
> explicit permission may be illegal** under local
> and international law.

The developer **assumes no responsibility** for any
consequences arising from misuse of this software.

</td>
<td width="50%" align="center">

**🇹🇷 Türkçe**

Bu proje **yalnızca eğitim ve araştırma** amacıyla geliştirilmiştir.

Burada yer alan tüm araçlar; ağ protokollerini anlamak,
kendi sistemlerinizin güvenliğini değerlendirmek ve
siber güvenlik alanında bilgi edinmek için tasarlanmıştır.

> **İzin alınmamış sistemlere uygulanması**
> yerel ve uluslararası yasalar kapsamında
> **yasal sorumluluk doğurur.**

Geliştirici, bu aracın kötüye kullanımından
doğacak hiçbir sonuçtan **sorumlu tutulamaz.**

</td>
</tr>
</table>

---

<img src="https://img.shields.io/badge/⚠️%20Educational%20Use%20Only-FF4444?style=for-the-badge"/>
&nbsp;
<img src="https://img.shields.io/badge/🔬%20Research%20Purpose-FF7700?style=for-the-badge"/>
&nbsp;
<img src="https://img.shields.io/badge/✅%20Own%20Systems%20Only-00AA44?style=for-the-badge"/>

---

<sub>Built with ❤️ for Linux — <strong>SCR Terminal</strong></sub>

</div>

