# SCR Terminal — Linux Cyberpunk Dashboard

<p align="center">
  <img src="pc-dashboard/static/scr_logo.png" width="120" alt="SCR Terminal Logo"/>
</p>

<p align="center">
  <strong>Kapsamlı bir Linux ağ analiz ve donanım yönetim arayüzü</strong><br>
  <em>A comprehensive Linux network analysis and hardware management interface</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-00f3ff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Backend-Python%203-00f3ff?style=flat-square"/>
  <img src="https://img.shields.io/badge/Frontend-HTML%20%2F%20Vanilla%20JS-ff7700?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-MIT-a855f7?style=flat-square"/>
</p>

---

## 🇹🇷 Türkçe

### 📖 Nedir?

SCR Terminal, Linux sistemlerde ağ analizi, Bluetooth araştırması, SDR spektrum izleme, dijital adli analiz ve donanım yönetimini tek bir cyberpunk görünümlü web arayüzünde toplayan gelişmiş bir araç setidir. Tüm işlemler yerel makinenizde gerçekleşir; hiçbir dış sunucuya bağlantı kurulmaz.

### 🧩 Modüller

| Modül | Açıklama |
|---|---|
| **Wi-Fi Recon** | Kablosuz ağları tarar, kanal bilgisi ve sinyal gücü gösterir, WPA el sıkışma yakalama desteği |
| **BLE Sniffer & BadBLE Workstation** | Bluetooth LE cihazlarını tarar, yakındaki cihazlara bağlanır, HID klavye emülasyonu ve Ducky Script yürütme motoru |
| **Network ARP & MITM** | LAN taraması, ARP tablosu analizi ve trafik yönlendirme testi |
| **Evil Twin & Captive Portal** | Sahte erişim noktası ve yönlendirme portalı test ortamı |
| **Packet Sniffer & Deauth Detect** | İzleme modunda paket analizi ve deauth çerçeve tespiti |
| **Wi-Fi CSI Motion Radar** | CSI (Channel State Information) tabanlı hareket algılama |
| **IP Tracer** | IP adresi coğrafi konum ve yönlendirme izleme |
| **Meshtastic LoRa Mesh** | LoRa tabanlı mesh ağ cihazlarıyla USB veya BLE üzerinden iki yönlü iletişim |
| **Digital Forensics** | Salt okunur disk görüntüleme, dosya kurtarma, hash doğrulama ve raporlama |
| **Sub-GHz SDR Spectrum** | RTL-SDR ile frekans tarama ve spektrum analizi |
| **GPS & Wardriving Map** | GPS verisiyle ağ konumlandırma ve harita üzerinde görselleştirme |
| **NFC & RFID Cloner** | NFC kart okuma ve analiz |
| **Realtime Audio FFT** | Mikrofon seçimi, FFT spektrum görüntüleme ve ses kaydı |
| **Flipper Bridge** | Flipper Zero ile seri port üzerinden iki yönlü iletişim |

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
  rtl-sdr sox ffmpeg \
  xdotool python3-dbus \
  libpcap-dev libbluetooth-dev
```

- **Python Bağımlılıkları:**

```bash
cd pc-dashboard
pip3 install -r requirements.txt
```

`requirements.txt` içeriği:
```
bleak
scapy
psutil
dbus-python
PyBluez
numpy
scipy
sounddevice
meshtastic
pyserial
pypubsub
```

#### Başlatma

```bash
cd pc-dashboard
sudo python3 server.py
```

Tarayıcıdan `http://localhost:8080` adresine gidin.

> **Not:** Bluetooth ve Wi-Fi izleme modüllerinin çalışması için `sudo` yetkisi gerekmektedir.

### 📡 BLE Workstation Kullanımı

1. **BLE Sniffer & Spam** sekmesini açın
2. Adaptör seçin (`hci0` / `hci1`)
3. **📡 Broadcast Name** → cihaz adını (örn. `SCR Keyboard`) ayarlayın ve yayınlayın
4. **⌨️ Start HID Server** → PSM `0x11`/`0x13` üzerinde bağlantı bekleyin
5. Hedef cihazı `SCR Keyboard` olarak bağlayın
6. **🔍 Device Scan** → cihazı listede bulun → **⚡ BadBLE** → Ducky Script Studio
7. Hazır şablon seçin ya da `.txt` dosyası yükleyin → **▶️ RUN PAYLOAD**

### 🔒 Sorumluluk Reddi

SCR Terminal yalnızca **eğitim, araştırma ve kendi sistemlerinizi test etme** amacıyla geliştirilmiştir. Üçüncü şahıslara ait sistemlerde kullanımı yerel mevzuata göre yasal sorumluluk doğurabilir. Kullanıcı tüm sorumluluğu kabul eder.

---

## 🇬🇧 English

### 📖 What is it?

SCR Terminal is an advanced Linux toolset that consolidates network analysis, Bluetooth research, SDR spectrum monitoring, digital forensics, and hardware management into a single cyberpunk-themed web interface. All operations run locally on your machine — no external connections are made.

### 🧩 Modules

| Module | Description |
|---|---|
| **Wi-Fi Recon** | Scans wireless networks, shows channel/RSSI info, supports WPA handshake capture |
| **BLE Sniffer & BadBLE Workstation** | Scans BLE devices, connects to nearby devices, HID keyboard emulation and Ducky Script execution engine |
| **Network ARP & MITM** | LAN scanning, ARP table analysis and traffic redirection testing |
| **Evil Twin & Captive Portal** | Rogue access point and redirect portal test environment |
| **Packet Sniffer & Deauth Detect** | Packet analysis in monitor mode and deauth frame detection |
| **Wi-Fi CSI Motion Radar** | Motion detection using Channel State Information |
| **IP Tracer** | IP address geolocation and routing trace |
| **Meshtastic LoRa Mesh** | Bi-directional communication with LoRa mesh devices via USB or BLE |
| **Digital Forensics** | Read-only disk imaging, file carving, hash verification and reporting |
| **Sub-GHz SDR Spectrum** | Frequency scanning and spectrum analysis via RTL-SDR |
| **GPS & Wardriving Map** | Network positioning with GPS and map visualization |
| **NFC & RFID Cloner** | NFC card reading and analysis |
| **Realtime Audio FFT** | Microphone selection, FFT spectrum display and audio recording |
| **Flipper Bridge** | Bi-directional communication with Flipper Zero over serial |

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
  rtl-sdr sox ffmpeg \
  xdotool python3-dbus \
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

> **Note:** `sudo` is required for Bluetooth and Wi-Fi monitor mode operations.

### 📡 BLE Workstation Usage

1. Open the **BLE Sniffer & Spam** tab
2. Select your adapter (`hci0` / `hci1`)
3. **📡 Broadcast Name** → set device name (e.g. `SCR Keyboard`) and start broadcasting
4. **⌨️ Start HID Server** → listen for incoming connections on PSM `0x11`/`0x13`
5. Connect to `SCR Keyboard` from the target device
6. **🔍 Device Scan** → find the device → **⚡ BadBLE** → Ducky Script Studio
7. Choose a preset or load a `.txt` file → **▶️ RUN PAYLOAD**

### 🔒 Disclaimer

SCR Terminal is developed solely for **educational purposes, research, and testing your own systems**. Use on third-party systems without explicit permission may be illegal under local law. The user assumes all responsibility.

---

## 📁 Project Structure

```
SCRterminal/
└── pc-dashboard/
    ├── server.py               # HTTP API server
    ├── ble_engine.py           # BLE scan, advertisement, HID keyboard engine
    ├── wifi_engine.py          # Wi-Fi scan, deauth, beacon spam, handshake
    ├── handshake_engine.py     # WPA handshake capture and bruteforce
    ├── arp_engine.py           # ARP scan and MITM
    ├── sniffer_engine.py       # Packet sniffer and deauth detector
    ├── forensics_engine.py     # Digital forensics (imaging, carving)
    ├── sdr_engine.py           # RTL-SDR spectrum analysis
    ├── gps_engine.py           # GPS wardriving
    ├── meshtastic_engine.py    # LoRa mesh communication
    ├── audio_engine.py         # Audio FFT and recording
    ├── nfc_engine.py           # NFC card reader
    ├── flipper_bridge.py       # Flipper Zero serial bridge
    ├── ip_tracer_engine.py     # IP geolocation tracer
    ├── csi_engine.py           # Wi-Fi CSI motion radar
    ├── evil_twin_engine.py     # Rogue AP and captive portal
    ├── hardware_detector.py    # System hardware enumeration
    ├── requirements.txt
    └── static/
        └── index.html          # Frontend dashboard
```

---

<br>

<div align="center">

---

### ⚠️ YASAL UYARI &nbsp;|&nbsp; LEGAL DISCLAIMER

---

<table>
<tr>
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
