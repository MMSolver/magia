#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Hardware Detector Engine
Auto-detects connected RF & Hardware tools via USB VID:PID enumeration,
system CLI tools (hackrf_info, rtl_test, hcitool, iw), and serial enumeration.
"""

import subprocess
import re
import glob
import json
import shutil

# ─────────────────────────────────────────────────────────────────────────────
# Known RF & Pentest Hardware Database (USB VID:PID)
# ─────────────────────────────────────────────────────────────────────────────
KNOWN_RF_DEVICES = [
    {
        "id": "hackrf",
        "name": "HackRF One",
        "vid_pid": ["1d50:6089", "1d50:604b"],
        "category": "SDR (TX/RX)",
        "freq_range": "1 MHz - 6 GHz",
        "tool": "hackrf_info",
        "icon": "📻"
    },
    {
        "id": "rtlsdr",
        "name": "RTL-SDR Dongle",
        "vid_pid": ["0bda:2838", "0bda:2832"],
        "category": "SDR (RX Only)",
        "freq_range": "500 kHz - 1.75 GHz",
        "tool": "rtl_test",
        "icon": "📺"
    },
    {
        "id": "flipper",
        "name": "Flipper Zero",
        "vid_pid": ["0483:5740"],
        "category": "Multi-tool / Sub-GHz",
        "freq_range": "300-928 MHz, NFC, BLE, BadUSB",
        "tool": "pyserial",
        "icon": "🐬"
    },
    {
        "id": "yardstick",
        "name": "Yard Stick One",
        "vid_pid": ["1d50:605b"],
        "category": "Sub-GHz (TX/RX)",
        "freq_range": "300-928 MHz (CC1111)",
        "tool": "rfcat",
        "icon": "🪄"
    },
    {
        "id": "ubertooth",
        "name": "Ubertooth One",
        "vid_pid": ["1d50:6002"],
        "category": "Bluetooth Sniffer",
        "freq_range": "2.4 GHz Bluetooth",
        "tool": "ubertooth-rx",
        "icon": "🦷"
    },
    {
        "id": "airspy",
        "name": "Airspy R2 / Mini",
        "vid_pid": ["1d50:60a1"],
        "category": "SDR (RX Only)",
        "freq_range": "24 MHz - 1.8 GHz",
        "tool": "airspy_info",
        "icon": "📡"
    },
    {
        "id": "bladerf",
        "name": "bladeRF",
        "vid_pid": ["2500:0020", "2500:0022"],
        "category": "SDR (TX/RX)",
        "freq_range": "47 MHz - 6 GHz",
        "tool": "bladeRF-cli",
        "icon": "⚡"
    },
    {
        "id": "proxmark3",
        "name": "Proxmark3",
        "vid_pid": ["9ac4:4b8f", "2d2d:504d"],
        "category": "RFID / NFC Multi-tool",
        "freq_range": "125 kHz / 13.56 MHz",
        "tool": "pm3",
        "icon": "💳"
    }
]

def scan_usb_devices() -> list:
    """Scans USB bus using lsusb to match known pentest/RF hardware."""
    detected = []
    try:
        res = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=3)
        lsusb_out = res.stdout
    except Exception:
        lsusb_out = ""

    for dev in KNOWN_RF_DEVICES:
        found = False
        match_info = ""
        for vid_pid in dev["vid_pid"]:
            if vid_pid.lower() in lsusb_out.lower():
                found = True
                # Extract line
                for line in lsusb_out.splitlines():
                    if vid_pid.lower() in line.lower():
                        match_info = line.strip()
                        break
                break

        # Additional CLI verification if available
        cli_status = "Not Checked"
        if dev["id"] == "hackrf":
            if shutil.which("hackrf_info"):
                try:
                    r = subprocess.run(["hackrf_info"], capture_output=True, text=True, timeout=2)
                    if "Found HackRF" in r.stdout or "Board ID Number" in r.stdout:
                        found = True
                        cli_status = "Active & Verified via hackrf_info"
                except Exception:
                    pass
        elif dev["id"] == "rtlsdr":
            if shutil.which("rtl_test"):
                try:
                    r = subprocess.run(["rtl_test", "-t"], capture_output=True, text=True, timeout=2)
                    if "Found" in r.stderr or "Found" in r.stdout:
                        found = True
                        cli_status = "Active & Verified via rtl_test"
                except Exception:
                    pass

        if found:
            detected.append({
                "id": dev["id"],
                "name": dev["name"],
                "category": dev["category"],
                "freq_range": dev["freq_range"],
                "icon": dev["icon"],
                "raw_info": match_info or f"Detected via USB ({dev['vid_pid'][0]})",
                "cli_status": cli_status,
                "status": "ONLINE"
            })
    return detected

def scan_all_hardware() -> dict:
    """Returns complete summary of RF, Wi-Fi, Bluetooth, Serial, and SDR devices."""
    rf_devices = scan_usb_devices()

    # Wi-Fi Interfaces
    wifi_ifaces = []
    try:
        r = subprocess.run(["iw", "dev"], capture_output=True, text=True)
        cur_iface = ""
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("Interface"):
                cur_iface = line.split()[1]
            elif line.startswith("type") and cur_iface:
                wifi_ifaces.append({"name": cur_iface, "type": line.split()[1]})
    except Exception:
        pass

    # Bluetooth Adapters
    bt_adapters = []
    try:
        r = subprocess.run(["hciconfig"], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if "hci" in line and ":" in line:
                name = line.split(":")[0].strip()
                bt_adapters.append({"name": name, "status": "UP" if "UP RUNNING" in line else "DOWN"})
    except Exception:
        pass

    # Serial ports
    serial_ports = []
    for p in glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"):
        serial_ports.append(p)

    return {
        "rf_devices": rf_devices,
        "wifi_interfaces": wifi_ifaces,
        "bluetooth_adapters": bt_adapters,
        "serial_ports": serial_ports,
        "total_rf_online": len(rf_devices)
    }
