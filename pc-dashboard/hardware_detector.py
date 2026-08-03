#!/usr/bin/env python3

import subprocess
import re
import glob
import json
import shutil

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
    },
    {
        "id": "meshtastic",
        "name": "Meshtastic LoRa Node",
        "vid_pid": ["303a:1001", "10c4:ea60", "1a86:55d4", "1a86:7523", "0403:6001"],
        "category": "LoRa Mesh Transceiver",
        "freq_range": "433 / 868 / 915 MHz LoRa",
        "tool": "meshtastic",
        "icon": "📡"
    }
]

def scan_usb_devices() -> list:
    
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
                for line in lsusb_out.splitlines():
                    if vid_pid.lower() in line.lower():
                        match_info = line.strip()
                        break
                break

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

def get_neofetch_data() -> dict:
    
    import platform, os
    info_lines = []
    art_lines = []

    if shutil.which("neofetch"):
        try:
            r_info = subprocess.run(["neofetch", "--off", "--stdout"], capture_output=True, text=True, timeout=4)
            if r_info.stdout:
                info_lines = [l.strip() for l in r_info.stdout.splitlines() if l.strip()]
        except Exception:
            pass

        try:
            r_art = subprocess.run(["neofetch", "--art_only"], capture_output=True, text=True, timeout=4)
            if r_art.stdout:
                clean_art = re.sub(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])', '', r_art.stdout)
                for line in clean_art.splitlines():
                    if '@' in line and any(h in line for h in ['sachs-pc', platform.node()]):
                        break
                    art_lines.append(line.rstrip())
        except Exception:
            pass

    if not info_lines:
        user = os.getenv("USER", "sacriphanius")
        host = platform.node()
        info_lines = [
            f"{user}@{host}",
            "---------------------",
            f"OS: {platform.system()} {platform.release()} ({platform.machine()})",
            f"Host: {platform.node()}",
            f"Kernel: {platform.release()}",
            f"Python: {platform.python_version()}",
            f"Arch: {platform.machine()}"
        ]

    if not art_lines:
        art_lines = [
            "  .---.  ",
            " /     \\ ",
            "| () () |",
            " \\  .  / ",
            "  |||||  "
        ]

    while art_lines and not art_lines[-1].strip():
        art_lines.pop()

    max_art_width = max((len(a) for a in art_lines), default=35)
    gap = "   "

    colors_row1 = ["#1a202c", "#e53e3e", "#38a169", "#dd6b20", "#3182ce", "#805ad5", "#319795", "#e2e8f0"]
    colors_row2 = ["#4a5568", "#fc8181", "#68d391", "#f6ad55", "#63b3ed", "#b794f4", "#4fd1c5", "#ffffff"]

    palette_text_1 = " ".join(["███"] * 8)
    palette_text_2 = " ".join(["░░░"] * 8)

    full_text_info = list(info_lines) + ["", palette_text_1, palette_text_2]
    max_rows = max(len(art_lines), len(full_text_info))

    text_lines = []
    for i in range(max_rows):
        a_part = (art_lines[i] if i < len(art_lines) else "").ljust(max_art_width)
        i_part = full_text_info[i] if i < len(full_text_info) else ""
        text_lines.append(f"{a_part}{gap}{i_part}")

    raw_text = "\n".join(text_lines)

    palette_html_1 = " ".join(f'<span style="background:{c};color:{c};padding:1px 6px;border-radius:2px;display:inline-block;margin-right:3px;font-size:0.75rem">██</span>' for c in colors_row1)
    palette_html_2 = " ".join(f'<span style="background:{c};color:{c};padding:1px 6px;border-radius:2px;display:inline-block;margin-right:3px;font-size:0.75rem">██</span>' for c in colors_row2)

    formatted_info_html = []
    for line in info_lines:
        if '@' in line and ':' not in line:
            parts = line.split('@', 1)
            formatted_info_html.append(f'<span style="color:#00f3ff;font-weight:bold">{parts[0]}</span><span style="color:#fff">@</span><span style="color:#00ff66;font-weight:bold">{parts[1]}</span>')
        elif line.startswith('---'):
            formatted_info_html.append(f'<span style="color:rgba(0,243,255,0.4)">{line}</span>')
        elif ':' in line:
            k, v = line.split(':', 1)
            formatted_info_html.append(f'<span style="color:#00f3ff;font-weight:bold">{k}</span>:<span style="color:#e2e8f0">{v}</span>')
        else:
            formatted_info_html.append(f'<span style="color:#e2e8f0">{line}</span>')

    full_html_info = formatted_info_html + ["", palette_html_1, palette_html_2]
    max_html_rows = max(len(art_lines), len(full_html_info))

    html_rows = []
    for i in range(max_html_rows):
        a_part = (art_lines[i] if i < len(art_lines) else "").ljust(max_art_width)
        a_escaped = a_part.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        art_span = f'<span style="color:#00f3ff;font-weight:bold">{a_escaped}</span>'
        i_span = full_html_info[i] if i < len(full_html_info) else ""
        html_rows.append(f'<div style="display:flex;align-items:center;white-space:pre"><span style="flex-shrink:0">{art_span}</span><span style="margin-left:20px">{i_span}</span></div>')

    html_out = '<div style="font-family:\'Courier New\', Consolas, var(--font-mono); line-height:1.45; font-size:0.76rem">' + "\n".join(html_rows) + '</div>'

    return {
        "text": raw_text,
        "html": html_out
    }

def get_neofetch_output() -> str:
    return get_neofetch_data()["text"]

def scan_all_hardware() -> dict:
    
    rf_devices = scan_usb_devices()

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

    bt_adapters = []
    try:
        r = subprocess.run(["hciconfig"], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if "hci" in line and ":" in line:
                name = line.split(":")[0].strip()
                is_up = "UP RUNNING" in line
                if not is_up:
                    try:
                        subprocess.run(["hciconfig", name, "up"], capture_output=True, timeout=2)
                        is_up = True
                    except Exception:
                        pass
                bt_adapters.append({"name": name, "status": "UP" if is_up else "DOWN"})
    except Exception:
        pass

    serial_ports = []
    for p in glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"):
        serial_ports.append(p)

    all_usb_devices = []
    try:
        res = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=3)
        for line in res.stdout.splitlines():
            line = line.strip()
            if line:
                all_usb_devices.append(line)
    except Exception:
        pass

    import platform
    system_info = {
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "hostname": platform.node(),
        "python": platform.python_version()
    }
    neo_data = get_neofetch_data()

    return {
        "rf_devices": rf_devices,
        "wifi_interfaces": wifi_ifaces,
        "bluetooth_adapters": bt_adapters,
        "serial_ports": serial_ports,
        "all_usb_devices": all_usb_devices,
        "system_info": system_info,
        "neofetch": neo_data["text"],
        "neofetch_html": neo_data["html"],
        "total_rf_online": len(rf_devices)
    }

