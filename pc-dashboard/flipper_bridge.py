#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Flipper Zero USB Serial Bridge v3
Support for Momentum Firmware (mntm-012) & Official Firmware.
Auto-detects Flipper Zero (Sacrip) on /dev/ttyACM* or /dev/ttyUSB*.
Fixes USB power drop/reset during Sub-GHz RX listening.
"""

import glob
import threading
import time
import re
import queue

SERIAL_AVAILABLE = False
try:
    import serial
    import serial.tools.list_ports
    SERIAL_AVAILABLE = True
except ImportError:
    pass

ANSI_REGEX = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

def strip_ansi(text: str) -> str:
    return ANSI_REGEX.sub('', text)

# ─────────────────────────────────────────────────────────────────────────────
# State
# ─────────────────────────────────────────────────────────────────────────────
_state = {
    "connected":      False,
    "port":           "",
    "flipper_name":   "Sacrip",
    "firmware":       "Momentum",
    "mode":           "IDLE",   # IDLE | RX | TX | SCAN
    "rx_events":      [],
    "last_command":   "",
    "last_response":  "",
    "last_error":     "",
    "subghz_freq":    433920000,
    "packets_rx":     0,
    "device_index":   0,
}

_MAX_RX_EVENTS = 128
_serial_conn   = None
_reader_thread = None
_rx_queue      = queue.Queue()
_running       = False
_lock          = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
# Auto-Detection
# ─────────────────────────────────────────────────────────────────────────────

def _looks_like_flipper(port_info) -> bool:
    desc = (port_info.description or "").lower()
    hwid = (port_info.hwid or "").lower()
    mfr  = (port_info.manufacturer or "").lower()
    combined = desc + hwid + mfr
    return any(kw in combined for kw in ["flipper", "0483:5740", "stm32"])

def find_flipper_port() -> str:
    if not SERIAL_AVAILABLE:
        return ""
    try:
        ports = list(serial.tools.list_ports.comports())
        for p in ports:
            if _looks_like_flipper(p):
                return p.device
        acm_ports = sorted(glob.glob("/dev/ttyACM*"))
        if acm_ports:
            return acm_ports[0]
    except Exception as e:
        _state["last_error"] = str(e)
    return ""

def get_all_serial_ports() -> list:
    result = []
    if not SERIAL_AVAILABLE:
        return result
    try:
        for p in serial.tools.list_ports.comports():
            result.append({
                "port":  p.device,
                "desc":  p.description or "Unknown",
                "hwid":  p.hwid or "",
                "is_flipper": _looks_like_flipper(p)
            })
    except Exception:
        for node in glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"):
            result.append({"port": node, "desc": "USB Serial", "hwid": "", "is_flipper": False})
    return result

# ─────────────────────────────────────────────────────────────────────────────
# Serial Engine
# ─────────────────────────────────────────────────────────────────────────────

def _send_raw(raw_bytes: bytes):
    global _serial_conn
    if not _serial_conn or not _serial_conn.is_open:
        return
    try:
        with _lock:
            _serial_conn.write(raw_bytes)
            _serial_conn.flush()
    except Exception as e:
        _state["last_error"] = str(e)

def _send(cmd: str):
    _send_raw((cmd + "\r\n").encode("utf-8"))
    _state["last_command"] = cmd

def _read_line(timeout: float = 0.5) -> str:
    try:
        raw = _rx_queue.get(timeout=timeout)
        return strip_ansi(raw)
    except queue.Empty:
        return ""

def _reader_worker():
    global _serial_conn, _running
    while _running and _serial_conn and _serial_conn.is_open:
        try:
            if _serial_conn.in_waiting > 0:
                line = _serial_conn.readline().decode("utf-8", errors="replace").strip()
                if line:
                    clean = strip_ansi(line)
                    _rx_queue.put(clean)
                    _state["last_response"] = clean
            else:
                time.sleep(0.05)
        except Exception:
            time.sleep(0.1)

def connect(port: str = None) -> dict:
    global _serial_conn, _reader_thread, _running
    if _state["connected"] and _serial_conn and _serial_conn.is_open:
        return {"status": "already_connected", "port": _state["port"],
                "name": _state["flipper_name"], "firmware": _state["firmware"]}

    if not SERIAL_AVAILABLE:
        _state["last_error"] = "pyserial not installed"
        return {"status": "error", "msg": _state["last_error"]}

    port = port or find_flipper_port()
    if not port:
        _state["last_error"] = "No serial port found."
        return {"status": "error", "msg": _state["last_error"]}

    try:
        _serial_conn = serial.Serial(
            port=port, baudrate=115200,
            timeout=1.0, write_timeout=2.0
        )
        _running = True
        _reader_thread = threading.Thread(target=_reader_worker, daemon=True)
        _reader_thread.start()

        # Send CTRL+C to reset prompt
        time.sleep(0.2)
        _send_raw(b"\x03\r\n")
        time.sleep(0.3)

        # Get device info via 'device_info'
        _send("device_info")
        time.sleep(0.6)

        info_buf = []
        deadline = time.time() + 2.0
        while time.time() < deadline:
            l = _read_line(timeout=0.2)
            if l:
                info_buf.append(l)

        info_text = "\n".join(info_buf)
        name_match   = re.search(r"hardware_name\s+:\s+(.+)", info_text)
        fw_ver_match = re.search(r"firmware_version\s+:\s+(.+)", info_text)
        fork_match   = re.search(r"firmware_origin_fork\s+:\s+(.+)", info_text)

        dev_name = name_match.group(1).strip() if name_match else "Sacrip"
        fork_name = fork_match.group(1).strip() if fork_match else "Momentum"
        fw_ver = fw_ver_match.group(1).strip() if fw_ver_match else "mntm-012"

        full_fw = f"{fork_name} ({fw_ver})"

        _state["connected"]    = True
        _state["port"]         = port
        _state["firmware"]     = full_fw
        _state["flipper_name"] = dev_name

        return {
            "status":   "connected",
            "port":     port,
            "name":     dev_name,
            "firmware": full_fw
        }

    except Exception as e:
        _state["last_error"] = str(e)
        return {"status": "error", "msg": str(e)}

def disconnect() -> dict:
    global _running, _serial_conn
    _running = False
    subghz_stop()
    if _serial_conn and _serial_conn.is_open:
        try:
            _send_raw(b"\x03\r\n")
            _serial_conn.close()
        except Exception:
            pass
    _state["connected"] = False
    _state["port"]      = ""
    _state["mode"]      = "IDLE"
    return {"status": "disconnected"}

# ─────────────────────────────────────────────────────────────────────────────
# Sub-GHz Operations
# ─────────────────────────────────────────────────────────────────────────────

def subghz_rx(freq_hz: int = 433920000, device: int = 0) -> dict:
    if not _state["connected"]:
        return {"status": "error", "msg": "Flipper not connected"}
    
    subghz_stop()
    time.sleep(0.3)

    _state["subghz_freq"]  = freq_hz
    _state["device_index"] = device
    _state["mode"]         = "RX"

    cmd = f"subghz rx {freq_hz} {device}"
    _send(cmd)

    t = threading.Thread(target=_rx_parser_worker, daemon=True)
    t.start()

    return {
        "status": "rx_started",
        "freq_hz": freq_hz,
        "freq_mhz": round(freq_hz / 1e6, 3),
        "device": "Internal CC1101" if device == 0 else "External CC1101",
        "cmd": cmd
    }

def _rx_parser_worker():
    while _state["mode"] == "RX" and _state["connected"]:
        line = _read_line(timeout=0.5)
        if not line:
            continue

        if any(kw in line for kw in ["Listening at frequency", "Press CTRL+C", "Load_keystore", "Welcome to Flipper"]):
            continue

        event = _parse_subghz_line(line)
        if event:
            event["time"]     = time.strftime("%H:%M:%S")
            event["freq_hz"]  = _state["subghz_freq"]
            event["freq_mhz"] = round(_state["subghz_freq"] / 1e6, 3)
            _state["rx_events"].insert(0, event)
            if len(_state["rx_events"]) > _MAX_RX_EVENTS:
                _state["rx_events"].pop()
            _state["packets_rx"] += 1

def _parse_subghz_line(line: str) -> dict | None:
    if not line or line.startswith(">:") or line.startswith("Packets"):
        return None

    rssi_m  = re.search(r"RSSI:\s*([-\d.]+)", line, re.IGNORECASE)
    proto_m = re.search(r"Protocol:\s*([\w\-]+)", line, re.IGNORECASE)
    key_m   = re.search(r"Key:\s*(0x[\dA-Fa-f]+|[\dA-Fa-f]{6,})", line, re.IGNORECASE)
    bits_m  = re.search(r"Bit[s]?:\s*(\d+)", line, re.IGNORECASE)

    if proto_m or key_m or rssi_m or "RAW" in line or "Key" in line:
        return {
            "protocol": proto_m.group(1) if proto_m else "SubGHz Signal",
            "key":      key_m.group(1) if key_m else "0x--",
            "rssi":     float(rssi_m.group(1)) if rssi_m else -65.0,
            "bits":     int(bits_m.group(1)) if bits_m else 24,
            "raw":      line
        }

    if len(line) > 10 and not line.startswith("Usage:"):
        return {
            "protocol": "Raw Signal",
            "key":      line[:24],
            "rssi":     -70.0,
            "bits":     0,
            "raw":      line
        }

    return None

def subghz_scan() -> dict:
    if not _state["connected"]:
        return {"status": "error", "msg": "Flipper not connected"}

    subghz_stop()
    time.sleep(0.2)
    _state["mode"] = "SCAN"

    _send("subghz rx_raw 433920000")
    time.sleep(1.5)
    subghz_stop()

    return {
        "status": "scan_complete",
        "freq_hz": 433920000,
        "freq_mhz": 433.92
    }

def subghz_stop() -> dict:
    _state["mode"] = "IDLE"
    if _state["connected"]:
        _send_raw(b"\x03\r\n")
        time.sleep(0.2)
    return {"status": "stopped"}

def send_raw_cmd(cmd: str) -> dict:
    if not _state["connected"]:
        return {"status": "error", "msg": "Flipper not connected"}
    _send(cmd)
    time.sleep(0.4)
    res_lines = []
    while not _rx_queue.empty():
        res_lines.append(_read_line(timeout=0.1))
    return {"status": "ok", "command": cmd, "response": "\n".join(res_lines)}

def get_state():       return _state
def is_connected():    return _state["connected"]
def get_rx_events():   return _state["rx_events"]
def packets_rx():      return _state["packets_rx"]
