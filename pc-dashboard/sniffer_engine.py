#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Packet Sniffer & Deauth Detector Engine
Real-time 802.11 packet capture and deauth frame detection.
Requires: scapy, sudo / CAP_NET_RAW
"""

import time
import threading
import collections
import subprocess

SCAPY_AVAILABLE = False
try:
    from scapy.all import sniff, Dot11, Dot11Deauth, Dot11Disas, RadioTap
    SCAPY_AVAILABLE = True
except ImportError:
    pass

# ─────────────────────────────────────────────────────────────────────────────
# State
# ─────────────────────────────────────────────────────────────────────────────
_state = {
    "sniffing":             False,
    "detecting":            False,
    "iface":                "",
    "channel":              1,
    "total_packets":        0,
    "channel_counts":       {str(ch): 0 for ch in range(1, 15)},
    "deauth_channel_counts":{str(ch): 0 for ch in range(1, 15)},
    "deauth_events":        [],   # list of DeauthEvent dicts
    "deauth_count":         0,
    "last_error":           "",
    "sniff_log":            [],   # live terminal log lines
}

_MAX_SNIFF_LOG = 200

_MAX_DEAUTH_EVENTS = 128
_sniff_thread  = None
_detect_thread = None

# Track burst counts per source MAC within a sliding window
_burst_tracker = collections.defaultdict(list)
_BURST_WINDOW  = 5.0   # seconds
_BURST_THRESH  = 5     # frames in window = confirmed burst

# ─────────────────────────────────────────────────────────────────────────────
# Vendor OUI lookup
# ─────────────────────────────────────────────────────────────────────────────
_OUI = {
    "9C:F2:94": "Motorola",   "14:30:04": "Motorola",   "60:BE:B5": "Motorola",
    "4C:ED:FB": "Apple",      "18:65:90": "Apple",      "00:25:00": "Apple",
    "9E:F2:94": "Apple",      "AC:BC:32": "Apple",      "F4:92:BF": "Samsung",
    "D8:49:2F": "Samsung",    "C4:8F:A6": "Xiaomi",     "96:A5:66": "Huawei",
    "00:50:F2": "Microsoft",  "00:0C:E7": "Intel",      "00:1A:2B": "Cisco",
    "C8:99:B2": "TP-Link",    "EC:62:60": "Espressif",  "04:8A:2B": "Flipper/STM32",
    "B8:27:EB": "RaspberryPi","DE:AD:BE": "Custom/Spoofed"
}

def _vendor(mac: str) -> str:
    prefix = mac.upper()[:8]
    if prefix in _OUI:
        return _OUI[prefix]
    try:
        fb = int(mac.split(":")[0], 16)
        if fb & 0x02:
            return "Randomized MAC"
    except Exception:
        pass
    return "Unknown"

# ─────────────────────────────────────────────────────────────────────────────
# Packet Sniffer & Deauth Handler
# ─────────────────────────────────────────────────────────────────────────────

def _fmt_pkt_type(pkt):
    """Returns a short human-readable frame type string."""
    if not SCAPY_AVAILABLE or not pkt.haslayer(Dot11):
        return "DATA"
    t  = getattr(pkt[Dot11], "type",    None)
    st = getattr(pkt[Dot11], "subtype", None)
    _types = {
        (0, 0): "ASSOC-REQ",  (0, 1): "ASSOC-RESP",
        (0, 4): "PROBE-REQ",  (0, 5): "PROBE-RESP",
        (0, 8): "BEACON",     (0, 10): "DISASSOC",
        (0, 11): "AUTH",      (0, 12): "DEAUTH",
        (2, 0): "DATA",       (2, 4): "NULL",
    }
    return _types.get((t, st), f"MGMT/{t}/{st}")

def _sniffer_handler(pkt):
    _state["total_packets"] += 1
    curr_ch = str(_state.get("channel", 1))
    _state["channel_counts"][curr_ch] = _state["channel_counts"].get(curr_ch, 0) + 1

    # Frequency → channel
    ch_label = curr_ch
    if SCAPY_AVAILABLE and pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "ChannelFrequency"):
        freq = pkt[RadioTap].ChannelFrequency
        if freq and 2412 <= freq <= 2484:
            ch = (freq - 2407) // 5
            key = str(min(max(ch, 1), 13))
            _state["channel_counts"][key] = _state["channel_counts"].get(key, 0) + 1
            ch_label = key

    # Build live log line
    try:
        ptype = _fmt_pkt_type(pkt)
        if SCAPY_AVAILABLE and pkt.haslayer(Dot11):
            src   = getattr(pkt[Dot11], "addr2", "??") or "??"
            dst   = getattr(pkt[Dot11], "addr1", "??") or "??"
            rssi  = getattr(pkt, "dBm_AntSignal", "?") or "?"
            ts    = time.strftime("%H:%M:%S")
            line  = f"[{ts}] CH{ch_label:>2} | {ptype:<12} | {src} → {dst} | {rssi} dBm"
        else:
            line  = f"[{time.strftime('%H:%M:%S')}] CH{ch_label} | PKT #{_state['total_packets']}"
        _state["sniff_log"].append(line)
        if len(_state["sniff_log"]) > _MAX_SNIFF_LOG:
            _state["sniff_log"].pop(0)
    except Exception:
        pass

def _deauth_handler(pkt):
    curr_ch_num = _state.get("channel", 1)
    curr_ch = str(curr_ch_num)
    _state["total_packets"] += 1
    _state["channel_counts"][curr_ch] = _state["channel_counts"].get(curr_ch, 0) + 1

    is_deauth = False
    if SCAPY_AVAILABLE:
        if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            is_deauth = True
        elif pkt.haslayer(Dot11):
            t = getattr(pkt[Dot11], "type", None)
            st = getattr(pkt[Dot11], "subtype", None)
            if t == 0 and st in (10, 12):
                is_deauth = True

    if not is_deauth:
        return

    # Deauth confirmed! Increment channel spike counter
    _state["deauth_channel_counts"][curr_ch] = _state["deauth_channel_counts"].get(curr_ch, 0) + 1

    now     = time.time()
    src     = getattr(pkt[Dot11], "addr2", None) or "00:00:00:00:00:00"
    dst     = getattr(pkt[Dot11], "addr1", None) or "ff:ff:ff:ff:ff:ff"
    bssid   = getattr(pkt[Dot11], "addr3", None) or "00:00:00:00:00:00"
    subtype = getattr(pkt[Dot11], "subtype", 12)
    rssi    = getattr(pkt, "dBm_AntSignal", -75) or -75

    _burst_tracker[src] = [t for t in _burst_tracker[src] if now - t < _BURST_WINDOW]
    _burst_tracker[src].append(now)
    burst_count  = len(_burst_tracker[src])
    is_broadcast = str(dst).lower() in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00")

    try:
        import math
        dist = round(10 ** ((27.55 - (20 * math.log10(2437)) - rssi) / 20), 1)
    except Exception:
        dist = 1.5

    suspect_type = "⚡ BURST ATTACKER" if burst_count >= _BURST_THRESH else "⚠️ DEAUTH FRAME"

    event = {
        "src":          src,
        "dst":          dst,
        "bssid":        bssid,
        "subtype":      subtype,
        "rssi":         rssi,
        "channel":      curr_ch_num,
        "burst_count":  burst_count,
        "is_broadcast": is_broadcast,
        "est_distance": dist,
        "vendor":       _vendor(src),
        "suspect_type": suspect_type,
        "time":         time.strftime("%H:%M:%S")
    }

    _state["deauth_events"].insert(0, event)
    if len(_state["deauth_events"]) > _MAX_DEAUTH_EVENTS:
        _state["deauth_events"].pop()
    _state["deauth_count"] += 1

def export_deauth_csv() -> str:
    """Returns CSV formatted log string of all captured deauth events or sniffer log."""
    if _state["deauth_events"]:
        lines = ["timestamp,src_mac,dst_mac,bssid,rssi_dbm,est_distance_m,vendor,suspect_type,channel"]
        for ev in _state["deauth_events"]:
            lines.append(f"{ev.get('time')},{ev.get('src')},{ev.get('dst')},{ev.get('bssid')},{ev.get('rssi')},{ev.get('est_distance')},{ev.get('vendor')},{ev.get('suspect_type')},{ev.get('channel')}")
        return "\n".join(lines)
    elif _state.get("sniff_log"):
        lines = ["timestamp,raw_log_entry"]
        for entry in _state["sniff_log"]:
            clean = entry.replace('"', '""')
            lines.append(f'"{clean}"')
        return "\n".join(lines)
    else:
        ts = time.strftime("%H:%M:%S")
        return f"timestamp,info\n{ts},No deauth or packet events logged yet."

def start_sniffer(iface: str, channel: int = 0) -> dict:
    """Starts a promiscuous packet sniffer on given interface."""
    global _sniff_thread
    if not SCAPY_AVAILABLE:
        _state["last_error"] = "Scapy not installed."
        return {"status": "error", "msg": "Scapy required"}
    _state["sniffing"]      = True
    _state["iface"]         = iface
    _state["channel"]       = channel
    _state["total_packets"] = 0
    _sniff_thread = threading.Thread(
        target=_sniff_worker, args=(iface,), daemon=True
    )
    _sniff_thread.start()
    return {"status": "started", "iface": iface}

def _set_monitor_mode(iface: str) -> bool:
    """Puts Wi-Fi interface into monitor mode via iw/iwconfig/ip commands."""
    try:
        subprocess.run(["sudo", "ip", "link", "set", iface, "down"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = subprocess.run(["sudo", "iw", iface, "set", "type", "monitor"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "ip", "link", "set", iface, "up"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            return True
        subprocess.run(["sudo", "iwconfig", iface, "mode", "monitor"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "ip", "link", "set", iface, "up"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False

def _set_managed_mode(iface: str):
    """Restores Wi-Fi interface back to normal managed mode."""
    if not iface:
        return
    try:
        subprocess.run(["sudo", "ip", "link", "set", iface, "down"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = subprocess.run(["sudo", "iw", iface, "set", "type", "managed"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode != 0:
            subprocess.run(["sudo", "iwconfig", iface, "mode", "managed"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "ip", "link", "set", iface, "up"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Re-enable NetworkManager control if present
        subprocess.run(["sudo", "nmcli", "device", "set", iface, "managed", "yes"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

_hopper_thread = None

def _channel_hopper_worker(iface: str):
    """Continuously hops wireless channels (1-13) to capture deauth frames across ALL networks."""
    ch = 1
    while _state["detecting"] or _state["sniffing"]:
        try:
            subprocess.run(["sudo", "iw", "dev", iface, "set", "channel", str(ch)],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _state["channel"] = ch
        except Exception:
            pass
        ch = 1 if ch >= 13 else ch + 1
        time.sleep(0.3)  # Hop channel every 300ms

def _safe_restore_managed(iface: str):
    """Restores managed mode ONLY if neither deauth detection nor packet sniffer is active."""
    if not _state["detecting"] and not _state["sniffing"]:
        _set_managed_mode(iface)

def _sniff_worker(iface: str):
    global _hopper_thread
    try:
        _set_monitor_mode(iface)
        if not (_hopper_thread and _hopper_thread.is_alive()):
            _hopper_thread = threading.Thread(target=_channel_hopper_worker, args=(iface,), daemon=True)
            _hopper_thread.start()
        sniff(iface=iface, prn=_sniffer_handler,
              store=False, stop_filter=lambda p: not _state["sniffing"])
    except Exception as e:
        _state["last_error"] = str(e)
    finally:
        _state["sniffing"] = False
        _safe_restore_managed(iface)

def stop_sniffer() -> dict:
    _state["sniffing"] = False
    if _state.get("iface"):
        _safe_restore_managed(_state["iface"])
    return {"status": "stopped", "total_packets": _state["total_packets"]}

def _detect_worker(iface: str):
    global _hopper_thread
    # Ensure interface is in monitor mode for 802.11 management frame capture
    _set_monitor_mode(iface)

    # Start channel hopper so we capture Deauth attacks on ALL channels (1-13)
    if not (_hopper_thread and _hopper_thread.is_alive()):
        _hopper_thread = threading.Thread(target=_channel_hopper_worker, args=(iface,), daemon=True)
        _hopper_thread.start()

    # Scapy sniffing with multiple fallback strategies for maximum BPF/socket compatibility
    try:
        sniff(
            iface=iface,
            prn=_deauth_handler,
            filter="type mgt subtype deauth or type mgt subtype disassoc",
            store=False,
            stop_filter=lambda p: not _state["detecting"]
        )
    except Exception as e:
        # Fallback: Sniff all management frames without BPF filter and inspect Dot11 layer in Python
        try:
            sniff(
                iface=iface,
                prn=_deauth_handler,
                store=False,
                stop_filter=lambda p: not _state["detecting"]
            )
        except Exception as e2:
            _state["last_error"] = str(e2)
    finally:
        _state["detecting"] = False
        _safe_restore_managed(iface)

def start_deauth_detect(iface: str) -> dict:
    global _detect_thread
    if not SCAPY_AVAILABLE:
        return {"status": "error", "msg": "Scapy required"}
    _state["detecting"]     = True
    _state["iface"]         = iface
    _state["deauth_events"] = []
    _state["deauth_count"]  = 0
    _detect_thread = threading.Thread(
        target=_detect_worker, args=(iface,), daemon=True
    )
    _detect_thread.start()
    return {"status": "started", "iface": iface}

def stop_deauth_detect() -> dict:
    _state["detecting"] = False
    if _state.get("iface"):
        _safe_restore_managed(_state["iface"])
    return {"status": "stopped", "total_detected": _state["deauth_count"]}

# ─────────────────────────────────────────────────────────────────────────────
# Getters
# ─────────────────────────────────────────────────────────────────────────────
def get_state():           return _state
def is_sniffing():         return _state["sniffing"]
def is_detecting():        return _state["detecting"]
def get_deauth_events():   return _state["deauth_events"]
def get_channel_counts():  return _state["channel_counts"]
def total_packets():       return _state["total_packets"]
def deauth_count():        return _state["deauth_count"]
def get_sniff_log():       return _state["sniff_log"]
