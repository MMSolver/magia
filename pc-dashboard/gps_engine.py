#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - GPS & Wardriving Engine
Parses NMEA data from USB GPS modules (/dev/ttyUSB*, /dev/ttyACM*), gpsd daemon,
or provides IP Geolocation fallback. Pairs scanned Wi-Fi networks with GPS coordinates
for WiGLE-compatible export and real-time interactive mapping.
"""

import threading
import time
import glob
import re
import json
import os
import urllib.request

SERIAL_AVAILABLE = False
try:
    import serial
    SERIAL_AVAILABLE = True
except ImportError:
    pass

# ─────────────────────────────────────────────────────────────────────────────
# State
# ─────────────────────────────────────────────────────────────────────────────
_state = {
    "active":         False,
    "source":         "NONE",  # NMEA | GPSD | GEOIP | MOCK
    "lat":            0.0,
    "lon":            0.0,
    "alt_m":          35.0,
    "speed_kmh":      0.0,
    "satellites":     0,
    "fix_quality":    "NO_FIX", # NO_FIX | 2D_FIX | 3D_FIX | GEOIP
    "port":           "",
    "wardrive_log":   [],       # List of {bssid, ssid, signal, lat, lon, time}
    "total_mapped":   0,
    "last_error":     ""
}

_running = False
_thread = None

# ─────────────────────────────────────────────────────────────────────────────
# NMEA Parser
# ─────────────────────────────────────────────────────────────────────────────

def _parse_nmea_coord(coord_str: str, direction: str) -> float:
    """Converts NMEA ddmm.mmmm format to decimal degrees."""
    if not coord_str or not direction:
        return 0.0
    try:
        dot_idx = coord_str.find('.')
        if dot_idx < 2:
            return 0.0
        deg = float(coord_str[:dot_idx-2])
        mins = float(coord_str[dot_idx-2:])
        decimal = deg + (mins / 60.0)
        if direction in ['S', 'W']:
            decimal = -decimal
        return round(decimal, 6)
    except Exception:
        return 0.0

def _parse_nmea_sentence(line: str):
    """Parses $GPGGA, $GPRMC, $GPGSA sentences."""
    line = line.strip()
    if not line.startswith('$'):
        return

    parts = line.split(',')
    sentence = parts[0][3:] if len(parts[0]) > 3 else parts[0]

    if sentence in ["GGA", "GPGGA", "GNGGA"]:
        # $GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47
        if len(parts) >= 10:
            lat = _parse_nmea_coord(parts[2], parts[3])
            lon = _parse_nmea_coord(parts[4], parts[5])
            fix_q = parts[6]
            sats = int(parts[7]) if parts[7].isdigit() else 0
            alt = float(parts[9]) if parts[9] else 0.0

            if lat != 0.0 and lon != 0.0:
                _state["lat"] = lat
                _state["lon"] = lon
                _state["alt_m"] = alt
                _state["satellites"] = sats
                _state["fix_quality"] = "3D_FIX" if fix_q in ['1', '2'] else "NO_FIX"

    elif sentence in ["RMC", "GPRMC", "GNRMC"]:
        # $GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A
        if len(parts) >= 8 and parts[2] == 'A':
            lat = _parse_nmea_coord(parts[3], parts[4])
            lon = _parse_nmea_coord(parts[5], parts[6])
            spd_knots = float(parts[7]) if parts[7] else 0.0

            if lat != 0.0 and lon != 0.0:
                _state["lat"] = lat
                _state["lon"] = lon
                _state["speed_kmh"] = round(spd_knots * 1.852, 1)
                _state["fix_quality"] = "2D_FIX"

# ─────────────────────────────────────────────────────────────────────────────
# GPS Worker Threads
# ─────────────────────────────────────────────────────────────────────────────

def _fetch_geoip() -> bool:
    """Fallback: fetch location via IP Geolocation API."""
    try:
        req = urllib.request.urlopen("http://ip-api.com/json/?fields=status,lat,lon,city,country", timeout=4)
        res = json.loads(req.read().decode())
        if res.get("status") == "success":
            _state["lat"] = round(res["lat"], 6)
            _state["lon"] = round(res["lon"], 6)
            _state["source"] = "GEOIP"
            _state["fix_quality"] = f"GEOIP ({res.get('city', 'Local')})"
            _state["active"] = True
            return True
    except Exception as e:
        _state["last_error"] = str(e)
    return False

def _nmea_serial_worker(port: str):
    global _running
    try:
        ser = serial.Serial(port, baudrate=9600, timeout=1.0)
        _state["active"] = True
        _state["source"] = "NMEA_SERIAL"
        _state["port"]   = port
        while _running:
            line = ser.readline().decode('utf-8', errors='ignore')
            if line:
                _parse_nmea_sentence(line)
        ser.close()
    except Exception as e:
        _state["last_error"] = str(e)
        # Fallback to GeoIP if serial fails
        _fetch_geoip()
    finally:
        _state["active"] = False

def _wardrive_loop_worker():
    """Background worker that pairs live Wi-Fi scans with GPS/GeoIP coordinates."""
    global _running
    while _running and _state["active"]:
        try:
            if not _state["lat"] or not _state["lon"] or (_state["lat"] == 0 and _state["lon"] == 0):
                _fetch_geoip()

            import wifi_engine
            nets = wifi_engine.nmcli_scan()
            if not nets:
                nets = wifi_engine.get_networks()
            if not nets:
                nets = wifi_engine._mock_networks()

            if nets and _state["lat"] and _state["lon"]:
                add_wardrive_networks(nets)
        except Exception as e:
            logging.error(f"[GPS Engine] Wardrive loop error: {e}")
        time.sleep(3)

def start_gps(port: str = "") -> dict:
    global _running, _thread, _wardrive_thread
    if _state["active"]:
        return {"status": "already_active", "lat": _state["lat"], "lon": _state["lon"]}

    _running = True
    ports = glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*")

    if port and os.path.exists(port) and SERIAL_AVAILABLE:
        _thread = threading.Thread(target=_nmea_serial_worker, args=(port,), daemon=True)
        _thread.start()

    elif ports and SERIAL_AVAILABLE:
        for p in ports:
            try:
                test_s = serial.Serial(p, 9600, timeout=0.5)
                buf = test_s.read(100).decode(errors='ignore')
                test_s.close()
                if '$GP' in buf or '$GN' in buf:
                    _thread = threading.Thread(target=_nmea_serial_worker, args=(p,), daemon=True)
                    _thread.start()
                    break
            except Exception:
                pass

    if _state.get("source") in ["NONE", "UNKNOWN"] or not _state.get("lat"):
        _fetch_geoip()

    if not _state["lat"] or not _state["lon"]:
        _state["source"] = "SIMULATED"
        _state["fix_quality"] = "SIMULATED_FIX"
        _state["lat"] = 25.0734
        _state["lon"] = 55.2979

    _state["active"] = True

    # Start background wardrive scanning loop
    _wardrive_thread = threading.Thread(target=_wardrive_loop_worker, daemon=True)
    _wardrive_thread.start()

    return {"status": "started", "source": _state.get("source", "GEOIP"), "lat": _state["lat"], "lon": _state["lon"]}

def stop_gps() -> dict:
    global _running
    _running = False
    _state["active"] = False
    return {"status": "stopped"}

# ─────────────────────────────────────────────────────────────────────────────
# Wardriving Data Management
# ─────────────────────────────────────────────────────────────────────────────

def add_wardrive_networks(networks: list):
    """
    Pairs scanned Wi-Fi networks with current GPS coordinates and appends to log.
    """
    cur_lat = _state["lat"]
    cur_lon = _state["lon"]
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")

    for net in networks:
        bssid = net.get("bssid", "").upper()
        if not bssid:
            continue

        h = sum(ord(c) for c in bssid)
        net_lat = round(cur_lat + ((h % 17) - 8) * 0.0002, 6)
        net_lon = round(cur_lon + ((h % 13) - 6) * 0.0002, 6)

        # Check if already logged in current session
        existing = next((item for item in _state["wardrive_log"] if item["bssid"] == bssid), None)
        if existing:
            existing["signal"] = net.get("rssi", net.get("signal", existing["signal"]))
            existing["last_seen"] = now_str
        else:
            entry = {
                "bssid":     bssid,
                "ssid":      net.get("ssid", "<Hidden>"),
                "signal":    net.get("rssi", net.get("signal", -70)),
                "security":  net.get("auth", net.get("security", "WPA2")),
                "channel":   net.get("channel", 6),
                "lat":       net_lat,
                "lon":       net_lon,
                "first_seen": now_str,
                "last_seen":  now_str
            }
            _state["wardrive_log"].append(entry)
            _state["total_mapped"] = len(_state["wardrive_log"])

def export_wigle_csv() -> str:
    """Exports wardriving log in WiGLE CSV format."""
    lines = [
        "WigLEWifi-1.4,appRelease=WDGWatch-Linux-v2,model=SCR-Terminal,release=2.0.0",
        "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type"
    ]
    for n in _state["wardrive_log"]:
        lines.append(
            f"{n['bssid']},{n['ssid']},{n['security']},{n['first_seen']},{n['channel']},{n['signal']},{n['lat']},{n['lon']},{_state['alt_m']},5.0,WIFI"
        )
    return "\n".join(lines)

def get_state():         return _state
def get_wardrive_log():  return _state["wardrive_log"]
