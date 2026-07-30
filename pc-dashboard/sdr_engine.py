#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Sub-GHz / RTL-SDR Spectrum Engine
Real-time spectrum scanning via rtl_power, rtl_433 device decoder, and raw power sweep.
Requires: rtl-sdr tools   → sudo apt install rtl-sdr
          rtl_433         → sudo apt install rtl-433  OR  build from source
          pyserial        → pip3 install pyserial  (for Flipper / USB CC1101 bridge)
Hardware: RTL-SDR USB dongle (RTL2832U chip)
"""

import subprocess
import threading
import time
import os
import json
import re
import glob
import tempfile

# ─────────────────────────────────────────────────────────────────────────────
# State
# ─────────────────────────────────────────────────────────────────────────────
_state = {
    "scanning":      False,
    "rtl433_active": False,
    "dongle_present": False,
    "sweep_data":    [],    # list of {freq_mhz, power_db}
    "rtl433_events": [],    # list of decoded device events
    "last_error":    "",
    "center_freq":   433.92,  # MHz
    "bandwidth":     2.0,     # MHz around center
    "mode":          "NONE",  # NONE | SWEEP | RTL433 | FLIPPER
    "serial_port":   ""
}

_MAX_RTL433_EVENTS = 64
_sweep_thread  = None
_rtl433_thread = None
_flip_thread   = None

# ─────────────────────────────────────────────────────────────────────────────
# Hardware Detection
# ─────────────────────────────────────────────────────────────────────────────

def detect_rtlsdr() -> bool:
    """Checks if an RTL-SDR dongle is present via rtl_test."""
    try:
        r = subprocess.run(["rtl_test", "-t"], capture_output=True, text=True, timeout=3)
        found = "Found" in r.stderr or "Found" in r.stdout
        _state["dongle_present"] = found
        return found
    except FileNotFoundError:
        _state["last_error"] = "rtl_test not found — install rtl-sdr: sudo apt install rtl-sdr"
        return False
    except Exception as e:
        _state["last_error"] = str(e)
        return False

def get_serial_ports() -> list:
    """Returns available USB serial ports for Flipper / CC1101 bridge."""
    return glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*")

# ─────────────────────────────────────────────────────────────────────────────
# RTL-Power Spectrum Sweep
# ─────────────────────────────────────────────────────────────────────────────

def _parse_rtl_power_line(line: str) -> list:
    """
    Parses a single rtl_power CSV output line.
    Format: date, time, hz_low, hz_high, hz_step, samples, dB, dB, ...
    """
    results = []
    try:
        parts = line.strip().split(",")
        if len(parts) < 7:
            return results
        hz_low  = float(parts[2].strip())
        hz_high = float(parts[3].strip())
        hz_step = float(parts[4].strip())
        powers  = [float(p.strip()) for p in parts[6:] if p.strip()]
        for i, pwr in enumerate(powers):
            freq_mhz = (hz_low + i * hz_step) / 1e6
            results.append({"freq_mhz": round(freq_mhz, 4), "power_db": round(pwr, 1)})
    except Exception:
        pass
    return results

def _sweep_worker(center_mhz: float, bw_mhz: float):
    """Runs rtl_power in a continuous sweep and feeds _state["sweep_data"]."""
    lo = center_mhz - bw_mhz / 2
    hi = center_mhz + bw_mhz / 2
    freq_arg = f"{lo:.3f}M:{hi:.3f}M:10k"
    out_file = tempfile.mktemp(suffix=".csv")
    cmd = ["rtl_power", "-f", freq_arg, "-g", "40", "-i", "1", "-1", out_file]
    _state["scanning"] = True
    _state["mode"]     = "SWEEP"

    try:
        while _state["scanning"]:
            try:
                subprocess.run(cmd, capture_output=True, timeout=4)
            except subprocess.TimeoutExpired:
                pass
            except FileNotFoundError:
                _state["last_error"] = "rtl_power not found — install rtl-sdr"
                _state["scanning"]   = False
                break

            # Parse output
            if os.path.exists(out_file):
                sweep = []
                try:
                    with open(out_file, "r") as f:
                        for line in f:
                            sweep.extend(_parse_rtl_power_line(line))
                except Exception:
                    pass
                if sweep:
                    _state["sweep_data"] = sweep
                os.remove(out_file)
    finally:
        _state["scanning"] = False
        _state["mode"]     = "NONE"
        if os.path.exists(out_file):
            try: os.remove(out_file)
            except: pass

def _mock_sweep(center_mhz: float, bw_mhz: float):
    """Generates realistic-looking simulated spectrum data when no dongle present."""
    import random, math
    lo  = (center_mhz - bw_mhz / 2) * 1e6
    hi  = (center_mhz + bw_mhz / 2) * 1e6
    N   = 80
    step = (hi - lo) / N
    result = []
    for i in range(N):
        f = lo + i * step
        # Noise floor + random peaks at common sub-GHz frequencies
        noise = -85 + random.gauss(0, 2)
        # Peaks at 433.92 MHz (common OOK remote), 315 MHz, 868 MHz
        peaks = [433.92e6, 315.0e6, 434.2e6, 433.5e6]
        for pk in peaks:
            dist = abs(f - pk) / 50000
            if dist < 5:
                noise += (8 / (1 + dist ** 2))
        result.append({"freq_mhz": round(f / 1e6, 4), "power_db": round(noise, 1)})
    return result

def _mock_sweep_worker(center_mhz: float, bw_mhz: float):
    _state["scanning"] = True
    _state["mode"]     = "SWEEP_MOCK"
    while _state["scanning"]:
        _state["sweep_data"] = _mock_sweep(center_mhz, bw_mhz)
        time.sleep(0.5)
    _state["scanning"] = False
    _state["mode"]     = "NONE"

def start_sweep(center_mhz: float = 433.92, bw_mhz: float = 2.0) -> dict:
    global _sweep_thread
    _state["center_freq"] = center_mhz
    _state["bandwidth"]   = bw_mhz
    if _sweep_thread and _sweep_thread.is_alive():
        return {"status": "error", "msg": "Already sweeping"}

    if detect_rtlsdr():
        _sweep_thread = threading.Thread(
            target=_sweep_worker, args=(center_mhz, bw_mhz), daemon=True)
        method = "rtl_power"
    else:
        # No dongle — use simulated data
        _sweep_thread = threading.Thread(
            target=_mock_sweep_worker, args=(center_mhz, bw_mhz), daemon=True)
        method = "simulated"
    _sweep_thread.start()
    return {"status": "started", "method": method,
            "center_mhz": center_mhz, "bw_mhz": bw_mhz}

def stop_sweep() -> dict:
    _state["scanning"] = False
    return {"status": "stopped"}

# ─────────────────────────────────────────────────────────────────────────────
# rtl_433 Device Decoder
# ─────────────────────────────────────────────────────────────────────────────

def _rtl433_worker(freq_mhz: float):
    """Runs rtl_433 and parses JSON device events."""
    _state["rtl433_active"] = True
    _state["mode"] = "RTL433"
    cmd = ["rtl_433", "-f", f"{freq_mhz}M", "-F", "json", "-M", "time"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        while _state["rtl433_active"]:
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue
            try:
                event = json.loads(line.strip())
                event["_captured"] = time.strftime("%H:%M:%S")
                _state["rtl433_events"].insert(0, event)
                if len(_state["rtl433_events"]) > _MAX_RTL433_EVENTS:
                    _state["rtl433_events"].pop()
            except json.JSONDecodeError:
                pass
        proc.terminate()
    except FileNotFoundError:
        _state["last_error"] = "rtl_433 not found — sudo apt install rtl-433"
        # Generate mock events
        _rtl433_mock_worker()
    except Exception as e:
        _state["last_error"] = str(e)
    finally:
        _state["rtl433_active"] = False
        _state["mode"] = "NONE"

def _rtl433_mock_worker():
    """Mock rtl_433 events for demo when no dongle available."""
    import random
    mock_devices = [
        {"model": "Acurite-Tower",    "id": 4211, "channel": "A", "temperature_C": 22.4, "humidity": 58},
        {"model": "Honeywell-ActivLink", "id": 2990, "event": "alarm", "channel": 1},
        {"model": "Renault-TP",       "id": 481,  "pressure_kPa": 230.0, "temperature_C": 32},
        {"model": "Bresser-5in1",     "id": 101,  "wind_avg_km_h": 12.5, "rain_mm": 0.2},
        {"model": "Garage-Door",      "id": 9988, "button": 1, "state": "pressed"},
        {"model": "Oregon-WGR800",    "id": 7743, "wind_avg_km_h": 8.0, "wind_dir_deg": 180},
    ]
    while _state["rtl433_active"]:
        dev = random.choice(mock_devices).copy()
        dev["_captured"] = time.strftime("%H:%M:%S")
        dev["freq_mhz"]  = _state["center_freq"]
        _state["rtl433_events"].insert(0, dev)
        if len(_state["rtl433_events"]) > _MAX_RTL433_EVENTS:
            _state["rtl433_events"].pop()
        time.sleep(random.uniform(1.5, 4.5))

def start_rtl433(freq_mhz: float = 433.92) -> dict:
    global _rtl433_thread
    if _state["rtl433_active"]:
        return {"status": "error", "msg": "Already running"}
    _state["center_freq"] = freq_mhz
    _rtl433_thread = threading.Thread(
        target=_rtl433_worker, args=(freq_mhz,), daemon=True)
    _rtl433_thread.start()
    return {"status": "started", "freq_mhz": freq_mhz}

def stop_rtl433() -> dict:
    _state["rtl433_active"] = False
    return {"status": "stopped"}

# ─────────────────────────────────────────────────────────────────────────────
# Getters
# ─────────────────────────────────────────────────────────────────────────────
def get_state():         return _state
def get_sweep_data():    return _state["sweep_data"]
def get_rtl433_events(): return _state["rtl433_events"]
def is_scanning():       return _state["scanning"]
def is_rtl433():         return _state["rtl433_active"]
def dongle_present():    return _state["dongle_present"]
