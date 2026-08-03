#!/usr/bin/env python3
"""
ADS-B Flight Radar Engine for SCR-Terminal Dashboard
Supports both local RTL-SDR hardware (dump1090 BaseStation SBS port 30003) 
and Real-Time ONLINE MODE via OpenSky Network API with custom GPS coordinates.
"""

import json
import logging
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

try:
    import watchdogs_engine
except ImportError:
    watchdogs_engine = None

log = logging.getLogger(__name__)

DUMP1090_CMD = ["dump1090", "--net", "--quiet"]
DUMP1090_CMD_FALLBACK = ["dump1090", "--net"]

@dataclass
class Aircraft:
    icao: str
    callsign: str = ""
    country: str = ""
    lat: float = 0.0
    lon: float = 0.0
    altitude: int = 0      # feet
    speed: int = 0         # knots
    heading: int = 0       # degrees
    squawk: str = ""
    last_seen: float = 0.0
    mode: str = "ONLINE"   # "ONLINE" or "RTL-SDR"

class ADSBEngine:
    def __init__(self):
        self.aircraft: Dict[str, Aircraft] = {}
        self.hardware_present = False
        self.hardware_name = "ONLINE MODE"
        self.mode = "online"  # "hardware" or "online"
        self._proc: Optional[subprocess.Popen] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.current_lat = 41.0082
        self.current_lon = 28.9784
        
        self.check_hardware()

    def check_hardware(self) -> bool:
        has_dongle = False
        try:
            res = subprocess.run(["lsusb"], capture_output=True, text=True)
            out = res.stdout
            if ("0bda:2838" in out or "0bda:2832" in out or "RTL2832" in out or 
                ("Realtek" in out and "SDR" in out) or "1d50:6089" in out or 
                "HackRF" in out or "Airspy" in out or "SDRplay" in out):
                has_dongle = True
        except Exception:
            pass

        dump1090_path = shutil.which("dump1090") or shutil.which("dump1090-fa") or shutil.which("dump1090-mutability") or shutil.which("readsb")
        if has_dongle and dump1090_path:
            self.hardware_present = True
            self.hardware_name = f"RF SDR 1090MHz ({os.path.basename(dump1090_path)})"
            self.mode = "hardware"
        else:
            self.hardware_present = False
            self.hardware_name = "ONLINE MODE"
            self.mode = "online"
        return self.hardware_present

    def fetch_online_flights(self, lat: float = 41.0082, lon: float = 28.9784, radius_deg: float = 1.0) -> List[dict]:
        """Fetch real-time live flights from OpenSky Network API around user coordinates."""
        self.current_lat = lat
        self.current_lon = lon

        lamin = lat - radius_deg
        lamax = lat + radius_deg
        lomin = lon - radius_deg
        lomax = lon + radius_deg

        url = f"https://opensky-network.org/api/states/all?lamin={lamin:.4f}&lamax={lamax:.4f}&lomin={lomin:.4f}&lomax={lomax:.4f}"
        
        req = urllib.request.Request(url, headers={
            "User-Agent": "SCRTerminal-ADS-B-Radar/2.0 (Linux)"
        })

        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode())
                states = data.get("states", [])
                
                now = time.time()
                new_flights_count = 0

                for s in states:
                    if not s or len(s) < 17:
                        continue
                    
                    icao = str(s[0]).strip().upper()
                    callsign = str(s[1]).strip() if s[1] else icao
                    country = str(s[2]).strip() if s[2] else ""
                    
                    longitude = float(s[5]) if s[5] is not None else 0.0
                    latitude = float(s[6]) if s[6] is not None else 0.0
                    
                    # Altitude in meters -> convert to feet
                    alt_m = float(s[7]) if s[7] is not None else (float(s[13]) if s[13] is not None else 0.0)
                    altitude_ft = int(alt_m * 3.28084)
                    
                    # Velocity in m/s -> convert to knots
                    vel_ms = float(s[9]) if s[9] is not None else 0.0
                    speed_kt = int(vel_ms * 1.94384)
                    
                    heading = int(float(s[10])) if s[10] is not None else 0
                    squawk = str(s[14]) if s[14] else ""

                    is_new = icao not in self.aircraft
                    if is_new:
                        new_flights_count += 1

                    self.aircraft[icao] = Aircraft(
                        icao=icao,
                        callsign=callsign,
                        country=country,
                        lat=latitude,
                        lon=longitude,
                        altitude=altitude_ft,
                        speed=speed_kt,
                        heading=heading,
                        squawk=squawk,
                        last_seen=now,
                        mode="ONLINE"
                    )

                # If new flights were found and watchdogs engine is available, award XP & record loot
                if new_flights_count > 0 and watchdogs_engine:
                    try:
                        watchdogs_engine.record_loot_action("actions", count=new_flights_count, xp_gain=new_flights_count * 20, detail=f"ADS-B Online Radar: {new_flights_count} live flights tracked")
                    except Exception as e:
                        log.error(f"Error awarding ADS-B XP: {e}")

        except Exception as e:
            log.error(f"Error fetching online flight data: {e}")

        return self.get_aircraft_list()

    def start_hardware_dump1090(self) -> bool:
        if not self.check_hardware():
            return False
        
        if self._proc:
            return True

        self._stop_event.clear()
        try:
            cmd = shutil.which("dump1090") or shutil.which("dump1090-fa") or shutil.which("dump1090-mutability")
            self._proc = subprocess.Popen([cmd, "--net", "--quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
            time.sleep(0.5)
            if self._proc.poll() is not None:
                self._proc = subprocess.Popen([cmd, "--net"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
        except Exception as e:
            log.error(f"Failed to launch dump1090: {e}")
            return False

        self._thread = threading.Thread(target=self._sbs_reader_loop, daemon=True)
        self._thread.start()
        return True

    def _sbs_reader_loop(self):
        time.sleep(1.5)
        while not self._stop_event.is_set():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect(("127.0.0.1", 30003))
                sock.settimeout(2)
                buf = ""
                while not self._stop_event.is_set():
                    try:
                        chunk = sock.recv(4096).decode("ascii", errors="ignore")
                        if not chunk:
                            break
                        buf += chunk
                        while "\n" in buf:
                            line, buf = buf.split("\n", 1)
                            self._parse_sbs_line(line.strip())
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                sock.close()
            except Exception:
                if self._stop_event.is_set():
                    return
                time.sleep(3)

    def _parse_sbs_line(self, line: str):
        parts = line.split(",")
        if len(parts) < 11 or parts[0] != "MSG":
            return
        icao = parts[4].strip().upper()
        if not icao:
            return
        now = time.time()
        ac = self.aircraft.setdefault(icao, Aircraft(icao=icao, mode="RTL-SDR"))
        ac.last_seen = now
        msg_type = parts[1].strip()
        try:
            if msg_type == "1" and len(parts) > 10:
                ac.callsign = parts[10].strip()
            elif msg_type == "3" and len(parts) > 15:
                if parts[11].strip(): ac.altitude = int(float(parts[11]))
                if parts[12].strip(): ac.speed = int(float(parts[12]))
                if parts[13].strip(): ac.heading = int(float(parts[13]))
                if parts[14].strip() and parts[15].strip():
                    ac.lat = float(parts[14])
                    ac.lon = float(parts[15])
            elif msg_type == "6" and len(parts) > 17:
                ac.squawk = parts[17].strip()
        except (ValueError, IndexError):
            pass

    def stop_hardware(self):
        self._stop_event.set()
        if self._proc:
            try:
                os.killpg(os.getpgid(self._proc.pid), 15)
            except Exception:
                pass
            self._proc = None

    def get_aircraft_list(self) -> List[dict]:
        now = time.time()
        # Clean stale aircraft older than 180s
        self.aircraft = {k: v for k, v in self.aircraft.items() if now - v.last_seen < 180}
        
        result = []
        for ac in self.aircraft.values():
            result.append({
                "icao": ac.icao,
                "callsign": ac.callsign or ac.icao,
                "country": ac.country,
                "lat": ac.lat,
                "lon": ac.lon,
                "altitude": ac.altitude,
                "speed": ac.speed,
                "heading": ac.heading,
                "squawk": ac.squawk or "7000",
                "last_seen_sec": int(now - ac.last_seen),
                "mode": ac.mode
            })
        return result

    def get_status(self) -> dict:
        self.check_hardware()
        return {
            "hardware_present": self.hardware_present,
            "hardware_name": self.hardware_name,
            "mode": "hardware" if self.hardware_present else "online",
            "active_count": len(self.aircraft),
            "lat": self.current_lat,
            "lon": self.current_lon
        }

# Global Instance
adsb_engine = ADSBEngine()
