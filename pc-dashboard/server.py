#!/usr/bin/env python3
"""
WDGWatch (SCR Terminal) - Linux PC Hardware Adapter & Web Dashboard Server v2
Phase 2: Real wifi_engine + ble_engine integrated.
Run with: sudo python3 server.py
"""

import os, sys, time, json, glob, subprocess, threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
from socketserver import ThreadingMixIn

# ─── Engine Imports ────────────────────────────────────────────────────────
import wifi_engine
import ble_engine
import evil_twin_engine
import sniffer_engine
import sdr_engine
import flipper_bridge
import hardware_detector
import gps_engine
import nfc_engine
import arp_engine
import audio_engine
import csi_engine
import handshake_engine
import ip_tracer_engine
import forensics_engine

# ─── Global Bitgotchi State ────────────────────────────────────────────────
BITGOTCHI = {
    "name":           "SCR-Pet",
    "level":          3,
    "xp":             450,
    "next_xp":        1000,
    "mood":           "PASSIVE",
    "title":          "🤖 SCR Cyber Pet",
    "deauth_bursts":  42,
    "achievements":   ["⚡ Dashboard Online", "📡 Wi-Fi Recon Ready"],
    "last_event":     "Linux dashboard online."
}

TITLES = {
    1: "🐶 Cyber Pup",
    2: "🐺 Cyber Hound",
    3: "🤖 SCR Cyber Pet",
    4: "🐉 Cyber Dragon",
    5: "👑 Quantum Overlord"
}

START_TIME = time.time()

# ─── Helper: XP Award ──────────────────────────────────────────────────────
def award_xp(amount: int, event: str):
    BITGOTCHI["xp"] += amount
    BITGOTCHI["last_event"] = event
    while BITGOTCHI["xp"] >= BITGOTCHI["next_xp"]:
        BITGOTCHI["level"]   += 1
        BITGOTCHI["xp"]      -= BITGOTCHI["next_xp"]
        BITGOTCHI["next_xp"]  = int(BITGOTCHI["next_xp"] * 1.5)
        lvl = BITGOTCHI["level"]
        BITGOTCHI["title"] = TITLES.get(lvl, f"👑 Level {lvl} Legend")
        unlock_achievement(f"🏆 Level {lvl} Unlocked!")

def unlock_achievement(title: str):
    if title not in BITGOTCHI["achievements"]:
        BITGOTCHI["achievements"].append(title)

def mood_update():
    pet = BITGOTCHI
    if wifi_engine.is_deauthing() or ble_engine.is_spamming():
        pet["mood"] = "HUNTING"
    elif wifi_engine.is_scanning() or ble_engine.is_scanning():
        pet["mood"] = "SNIFFING"
    elif pet["xp"] > pet["next_xp"] * 0.9:
        pet["mood"] = "HAPPY"
    else:
        pet["mood"] = "PASSIVE"

    # Dynamic achievements check
    if flipper_bridge.is_connected():
        unlock_achievement("🐬 Flipper Connected")
    if gps_engine.get_state()["total_mapped"] >= 5:
        unlock_achievement("🗺️ Wardrive Master")

# ─── Telemetry ─────────────────────────────────────────────────────────────
def get_telemetry():
    tel = {
        "cpu_usage":   0.0,
        "ram_usage":   0.0,
        "temperature": 42.0,
        "uptime_sec":  int(time.time() - START_TIME)
    }
    try:
        load = os.getloadavg()
        tel["cpu_usage"] = round(min(100.0, load[0] * 25.0), 1)
    except Exception:
        tel["cpu_usage"] = 22.5
    try:
        if os.path.exists("/proc/meminfo"):
            mem = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    p = line.split(":")
                    if len(p) == 2:
                        mem[p[0].strip()] = int(p[1].split()[0])
            total = mem.get("MemTotal", 1)
            free  = mem.get("MemAvailable", 0)
            tel["ram_usage"] = round(((total - free) / total) * 100, 1)
    except Exception:
        tel["ram_usage"] = 45.0
    try:
        temps = [int(open(t).read()) / 1000.0
                 for t in glob.glob("/sys/class/thermal/thermal_zone*/temp")]
        if temps:
            tel["temperature"] = round(sum(temps) / len(temps), 1)
    except Exception:
        pass
    return tel

# ─── Hardware Detection ────────────────────────────────────────────────────
def get_hardware():
    return hardware_detector.scan_all_hardware()

# ─── HTTP Request Handler ─────────────────────────────────────────────────
class SCRHandler(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
        super().__init__(*args, directory=static_dir, **kwargs)

    def log_message(self, fmt, *args):
        pass  # Suppress default HTTP log noise

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type",  "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode() if n else "{}"
        try:    return json.loads(raw)
        except: return {}

    # ── GET ─────────────────────────────────────────────────────────────────
    def do_GET(self):
        mood_update()

        if self.path == "/api/status":
            self._json({
                "telemetry":  get_telemetry(),
                "hardware":   get_hardware(),
                "bitgotchi":  BITGOTCHI,
                "wifi_state": wifi_engine.get_state(),
                "ble_state":  ble_engine.get_state()
            })

        elif self.path == "/api/wifi/scan":
            result = wifi_engine.start_wifi_scan()
            award_xp(20, "Wi-Fi scan initiated")
            self._json(result)

        elif self.path == "/api/wifi/networks":
            nets = wifi_engine.get_networks()
            self._json({"count": len(nets), "networks": nets})

        elif self.path == "/api/ble/scan":
            result = ble_engine.start_ble_scan()
            award_xp(15, "BLE scan initiated")
            self._json(result)

        elif self.path == "/api/ble/devices":
            devs = ble_engine.get_devices()
            self._json({"count": len(devs), "devices": devs})

        elif self.path == "/api/arp/scan":
            self._json(self._arp_scan())

        elif self.path.startswith("/api/arp/capture/log"):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            victim = qs.get("ip", [""])[0]
            self._json(arp_engine.get_capture_log(victim))

        elif self.path == "/api/arp/blocked":
            self._json({"blocked": arp_engine.get_blocked_ips()})

        elif self.path == "/api/evil_twin/status":
            st = evil_twin_engine.get_state()
            self._json({"active": st["active"], "ssid": st["ssid"],
                        "credentials": st["credentials"], "last_error": st["last_error"]})

        elif self.path == "/api/evil_twin/credentials":
            self._json({"credentials": evil_twin_engine.get_credentials()})

        elif self.path == "/api/sniffer/status":
            self._json(sniffer_engine.get_state())

        elif self.path == "/api/sniffer/export_deauth_csv":
            csv_data = sniffer_engine.export_deauth_csv().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", "attachment; filename=deauth_events.csv")
            self.send_header("Content-Length", str(len(csv_data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(csv_data)

        elif self.path == "/api/sniffer/deauth_events":
            self._json({"events": sniffer_engine.get_deauth_events(),
                        "total":  sniffer_engine.deauth_count()})

        elif self.path == "/api/sniffer/channel_counts":
            self._json({"counts": sniffer_engine.get_channel_counts(),
                        "total_packets": sniffer_engine.total_packets()})

        elif self.path == "/api/sniffer/log":
            self._json({
                "log":           sniffer_engine.get_sniff_log(),
                "total_packets": sniffer_engine.total_packets(),
                "sniffing":      sniffer_engine.is_sniffing(),
                "channel":       sniffer_engine.get_state().get("channel", 1)
            })

        elif self.path == "/api/ip_tracer/state":
            self._json(ip_tracer_engine.get_state())

        elif self.path == "/api/ip_tracer/export_csv":
            csv_data = ip_tracer_engine.export_csv().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=ip_traces.csv")
            self.send_header("Content-Length", str(len(csv_data)))
            self.end_headers()
            self.wfile.write(csv_data)
            return

        # ── Forensics GET ──────────────────────────────────────────────────
        elif self.path == "/api/forensics/devices":
            self._json(forensics_engine.scan_devices())

        elif self.path == "/api/forensics/state":
            self._json(forensics_engine.get_state())

        elif self.path == "/api/forensics/download_zip":
            import urllib.parse, os
            qs = urllib.parse.urlparse(self.path).query
            params = dict(urllib.parse.parse_qsl(qs))
            sess = params.get("session", "")
            zp = forensics_engine.build_zip(sess)
            if zp and os.path.exists(zp):
                with open(zp, "rb") as f:
                    data = f.read()
                fname = os.path.basename(zp)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f"attachment; filename={fname}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json({"status": "error", "msg": "ZIP not ready"})
            return

        elif self.path.startswith("/api/forensics/download_pdf"):
            import urllib.parse, os
            qs = urllib.parse.urlparse(self.path).query
            params = dict(urllib.parse.parse_qsl(qs))
            sess = params.get("session", "")
            pp = forensics_engine.generate_pdf(sess)
            if pp and os.path.exists(pp):
                with open(pp, "rb") as f:
                    data = f.read()
                fname = os.path.basename(pp)
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f"attachment; filename={fname}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json({"status": "error", "msg": "PDF generation failed"})
            return

        elif self.path == "/api/sdr/status":
            self._json(sdr_engine.get_state())

        elif self.path == "/api/sdr/sweep_data":
            self._json({"data": sdr_engine.get_sweep_data(),
                        "dongle": sdr_engine.dongle_present()})

        elif self.path == "/api/sdr/rtl433_events":
            self._json({"events": sdr_engine.get_rtl433_events()})

        elif self.path == "/api/sdr/serial_ports":
            self._json({"ports": sdr_engine.get_serial_ports()})

        elif self.path == "/api/flipper/status":
            st = flipper_bridge.get_state()
            ports = flipper_bridge.get_all_serial_ports()
            self._json({**st, "available_ports": ports})

        elif self.path == "/api/flipper/rx_events":
            self._json({"events": flipper_bridge.get_rx_events(),
                        "packets_rx": flipper_bridge.packets_rx()})

        elif self.path == "/api/gps/status":
            self._json(gps_engine.get_state())

        elif self.path == "/api/gps/wardrive_log":
            self._json({"log": gps_engine.get_wardrive_log(),
                        "total": gps_engine.get_state()["total_mapped"]})

        elif self.path == "/api/nfc/status":
            self._json(nfc_engine.get_state())

        elif self.path == "/api/nfc/cards":
            self._json({"cards": nfc_engine.get_scanned_cards()})

        elif self.path == "/api/audio/status":
            self._json(audio_engine.get_state())

        elif self.path == "/api/audio/devices":
            self._json({"devices": audio_engine.get_input_devices()})

        elif self.path == "/api/audio/recordings":
            self._json({"recordings": audio_engine.get_recordings()})

        elif self.path == "/api/csi/status":
            self._json(csi_engine.get_state())

        elif self.path == "/api/portal/templates":
            self._json({"templates": evil_twin_engine.list_portal_templates()})

        elif self.path == "/api/portal/preview":
            # Serve a portal file as HTML for in-browser preview
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            fname = qs.get("file", [""])[0]
            html = ""
            if fname:
                path = os.path.join(evil_twin_engine.PORTALS_DIR, os.path.basename(fname))
                if os.path.exists(path):
                    html = open(path, "r", encoding="utf-8").read().replace("{{SSID}}", "PREVIEW_SSID")
            if html:
                body = html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)
            else:
                self._json({"status": "error", "msg": "File not found"}, 404)

        elif self.path == "/api/gps/export_wigle":
            csv_data = gps_engine.export_wigle_csv()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", 'attachment; filename="wdgwatch_wigle.csv"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(csv_data.encode())

        elif self.path.startswith("/api/handshake/status"):
            from urllib.parse import urlparse, parse_qs
            qs    = parse_qs(urlparse(self.path).query)
            bssid = qs.get("bssid", [""])[0]
            self._json(handshake_engine.get_handshake_status(bssid))

        elif self.path.startswith("/api/bruteforce/status"):
            from urllib.parse import urlparse, parse_qs
            qs    = parse_qs(urlparse(self.path).query)
            bssid = qs.get("bssid", [""])[0]
            self._json(handshake_engine.get_bruteforce_status(bssid))

        elif self.path == "/api/handshake/captures":
            self._json({"captures": handshake_engine.list_captures()})

        elif self.path.startswith("/api/handshake/download"):
            from urllib.parse import urlparse, parse_qs
            qs    = parse_qs(urlparse(self.path).query)
            bssid = qs.get("bssid", [""])[0]
            info  = handshake_engine.save_handshake(bssid)
            if info.get("status") == "ok":
                cap_path = info["file"]
                if os.path.exists(cap_path):
                    data_bytes = open(cap_path, "rb").read()
                    fname = os.path.basename(cap_path)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                    self.send_header("Content-Length", str(len(data_bytes)))
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    self.wfile.write(data_bytes)
                else:
                    self._json({"status": "error", "msg": "File missing"}, 404)
            else:
                self._json({"status": "error", "msg": "No capture file"}, 404)

        else:
            super().do_GET()

    # ── POST ────────────────────────────────────────────────────────────────
    def do_POST(self):
        data = self._read_body()

        if self.path == "/api/recon/deauth":
            bssid   = data.get("bssid",   "ff:ff:ff:ff:ff:ff")
            channel = data.get("channel", 6)
            count   = data.get("count",   200)
            result  = wifi_engine.start_deauth(bssid, channel, count=count)
            BITGOTCHI["deauth_bursts"] += 1
            award_xp(50, f"Deauth burst → {bssid}")
            self._json({**result, "xp_gained": 50})

        elif self.path == "/api/recon/deauth/stop":
            self._json(wifi_engine.stop_deauth())

        # ── Handshake Capture ──────────────────────────────────────────────
        elif self.path == "/api/handshake/start":
            bssid   = data.get("bssid",   "")
            channel = int(data.get("channel", 6))
            ssid    = data.get("ssid",    "Target")
            iface   = data.get("iface",   None)
            if not bssid:
                self._json({"status": "error", "msg": "bssid required"})
            else:
                result = handshake_engine.start_handshake_capture(bssid, channel, ssid, iface)
                award_xp(60, f"Handshake capture started → {bssid}")
                self._json({**result, "xp_gained": 60})

        elif self.path == "/api/handshake/stop":
            bssid = data.get("bssid", "")
            self._json(handshake_engine.stop_handshake_capture(bssid))

        elif self.path == "/api/handshake/save":
            bssid = data.get("bssid", "")
            self._json(handshake_engine.save_handshake(bssid))

        # ── Brute-Force ────────────────────────────────────────────────────
        elif self.path == "/api/bruteforce/start":
            bssid    = data.get("bssid",    "")
            wordlist = data.get("wordlist", "")
            cap_file = data.get("cap_file", None)
            if not bssid or not wordlist:
                self._json({"status": "error", "msg": "bssid and wordlist required"})
            else:
                result = handshake_engine.start_bruteforce(bssid, wordlist, cap_file)
                award_xp(80, f"Bruteforce started → {bssid}")
                self._json({**result, "xp_gained": 80})

        elif self.path == "/api/bruteforce/stop":
            bssid = data.get("bssid", "")
            self._json(handshake_engine.stop_bruteforce(bssid))

        elif self.path == "/api/ip_tracer/trace":
            target = data.get("target", "").strip()
            if not target:
                self._json({"status": "error", "msg": "target is required"})
            else:
                result = ip_tracer_engine.start_trace(target)
                award_xp(5, f"IP Trace: {target}")
                self._json(result)

        elif self.path == "/api/ip_tracer/clear":
            ip_tracer_engine.clear_history()
            self._json({"status": "cleared"})

        # ── Forensics POST ────────────────────────────────────────────────
        elif self.path == "/api/forensics/device_info":
            dev = data.get("device", "")
            self._json(forensics_engine.get_device_info(dev) if dev else {"error": "no device"})

        elif self.path == "/api/forensics/mount":
            dev = data.get("device", "")
            self._json(forensics_engine.mount_readonly(dev) if dev else {"error": "no device"})

        elif self.path == "/api/forensics/unmount":
            dev = data.get("device", "")
            self._json(forensics_engine.unmount(dev) if dev else {"error": "no device"})

        elif self.path == "/api/forensics/image":
            dev      = data.get("device", "")
            compress = data.get("compress", False)
            if not dev:
                self._json({"status": "error", "msg": "device required"})
            else:
                self._json(forensics_engine.start_imaging(dev, compress))

        elif self.path == "/api/forensics/recover":
            src = data.get("source", "")
            if not src:
                self._json({"status": "error", "msg": "source required"})
            else:
                self._json(forensics_engine.start_recovery(src))

        elif self.path == "/api/forensics/filter_timeline":
            from_d = data.get("from_date", "2000-01-01")
            to_d   = data.get("to_date",   "2099-12-31")
            self._json({"files": forensics_engine.filter_timeline(from_d, to_d)})

        elif self.path == "/api/forensics/clear":
            forensics_engine.clear_session()
            self._json({"status": "cleared"})

        elif self.path == "/api/handshake/save_wordlist":
            import base64
            filename = os.path.basename(data.get("filename", "wordlist.txt"))
            content  = data.get("content", "")
            save_path = os.path.join(handshake_engine.CAPTURES_DIR, filename)
            try:
                decoded = base64.b64decode(content)
                with open(save_path, "wb") as f:
                    f.write(decoded)
                self._json({"status": "ok", "path": save_path, "filename": filename})
            except Exception as e:
                self._json({"status": "error", "msg": str(e)})

        elif self.path == "/api/recon/beacon_spam":
            ssids  = data.get("ssids", None)
            result = wifi_engine.start_beacon_spam(ssids)
            award_xp(35, "Beacon Spam activated")
            self._json({**result, "xp_gained": 35})

        elif self.path == "/api/recon/beacon_spam/stop":
            self._json(wifi_engine.stop_beacon_spam())

        elif self.path == "/api/ble/spam":
            mode   = data.get("mode", "APPLE")
            result = ble_engine.start_ble_spam(mode)
            award_xp(40, f"BLE Spam [{mode}] activated")
            self._json({**result, "xp_gained": 40})

        elif self.path == "/api/ble/spam/stop":
            self._json(ble_engine.stop_ble_spam())

        elif self.path == "/api/arp/mitm":
            victim  = data.get("victim_ip", "192.168.1.105")
            gateway = data.get("gateway_ip", "192.168.1.1")
            result  = arp_engine.start_mitm(victim, gateway)
            award_xp(100, f"ARP MITM → {victim}")
            self._json({**result, "xp_gained": 100})

        elif self.path == "/api/arp/mitm/stop":
            self._json(arp_engine.stop_mitm())

        elif self.path == "/api/arp/block":
            victim  = data.get("victim_ip", "")
            gateway = data.get("gateway_ip", "192.168.1.1")
            if not victim:
                self._json({"status": "error", "msg": "victim_ip required"}, 400)
            else:
                result = arp_engine.block_device(victim, gateway)
                award_xp(60, f"ARP Block → {victim}")
                self._json({**result, "xp_gained": 60})

        elif self.path == "/api/arp/block/stop":
            victim = data.get("victim_ip", "")
            self._json(arp_engine.unblock_device(victim))

        elif self.path == "/api/arp/capture/start":
            victim = data.get("victim_ip", "")
            iface  = data.get("iface", "eth0")
            self._json(arp_engine.start_capture(victim, iface))

        elif self.path == "/api/arp/capture/stop":
            victim = data.get("victim_ip", "")
            self._json(arp_engine.stop_capture(victim))

        elif self.path == "/api/arp/capture/save":
            victim = data.get("victim_ip", "")
            self._json(arp_engine.save_pcap(victim))

        elif self.path == "/api/evil_twin/start":
            ssid    = data.get("ssid", "FREE_WIFI")
            channel = data.get("channel", 6)
            iface   = data.get("iface", "wlan1")
            iface_i = data.get("iface_internet", "wlan0")
            result  = evil_twin_engine.start_evil_twin(ssid, channel, iface, iface_i)
            award_xp(150, f"Evil Twin AP '{ssid}' deployed")
            self._json({**result, "xp_gained": 150})

        elif self.path == "/api/evil_twin/stop":
            iface_i = data.get("iface_internet", "wlan0")
            result  = evil_twin_engine.stop_evil_twin(iface_i)
            self._json(result)

        elif self.path == "/api/evil_twin/vif_check":
            iface    = data.get("iface",    "wlan0")
            mon_name = data.get("mon_name", "wlan0mon")
            # Try creating a monitor VIF to test support
            try:
                # Get driver name
                drv_path = f"/sys/class/net/{iface}/device/driver"
                driver = "unknown"
                if os.path.exists(drv_path):
                    driver = os.path.basename(os.readlink(drv_path))

                # Try: iw dev <iface> interface add <mon> type monitor
                r1 = subprocess.run(
                    ["sudo", "iw", "dev", iface, "interface", "add", mon_name, "type", "monitor"],
                    capture_output=True, text=True, timeout=5
                )
                if r1.returncode == 0:
                    # Success — clean up the VIF
                    subprocess.run(["sudo", "iw", "dev", mon_name, "del"],
                                   capture_output=True, timeout=3)
                    self._json({"supported": True, "driver": driver, "iface": iface, "mon": mon_name})
                else:
                    reason = r1.stderr.strip() or "iw returned non-zero"
                    self._json({"supported": False, "driver": driver, "reason": reason})
            except subprocess.TimeoutExpired:
                self._json({"supported": False, "reason": "Command timed out"})
            except Exception as e:
                self._json({"supported": False, "reason": str(e)})

        # ── Portal Template Management ────────────────────────────────────
        elif self.path == "/api/portal/select":
            fname  = data.get("file", "")
            self._json(evil_twin_engine.set_active_portal(fname))

        elif self.path == "/api/portal/delete":
            fname  = data.get("file", "")
            self._json(evil_twin_engine.delete_portal_file(fname))

        elif self.path == "/api/portal/save":
            fname   = data.get("file", "custom_portal.html")
            content = data.get("content", "")
            if content:
                self._json(evil_twin_engine.save_portal_file(fname, content))
            else:
                self._json({"status": "error", "msg": "No content provided"}, 400)

        elif self.path == "/api/portal/upload":
            # Multipart-free raw upload: POST JSON {"file": name, "content": base64_or_utf8}
            fname   = data.get("file", "uploaded_portal.html")
            content = data.get("content", "")
            if content:
                self._json(evil_twin_engine.save_portal_file(fname, content))
            else:
                self._json({"status": "error", "msg": "Empty content"}, 400)

        elif self.path == "/api/sniffer/start":
            iface = data.get("iface", "wlan0")
            result = sniffer_engine.start_sniffer(iface)
            award_xp(10, f"Packet sniffer started on {iface}")
            self._json(result)

        elif self.path == "/api/sniffer/stop":
            self._json(sniffer_engine.stop_sniffer())

        elif self.path == "/api/sniffer/deauth_detect/start":
            iface = data.get("iface", "wlan0")
            result = sniffer_engine.start_deauth_detect(iface)
            award_xp(10, f"Deauth detector started on {iface}")
            self._json(result)

        elif self.path == "/api/sniffer/deauth_detect/stop":
            self._json(sniffer_engine.stop_deauth_detect())

        elif self.path == "/api/sdr/sweep/start":
            center = data.get("center_mhz", 433.92)
            bw     = data.get("bw_mhz", 2.0)
            result = sdr_engine.start_sweep(center, bw)
            award_xp(25, f"SDR Sweep started @ {center} MHz")
            self._json({**result, "xp_gained": 25})

        elif self.path == "/api/sdr/sweep/stop":
            self._json(sdr_engine.stop_sweep())

        elif self.path == "/api/sdr/rtl433/start":
            freq = data.get("freq_mhz", 433.92)
            result = sdr_engine.start_rtl433(freq)
            award_xp(30, f"rtl_433 decoder started @ {freq} MHz")
            self._json({**result, "xp_gained": 30})

        elif self.path == "/api/sdr/rtl433/stop":
            self._json(sdr_engine.stop_rtl433())

        # ── Flipper Zero USB Bridge ──────────────────────────────────────
        elif self.path == "/api/flipper/connect":
            port = data.get("port", None)
            result = flipper_bridge.connect(port)
            if result.get("status") == "connected":
                award_xp(60, f"Flipper Zero connected on {result['port']}")
            self._json(result)

        elif self.path == "/api/flipper/disconnect":
            self._json(flipper_bridge.disconnect())

        elif self.path == "/api/flipper/subghz/rx":
            freq   = data.get("freq_hz", 433920000)
            device = data.get("device", 0)
            result = flipper_bridge.subghz_rx(freq, device)
            award_xp(20, f"Flipper Sub-GHz RX @ {freq/1e6:.3f} MHz")
            self._json(result)

        elif self.path == "/api/flipper/subghz/scan":
            result = flipper_bridge.subghz_scan()
            award_xp(35, "Flipper Sub-GHz frequency scan")
            self._json(result)

        elif self.path == "/api/flipper/subghz/stop":
            self._json(flipper_bridge.subghz_stop())

        elif self.path == "/api/flipper/cmd":
            cmd = data.get("cmd", "")
            if cmd:
                result = flipper_bridge.send_raw_cmd(cmd)
                self._json(result)
            else:
                self._json({"status": "error", "msg": "No command"})

        # ── GPS & Wardriving ──────────────────────────────────────────────
        elif self.path == "/api/gps/start":
            port   = data.get("port", "")
            result = gps_engine.start_gps(port)
            award_xp(30, f"GPS Wardriving active [{result.get('source')}]")
            self._json(result)

        elif self.path == "/api/gps/stop":
            self._json(gps_engine.stop_gps())

        # ── NFC / RFID Bridge ─────────────────────────────────────────────
        elif self.path == "/api/nfc/read":
            card_type = data.get("type", "NFC")
            result = nfc_engine.read_card_flipper(card_type)
            award_xp(45, f"{card_type} Card scanned: {result.get('card',{}).get('uid','--')}")
            self._json(result)

        elif self.path == "/api/nfc/emulate":
            uid       = data.get("uid", "04:A2:8F:99")
            card_type = data.get("type", "NFC")
            result    = nfc_engine.emulate_card(uid, card_type)
            award_xp(50, f"Emulating {card_type} UID {uid}")
            self._json(result)

        # ── Bitgotchi Actions ─────────────────────────────────────────────
        elif self.path == "/api/pet/feed":
            award_xp(25, "Fed SCR-Pet! ⚡ +25 XP")
            self._json({"status": "fed", "pet": BITGOTCHI})

        elif self.path == "/api/pet/train":
            award_xp(40, "SCR-Pet performed cyber training! 🏋️ +40 XP")
            self._json({"status": "trained", "pet": BITGOTCHI})

        elif self.path == "/api/audio/start":
            dev_id = data.get("device_id")
            res = audio_engine.start_audio_stream(dev_id)
            self._json(res)

        elif self.path == "/api/audio/stop":
            res = audio_engine.stop_audio_stream()
            self._json(res)

        elif self.path == "/api/audio/select_device":
            dev_id = data.get("device_id", "default")
            res = audio_engine.select_device(dev_id)
            self._json(res)

        elif self.path == "/api/audio/record/start":
            res = audio_engine.start_recording()
            self._json(res)

        elif self.path == "/api/audio/record/stop":
            res = audio_engine.stop_recording()
            award_xp(35, f"Audio Recorded: {res.get('file','--')}")
            self._json(res)

        elif self.path == "/api/csi/start":
            res = csi_engine.start_csi_radar()
            award_xp(40, "Wi-Fi CSI Motion Radar Activated")
            self._json(res)

        elif self.path == "/api/csi/stop":
            res = csi_engine.stop_csi_radar()
            self._json(res)

        else:
            self._json({"status": "error", "msg": "Unknown endpoint"}, 404)

    # ── ARP Scan ─────────────────────────────────────────────────────────────
    def _arp_scan(self):
        return arp_engine.scan_network_all_interfaces()

# ─── Threaded Server ──────────────────────────────────────────────────────
class ThreadedHTTP(ThreadingMixIn, HTTPServer):
    daemon_threads = True

def run(port=8080):
    print(f"⚡ WDGWatch SCR Linux Dashboard v2  →  http://localhost:{port}")
    print(f"   Wi-Fi Engine : {'Scapy OK' if wifi_engine.SCAPY_AVAILABLE else 'nmcli fallback'}")
    print(f"   BLE Engine   : {'Bleak OK' if ble_engine.BLEAK_AVAILABLE  else 'HCI raw / fallback'}")
    print(f"   Adapters     : {[a['name'] for a in ble_engine.get_bt_adapters()] or ['none detected']}")
    ThreadedHTTP(("", port), SCRHandler).serve_forever()

if __name__ == "__main__":
    run()
