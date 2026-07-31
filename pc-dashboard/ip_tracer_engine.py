#!/usr/bin/env python3
"""
SCR Terminal - IP Tracer Engine
Mirrors WDGWatch firmware ip_trc logic:
  - DNS resolution (domain → IP)
  - ip-api.com geo lookup (country, city, ISP, ASN, lat/lon)
  - RDAP/WHOIS abuse contact
  - Traceroute hop listing
  - CSV export
No port scanning — pure OSINT geo-tracer.
"""

import socket
import urllib.request
import urllib.error
import json
import subprocess
import ipaddress
import time
import csv
import io
import threading

# ─────────────────────────────────────────────────────────────────────────────
# State
# ─────────────────────────────────────────────────────────────────────────────
_state = {
    "running":   False,
    "target":    "",
    "resolved":  "",
    "log":       [],        # list of log line strings (shown in terminal panel)
    "result":    None,      # final result dict once done
    "error":     "",
    "history":   [],        # list of result dicts — for CSV download
}

_lock = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _log(msg: str):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    with _lock:
        _state["log"].append(line)
    print(f"[IP-TRC] {msg}")


def _is_local(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False


def _resolve(target: str) -> str:
    """Returns resolved IP. If target is already an IP returns as-is."""
    try:
        ipaddress.ip_address(target)
        return target          # already a valid IP
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(target)
        _log(f"DNS: {target} → {resolved}")
        return resolved
    except socket.gaierror as e:
        raise ValueError(f"DNS resolution failed: {e}")


def _geo_lookup(ip: str) -> dict:
    """Queries ip-api.com — same API used by WDGWatch firmware."""
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query,mobile,proxy,hosting"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SCRTerminal/2.0"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            return data
        return {"status": "fail", "message": data.get("message", "API error")}
    except Exception as e:
        return {"status": "fail", "message": str(e)}


def _rdap_lookup(ip: str) -> dict:
    """Quick RDAP lookup for abuse contact."""
    try:
        url = f"https://rdap.arin.net/registry/ip/{ip}"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "SCRTerminal/2.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        # Try to find abuse email
        abuse_email = "N/A"
        for entity in data.get("entities", []):
            for role in entity.get("roles", []):
                if role == "abuse":
                    for vcard in entity.get("vcardArray", [[]]):
                        if isinstance(vcard, list):
                            for prop in vcard:
                                if isinstance(prop, list) and prop[0] == "email":
                                    abuse_email = prop[3]
        return {
            "name":         data.get("name", "N/A"),
            "handle":       data.get("handle", "N/A"),
            "abuse_email":  abuse_email,
            "start_address": data.get("startAddress", "N/A"),
            "end_address":   data.get("endAddress", "N/A"),
        }
    except Exception:
        return {}


def _traceroute(ip: str, max_hops: int = 15) -> list:
    """Runs traceroute/tracepath and returns list of hop dicts."""
    hops = []
    try:
        # Try traceroute first, fall back to tracepath
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", ip]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        lines = r.stdout.splitlines()
        for line in lines[1:]:          # skip header
            parts = line.split()
            if not parts:
                continue
            hop_num = parts[0]
            if parts[1] == "*":
                hops.append({"hop": hop_num, "ip": "*", "ms": "timeout"})
            else:
                hop_ip = parts[1]
                ms_vals = [p for p in parts[2:] if p.replace(".", "").isdigit()]
                ms = ms_vals[0] if ms_vals else "?"
                hops.append({"hop": hop_num, "ip": hop_ip, "ms": f"{ms} ms"})
    except FileNotFoundError:
        try:
            cmd = ["tracepath", "-n", ip]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            for i, line in enumerate(r.stdout.splitlines()[:max_hops]):
                parts = line.split()
                if len(parts) >= 2:
                    hops.append({"hop": str(i + 1), "ip": parts[1], "ms": parts[-1] if "ms" in parts[-1] else "?"})
        except Exception:
            pass
    except Exception:
        pass
    return hops


# ─────────────────────────────────────────────────────────────────────────────
# Main trace worker
# ─────────────────────────────────────────────────────────────────────────────

def _do_trace(target: str):
    with _lock:
        _state["running"]  = True
        _state["target"]   = target
        _state["resolved"] = ""
        _state["log"]      = []
        _state["result"]   = None
        _state["error"]    = ""

    result = {
        "target":       target,
        "resolved_ip":  "",
        "type":         "",
        "country":      "N/A",
        "country_code": "N/A",
        "region":       "N/A",
        "city":         "N/A",
        "zip":          "N/A",
        "timezone":     "N/A",
        "isp":          "N/A",
        "org":          "N/A",
        "asn":          "N/A",
        "lat":          None,
        "lon":          None,
        "proxy":        False,
        "hosting":      False,
        "mobile":       False,
        "rdap":         {},
        "hops":         [],
        "timestamp":    time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    try:
        _log(f"Target: {target}")
        _log("Resolving...")

        ip = _resolve(target)
        result["resolved_ip"] = ip
        with _lock:
            _state["resolved"] = ip

        is_local = _is_local(ip)
        result["type"] = "LOCAL" if is_local else "EXTERNAL"
        _log(f"Resolved: {ip}  ({result['type']})")

        if is_local:
            _log("Local IP — skipping geo lookup")
            result["country"] = "Local Network"
            result["city"]    = "LAN"
        else:
            _log("Querying ip-api.com...")
            geo = _geo_lookup(ip)
            if geo.get("status") == "success":
                result["country"]       = geo.get("country",     "N/A")
                result["country_code"]  = geo.get("countryCode", "N/A")
                result["region"]        = geo.get("regionName",  "N/A")
                result["city"]          = geo.get("city",        "N/A")
                result["zip"]           = geo.get("zip",         "N/A")
                result["timezone"]      = geo.get("timezone",    "N/A")
                result["isp"]           = geo.get("isp",         "N/A")
                result["org"]           = geo.get("org",         "N/A")
                result["asn"]           = geo.get("as",          "N/A")
                result["lat"]           = geo.get("lat")
                result["lon"]           = geo.get("lon")
                result["proxy"]         = geo.get("proxy",   False)
                result["hosting"]       = geo.get("hosting", False)
                result["mobile"]        = geo.get("mobile",  False)
                _log(f"Country:  {result['country']}")
                _log(f"City:     {result['city']}")
                _log(f"ISP:      {result['isp']}")
                _log(f"ASN:      {result['asn']}")
                _log(f"Lat/Lon:  {result['lat']} / {result['lon']}")
                _log(f"Proxy:    {'YES' if result['proxy']   else 'NO'}")
                _log(f"Hosting:  {'YES' if result['hosting'] else 'NO'}")
                _log(f"Mobile:   {'YES' if result['mobile']  else 'NO'}")
            else:
                _log(f"Geo lookup failed: {geo.get('message','unknown')}")

            # RDAP
            _log("Querying RDAP registry...")
            rdap = _rdap_lookup(ip)
            result["rdap"] = rdap
            if rdap:
                _log(f"RDAP:     {rdap.get('name','N/A')} | abuse: {rdap.get('abuse_email','N/A')}")

        # Traceroute
        _log(f"Running traceroute to {ip} (max 15 hops)...")
        hops = _traceroute(ip)
        result["hops"] = hops
        for h in hops:
            _log(f"  Hop {h['hop']:>2}  {h['ip']:<18}  {h['ms']}")
        if not hops:
            _log("  Traceroute returned no hops (root required or blocked)")

        _log("─" * 40)
        _log("TRACE COMPLETE ✓")

    except ValueError as e:
        _log(f"ERROR: {e}")
        result["error"] = str(e)
        with _lock:
            _state["error"] = str(e)
    except Exception as e:
        _log(f"ERROR: {e}")
        with _lock:
            _state["error"] = str(e)
    finally:
        with _lock:
            _state["result"]  = result
            _state["running"] = False
            _state["history"].append(result)
            if len(_state["history"]) > 100:
                _state["history"].pop(0)


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def start_trace(target: str) -> dict:
    with _lock:
        if _state["running"]:
            return {"status": "error", "msg": "Trace already running"}
    t = threading.Thread(target=_do_trace, args=(target,), daemon=True)
    t.start()
    return {"status": "started", "target": target}


def get_state() -> dict:
    with _lock:
        return {
            "running":  _state["running"],
            "target":   _state["target"],
            "resolved": _state["resolved"],
            "log":      list(_state["log"]),
            "result":   _state["result"],
            "error":    _state["error"],
        }


def export_csv() -> str:
    """Returns CSV string of all traced IPs in history."""
    with _lock:
        history = list(_state["history"])
    if not history:
        return "No traces yet."
    buf = io.StringIO()
    fieldnames = [
        "timestamp", "target", "resolved_ip", "type",
        "country", "country_code", "region", "city", "zip",
        "timezone", "isp", "org", "asn", "lat", "lon",
        "proxy", "hosting", "mobile",
        "rdap_name", "rdap_abuse_email",
        "hops_count"
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for r in history:
        row = {k: r.get(k, "") for k in fieldnames}
        rdap = r.get("rdap", {})
        row["rdap_name"]        = rdap.get("name", "")
        row["rdap_abuse_email"] = rdap.get("abuse_email", "")
        row["hops_count"]       = len(r.get("hops", []))
        writer.writerow(row)
    return buf.getvalue()


def clear_history():
    with _lock:
        _state["history"].clear()
        _state["result"] = None
        _state["log"]    = []
