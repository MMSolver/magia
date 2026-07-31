#!/usr/bin/env python3
"""
SCR Terminal - Digital Forensics Engine
Disk imaging (dd+pv), file recovery (foremost/photorec),
timeline analysis, ZIP packaging, PDF report.
Requires: testdisk foremost smartmontools pv dcfldd
          pip install reportlab
"""

import os, subprocess, threading, time, json, zipfile, io, shutil, glob, stat
from collections import deque
from datetime import datetime

# ─── Paths ───────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.join(os.path.dirname(os.path.abspath(__file__)), "forensics")
IMG_DIR     = os.path.join(BASE_DIR, "images")
REC_DIR     = os.path.join(BASE_DIR, "recovered")
ZIP_DIR     = os.path.join(BASE_DIR, "zips")
REP_DIR     = os.path.join(BASE_DIR, "reports")
for d in [IMG_DIR, REC_DIR, ZIP_DIR, REP_DIR]:
    os.makedirs(d, exist_ok=True)

# ─── State ───────────────────────────────────────────────────────────────────
_state = {
    "busy":            False,
    "operation":       "",      # idle / imaging / recovering / zipping / reporting
    "progress":        0,       # 0-100
    "speed":           "",      # e.g. "12.4 MB/s"
    "eta":             "",
    "session_id":      "",
    "device":          "",
    "image_path":      "",
    "md5":             "",
    "sha256":          "",
    "recovered_files": [],      # list of dicts
    "error":           "",
}
_log: deque = deque(maxlen=300)
_lock = threading.Lock()


def _l(msg: str):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    _log.append(line)
    print(f"[FORENSICS] {msg}")


# ─── Device Discovery ─────────────────────────────────────────────────────────

def scan_devices() -> list:
    """Returns list of external block devices (skips sda and loop/ram)."""
    devs = []
    try:
        r = subprocess.run(
            ["lsblk", "-J", "-o", "NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,HOTPLUG,RM"],
            capture_output=True, text=True, timeout=5
        )
        data = json.loads(r.stdout)
        for dev in data.get("blockdevices", []):
            if dev["name"] == "sda":
                continue
            if dev["type"] not in ("disk", "part"):
                continue
            if not dev.get("rm") and not dev.get("hotplug"):
                continue
            devs.append({
                "name":       dev["name"],
                "path":       f"/dev/{dev['name']}",
                "size":       dev.get("size", "?"),
                "fstype":     dev.get("fstype") or "unknown",
                "label":      dev.get("label") or "",
                "mountpoint": dev.get("mountpoint") or "",
                "removable":  bool(dev.get("rm") or dev.get("hotplug")),
                "smart":      _quick_smart(f"/dev/{dev['name']}"),
                "children":   [
                    {
                        "name":   c["name"],
                        "path":   f"/dev/{c['name']}",
                        "size":   c.get("size","?"),
                        "fstype": c.get("fstype") or "unknown",
                        "label":  c.get("label") or "",
                        "mountpoint": c.get("mountpoint") or "",
                    }
                    for c in dev.get("children", [])
                ]
            })
    except Exception as e:
        _l(f"scan_devices error: {e}")
    return devs


def _quick_smart(dev: str) -> str:
    try:
        r = subprocess.run(["sudo","smartctl","-H",dev],
                           capture_output=True, text=True, timeout=4)
        if "PASSED" in r.stdout:  return "PASSED"
        if "FAILED" in r.stdout:  return "FAILED"
        return "N/A"
    except Exception:
        return "N/A"


def get_device_info(dev: str) -> dict:
    info = {"device": dev, "partitions": [], "smart": "", "blkid": ""}
    try:
        r = subprocess.run(["sudo","fdisk","-l",dev], capture_output=True, text=True, timeout=5)
        info["fdisk"] = r.stdout[:1500]
    except Exception: pass
    try:
        r = subprocess.run(["sudo","blkid",dev], capture_output=True, text=True, timeout=4)
        info["blkid"] = r.stdout.strip()
    except Exception: pass
    try:
        r = subprocess.run(["sudo","smartctl","-a",dev], capture_output=True, text=True, timeout=6)
        info["smart"] = r.stdout[:2000]
    except Exception: pass
    return info


# ─── Mount ───────────────────────────────────────────────────────────────────

def mount_readonly(dev: str) -> dict:
    mnt = f"/mnt/forensics_{dev.replace('/','-')}"
    os.makedirs(mnt, exist_ok=True)
    r = subprocess.run(["sudo","mount","-o","ro,noatime",dev,mnt],
                       capture_output=True, text=True, timeout=8)
    if r.returncode == 0:
        _l(f"Mounted {dev} → {mnt} (read-only)")
        return {"status":"ok","mountpoint":mnt}
    return {"status":"error","msg":r.stderr.strip()}


def unmount(dev: str) -> dict:
    mnt = f"/mnt/forensics_{dev.replace('/','-')}"
    r = subprocess.run(["sudo","umount",mnt], capture_output=True, text=True, timeout=8)
    return {"status":"ok" if r.returncode==0 else "error","msg":r.stderr.strip()}


# ─── Disk Imaging ─────────────────────────────────────────────────────────────

def start_imaging(dev: str, compress: bool = False) -> dict:
    with _lock:
        if _state["busy"]:
            return {"status":"error","msg":"Already busy"}
        sess = _new_session()
        _state["busy"] = True
        _state["operation"] = "imaging"
        _state["device"] = dev
        _state["session_id"] = sess
        _state["progress"] = 0
        _state["error"] = ""
    t = threading.Thread(target=_do_imaging, args=(dev, sess, compress), daemon=True)
    t.start()
    return {"status":"started","session_id":sess}


def _do_imaging(dev: str, sess: str, compress: bool):
    img_path = os.path.join(IMG_DIR, f"{sess}.img")
    if compress:
        img_path += ".gz"
    _l(f"Imaging {dev} → {img_path}")
    try:
        # Get device size
        r = subprocess.run(["sudo","blockdev","--getsize64",dev],
                           capture_output=True, text=True, timeout=5)
        total_bytes = int(r.stdout.strip()) if r.returncode==0 else 0
        _l(f"Device size: {total_bytes/(1024**3):.2f} GB")

        # Build dd | pv | dd pipeline
        dd_in  = ["sudo","dd",f"if={dev}","bs=4M","status=none"]
        pv_cmd = ["pv","-n","-s",str(total_bytes)] if total_bytes else ["pv","-n"]
        if compress:
            dd_out = ["gzip","-c"]
        else:
            dd_out = ["sudo","dd",f"of={img_path}","bs=4M","status=none"]

        p1 = subprocess.Popen(dd_in,  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p2 = subprocess.Popen(pv_cmd, stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p1.stdout.close()
        if compress:
            with open(img_path,"wb") as fout:
                p3 = subprocess.Popen(dd_out, stdin=p2.stdout, stdout=fout, stderr=subprocess.DEVNULL)
                p2.stdout.close()
                # Read pv stderr for progress
                for line in p2.stderr:
                    try:
                        pct = int(line.decode().strip())
                        with _lock: _state["progress"] = pct
                    except: pass
                p3.wait()
        else:
            p3 = subprocess.Popen(dd_out, stdin=p2.stdout, stderr=subprocess.DEVNULL)
            p2.stdout.close()
            for line in p2.stderr:
                try:
                    pct = int(line.decode().strip())
                    with _lock: _state["progress"] = pct
                except: pass
            p3.wait()

        p2.wait(); p1.wait()

        _l("Imaging complete. Computing hashes...")
        md5   = _hash_file(img_path, "md5sum")
        sha256 = _hash_file(img_path, "sha256sum")
        _l(f"MD5:    {md5}")
        _l(f"SHA256: {sha256}")

        # Write hash file
        with open(img_path+".hash","w") as f:
            f.write(f"MD5={md5}\nSHA256={sha256}\n")

        with _lock:
            _state["image_path"] = img_path
            _state["md5"]        = md5
            _state["sha256"]     = sha256
            _state["progress"]   = 100
            _state["operation"]  = "imaging_done"
        _l("─"*40)
        _l("IMAGING COMPLETE ✓")

    except Exception as e:
        _l(f"ERROR: {e}")
        with _lock:
            _state["error"] = str(e)
    finally:
        with _lock:
            _state["busy"] = False


def _hash_file(path: str, cmd: str) -> str:
    try:
        r = subprocess.run(["sudo", cmd, path], capture_output=True, text=True, timeout=120)
        return r.stdout.split()[0]
    except Exception:
        return "error"


# ─── File Recovery ────────────────────────────────────────────────────────────

def start_recovery(src: str, use_image: bool = False) -> dict:
    """src: device path or image file path."""
    with _lock:
        if _state["busy"]:
            return {"status":"error","msg":"Already busy"}
        sess = _state["session_id"] or _new_session()
        _state["busy"] = True
        _state["operation"] = "recovering"
        _state["session_id"] = sess
        _state["recovered_files"] = []
        _state["progress"] = 0
        _state["error"] = ""
    t = threading.Thread(target=_do_recovery, args=(src, sess), daemon=True)
    t.start()
    return {"status":"started","session_id":sess}


def _do_recovery(src: str, sess: str):
    out_dir = os.path.join(REC_DIR, sess)
    os.makedirs(out_dir, exist_ok=True)
    _l(f"Recovery source: {src}")
    _l(f"Output dir: {out_dir}")
    try:
        # Try foremost first (always available, headless)
        if shutil.which("foremost"):
            _l("Running foremost...")
            cmd = ["sudo","foremost","-t","all","-i",src,"-o",out_dir]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in proc.stdout:
                l = line.strip()
                if l:
                    _l(f"  foremost: {l}")
            proc.wait()
            _l("foremost done.")
        else:
            _l("foremost not found — install: sudo apt install foremost")

        # Also try photorec if available
        if shutil.which("photorec"):
            _l("Running photorec (headless)...")
            cfg = os.path.join(out_dir, "photorec.cfg")
            with open(cfg,"w") as f:
                f.write(f"cmd {src} fileopt,everything,enable,search\n")
            r = subprocess.run(
                ["sudo","photorec","/log","/d",out_dir,"/cmd",src,"fileopt,everything,enable,search"],
                capture_output=True, text=True, timeout=300
            )
            _l("photorec done.")

        # Index recovered files
        _l("Indexing recovered files...")
        files = _index_recovered(out_dir)
        with _lock:
            _state["recovered_files"] = files
            _state["progress"]   = 100
            _state["operation"]  = "recovery_done"
        _l(f"Found {len(files)} recoverable files.")
        _l("─"*40)
        _l("RECOVERY COMPLETE ✓")

    except Exception as e:
        _l(f"ERROR: {e}")
        with _lock:
            _state["error"] = str(e)
    finally:
        with _lock:
            _state["busy"] = False


def _index_recovered(directory: str) -> list:
    files = []
    for root, dirs, fnames in os.walk(directory):
        for fname in fnames:
            if fname.endswith((".log",".cfg",".txt")) and "audit" in fname.lower():
                continue
            fpath = os.path.join(root, fname)
            try:
                st   = os.stat(fpath)
                size = st.st_size
                mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                atime = datetime.fromtimestamp(st.st_atime).strftime("%Y-%m-%d %H:%M:%S")
                ext   = os.path.splitext(fname)[1].lower() or "?"
                files.append({
                    "name":    fname,
                    "path":    fpath,
                    "size":    size,
                    "size_hr": _hr_size(size),
                    "ext":     ext,
                    "mtime":   mtime,
                    "atime":   atime,
                    "status":  "OK" if size > 512 else "PARTIAL",
                })
            except Exception:
                pass
    return sorted(files, key=lambda x: x["mtime"], reverse=True)


def _hr_size(b: int) -> str:
    for u in ["B","KB","MB","GB"]:
        if b < 1024: return f"{b:.1f} {u}"
        b /= 1024
    return f"{b:.1f} TB"


# ─── Timeline Filter ──────────────────────────────────────────────────────────

def filter_timeline(from_date: str, to_date: str) -> list:
    """Filter recovered_files by mtime between from_date and to_date (YYYY-MM-DD)."""
    with _lock:
        files = list(_state["recovered_files"])
    result = []
    for f in files:
        try:
            mt = f["mtime"][:10]
            if from_date <= mt <= to_date:
                result.append(f)
        except Exception:
            pass
    return result


# ─── ZIP Builder ──────────────────────────────────────────────────────────────

def build_zip(session_id: str = "") -> str:
    with _lock:
        sess  = session_id or _state["session_id"]
        files = list(_state["recovered_files"])
    zip_path = os.path.join(ZIP_DIR, f"recovered_{sess}.zip")
    _l(f"Building ZIP: {zip_path} ({len(files)} files)")
    with _lock:
        _state["operation"] = "zipping"
        _state["busy"]      = True

    try:
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            manifest = ["name,size,mtime,status\n"]
            for i, f in enumerate(files):
                if os.path.exists(f["path"]):
                    arcname = f["name"]
                    zf.write(f["path"], arcname)
                    manifest.append(f'{f["name"]},{f["size_hr"]},{f["mtime"]},{f["status"]}\n')
                with _lock:
                    _state["progress"] = int((i+1)/max(len(files),1)*100)
            zf.writestr("manifest.txt", "".join(manifest))
        _l(f"ZIP ready: {zip_path}")
        return zip_path
    except Exception as e:
        _l(f"ZIP error: {e}")
        return ""
    finally:
        with _lock:
            _state["busy"]      = False
            _state["operation"] = "zip_done"


# ─── PDF Report ───────────────────────────────────────────────────────────────

def generate_pdf(session_id: str = "") -> str:
    with _lock:
        sess   = session_id or _state["session_id"]
        files  = list(_state["recovered_files"])
        dev    = _state["device"]
        md5    = _state["md5"]
        sha256 = _state["sha256"]
        img    = _state["image_path"]

    pdf_path = os.path.join(REP_DIR, f"report_{sess}.pdf")
    _l(f"Generating PDF report: {pdf_path}")

    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                        Table, TableStyle, HRFlowable)
        from reportlab.lib.units import cm

        doc = SimpleDocTemplate(pdf_path, pagesize=A4,
                                leftMargin=2*cm, rightMargin=2*cm,
                                topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story  = []

        # Title
        title_style = ParagraphStyle("title", parent=styles["Title"],
                                     fontSize=20, textColor=colors.HexColor("#FF8C00"))
        story.append(Paragraph("🔬 Digital Forensics Report", title_style))
        story.append(Paragraph(f"SCR Terminal | Session: {sess}", styles["Normal"]))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#FF8C00")))
        story.append(Spacer(1, 0.3*cm))

        # Evidence Info
        story.append(Paragraph("Evidence Information", styles["Heading2"]))
        ev_data = [
            ["Field", "Value"],
            ["Device", dev or "N/A"],
            ["Image File", os.path.basename(img) if img else "N/A"],
            ["MD5 Hash", md5 or "N/A"],
            ["SHA256 Hash", sha256[:40]+"..." if len(sha256)>40 else sha256 or "N/A"],
        ]
        ev_tbl = Table(ev_data, colWidths=[4*cm, 13*cm])
        ev_tbl.setStyle(TableStyle([
            ("BACKGROUND",  (0,0), (-1,0), colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",   (0,0), (-1,0), colors.HexColor("#FF8C00")),
            ("FONTNAME",    (0,0), (-1,-1), "Courier"),
            ("FONTSIZE",    (0,0), (-1,-1), 8),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#f5f5f5"), colors.white]),
            ("GRID",        (0,0), (-1,-1), 0.5, colors.grey),
        ]))
        story.append(ev_tbl)
        story.append(Spacer(1, 0.5*cm))

        # Recovery Summary
        ok      = sum(1 for f in files if f["status"]=="OK")
        partial = sum(1 for f in files if f["status"]=="PARTIAL")
        story.append(Paragraph("Recovery Summary", styles["Heading2"]))
        sum_data = [
            ["Total Files", str(len(files))],
            ["Fully Recovered", str(ok)],
            ["Partial", str(partial)],
        ]
        sum_tbl = Table(sum_data, colWidths=[6*cm, 11*cm])
        sum_tbl.setStyle(TableStyle([
            ("FONTNAME",   (0,0),(-1,-1),"Helvetica"),
            ("FONTSIZE",   (0,0),(-1,-1), 9),
            ("GRID",       (0,0),(-1,-1), 0.5, colors.grey),
            ("ROWBACKGROUNDS",(0,0),(-1,-1),[colors.HexColor("#e8f5e9"), colors.white]),
        ]))
        story.append(sum_tbl)
        story.append(Spacer(1, 0.5*cm))

        # File Listing (first 200)
        story.append(Paragraph("Recovered File Listing", styles["Heading2"]))
        hdr = [["#","Filename","Size","Modified","Status"]]
        rows = hdr + [
            [str(i+1), f["name"][:40], f["size_hr"], f["mtime"], f["status"]]
            for i, f in enumerate(files[:200])
        ]
        tbl = Table(rows, colWidths=[0.8*cm, 7*cm, 2.2*cm, 4*cm, 2*cm])
        tbl.setStyle(TableStyle([
            ("BACKGROUND",     (0,0),(-1,0), colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",      (0,0),(-1,0), colors.white),
            ("FONTNAME",       (0,0),(-1,-1),"Courier"),
            ("FONTSIZE",       (0,0),(-1,-1), 7),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),[colors.HexColor("#f9f9f9"),colors.white]),
            ("GRID",           (0,0),(-1,-1), 0.3, colors.HexColor("#cccccc")),
        ]))
        story.append(tbl)

        doc.build(story)
        _l(f"PDF report saved: {pdf_path}")
        return pdf_path

    except ImportError:
        _l("ERROR: reportlab not installed. Run: pip install reportlab")
        return ""
    except Exception as e:
        _l(f"PDF error: {e}")
        return ""


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _new_session() -> str:
    return datetime.now().strftime("sess_%Y%m%d_%H%M%S")


def get_state() -> dict:
    with _lock:
        return {**_state, "log": list(_log)}


def get_log() -> list:
    return list(_log)


def clear_session():
    with _lock:
        _state["busy"]            = False
        _state["operation"]       = ""
        _state["progress"]        = 0
        _state["session_id"]      = ""
        _state["device"]          = ""
        _state["image_path"]      = ""
        _state["md5"]             = ""
        _state["sha256"]          = ""
        _state["recovered_files"] = []
        _state["error"]           = ""
        _log.clear()
