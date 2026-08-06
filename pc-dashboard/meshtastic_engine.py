#!/usr/bin/env python3
"""
WDGWatch (SCR Terminal) - Meshtastic Engine
Supports USB Serial & Bluetooth BLE connectivity for Meshtastic LoRa devices.
Enables node discovery, telemetry monitoring, channel messaging, and device configuration.
"""

import time
import json
import logging
import threading
from datetime import datetime

# ─── Library Import Wrappers ───────────────────────────────────────────────
MESHTASTIC_AVAILABLE = False
BLEAK_AVAILABLE = False

pub = None
try:
    import serial
    import serial.tools.list_ports
    from pubsub import pub
    import meshtastic
    from meshtastic.serial_interface import SerialInterface
    try:
        from meshtastic.ble_interface import BLEInterface
        BLE_INTERFACE_SUPPORTED = True
    except ImportError:
        BLE_INTERFACE_SUPPORTED = False
    from meshtastic import mesh_pb2, portnums_pb2, telemetry_pb2
    MESHTASTIC_AVAILABLE = True
except ImportError as e:
    logging.warning(f"[Meshtastic Engine] meshtastic library or dependencies missing: {e}")

try:
    import bleak
    import asyncio
    BLEAK_AVAILABLE = True
except ImportError:
    logging.warning("[Meshtastic Engine] bleak library not found for BLE scanning.")


# ─── Global Engine State ───────────────────────────────────────────────────
_lock = threading.Lock()
_active_interface = None
_connection_thread = None

ENGINE_STATE = {
    "available": MESHTASTIC_AVAILABLE,
    "ble_supported": BLEAK_AVAILABLE or (MESHTASTIC_AVAILABLE and BLE_INTERFACE_SUPPORTED),
    "connected": False,
    "mode": "DISCONNECTED",  # "USB", "BLE", "DISCONNECTED"
    "target": "",            # Serial port path or BLE MAC/UUID
    "last_error": None,
    "my_node": {},
    "stats": {
        "messages_sent": 0,
        "messages_received": 0,
        "nodes_discovered": 0,
        "connect_time": 0
    }
}

CHANNELS = []
FOUND_NODES = {}
MESSAGE_LOG = []
PENDING_ACKS = {}  # packet_id -> message_dict

# Meshtastic BLE Service UUID
MESHTASTIC_BLE_SERVICE_UUID = "6ba10001-e232-4945-87f7-5698454e26e6"


# ─── Port & BLE Discovery ─────────────────────────────────────────────────
def get_available_ports():
    """Scans system serial ports and identifies potential Meshtastic USB devices."""
    ports_info = []
    if not MESHTASTIC_AVAILABLE:
        return ports_info

    try:
        ports = serial.tools.list_ports.comports()
        for p in ports:
            is_meshtastic_candidate = False
            desc = p.description or ""
            hwid = p.hwid or ""
            
            # Common USB Serial chips for Meshtastic (ESP32, nRF52, CH340, CP210x, FTDI)
            known_patterns = ["CP210", "CH340", "CH9102", "FT232", "ESP32", "USB Serial", "ACM", "USB UART"]
            if any(pat.lower() in desc.lower() or pat.lower() in hwid.lower() for pat in known_patterns):
                is_meshtastic_candidate = True
            elif "ttyACM" in p.device or "ttyUSB" in p.device:
                is_meshtastic_candidate = True

            ports_info.append({
                "port": p.device,
                "description": desc,
                "hwid": hwid,
                "recommended": is_meshtastic_candidate
            })
    except Exception as e:
        logging.error(f"[Meshtastic Engine] Port discovery error: {e}")

    return ports_info


def scan_ble_devices(timeout_sec=5.0):
    """Scans nearby BLE devices for Meshtastic nodes using return_adv=True."""
    if not BLEAK_AVAILABLE:
        return {"status": "error", "msg": "bleak library not installed", "devices": []}

    async def _async_scan():
        found = []
        try:
            results = await bleak.BleakScanner.discover(timeout=timeout_sec, return_adv=True)
            for d, adv in results.values():
                name = adv.local_name or d.name or "Unknown"
                uuids = [str(u).lower() for u in (adv.service_uuids or [])]
                
                is_meshtastic = (
                    "meshtastic" in name.lower() or
                    any(u.startswith("6ba1") for u in uuids) or
                    name.startswith("Meshtastic_") or
                    name.startswith("Meshtastic-") or
                    name.startswith("Mesh_") or
                    name.startswith("SCR") or
                    any(k in name.lower() for k in ["t-beam", "t-echo", "t-embed", "heltec", "rak4631"])
                )

                if is_meshtastic or "mesh" in name.lower() or name != "Unknown":
                    found.append({
                        "name":          name,
                        "address":       d.address,
                        "rssi":          adv.rssi if adv.rssi is not None else -70,
                        "is_meshtastic": is_meshtastic,
                        "uuids":         uuids
                    })
        except Exception as err:
            logging.error(f"[Meshtastic Engine] BLE scan error: {err}")
        return found

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        devices = loop.run_until_complete(_async_scan())
        loop.close()
        return {"status": "ok", "devices": devices}
    except Exception as e:
        return {"status": "error", "msg": str(e), "devices": []}


# ─── Connection Handlers ──────────────────────────────────────────────────
def connect(mode="USB", target=""):
    """
    Connects to a Meshtastic device.
    mode: "USB" or "BLE"
    target: Port path (e.g. /dev/ttyACM0) or BLE MAC/UUID address
    """
    global _active_interface, ENGINE_STATE

    if not MESHTASTIC_AVAILABLE:
        return {"status": "error", "msg": "Meshtastic Python library is not installed."}

    with _lock:
        if ENGINE_STATE["connected"]:
            disconnect_internal()

    ENGINE_STATE["last_error"] = None

    try:
        if mode.upper() == "USB":
            if not target:
                ports = get_available_ports()
                if ports:
                    target = ports[0]["port"]
                else:
                    target = "/dev/ttyACM0"

            logging.info(f"[Meshtastic Engine] Connecting via USB Serial to {target}...")
            interface = SerialInterface(devPath=target)

        elif mode.upper() == "BLE":
            if not BLE_INTERFACE_SUPPORTED:
                return {"status": "error", "msg": "BLEInterface not supported in installed meshtastic package."}
            if not target:
                return {"status": "error", "msg": "BLE target address required."}

            logging.info(f"[Meshtastic Engine] Connecting via BLE to {target}...")
            interface = BLEInterface(address=target)

        else:
            return {"status": "error", "msg": f"Invalid mode '{mode}'. Choose USB or BLE."}

        _active_interface = interface

        # Subscribe PubSub events if available
        if pub is not None:
            pub.subscribe(_on_receive, "meshtastic.receive")
            pub.subscribe(_on_connection_established, "meshtastic.connection.established")
            pub.subscribe(_on_connection_lost, "meshtastic.connection.lost")

        # Initial node info load
        _populate_local_node(interface)

        with _lock:
            ENGINE_STATE["connected"] = True
            ENGINE_STATE["mode"] = mode.upper()
            ENGINE_STATE["target"] = target
            ENGINE_STATE["stats"]["connect_time"] = int(time.time())

        return {
            "status": "connected",
            "mode": mode.upper(),
            "target": target,
            "my_node": ENGINE_STATE["my_node"],
            "channels": CHANNELS,
            "node_count": len(FOUND_NODES)
        }

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Connection failed to {target}: {e}")
        with _lock:
            ENGINE_STATE["connected"] = False
            ENGINE_STATE["last_error"] = str(e)
            ENGINE_STATE["mode"] = "DISCONNECTED"
        return {"status": "error", "msg": str(e)}


def disconnect():
    """Public disconnect call."""
    with _lock:
        return disconnect_internal()


def disconnect_internal():
    """Internal helper to close interface and clean pubsub."""
    global _active_interface, ENGINE_STATE
    try:
        if _active_interface:
            if pub is not None:
                try:
                    pub.unsubscribe(_on_receive, "meshtastic.receive")
                    pub.unsubscribe(_on_connection_established, "meshtastic.connection.established")
                    pub.unsubscribe(_on_connection_lost, "meshtastic.connection.lost")
                except Exception:
                    pass
            _active_interface.close()
            _active_interface = None

        ENGINE_STATE["connected"] = False
        ENGINE_STATE["mode"] = "DISCONNECTED"
        ENGINE_STATE["target"] = ""
        ENGINE_STATE["my_node"] = {}
        logging.info("[Meshtastic Engine] Disconnected successfully.")
        return {"status": "disconnected"}
    except Exception as e:
        logging.error(f"[Meshtastic Engine] Disconnect error: {e}")
        return {"status": "error", "msg": str(e)}


# ─── Local Node & Network Setup ───────────────────────────────────────────
def _populate_local_node(interface):
    global CHANNELS, FOUND_NODES, ENGINE_STATE
    try:
        my_info = interface.getMyNodeInfo() or {}
        user = my_info.get("user", {})
        pos = my_info.get("position", {})
        metrics = my_info.get("deviceMetrics", {})

        latitude = pos.get("latitudeI", 0) / 1e7 if pos.get("latitudeI") else pos.get("latitude")
        longitude = pos.get("longitudeI", 0) / 1e7 if pos.get("longitudeI") else pos.get("longitude")

        if not latitude or not longitude or (latitude == 0 and longitude == 0):
            try:
                import gps_engine
                gps_st = gps_engine.get_state()
                if not gps_st.get("active"):
                    gps_engine.start_gps()
                    gps_st = gps_engine.get_state()
                latitude = gps_st.get("lat")
                longitude = gps_st.get("lon")
            except Exception:
                pass

        my_node = {
            "num": my_info.get("num", 0),
            "id": user.get("id", f"!{my_info.get('num', 0):08x}"),
            "long_name": user.get("longName", "SCR Node"),
            "short_name": user.get("shortName", "SCR"),
            "macaddr": user.get("macaddr", "--"),
            "hw_model": user.get("hwModel", "UNKNOWN"),
            "battery_level": metrics.get("batteryLevel"),
            "voltage": metrics.get("voltage"),
            "channel_utilization": metrics.get("channelUtilization"),
            "air_util_tx": metrics.get("airUtilTx"),
            "latitude": latitude,
            "longitude": longitude,
            "altitude": pos.get("altitude"),
            "is_local": True
        }

        ENGINE_STATE["my_node"] = my_node
        _update_node_record(my_node["num"], my_node)

        # Parse Channels
        CHANNELS.clear()
        if hasattr(interface, "localNode") and interface.localNode:
            raw_channels = getattr(interface.localNode, "channels", [])
            for idx, ch in enumerate(raw_channels):
                name = getattr(ch.settings, "name", "") or f"Channel {idx}"
                role = str(getattr(ch, "role", "SECONDARY"))
                CHANNELS.append({
                    "index": idx,
                    "name": name,
                    "role": role
                })
        if not CHANNELS:
            CHANNELS.append({"index": 0, "name": "Primary", "role": "PRIMARY"})

        # Fetch remote node list
        if hasattr(interface, "nodes") and interface.nodes:
            for n_id, n_data in interface.nodes.items():
                _update_node_record(n_id, n_data)

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Failed populating node info: {e}")


# ─── PubSub Event Handlers ────────────────────────────────────────────────
def _on_connection_established(interface, topic=None):
    logging.info("[Meshtastic Engine] PubSub: Connection established event received.")
    _populate_local_node(interface)


def _on_connection_lost(interface, topic=None):
    logging.warning("[Meshtastic Engine] PubSub: Connection lost event received.")
    with _lock:
        ENGINE_STATE["connected"] = False
        ENGINE_STATE["mode"] = "DISCONNECTED"
        ENGINE_STATE["last_error"] = "Connection lost"


def _on_receive(packet, interface):
    try:
        ENGINE_STATE["stats"]["messages_received"] += 1
        from_id = packet.get("fromId") or packet.get("from")
        
        if "decoded" in packet:
            decoded = packet["decoded"]
            portnum = decoded.get("portnum")

            if portnum in ["TEXT_MESSAGE_APP", 1]:
                _handle_text_packet(decoded, packet)
            elif portnum in ["NODEINFO_APP", 4]:
                _handle_nodeinfo_packet(decoded, packet)
            elif portnum in ["POSITION_APP", 3]:
                _handle_position_packet(decoded, packet)
            elif portnum in ["TELEMETRY_APP", 67]:
                _handle_telemetry_packet(decoded, packet)
            elif portnum in ["ROUTING_APP", 2, "ADMIN_APP", 6]:
                _handle_routing_or_ack(decoded, packet)

        _update_node_record(from_id, packet)

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Packet receive error: {e}")


def _handle_text_packet(decoded, packet):
    sender_id = packet.get("fromId") or packet.get("from", "Unknown")
    sender_node = FOUND_NODES.get(sender_id, {})
    sender_name = (
        sender_node.get("long_name") or 
        sender_node.get("short_name") or 
        sender_id
    )

    msg_entry = {
        "id": packet.get("id", int(time.time() * 1000)),
        "from_id": sender_id,
        "from_name": sender_name,
        "to_id": packet.get("toId") or packet.get("to", "^all"),
        "channel": packet.get("channel", 0),
        "text": decoded.get("text", ""),
        "snr": packet.get("rxSnr"),
        "rssi": packet.get("rxRssi"),
        "hops": packet.get("hopStart"),
        "timestamp": packet.get("rxTime", int(time.time())),
        "time_str": datetime.fromtimestamp(packet.get("rxTime", time.time())).strftime("%H:%M:%S")
    }

    MESSAGE_LOG.append(msg_entry)
    if len(MESSAGE_LOG) > 500:
        MESSAGE_LOG.pop(0)

    logging.info(f"[Meshtastic Mesh] Text from {sender_name}: '{msg_entry['text']}'")


def _handle_nodeinfo_packet(decoded, packet):
    user_data = decoded.get("user", {})
    from_id = packet.get("fromId") or packet.get("from") or user_data.get("id")
    if not from_id:
        return

    info = {
        "num": from_id,
        "id": user_data.get("id", f"!{from_id:08x}" if isinstance(from_id, int) else from_id),
        "long_name": user_data.get("longName"),
        "short_name": user_data.get("shortName"),
        "macaddr": user_data.get("macaddr"),
        "hw_model": user_data.get("hwModel"),
        "snr": packet.get("rxSnr"),
        "rssi": packet.get("rxRssi"),
        "hops": packet.get("hopStart"),
        "last_heard": packet.get("rxTime", int(time.time()))
    }
    _update_node_record(from_id, info)


def _handle_position_packet(decoded, packet):
    pos = decoded.get("position", {})
    from_id = packet.get("fromId") or packet.get("from")
    if not from_id:
        return

    lat = pos.get("latitudeI", 0) / 1e7 if pos.get("latitudeI") else pos.get("latitude")
    lon = pos.get("longitudeI", 0) / 1e7 if pos.get("longitudeI") else pos.get("longitude")

    pos_info = {
        "latitude": lat,
        "longitude": lon,
        "altitude": pos.get("altitude"),
        "sats_in_view": pos.get("satsInView"),
        "last_heard": packet.get("rxTime", int(time.time()))
    }
    _update_node_record(from_id, {"position": pos_info})


def _handle_telemetry_packet(decoded, packet):
    telem = decoded.get("telemetry", {})
    metrics = telem.get("deviceMetrics", {})
    from_id = packet.get("fromId") or packet.get("from")
    if not from_id:
        return

    telem_info = {
        "battery_level": metrics.get("batteryLevel"),
        "voltage": metrics.get("voltage"),
        "channel_utilization": metrics.get("channelUtilization"),
        "air_util_tx": metrics.get("airUtilTx"),
        "last_heard": packet.get("rxTime", int(time.time()))
    }
    _update_node_record(from_id, telem_info)


def _handle_routing_or_ack(decoded, packet):
    req_id = decoded.get("requestId")
    if req_id and req_id in PENDING_ACKS:
        PENDING_ACKS[req_id]["status"] = "ACKED"
        PENDING_ACKS[req_id]["ack_time"] = int(time.time())
        logging.info(f"[Meshtastic Engine] ACK received for packet ID {req_id}")


# ─── Node State Helper ────────────────────────────────────────────────────
def _update_node_record(node_id, data):
    global FOUND_NODES
    if not node_id:
        return

    key = str(node_id)
    if key not in FOUND_NODES:
        FOUND_NODES[key] = {
            "num": node_id,
            "id": f"!{node_id:08x}" if isinstance(node_id, int) else str(node_id),
            "long_name": f"Node-{key[-4:]}",
            "short_name": key[-4:],
            "hw_model": "UNKNOWN",
            "last_heard": int(time.time()),
            "snr": None,
            "rssi": None,
            "battery_level": None,
            "position": {},
            "hops": 0
        }
        ENGINE_STATE["stats"]["nodes_discovered"] = len(FOUND_NODES)

    target = FOUND_NODES[key]
    if isinstance(data, dict):
        for k, v in data.items():
            if v is not None:
                if k == "user" and isinstance(v, dict):
                    target["long_name"] = v.get("longName") or target["long_name"]
                    target["short_name"] = v.get("shortName") or target["short_name"]
                    target["hw_model"] = v.get("hwModel") or target["hw_model"]
                elif k == "position" and isinstance(v, dict):
                    target["position"].update(v)
                else:
                    target[k] = v

    target["last_heard"] = int(time.time())


# ─── Public Action API ────────────────────────────────────────────────────
def send_message(text, channel_index=0, dest_id=None):
    """Sends a text message over the connected Meshtastic mesh."""
    if not ENGINE_STATE["connected"] or not _active_interface:
        return {"status": "error", "msg": "No connected Meshtastic device."}

    if not text or not text.strip():
        return {"status": "error", "msg": "Message text cannot be empty."}

    try:
        target_dest = dest_id if dest_id else "^all"
        packet = _active_interface.sendText(
            text=text.strip(),
            destinationId=target_dest,
            channelIndex=int(channel_index),
            wantAck=True
        )

        packet_id = getattr(packet, "id", int(time.time() * 1000))
        ENGINE_STATE["stats"]["messages_sent"] += 1

        msg_record = {
            "id": packet_id,
            "from_id": ENGINE_STATE["my_node"].get("id", "LocalNode"),
            "from_name": ENGINE_STATE["my_node"].get("long_name", "You"),
            "to_id": target_dest,
            "channel": channel_index,
            "text": text.strip(),
            "status": "SENT",
            "timestamp": int(time.time()),
            "time_str": datetime.now().strftime("%H:%M:%S")
        }

        MESSAGE_LOG.append(msg_record)
        PENDING_ACKS[packet_id] = msg_record

        return {
            "status": "ok",
            "packet_id": packet_id,
            "message": msg_record
        }

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Message send error: {e}")
        return {"status": "error", "msg": str(e)}


def get_nodes():
    """Returns list of all discovered mesh nodes."""
    return list(FOUND_NODES.values())


def get_messages():
    """Returns message history log."""
    return MESSAGE_LOG


import random

DEMO_MESSAGES = [
    "📡 Mesh telemetry check OK. Link established.",
    "📍 GPS update received: Heading 180° SNR +9.5dB",
    "⚡ Cyber node operational. Channel 0 clear.",
    "💬 SCR Tactical Mesh packet acknowledged.",
    "🔋 Battery status: 94% | Solar charge active."
]

DEMO_NODES_POOL = [
    {"id": "!8f32a7b1", "long_name": "Tactical-Echo (T-Beam)", "short_name": "ECHO", "hw_model": "TBEAM", "lat_offset": 0.004, "lon_offset": 0.005},
    {"id": "!14c99e2f", "long_name": "SCR-Rover Node 02", "short_name": "ROV2", "hw_model": "HELTEC_V3", "lat_offset": -0.003, "lon_offset": 0.006},
    {"id": "!55b88210", "long_name": "Alpha-Gateway 868", "short_name": "GATE", "hw_model": "RAK4631", "lat_offset": 0.002, "lon_offset": -0.007},
]

def simulate_rx_message(text=None, sender_name=None):
    """Simulates an incoming Meshtastic packet for testing & map visualization."""
    demo_node = random.choice(DEMO_NODES_POOL)
    node_id = demo_node["id"]
    
    # Base center from live GPS / IP Geolocation
    base_lat = 0.0
    base_lon = 0.0
    try:
        import gps_engine
        gps_st = gps_engine.get_state()
        if not gps_st.get("active"):
            gps_engine.start_gps()
            gps_st = gps_engine.get_state()
        base_lat = gps_st.get("lat") or 0.0
        base_lon = gps_st.get("lon") or 0.0
    except Exception:
        pass

    node_lat = round(base_lat + demo_node["lat_offset"], 6)
    node_lon = round(base_lon + demo_node["lon_offset"], 6)

    # Update or insert node record
    info = {
        "num": int(node_id.replace("!", ""), 16),
        "id": node_id,
        "long_name": demo_node["long_name"],
        "short_name": demo_node["short_name"],
        "hw_model": demo_node["hw_model"],
        "snr": round(random.uniform(3.5, 12.0), 1),
        "rssi": random.randint(-95, -55),
        "hops": random.choice([1, 2]),
        "battery_level": random.randint(70, 98),
        "position": {
            "latitude": node_lat,
            "longitude": node_lon,
            "altitude": random.randint(15, 120),
            "sats_in_view": random.randint(6, 12)
        },
        "last_heard": int(time.time())
    }
    _update_node_record(info["num"], info)

    msg_text = text if text else random.choice(DEMO_MESSAGES)
    name = sender_name if sender_name else demo_node["long_name"]

    msg_entry = {
        "id": int(time.time() * 1000),
        "from_id": node_id,
        "from_name": name,
        "to_id": "^all",
        "channel": 0,
        "text": msg_text,
        "snr": info["snr"],
        "rssi": info["rssi"],
        "hops": info["hops"],
        "timestamp": int(time.time()),
        "time_str": datetime.now().strftime("%H:%M:%S")
    }

    MESSAGE_LOG.append(msg_entry)
    if len(MESSAGE_LOG) > 500:
        MESSAGE_LOG.pop(0)

    ENGINE_STATE["stats"]["messages_received"] += 1
    return {"status": "ok", "message": msg_entry, "node": info}


def get_settings():
    """Reads device settings from connected local node."""
    if not ENGINE_STATE["connected"] or not _active_interface:
        return {"status": "error", "msg": "Not connected to Meshtastic device."}

    try:
        local_node = getattr(_active_interface, "localNode", None)
        if not local_node:
            return {"status": "error", "msg": "Local node interface unavailable."}

        owner = getattr(local_node, "owner", {}) or {}
        radio = getattr(local_node, "radioConfig", None)

        settings = {
            "long_name": owner.get("longName", ENGINE_STATE["my_node"].get("long_name")),
            "short_name": owner.get("shortName", ENGINE_STATE["my_node"].get("short_name")),
            "hw_model": ENGINE_STATE["my_node"].get("hw_model"),
            "macaddr": ENGINE_STATE["my_node"].get("macaddr"),
            "channels": CHANNELS
        }

        if radio:
            prefs = getattr(radio, "preferences", None)
            lora = getattr(radio, "lora", None)

            if prefs:
                settings["node_info_broadcast_sec"] = getattr(prefs, "nodeInfoBroadcastSecs", 10800)
                settings["position_broadcast_sec"] = getattr(prefs, "positionBroadcastSecs", 900)
            if lora:
                settings["region"] = getattr(lora, "region", "UNSET")
                settings["hop_limit"] = getattr(lora, "hopLimit", 3)
                settings["tx_power"] = getattr(lora, "txPower", 0)

        return {"status": "ok", "settings": settings}

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Get settings error: {e}")
        return {"status": "error", "msg": str(e)}


def update_settings(new_settings):
    """Updates device owner long/short name and radio configs."""
    if not ENGINE_STATE["connected"] or not _active_interface:
        return {"status": "error", "msg": "Not connected."}

    try:
        local_node = getattr(_active_interface, "localNode", None)
        if not local_node:
            return {"status": "error", "msg": "Local node not accessible."}

        long_name = new_settings.get("long_name")
        short_name = new_settings.get("short_name")

        if long_name or short_name:
            local_node.setOwner(
                long_name=long_name or ENGINE_STATE["my_node"].get("long_name"),
                short_name=short_name or ENGINE_STATE["my_node"].get("short_name")
            )

        if "region" in new_settings and hasattr(local_node, "radioConfig"):
            local_node.radioConfig.lora.region = new_settings["region"]

        if hasattr(local_node, "writeConfig"):
            local_node.writeConfig()

        _populate_local_node(_active_interface)
        return {"status": "ok", "msg": "Settings updated successfully."}

    except Exception as e:
        logging.error(f"[Meshtastic Engine] Update settings error: {e}")
        return {"status": "error", "msg": str(e)}


def reboot_device():
    """Triggers a software reboot of the connected Meshtastic device."""
    if not ENGINE_STATE["connected"] or not _active_interface:
        return {"status": "error", "msg": "Not connected."}

    try:
        local_node = getattr(_active_interface, "localNode", None)
        if local_node and hasattr(local_node, "reboot"):
            local_node.reboot()
            disconnect()
            return {"status": "ok", "msg": "Device reboot initiated."}
        else:
            return {"status": "error", "msg": "Reboot command not supported on this interface."}
    except Exception as e:
        return {"status": "error", "msg": str(e)}


def get_state():
    """Returns overall engine status for API responses."""
    return {
        "engine": ENGINE_STATE,
        "nodes": get_nodes(),
        "channels": CHANNELS,
        "messages_count": len(MESSAGE_LOG)
    }
