#!/usr/bin/env python3
import threading
import time
import logging
import struct
log = logging.getLogger('hogp')
DBUS_OK = False
GLIB_OK = False
try:
    import dbus
    import dbus.service
    import dbus.mainloop.glib
    DBUS_OK = True
except ImportError:
    pass
try:
    from gi.repository import GLib
    GLIB_OK = True
except ImportError:
    pass
BLUEZ = 'org.bluez'
DBUS_OM = 'org.freedesktop.DBus.ObjectManager'
DBUS_PROP = 'org.freedesktop.DBus.Properties'
GATT_MGR = 'org.bluez.GattManager1'
GATT_APP = 'org.bluez.GattApplication1'
GATT_SVC = 'org.bluez.GattService1'
GATT_CHR = 'org.bluez.GattCharacteristic1'
LE_ADV_MGR = 'org.bluez.LEAdvertisingManager1'
LE_ADV_IFACE = 'org.bluez.LEAdvertisement1'
UUID_HID_SVC = '00001812-0000-1000-8000-00805f9b34fb'
UUID_HID_INFO = '00002a4a-0000-1000-8000-00805f9b34fb'
UUID_REPORT_MAP = '00002a4b-0000-1000-8000-00805f9b34fb'
UUID_HID_CTRL = '00002a4c-0000-1000-8000-00805f9b34fb'
UUID_HID_REPORT = '00002a4d-0000-1000-8000-00805f9b34fb'
UUID_PROTO_MODE = '00002a4e-0000-1000-8000-00805f9b34fb'
HID_REPORT_MAP = bytes([5, 1, 9, 6, 161, 1, 133, 1, 5, 7, 25, 224, 41, 231, 21, 0, 37, 1, 117, 1, 149, 8, 129, 2, 149, 1, 117, 8, 129, 3, 149, 6, 117, 8, 21, 0, 37, 101, 5, 7, 25, 0, 41, 101, 129, 0, 192])
_state = {'running': False, 'connected': False, 'notifying': False, 'adapter': 'hci0', 'keys_sent': 0, 'log': [], 'last_error': '', 'running_payload': False}
_mainloop = None
_glib_loop = None
_loop_thread = None
_report_chr = None

def _log(msg: str):
    t = time.strftime('%H:%M:%S')
    entry = f'[{t}] {msg}'
    _state['log'].append(entry)
    if len(_state['log']) > 200:
        _state['log'].pop(0)
    _state['last_error'] = msg
    log.info(msg)
_ASCII_MAP: dict = {}

def _init_map():
    for i, ch in enumerate('abcdefghijklmnopqrstuvwxyz'):
        _ASCII_MAP[ch] = (4 + i, 0)
        _ASCII_MAP[ch.upper()] = (4 + i, 2)
    for i, ch in enumerate('1234567890'):
        keys = [30, 31, 32, 33, 34, 35, 36, 37, 38, 39]
        _ASCII_MAP[ch] = (keys[i], 0)
    for ch, kc in {' ': 44, '-': 45, '=': 46, '[': 47, ']': 48, '\\': 49, ';': 51, "'": 52, '`': 53, ',': 54, '.': 55, '/': 56, '\n': 40, '\t': 43}.items():
        _ASCII_MAP[ch] = (kc, 0)
    for ch, kc in {'!': 30, '@': 31, '#': 32, '$': 33, '%': 34, '^': 35, '&': 36, '*': 37, '(': 38, ')': 39, '_': 45, '+': 46, '{': 47, '}': 48, '|': 49, ':': 51, '"': 52, '~': 53, '<': 54, '>': 55, '?': 56}.items():
        _ASCII_MAP[ch] = (kc, 2)
_init_map()
_NAMED_KEYS = {'ENTER': 40, 'RETURN': 40, 'ESC': 41, 'ESCAPE': 41, 'BACKSPACE': 42, 'TAB': 43, 'SPACE': 44, 'DELETE': 76, 'UP': 82, 'DOWN': 81, 'LEFT': 80, 'RIGHT': 79, 'F1': 58, 'F2': 59, 'F3': 60, 'F4': 61, 'F5': 62, 'F6': 63, 'F7': 64, 'F8': 65, 'F9': 66, 'F10': 67, 'F11': 68, 'F12': 69}
_MOD_NAMES = {'CTRL': 1, 'CONTROL': 1, 'SHIFT': 2, 'ALT': 4, 'GUI': 8, 'WINDOWS': 8, 'SUPER': 8, 'META': 8}
if DBUS_OK:

    class _GattApplication(dbus.service.Object):
        PATH = '/org/bluez/hogp/app'

        def __init__(self, bus):
            dbus.service.Object.__init__(self, bus, self.PATH)
            self._services = []

        def add_service(self, svc):
            self._services.append(svc)

        @dbus.service.method(DBUS_OM, out_signature='a{oa{sa{sv}}}')
        def GetManagedObjects(self):
            resp = {}
            for svc in self._services:
                resp[dbus.ObjectPath(svc.path)] = svc.get_props()
                for ch in svc.chars:
                    resp[dbus.ObjectPath(ch.path)] = ch.get_props()
            return resp

    class _HIDService:

        def __init__(self, bus, idx=0):
            self.path = f'/org/bluez/hogp/app/svc{idx}'
            self.uuid = UUID_HID_SVC
            self.primary = True
            self.chars = []
            self._bus = bus

        def get_props(self):
            return {GATT_SVC: {'UUID': dbus.String(self.uuid), 'Primary': dbus.Boolean(self.primary)}}

        def add_char(self, ch):
            self.chars.append(ch)

    class _SimpleReadChar(dbus.service.Object):

        def __init__(self, bus, path, uuid, value_bytes, flags=None):
            dbus.service.Object.__init__(self, bus, path)
            self.path = path
            self.uuid = uuid
            self.value = list(value_bytes)
            self.flags = flags or ['read']

        def get_props(self):
            return {GATT_CHR: {'UUID': dbus.String(self.uuid), 'Value': dbus.Array(self.value, signature='y'), 'Flags': dbus.Array(self.flags, signature='s'), 'Service': dbus.ObjectPath(self.path.rsplit('/', 1)[0])}}

        @dbus.service.method(GATT_CHR, in_signature='a{sv}', out_signature='ay')
        def ReadValue(self, options):
            return dbus.Array(self.value, signature='y')

        @dbus.service.method(GATT_CHR, in_signature='aya{sv}')
        def WriteValue(self, value, options):
            pass

    class _HIDReportChar(dbus.service.Object):

        def __init__(self, bus, path, svc_path):
            dbus.service.Object.__init__(self, bus, path)
            self.path = path
            self.uuid = UUID_HID_REPORT
            self.flags = ['notify', 'read']
            self.svc_path = svc_path
            self.value = [1] + [0] * 8
            self.notifying = False

        def get_props(self):
            return {GATT_CHR: {'UUID': dbus.String(self.uuid), 'Value': dbus.Array(self.value, signature='y'), 'Flags': dbus.Array(self.flags, signature='s'), 'Service': dbus.ObjectPath(self.svc_path)}}

        @dbus.service.method(GATT_CHR, in_signature='a{sv}', out_signature='ay')
        def ReadValue(self, options):
            return dbus.Array(self.value, signature='y')

        @dbus.service.method(GATT_CHR)
        def StartNotify(self):
            self.notifying = True
            _state['notifying'] = True
            _state['connected'] = True
            _log('[HOGP] 📲 Phone subscribed — HID notify ACTIVE. Ready to inject!')

        @dbus.service.method(GATT_CHR)
        def StopNotify(self):
            self.notifying = False
            _state['notifying'] = False
            _state['connected'] = False
            _log('[HOGP] 📴 Phone unsubscribed (disconnected or stopped notify)')

        @dbus.service.signal(DBUS_PROP, signature='sa{sv}as')
        def PropertiesChanged(self, iface, changed, invalidated):
            pass

        def send_report(self, report: bytes) -> bool:
            if not self.notifying:
                return False
            self.value = list(report)
            self.PropertiesChanged(GATT_CHR, {'Value': dbus.Array(self.value, signature='y')}, [])
            return True

    class _HIDAdvertisement(dbus.service.Object):
        PATH = '/org/bluez/hogp/adv0'

        def __init__(self, bus):
            dbus.service.Object.__init__(self, bus, self.PATH)

        @dbus.service.method(DBUS_PROP, in_signature='s', out_signature='a{sv}')
        def GetAll(self, iface):
            return {'Type': dbus.String('peripheral'), 'ServiceUUIDs': dbus.Array([UUID_HID_SVC], signature='s'), 'LocalName': dbus.String('BLE Keyboard'), 'Appearance': dbus.UInt16(961), 'Includes': dbus.Array(['appearance', 'local-name'], signature='s')}

        @dbus.service.method(LE_ADV_IFACE)
        def Release(self):
            _log('[HOGP] Advertisement released by BlueZ')

def start_hogp_server(adapter: str='hci0') -> dict:
    global _mainloop, _glib_loop, _loop_thread, _report_chr
    if not DBUS_OK or not GLIB_OK:
        return {'status': 'error', 'msg': 'dbus / gi.repository.GLib not available'}
    if _state['running']:
        return {'status': 'already_running'}
    _state['adapter'] = adapter
    _state['running'] = False
    _state['connected'] = False
    _state['notifying'] = False
    _state['log'] = []

    def _run():
        global _glib_loop, _report_chr
        try:
            import dbus.mainloop.glib
            dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            bus = dbus.SystemBus()
            adapter_path = f'/org/bluez/{adapter}'
            adp_obj = bus.get_object(BLUEZ, adapter_path)
            adp_props = dbus.Interface(adp_obj, DBUS_PROP)
            adp_props.Set('org.bluez.Adapter1', 'Powered', dbus.Boolean(True))
            adp_props.Set('org.bluez.Adapter1', 'Discoverable', dbus.Boolean(True))
            adp_props.Set('org.bluez.Adapter1', 'Pairable', dbus.Boolean(True))
            adp_props.Set('org.bluez.Adapter1', 'Alias', dbus.String('BLE Keyboard'))
            _log(f'[HOGP] Adapter {adapter} configured')
            app = _GattApplication(bus)
            svc = _HIDService(bus, 0)
            hid_info = _SimpleReadChar(bus, f'{svc.path}/chr0', UUID_HID_INFO, bytes([17, 1, 0, 2]))
            rmap = _SimpleReadChar(bus, f'{svc.path}/chr1', UUID_REPORT_MAP, HID_REPORT_MAP)
            proto = _SimpleReadChar(bus, f'{svc.path}/chr2', UUID_PROTO_MODE, bytes([1]), flags=['read', 'write-without-response'])
            ctrl = _SimpleReadChar(bus, f'{svc.path}/chr3', UUID_HID_CTRL, bytes([0]), flags=['write-without-response'])
            report_chr = _HIDReportChar(bus, f'{svc.path}/chr4', svc.path)
            _report_chr = report_chr
            svc.add_char(hid_info)
            svc.add_char(rmap)
            svc.add_char(proto)
            svc.add_char(ctrl)
            svc.add_char(report_chr)
            app.add_service(svc)
            gatt_mgr = dbus.Interface(bus.get_object(BLUEZ, adapter_path), GATT_MGR)
            gatt_mgr.RegisterApplication(dbus.ObjectPath(app.PATH), {}, reply_handler=lambda: _log('[HOGP] ✅ GATT Application registered'), error_handler=lambda e: _log(f'[HOGP] ⚠️  GATT register note: {e}'))
            adv = _HIDAdvertisement(bus)
            adv_mgr = dbus.Interface(bus.get_object(BLUEZ, adapter_path), LE_ADV_MGR)
            adv_mgr.RegisterAdvertisement(dbus.ObjectPath(adv.PATH), {}, reply_handler=lambda: _log('[HOGP] 📡 BLE Keyboard advertisement LIVE'), error_handler=lambda e: _log(f'[HOGP] ⚠️  Adv note: {e}'))
            _state['running'] = True
            _log(f'[HOGP] 🚀 Server running on {adapter} — waiting for phone to pair...')
            _glib_loop = GLib.MainLoop()
            _glib_loop.run()
        except Exception as e:
            _log(f'[HOGP] ❌ Server error: {e}')
            _state['running'] = False
    _loop_thread = threading.Thread(target=_run, daemon=True)
    _loop_thread.start()
    return {'status': 'starting', 'adapter': adapter}

def stop_hogp_server() -> dict:
    global _glib_loop, _report_chr
    _state['running'] = False
    _state['connected'] = False
    _state['notifying'] = False
    _report_chr = None
    if _glib_loop:
        try:
            _glib_loop.quit()
        except Exception:
            pass
        _glib_loop = None
    _log('[HOGP] Server stopped')
    return {'status': 'stopped'}

def _send_key_hogp(modifier: int, keycode: int) -> bool:
    if not _report_chr or not _report_chr.notifying:
        return False
    report = bytes([1, modifier, 0, keycode, 0, 0, 0, 0, 0])
    ok = _report_chr.send_report(report)
    time.sleep(0.004)
    _report_chr.send_report(bytes([1, 0, 0, 0, 0, 0, 0, 0, 0]))
    time.sleep(0.02)
    return ok

def _send_string_hogp(text: str) -> int:
    count = 0
    for ch in text:
        if ch == '\n':
            _send_key_hogp(0, 40)
            count += 1
        elif ch == '\t':
            _send_key_hogp(0, 43)
            count += 1
        elif ch in _ASCII_MAP:
            kc, mod = _ASCII_MAP[ch]
            _send_key_hogp(mod, kc)
            count += 1
    return count

def run_duckyscript(script: str, name: str='payload') -> dict:
    if not _state['connected'] or not _state['notifying']:
        return {'status': 'error', 'msg': 'Phone not connected/subscribed. Pair first.'}
    if _state['running_payload']:
        return {'status': 'error', 'msg': 'Payload already running'}
    _state['running_payload'] = True
    _log(f'[HOGP] ▶️  Executing: {name}')

    def _worker():
        keys_sent = 0
        try:
            lines = [l.strip() for l in script.splitlines() if l.strip()]
            _log(f'[HOGP] Parsed {len(lines)} commands')
            for line in lines:
                if not _state['running_payload']:
                    _log('[HOGP] Aborted by user')
                    break
                parts = line.split(None, 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ''
                if cmd in ('REM', '//'):
                    continue
                elif cmd == 'STRING':
                    n = _send_string_hogp(arg)
                    keys_sent += n
                    _log(f"[HOGP] STRING: {arg[:40]}{('…' if len(arg) > 40 else '')}")
                elif cmd == 'DELAY':
                    try:
                        time.sleep(int(arg) / 1000.0)
                    except:
                        time.sleep(0.1)
                elif cmd in ('ENTER', 'RETURN'):
                    _send_key_hogp(0, 40)
                    keys_sent += 1
                elif cmd in ('ESC', 'ESCAPE'):
                    _send_key_hogp(0, 41)
                    keys_sent += 1
                elif cmd == 'BACKSPACE':
                    _send_key_hogp(0, 42)
                    keys_sent += 1
                elif cmd == 'TAB':
                    _send_key_hogp(0, 43)
                    keys_sent += 1
                elif cmd == 'SPACE':
                    _send_key_hogp(0, 44)
                    keys_sent += 1
                elif cmd in _NAMED_KEYS:
                    _send_key_hogp(0, _NAMED_KEYS[cmd])
                    keys_sent += 1
                elif cmd in _MOD_NAMES:
                    mod_bit = _MOD_NAMES[cmd]
                    au = arg.strip().upper()
                    if au in _NAMED_KEYS:
                        _send_key_hogp(mod_bit, _NAMED_KEYS[au])
                        keys_sent += 1
                    elif au in _MOD_NAMES:
                        extra_parts = arg.strip().upper().split()
                        mod = mod_bit
                        key_name = ''
                        for p in extra_parts:
                            if p in _MOD_NAMES:
                                mod |= _MOD_NAMES[p]
                            else:
                                key_name = p
                        if key_name:
                            kc = _NAMED_KEYS.get(key_name) or _ASCII_MAP.get(key_name.lower(), (0, 0))[0]
                            _send_key_hogp(mod, kc)
                            keys_sent += 1
                    elif len(arg.strip()) == 1:
                        kc, _ = _ASCII_MAP.get(arg.strip().lower(), (0, 0))
                        _send_key_hogp(mod_bit, kc)
                        keys_sent += 1
            _state['keys_sent'] = _state.get('keys_sent', 0) + keys_sent
            _log(f'[HOGP] ✅ Done! {keys_sent} keystrokes injected')
        except Exception as e:
            _log(f'[HOGP] ❌ Error: {e}')
        finally:
            _state['running_payload'] = False
    threading.Thread(target=_worker, daemon=True).start()
    return {'status': 'started', 'name': name}

def stop_payload() -> dict:
    _state['running_payload'] = False
    _log('[HOGP] Payload stopped')
    return {'status': 'stopped'}

def get_state() -> dict:
    return {**_state, 'log_tail': _state['log'][-40:]}

def is_connected() -> bool:
    return _state['connected'] and _state['notifying']
