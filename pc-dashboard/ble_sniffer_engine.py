#!/usr/bin/env python3
import os
import sys
import time
import subprocess
import threading
import logging
log = logging.getLogger('ble_sniffer')
_state = {'sniffing': False, 'adapter': 'hci0', 'target_mac': '', 'total_pkts': 0, 'log': [], 'last_error': ''}
_MAX_LOG = 300
_sniff_process = None
_sniff_thread = None

def _log(entry: str):
    ts = time.strftime('%H:%M:%S')
    line = f'[{ts}] {entry}'
    _state['log'].append(line)
    if len(_state['log']) > _MAX_LOG:
        _state['log'].pop(0)
    log.info(entry)

def start_ble_sniffer(adapter: str='hci0', target_mac: str='') -> dict:
    global _sniff_process, _sniff_thread
    if _state['sniffing']:
        return {'status': 'already_running'}
    _state['sniffing'] = True
    _state['adapter'] = adapter
    _state['target_mac'] = target_mac.upper().strip()
    _state['total_pkts'] = 0
    _state['log'] = []
    _state['last_error'] = ''
    target_info = f'target: {target_mac}' if target_mac else 'all devices'
    _log(f'📡 Starting BLE Sniffer on {adapter} ({target_info})...')

    def _worker():
        global _sniff_process
        target_mac_clean = _state['target_mac'].replace(':', '').lower()
        target_mac_formatted = _state['target_mac'].lower()
        cmd = None
        tool_type = ''
        if os.path.exists('/usr/bin/btmon'):
            cmd = ['sudo', 'btmon', '-i', adapter]
            tool_type = 'btmon'
        elif os.path.exists('/usr/bin/hcidump'):
            cmd = ['sudo', 'hcidump', '-i', adapter, '-X', '-t']
            tool_type = 'hcidump'
        elif os.path.exists('/usr/bin/tshark'):
            cmd = ['sudo', 'tshark', '-i', f'bluetooth-{adapter}', '-l']
            tool_type = 'tshark'
        else:
            _log('❌ No sniffer tool available (btmon, hcidump, tshark missing)')
            _state['sniffing'] = False
            return
        try:
            _sniff_process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            _log(f'✅ BLE Sniffer backend active ({tool_type})')
            current_block = []
            for raw_line in iter(_sniff_process.stdout.readline, ''):
                if not _state['sniffing']:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                if target_mac_formatted:
                    line_lower = line.lower()
                    if target_mac_formatted not in line_lower and target_mac_clean not in line_lower:
                        if not any((target_mac_formatted in b.lower() for b in current_block)):
                            current_block.append(line)
                            if len(current_block) > 5:
                                current_block.pop(0)
                            continue
                _state['total_pkts'] += 1
                if tool_type == 'btmon':
                    if line.startswith('> HCI Event') or line.startswith('< HCI Command') or line.startswith('= Note') or line.startswith('@'):
                        _log(f'🔹 {line}')
                    elif 'LE Advertising Report' in line or 'ADV_IND' in line:
                        _log(f'📢 {line}')
                    elif 'ATT:' in line or 'GATT' in line or 'Handle:' in line:
                        _log(f'🔑 {line}')
                    elif 'ACL Data RX' in line or 'ACL Data TX' in line:
                        _log(f'📦 {line}')
                    else:
                        _log(line)
                else:
                    _log(line)
        except Exception as e:
            _state['last_error'] = str(e)
            _log(f'❌ Sniffer error: {e}')
        finally:
            _state['sniffing'] = False
            if _sniff_process:
                try:
                    _sniff_process.terminate()
                except Exception:
                    pass
                _sniff_process = None
            _log('🛑 BLE Sniffer stopped.')
    _sniff_thread = threading.Thread(target=_worker, daemon=True)
    _sniff_thread.start()
    return {'status': 'started', 'adapter': adapter, 'target': target_mac}

def stop_ble_sniffer() -> dict:
    global _sniff_process
    _state['sniffing'] = False
    if _sniff_process:
        try:
            _sniff_process.terminate()
        except Exception:
            pass
        _sniff_process = None
    return {'status': 'stopped', 'total_pkts': _state['total_pkts']}

def export_ble_sniffer_log() -> str:
    lines = ['timestamp,raw_ble_hci_event']
    for entry in _state['log']:
        clean = entry.replace('"', '""')
        lines.append(f'"{clean}"')
    return '\n'.join(lines)

def get_state() -> dict:
    return {**_state, 'log_tail': _state['log'][-50:]}

def is_sniffing() -> bool:
    return _state['sniffing']
