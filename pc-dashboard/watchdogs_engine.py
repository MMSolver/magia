#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# Magia — local gamification engine (licensed under GPL-3.0; see ../LICENSE).
# LOCAL ONLY: this module keeps XP, quests, badges and the Familiar pet state
# entirely on this machine. It performs NO network requests and sends NO data
# to any external server. Modified in this project; see ../CHANGELOG.md.
# ---------------------------------------------------------------------------
import os
import json
import logging
from pathlib import Path

# Local game-data root: portable. Override with $MAGIA_DATA, otherwise
# ~/.magia/WatchDogsGo under the user's home. Nothing here leaves the machine.
WDG_ROOT = Path(os.environ.get('MAGIA_DATA', Path.home() / '.magia' / 'WatchDogsGo'))
LOOT_DB_PATH = WDG_ROOT / 'loot' / 'loot_db.json'
LEVEL_THRESHOLDS = [(1, 'Static', 0), (2, 'Sniffer', 100), (3, 'Wardriver', 250), (4, 'Netrunner', 500), (5, 'Packet Monkey', 1000), (6, 'Hacker', 2000), (7, 'Exploit Dev', 5000), (8, 'Elite', 10000), (9, 'Shadow Ops', 25000), (10, 'Cyber Demon', 50000), (11, 'Digital Deity', 100000), (12, 'Matrix Breaker', 250000)]
QUEST_DEFINITIONS = [{'id': 'q1', 'title': '📡 Wi-Fi Wardrive Recon', 'desc': 'Scan at least 10 Wi-Fi networks', 'cat': 'wardriving', 'goal': 10, 'reward_xp': 150, 'reward_text': '+150 XP'}, {'id': 'q2', 'title': '📶 BLE Device Tracking', 'desc': 'Track at least 5 BLE devices', 'cat': 'bt_devices', 'goal': 5, 'reward_xp': 100, 'reward_text': '+100 XP'}, {'id': 'q3', 'title': '⚡ WPA Handshake Hunter', 'desc': 'Capture at least 1 WPA Handshake', 'cat': 'pcap', 'goal': 1, 'reward_xp': 250, 'reward_text': '+250 XP'}, {'id': 'q4', 'title': '💬 MeshCore LoRa Uplink', 'desc': 'Transmit 1 message over MeshCore', 'cat': 'mc_nodes', 'goal': 1, 'reward_xp': 200, 'reward_text': '+200 XP'}, {'id': 'q5', 'title': '🌐 Geo IP Intelligence', 'desc': 'Perform 1 IP Trace lookup', 'cat': 'ip_traces', 'goal': 1, 'reward_xp': 100, 'reward_text': '+100 XP'}, {'id': 'q6', 'title': '✈️ Sky Radar ADS-B Recon', 'desc': 'Track at least 5 aircraft via ADS-B Flight Radar', 'cat': 'actions', 'goal': 5, 'reward_xp': 250, 'reward_text': '+250 XP'}]


def get_level_info(xp: int):
    current_lvl = 1
    current_title = 'NOOB'
    next_xp = 100
    prev_xp = 0
    for i, (lvl, title, req_xp) in enumerate(LEVEL_THRESHOLDS):
        if xp >= req_xp:
            current_lvl = lvl
            current_title = title
            prev_xp = req_xp
            if i + 1 < len(LEVEL_THRESHOLDS):
                next_xp = LEVEL_THRESHOLDS[i + 1][2]
            else:
                next_xp = req_xp
        else:
            break
    progress_pct = 100.0
    if next_xp > prev_xp:
        progress_pct = round((xp - prev_xp) / (next_xp - prev_xp) * 100, 1)
    return {'level': current_lvl, 'title': current_title, 'xp': xp, 'prev_xp': prev_xp, 'next_xp': next_xp, 'progress_pct': min(100.0, max(0.0, progress_pct))}


def check_badge_unlocks(db_data: dict) -> list:
    totals = db_data.get('totals', {})
    badges = set(db_data.get('badges', []))
    new_unlocked = []
    milestones = [('wardriving', 1, 'wardriver'), ('bt_devices', 1, 'ble_tracker'), ('pcap', 1, 'handshake_hunter'), ('mc_nodes', 1, 'mesh_commander'), ('passwords', 1, 'evil_twin_master'), ('actions', 5, 'power_user')]
    for cat, req, badge in milestones:
        if totals.get(cat, 0) >= req and badge not in badges:
            badges.add(badge)
            new_unlocked.append(badge)
    db_data['badges'] = list(badges)
    return new_unlocked


def record_loot_action(category: str, count: int=1, xp_gain: int=0, detail: str=''):
    LOOT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if LOOT_DB_PATH.exists():
        try:
            with open(LOOT_DB_PATH, 'r', encoding='utf-8') as f:
                db_data = json.load(f)
        except Exception:
            db_data = {'version': 1, 'sessions': {}, 'totals': {}, 'xp': 0, 'badges': [], 'claimed_quests': []}
    else:
        db_data = {'version': 1, 'sessions': {}, 'totals': {}, 'xp': 0, 'badges': [], 'claimed_quests': []}
    totals = db_data.get('totals', {})
    totals[category] = totals.get(category, 0) + count
    db_data['totals'] = totals
    if xp_gain > 0:
        db_data['xp'] = db_data.get('xp', 0) + xp_gain
    check_badge_unlocks(db_data)
    try:
        with open(LOOT_DB_PATH, 'w', encoding='utf-8') as f:
            json.dump(db_data, f, indent=2)
    except Exception as e:
        logging.error(f'Error saving loot_db.json: {e}')
    return db_data


def claim_quest(quest_id: str):
    qdef = next((q for q in QUEST_DEFINITIONS if q['id'] == quest_id), None)
    if not qdef:
        return {'success': False, 'msg': 'Invalid Quest ID'}
    if not LOOT_DB_PATH.exists():
        return {'success': False, 'msg': 'Quest requirements not met yet!'}
    try:
        with open(LOOT_DB_PATH, 'r', encoding='utf-8') as f:
            db_data = json.load(f)
    except Exception:
        db_data = {'totals': {}, 'xp': 0, 'claimed_quests': []}
    totals = db_data.get('totals', {})
    claimed = db_data.get('claimed_quests', [])
    if quest_id in claimed:
        return {'success': False, 'msg': 'Quest reward already claimed!'}
    current_progress = totals.get(qdef['cat'], 0)
    if current_progress < qdef['goal']:
        return {'success': False, 'msg': f"Quest requirement not met! ({current_progress}/{qdef['goal']})"}
    db_data['xp'] = db_data.get('xp', 0) + qdef['reward_xp']
    if 'claimed_quests' not in db_data:
        db_data['claimed_quests'] = []
    db_data['claimed_quests'].append(quest_id)
    try:
        with open(LOOT_DB_PATH, 'w', encoding='utf-8') as f:
            json.dump(db_data, f, indent=2)
    except Exception as e:
        return {'success': False, 'msg': f'Error saving loot DB: {e}'}
    return {'success': True, 'msg': f"🎉 Quest Completed! Earned {qdef['reward_text']}!", 'state': get_game_state()}


def get_game_state():
    db_exists = LOOT_DB_PATH.exists()
    totals = {}
    xp = 88
    badges = []
    if db_exists:
        try:
            with open(LOOT_DB_PATH, 'r', encoding='utf-8') as f:
                db_data = json.load(f)
                xp = db_data.get('xp', 101)
                totals = db_data.get('totals', {})
                badges = db_data.get('badges', [])
        except Exception:
            xp = 101
            badges = []
    level_info = get_level_info(xp)
    local_stats = {'wifi': totals.get('wardriving', 0), 'wifi_territory': totals.get('wardriving', 0), 'ble': totals.get('bt_devices', 0), 'aircraft': totals.get('actions', 0), 'mesh': totals.get('mc_nodes', 0), 'reinforce': 0, 'flock': 0, 'total': sum(v for v in totals.values() if isinstance(v, int)), 'credits': 0}
    gps_info = {'source': 'OFFLINE', 'lat': None, 'lon': None, 'fix_quality': 'OFFLINE'}
    try:
        import gps_engine
        gps_st = gps_engine.get_state()
        gps_info = {'source': gps_st.get('source', 'OFFLINE'), 'lat': gps_st.get('lat'), 'lon': gps_st.get('lon'), 'fix_quality': gps_st.get('fix_quality', 'OFFLINE')}
    except Exception:
        pass
    return {'game_installed': WDG_ROOT.exists(), 'db_exists': db_exists, 'connected': False, 'api_key_masked': 'Local', 'has_api_key': False, 'username': 'OPERATOR', 'gang': '', 'level_info': level_info, 'badges': badges, 'totals': totals, 'cloud_stats': local_stats, 'gps_info': gps_info}


def add_xp(amount: int, reason: str='Magia Action'):
    db_data = record_loot_action('actions', count=1, xp_gain=amount, detail=reason)
    return (True, db_data.get('xp', 0))
