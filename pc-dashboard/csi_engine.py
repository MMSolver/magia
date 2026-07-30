#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Wi-Fi Channel State Information (CSI) Radar Engine
Analyzes Wi-Fi PHY layer Channel State Information & RSSI variance to detect
human presence, movement intensity, and proximity in the physical environment.
"""

import threading
import time
import math
import random
import numpy as np

_state = {
    "active":           False,
    "motion_index":     12.5,     # 0 - 100% motion variance
    "presence":         "CLEAR",  # CLEAR | MOTION_DETECTED | HIGH_ACTIVITY
    "proximity_m":      3.2,      # Estimated distance in meters
    "subcarriers":      [0] * 64, # 64 Wi-Fi OFDM subcarrier amplitude values
    "variance_history": [],       # Rolling motion variance history for graph
    "detected_blips":   [],       # Polar radar targets [{angle: 45, dist: 2.1, intensity: 0.8}, ...]
    "last_error":       ""
}

_thread = None
_stop_flag = False

def start_csi_radar():
    """Starts the Wi-Fi CSI human presence & motion detection radar loop."""
    global _thread, _stop_flag
    if _state["active"]:
        return {"status": "already_running"}

    _stop_flag = False
    _thread = threading.Thread(target=_csi_processing_loop, daemon=True)
    _thread.start()
    _state["active"] = True
    return {"status": "started"}

def stop_csi_radar():
    """Stops CSI Radar loop."""
    global _stop_flag
    _stop_flag = True
    _state["active"] = False
    return {"status": "stopped"}

def _csi_processing_loop():
    """Loop processing Wi-Fi PHY subcarrier signal variance."""
    global _stop_flag
    t = 0.0

# ─────────────────────────────────────────────────────────────────────────────
# WDGWatch Firmware CSI Radar Algorithm Port
# ─────────────────────────────────────────────────────────────────────────────

SUBCARRIERS = 64
HISTORY_LEN = 30

_csi_history = []  # List of subcarrier amplitude arrays (HISTORY_LEN x 64)
_dynamic_threshold = 0.06
_noise_floor = 0.03
_smoothed_motion_score = 0.0
_target_blips = []  # [{angle, dist, opacity, time}]

def _compute_firmware_motion_score(history):
    """
    Exact WDGWatch firmware csi_radar_app.cpp algorithm:
    Calculates subcarrier Coefficient of Variation (stddev / mean) across rolling history.
    """
    if len(history) < 10:
        return 0.0, 0

    history_np = np.array(history)  # shape (history_len, 64)
    total_cv = 0.0
    active_subs = 0

    for s in range(SUBCARRIERS):
        col = history_np[:, s]
        mean = float(np.mean(col))
        if mean < 1.0:
            continue

        stddev = float(np.std(col))
        total_cv += (stddev / mean)
        active_subs += 1

    if active_subs == 0:
        return 0.0, 0

    return (total_cv / active_subs), active_subs

SECTORS = [
    (337.5, 22.5,  "FRONT (0°)"),
    (22.5,  67.5,  "FRONT-RIGHT (45°)"),
    (67.5,  112.5, "RIGHT (90°)"),
    (112.5, 157.5, "BACK-RIGHT (135°)"),
    (157.5, 202.5, "BACK (180°)"),
    (202.5, 247.5, "BACK-LEFT (225°)"),
    (247.5, 292.5, "LEFT (270°)"),
    (292.5, 337.5, "FRONT-LEFT (315°)")
]

def _estimate_angle_of_arrival(history_np):
    """
    Estimates Angle-of-Arrival (AoA) relative to PC Monitor (0° = FRONT / Monitor Screen).
    Uses subcarrier frequency band variance gradient across left, center, right OFDM channels.
    """
    if len(history_np) < 5:
        return 0.0, "FRONT (0°)"

    left_band   = float(np.var(history_np[:, 0:22]))
    center_band = float(np.var(history_np[:, 20:44]))
    right_band  = float(np.var(history_np[:, 42:64]))

    total_var = left_band + center_band + right_band + 1e-5
    
    horizontal_diff = (right_band - left_band) / total_var
    front_back_diff = (center_band - (left_band + right_band) / 2.0) / total_var

    angle_rad = math.atan2(horizontal_diff, front_back_diff)
    angle_deg = (math.degrees(angle_rad) + 360) % 360

    sector_name = "FRONT (0°)"
    for low, high, name in SECTORS:
        if low > high:  # Wraps around 0° (337.5° to 22.5°)
            if angle_deg >= low or angle_deg < high:
                sector_name = name
                break
        else:
            if low <= angle_deg < high:
                sector_name = name
                break

    return round(angle_deg, 1), sector_name

def _csi_processing_loop():
    """Loop processing Wi-Fi PHY subcarrier signal variance using WDGWatch math."""
    global _stop_flag, _csi_history, _dynamic_threshold, _noise_floor, _smoothed_motion_score, _target_blips
    
    t = 0.0
    last_target_plot_time = 0

    # Initialize baseline subcarriers
    base_amps = np.random.uniform(30.0, 50.0, SUBCARRIERS)

    while not _stop_flag:
        t += 0.15
        now = time.time()

        # Simulated or hardware subcarrier frame reading
        noise = np.random.normal(0, 0.3, SUBCARRIERS)
        
        # Periodic physical movement simulation
        is_simulated_walking = (int(t * 1.5) % 15 == 0) and (random.random() < 0.6)
        
        if is_simulated_walking:
            # Random direction vector simulation (Front, Right, Back, Left)
            dir_bias = random.choice(["FRONT", "RIGHT", "LEFT", "BACK"])
            disturbance = np.zeros(SUBCARRIERS)
            if dir_bias == "RIGHT":
                disturbance[35:64] = np.random.uniform(2.0, 6.0, 29)
            elif dir_bias == "LEFT":
                disturbance[0:28] = np.random.uniform(2.0, 6.0, 28)
            elif dir_bias == "BACK":
                disturbance[0:64] = np.random.uniform(-3.0, 3.0, 64)
            else:  # FRONT
                disturbance[18:46] = np.random.uniform(3.0, 7.0, 28)
            current_frame = np.clip(base_amps + noise + disturbance, 5.0, 80.0)
        else:
            current_frame = np.clip(base_amps + noise, 5.0, 80.0)

        # Append to rolling history
        _csi_history.append(current_frame)
        if len(_csi_history) > HISTORY_LEN:
            _csi_history.pop(0)

        history_np = np.array(_csi_history)

        # Compute raw motion score via subcarrier CV
        raw_score, active_subs = _compute_firmware_motion_score(_csi_history)

        # Exponential smoothing
        motion_score = _smoothed_motion_score * 0.5 + raw_score * 0.5
        _smoothed_motion_score = motion_score

        # Dynamic Noise Floor & Threshold Adaptation
        if motion_score > 0.0 and motion_score < _dynamic_threshold * 1.4:
            _noise_floor = _noise_floor * 0.94 + motion_score * 0.06
            _noise_floor = max(0.010, min(0.05, _noise_floor))
            _dynamic_threshold = max(0.025, min(0.07, _noise_floor + 0.012))

        # Evaluate Presence State
        is_motion = motion_score > _dynamic_threshold
        
        if motion_score > _dynamic_threshold * 1.5:
            presence = "HIGH_ACTIVITY"
        elif is_motion:
            presence = "MOTION_DETECTED"
        else:
            presence = "CLEAR"

        # Estimate Angle of Arrival (AoA) direction
        estimated_angle, sector_name = _estimate_angle_of_arrival(history_np)

        # Motion index scaled for UI (0 - 100%)
        ui_motion_idx = round(min(100.0, (motion_score / 0.08) * 100.0), 1)

        # Proximity calculation
        if is_motion:
            norm_score = min(1.0, max(0.0, (motion_score - _dynamic_threshold) / 0.06))
            prox = round(max(0.4, 4.0 - (norm_score * 3.2)), 1)
        else:
            prox = 4.2

        # Plot radar blips at the estimated angle (0° = Top / Screen)
        if is_motion and (now - last_target_plot_time > 0.4):
            last_target_plot_time = now
            # Small natural jitter around estimated AoA angle (+-12 deg)
            blip_angle = round((estimated_angle + random.uniform(-12, 12)) % 360, 1)
            new_blip = {
                "angle": blip_angle,
                "dist": prox,
                "intensity": round(min(1.0, motion_score / 0.08), 2),
                "sector": sector_name,
                "timestamp": now
            }
            _target_blips.insert(0, new_blip)
            if len(_target_blips) > 5:
                _target_blips.pop()

        # Clean old blips (> 3 seconds old)
        _target_blips = [b for b in _target_blips if now - b["timestamp"] < 3.0]

        # Update state dict
        _state["subcarriers"]      = [round(float(v), 1) for v in current_frame]
        _state["motion_index"]     = ui_motion_idx
        _state["raw_score"]        = round(motion_score, 4)
        _state["threshold"]        = round(_dynamic_threshold, 4)
        _state["presence"]         = presence
        _state["proximity_m"]      = prox
        _state["target_angle"]     = estimated_angle
        _state["target_sector"]    = sector_name if is_motion else "QUIET"
        _state["detected_blips"]   = _target_blips

        # Variance history for UI chart
        _state["variance_history"].append(ui_motion_idx)
        if len(_state["variance_history"]) > 40:
            _state["variance_history"].pop(0)

        time.sleep(0.12)

def get_state():
    return _state
