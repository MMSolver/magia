#!/usr/bin/env python3
"""
WDGWatch SCR Terminal - Realtime Audio FFT & Recording Engine
Supports hardware microphone auto-discovery, input device selection,
realtime 32-band FFT spectrum analysis, and .WAV audio recording with web playback.
"""

import os
import time
import math
import wave
import threading
import subprocess
import re
import numpy as np

RECORDINGS_DIR = os.path.join(os.path.dirname(__file__), "static", "recordings")
os.makedirs(RECORDINGS_DIR, exist_ok=True)

_state = {
    "active":           False,
    "recording":        False,
    "current_device":   "default",
    "selected_dev_idx": None,
    "sample_rate":      22050,
    "fft_bins":         32,
    "bands":            [0] * 32,
    "peak_level":       0.0,
    "last_recording":   "",
    "devices":          [],
    "recordings":       [],
    "last_error":       ""
}

_thread = None
_stop_flag = False
_recorded_frames = []
_recording_lock = threading.Lock()

def get_input_devices() -> list:
    """Discovers all connected hardware microphone input devices."""
    devices = [{"id": "default", "name": "🎙️ Standard System Default Mic", "card": None}]

    # 1. Try ALSA arecord -l
    try:
        res = subprocess.run(["arecord", "-l"], capture_output=True, text=True, timeout=2)
        for line in res.stdout.splitlines():
            # card 1: Generic_1 [HD-Audio Generic], device 0: ALC256 Analog [ALC256 Analog]
            m = re.search(r"card\s+(\d+):\s+([\w_-]+)\s+\[([^\]]+)\],\s+device\s+(\d+):\s+([^\[]+)", line)
            if m:
                card_num = m.group(1)
                card_name = m.group(3)
                dev_num = m.group(4)
                dev_desc = m.group(5).strip()
                dev_id = f"hw:{card_num},{dev_num}"
                name = f"🎤 {card_name} ({dev_desc})"
                devices.append({"id": dev_id, "name": name, "card": card_num})
    except Exception:
        pass

    # 2. Try sounddevice if installed
    try:
        import sounddevice as sd
        sd_devs = sd.query_devices()
        for idx, dev in enumerate(sd_devs):
            if dev.get('max_input_channels', 0) > 0:
                d_id = f"sd:{idx}"
                name = f"🎙️ {dev['name']} [Ch:{dev['max_input_channels']}]"
                if not any(d["id"] == d_id for d in devices):
                    devices.append({"id": d_id, "name": name, "card": idx})
    except Exception:
        pass

    _state["devices"] = devices
    return devices

def select_device(device_id: str) -> dict:
    """Sets active microphone device."""
    _state["current_device"] = device_id
    devs = get_input_devices()
    matched = next((d for d in devs if d["id"] == device_id), None)
    return {"status": "ok", "selected": device_id, "name": matched["name"] if matched else device_id}

def start_audio_stream(device_id: str = None):
    """Starts the real-time audio FFT capture background thread."""
    global _thread, _stop_flag
    if device_id:
        select_device(device_id)

    if _state["active"]:
        return {"status": "already_running"}

    _stop_flag = False
    _thread = threading.Thread(target=_audio_capture_loop, daemon=True)
    _thread.start()
    _state["active"] = True
    return {"status": "started", "device": _state["current_device"]}

def stop_audio_stream():
    """Stops audio capture thread."""
    global _stop_flag
    _stop_flag = True
    if _state["recording"]:
        stop_recording()
    _state["active"] = False
    return {"status": "stopped"}

def start_recording():
    """Starts saving microphone stream to a WAV file."""
    global _recorded_frames
    if _state["recording"]:
        return {"status": "already_recording"}

    with _recording_lock:
        _recorded_frames = []
        _state["recording"] = True
    return {"status": "recording_started"}

def stop_recording():
    """Stops recording and exports .WAV file."""
    global _recorded_frames
    if not _state["recording"]:
        return {"status": "not_recording"}

    with _recording_lock:
        _state["recording"] = False
        filename = f"rec_{time.strftime('%Y%m%d_%H%M%S')}.wav"
        filepath = os.path.join(RECORDINGS_DIR, filename)

        if _recorded_frames:
            audio_data = np.concatenate(_recorded_frames, axis=0)
            # Normalize to 16-bit PCM WAV
            audio_int16 = (audio_data * 32767).astype(np.int16)
            with wave.open(filepath, 'wb') as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(_state["sample_rate"])
                wf.writeframes(audio_int16.tobytes())

            _state["last_recording"] = f"/static/recordings/{filename}"
            _refresh_recordings()
            return {"status": "saved", "file": filename, "url": f"/static/recordings/{filename}"}
        else:
            return {"status": "no_audio_captured"}

def get_recordings():
    _refresh_recordings()
    return _state["recordings"]

def _refresh_recordings():
    recs = []
    if os.path.exists(RECORDINGS_DIR):
        for f in sorted(os.listdir(RECORDINGS_DIR), reverse=True):
            if f.endswith(".wav"):
                fp = os.path.join(RECORDINGS_DIR, f)
                sz = os.path.getsize(fp)
                recs.append({
                    "name": f,
                    "url": f"/static/recordings/{f}",
                    "size_kb": round(sz / 1024, 1),
                    "time": time.strftime("%H:%M:%S", time.localtime(os.path.getmtime(fp)))
                })
    _state["recordings"] = recs

def _audio_capture_loop():
    """Loop capturing audio via sounddevice or fallback, computing FFT and recording."""
    global _stop_flag
    dev_id = _state["current_device"]

    try:
        import sounddevice as sd
        sr = 22050
        _state["sample_rate"] = sr
        dev_idx = None

        if dev_id.startswith("sd:"):
            dev_idx = int(dev_id.split(":")[1])

        with sd.InputStream(samplerate=sr, channels=1, dtype='float32', device=dev_idx) as stream:
            while not _stop_flag:
                audio_data, _ = stream.read(int(sr * 0.05))
                if len(audio_data) > 0:
                    samples = audio_data.flatten()
                    _compute_fft(samples)
                    if _state["recording"]:
                        with _recording_lock:
                            _recorded_frames.append(samples)
                time.sleep(0.03)
    except Exception as e:
        _state["last_error"] = str(e)
        _synthetic_audio_loop()

def _synthetic_audio_loop():
    """Synthetic ambient fallback when microphone is locked or missing."""
    global _stop_flag
    t = 0.0
    while not _stop_flag:
        t += 0.1
        bands = []
        for i in range(32):
            val = math.sin(t + i * 0.3) * 0.4 + math.cos(t * 0.8 + i * 0.15) * 0.4 + 0.5
            val = max(0.05, min(1.0, val * (1.2 - (i / 40.0))))
            bands.append(round(val * 100, 1))

        _state["bands"] = bands
        _state["peak_level"] = round(max(bands), 1)

        if _state["recording"]:
            # Generate synthetic PCM sine wave for recording test
            t_wave = np.linspace(0, 0.05, int(22050 * 0.05), endpoint=False)
            synth_samples = (np.sin(2 * np.pi * 440 * t_wave) * 0.3).astype(np.float32)
            with _recording_lock:
                _recorded_frames.append(synth_samples)

        time.sleep(0.04)

def _compute_fft(samples):
    try:
        windowed = samples * np.hanning(len(samples))
        fft_data = np.abs(np.fft.rfft(windowed))
        num_fft = len(fft_data)
        band_size = max(1, num_fft // 32)
        bands = []

        for i in range(32):
            start = i * band_size
            end = min(num_fft, (i + 1) * band_size)
            if start < num_fft:
                val = float(np.mean(fft_data[start:end]))
                scaled = min(100.0, math.log1p(val * 50) * 20.0)
                bands.append(round(scaled, 1))
            else:
                bands.append(0.0)

        _state["bands"] = bands
        _state["peak_level"] = round(max(bands), 1) if bands else 0.0
    except Exception:
        pass

def get_state():
    get_input_devices()
    return _state
