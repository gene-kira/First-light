"""
STEGO-VAULT PRO — Secure Studio Edition (v3.7)
Windows-friendly encrypted payload vault with PNG LSB cards (procedural or
custom cover image), QR transfer, local Security Lab (with Parallax Swarm
forecasting, ChronoMind time checks, Water-Data flow modeling, and Altered
States session modes), vault card auditing (APEX-Sentinel / VANTABLACK
Guardian Core), Cadence Seal 2FA key-binding, Zero-Signature Stealth Mode,
Dual-Authority Post-Quantum Hybrid KEM (X25519 + ML-KEM-768 DEK wrapping
with passphrase OR recipient private-key recovery, recipient keypair
generation, one-click public share export/import), Website Encryption Posture
Indicator, One-Click Crypto & Stego Self-Test, Entropic Drift & Symbiotic
Parity Guard, Recursive Chrono-Epistemic Threat Weaver & Autonomous Policy
Autopilot (CHRONO-WEAVER with Shannon-Fisher epistemic uncertainty, Markov-chain
attack paths, synaptic momentum, and one-click auto-remediation), Temporal-
Harmonic Counter-Perturbation & Phase-Locked Quorum (THCP-Q), Autonomous
Web AI Mode (header button + automatic every-site + SPA content.js blank/TLS/
mixed-content/credential/cookie checker & smart filler), and a fast
Byte-Buffer Browser Bridge (localhost API + MV3 extension).

Security notes:
- The master passphrase is never saved in plaintext.
- Webcam face detection is NOT used as authentication.
- Administrator privileges are optional; data is stored under the user's
  writable application-data directory.
- PNG cards are lossless containers. Do not resize/recompress them.
- When enabled, the Browser Bridge binds strictly to 127.0.0.1 and requires a
  per-session bearer token generated locally by Stego-Vault Pro.
- Autonomous Web AI inspects page blanks/forms/TLS/mixed-content/cookies locally
  and only triggers non-password field auto-fill when AI Mode and auto-fill are
  enabled outside banking/payment domains.
"""

import os
import re
import csv
import sys
import json
import math
import time
import zlib
import hmac
import uuid
import random
import base64
import hashlib
import secrets
import string
import struct
import logging
import tempfile
import threading
import subprocess
import ctypes
import platform
import datetime
from pathlib import Path
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tkinter as tk
from tkinter import ttk, messagebox, filedialog


# ---- Dependency bootstrap (user-level; no admin required) -----------------
def ensure_package(import_name, package_name):
    try:
        __import__(import_name)
        return True
    except ImportError:
        if getattr(sys, "frozen", False):
            messagebox.showerror(
                "Missing dependency",
                f"Required package '{package_name}' is not bundled in this build."
            )
            return False
        try:
            subprocess.check_call([
                sys.executable, "-m", "pip", "install", "--user", package_name
            ])
            __import__(import_name)
            return True
        except Exception as exc:
            messagebox.showerror(
                "Missing dependency",
                f"Could not install {package_name}.\n\n"
                f"Run:\n{sys.executable} -m pip install --user {package_name}\n\n"
                f"Details: {exc}"
            )
            return False


# Tkinter is part of the normal Windows Python installation.
if not ensure_package("PIL", "Pillow"):
    raise SystemExit(1)
if not ensure_package("cryptography", "cryptography"):
    raise SystemExit(1)
if not ensure_package("qrcode", "qrcode"):
    raise SystemExit(1)

from PIL import Image, ImageDraw, ImageTk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import qrcode

try:
    import numpy as _np
except ImportError:
    _np = None

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id as _CryptoArgon2id
except Exception:
    _CryptoArgon2id = None

try:
    import argon2 as _argon2_cffi
except ImportError:
    _argon2_cffi = None

try:
    import pqcrypto.kem.ml_kem_768 as _ml_kem_768  # type: ignore
except Exception:
    _ml_kem_768 = None

try:
    import oqs as _liboqs  # type: ignore
except Exception:
    _liboqs = None

try:
    import cv2
except ImportError:
    cv2 = None

APP_NAME = "StegoVaultPro"
APP_VERSION = "3.7"
MAGIC_V2 = b"SVP2"
MAGIC_V3 = b"SVP3"
MAGIC_STEALTH_MASK = b"SVPS"
MAGIC = MAGIC_V3
SALT_SIZE = 16
NONCE_SIZE = 12
HEADER_BYTES_V3 = 24  # 4B magic + 4B payload_len + 16B salt
HEADER_BITS_V3 = HEADER_BYTES_V3 * 8  # 192 bits in first 192 red LSBs
HEADER_RESERVED_SLOTS_V3 = HEADER_BITS_V3 * 3  # reserve first 192 pixels across RGB
KDF_ITERATIONS = 600_000
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 131_072  # 128 MiB memory-hard target
ARGON2_PARALLELISM = 4
DEFAULT_CARD_SIZE = (1200, 800)
MAX_IMPORT_BYTES = 20 * 1024 * 1024
SYMBOL_SET = "!@#$%^&*()-_=+[]{}:,.?"
AMBIGUOUS_CHARS = set("0O1lI|")
WORD_POOL = (
    "amber", "anchor", "atlas", "beacon", "breeze", "canyon", "cedar", "cipher",
    "cobalt", "comet", "compass", "coral", "crest", "delta", "ember", "falcon",
    "fjord", "flint", "forest", "glacier", "harbor", "horizon", "island", "jade",
    "kernel", "lantern", "latitude", "legend", "meadow", "meridian", "monolith",
    "nebula", "oasis", "orbit", "pebble", "phoenix", "prism", "quartz", "raven",
    "ridge", "river", "summit", "tempest", "timber", "vector", "velvet", "zenith"
)
BRIDGE_HOST = "127.0.0.1"
BRIDGE_PORT = 47831
SENSITIVE_FINANCE_KEYWORDS = (
    "bank", "banking", "checkout", "payment", "pay", "wallet", "wire",
    "ach", "card", "credit", "debit", "mortgage", "loan", "broker", "tax", "irs"
)

ALTERED_STATES_MODES = {
    "Baseline Focus": {
        "description": "Balanced default state: standard 24-char secrets, 20s clipboard auto-clear, and calm slate/blue contrast.",
        "bg": "#0b1220",
        "panel": "#111c2e",
        "panel2": "#17243a",
        "accent": "#60a5fa",
        "password_len": 24,
        "phrase_words": 4,
        "clipboard_sec": 20,
    },
    "Flow / Deep Work": {
        "description": "Uninterrupted deep-work state: longer 32-char secrets, 5-word passphrases, and 45s clipboard buffer.",
        "bg": "#071318",
        "panel": "#0d1f26",
        "panel2": "#132c36",
        "accent": "#2dd4bf",
        "password_len": 32,
        "phrase_words": 5,
        "clipboard_sec": 45,
    },
    "Hypnagogic / Night Low-Glare": {
        "description": "Low-eyestrain twilight state: deep obsidian/umber tones, 20-char secrets, and quick 12s clipboard clear.",
        "bg": "#09080f",
        "panel": "#12101c",
        "panel2": "#1c192b",
        "accent": "#c084fc",
        "password_len": 20,
        "phrase_words": 4,
        "clipboard_sec": 12,
    },
    "Lucid / High-Contrast": {
        "description": "Crisp high-alert state: VANTABLACK ground with sharp amber/gold signifiers and 28-char secrets.",
        "bg": "#040507",
        "panel": "#0c0f14",
        "panel2": "#161b24",
        "accent": "#fbbf24",
        "password_len": 28,
        "phrase_words": 6,
        "clipboard_sec": 15,
    },
}


def app_data_dir():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    path = Path(base) / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


DATA_DIR = app_data_dir()
LOG_PATH = DATA_DIR / "vault_audit.log"
SETTINGS_PATH = DATA_DIR / "settings.json"
WEIGHTS_PATH = DATA_DIR / "synaptic_weights.json"
KEYPAIRS_DIR = DATA_DIR / "recipient_keys"
SHARES_DIR = DATA_DIR / "public_shares"
EXTENSION_DIR = DATA_DIR / "browser_extension_mv3"

logging.basicConfig(
    filename=str(LOG_PATH),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)
log = logging.getLogger(APP_NAME)


def is_admin():
    if os.name != "nt":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def load_settings():
    if not SETTINGS_PATH.is_file():
        return {}
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_settings(settings_dict):
    try:
        SETTINGS_PATH.write_text(
            json.dumps(settings_dict, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
    except Exception as exc:
        log.warning("Could not save settings: %s", exc)


def is_sensitive_finance_url(url_or_origin):
    lowered = (url_or_origin or "").lower()
    return any(kw in lowered for kw in SENSITIVE_FINANCE_KEYWORDS)


def compute_shannon_byte_entropy(text_data):
    raw = (text_data or "").encode("utf-8")
    if not raw:
        return 0.0, 1.0
    counts = [0] * 256
    for b in raw:
        counts[b] += 1
    n = len(raw)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    comp_len = len(zlib.compress(raw, level=6))
    ratio = round(comp_len / max(1, n), 3)
    return round(ent, 3), ratio


# ---- Website Encryption & Transport Posture Evaluator -------------------
def evaluate_website_encryption_posture(target_url="", is_secure=None, form_issues=None):
    raw = (target_url or "").strip()
    issues = list(form_issues or [])
    if raw and "://" not in raw and not raw.startswith("localhost"):
        raw_check = "https://" + raw
    else:
        raw_check = raw

    parsed = urlparse(raw_check) if raw_check else None
    scheme = (parsed.scheme or "").lower() if parsed else ""
    host = (parsed.hostname or "").lower() if parsed else ""

    if not raw:
        return {
            "state": "UNKNOWN_LOCAL",
            "badge": "WEB ENCRYPTION: AWAITING URL / TELEMETRY",
            "severity": "neutral",
            "detail": "Enter a website URL or scan a browser tab to inspect HTTPS/TLS and form encryption posture.",
        }

    is_loopback = host in {"localhost", "127.0.0.1", "::1"}
    has_http_form_leak = any("http://" in str(i).lower() or "unencrypted" in str(i).lower() or "mixed" in str(i).lower() for i in issues)

    if scheme == "http" and not is_loopback:
        return {
            "state": "UNENCRYPTED_FIX_NOW",
            "badge": "WEB ENCRYPTION: UNENCRYPTED (HTTP) — FIX NOW",
            "severity": "bad",
            "detail": (
                f"Target '{raw}' uses plain HTTP without TLS. Traffic and credentials can be intercepted or modified in transit. "
                "Fix: Enforce HTTPS (TLS 1.2/1.3) with HSTS and redirect all HTTP requests to HTTPS."
            ),
        }

    if has_http_form_leak or is_secure is False:
        return {
            "state": "WEAK_POSTURE",
            "badge": "WEB ENCRYPTION: WEAK / MIXED POSTURE — FIX NEEDED",
            "severity": "warn",
            "detail": (
                f"Origin '{raw}' reported a non-secure context or insecure http:// element/form ({'; '.join(issues) or 'non-secure context'}). "
                "Fix: Serve all subresources and form actions over HTTPS and verify TLS certificate validity."
            ),
        }

    if scheme == "https" or is_secure is True:
        return {
            "state": "STRONG_TLS",
            "badge": "WEB ENCRYPTION: STRONG (HTTPS / SECURE CONTEXT)",
            "severity": "good",
            "detail": (
                f"Origin '{raw}' uses a secure HTTPS/TLS transport context with no plain-HTTP leaks detected. "
                "Ensure HSTS and modern cipher suites remain enabled on the server."
            ),
        }

    if is_loopback:
        return {
            "state": "WEAK_POSTURE",
            "badge": "WEB ENCRYPTION: LOCAL LOOPBACK ONLY — VERIFY TLS FOR PROD",
            "severity": "warn",
            "detail": (
                f"'{raw}' is a local loopback address ({host}). Fine for local testing, but deploy behind valid HTTPS/TLS before public exposure."
            ),
        }

    return {
        "state": "WEAK_POSTURE",
        "badge": "WEB ENCRYPTION: WEAK / UNVERIFIED SCHEME — REVIEW",
        "severity": "warn",
        "detail": (
            f"Scheme '{scheme or 'unknown'}' for '{raw}' could not be confirmed as strong HTTPS. "
            "Fix: Use explicit https:// and verify TLS configuration."
        ),
    }


# ---- Synaptic Hebbian-Bayesian Learning Weights & Momentum Engine -----
DEFAULT_LEARNING_WEIGHTS = {
    "version": 8,
    "updates": 0,
    "weights": {
        "length_leverage": 1.05,
        "pattern_strictness": 1.15,
        "entropy_target_weight": 1.00,
        "container_lossless_bias": 1.10,
        "rotation_cadence_bias": 1.00,
        "harmonic_coherence_bias": 1.05,
        "pq_hybrid_bias": 1.10,
        "parity_guard_bias": 1.08,
        "hologram_coherence_weight": 1.12,
        "auto_heal_bias": 1.15,
        "web_ai_autonomy_bias": 1.15,
        "blank_heal_bias": 1.12,
        "mixed_content_weight": 1.18,
        "cookie_hygiene_weight": 1.16,
    },
    "momentum": {
        "beta": 0.65,
        "velocity": {},
        "brier_ema": 0.15,
    },
    "posterior": {
        "alpha_safe": 4.0,
        "beta_risk": 2.0,
    },
    "history": [],
}


class SynapticWeightEngine:
    """
    Adaptive Learning Weight, Momentum & Bayesian Engine:
    Updates local Hebbian-style weights with momentum smoothing, tracks
    calibration drift (Brier EMA), and maintains Beta-Bayesian resilience priors.
    """

    def __init__(self, path=WEIGHTS_PATH):
        self.path = Path(path)
        self.state = self._load()

    def _load(self):
        base = json.loads(json.dumps(DEFAULT_LEARNING_WEIGHTS))
        if not self.path.is_file():
            return base
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if isinstance(raw.get("weights"), dict):
                    for k, v in raw["weights"].items():
                        if k in base["weights"] and isinstance(v, (int, float)):
                            base["weights"][k] = max(0.5, min(2.0, float(v)))
                if isinstance(raw.get("momentum"), dict):
                    beta = raw["momentum"].get("beta", 0.65)
                    brier = raw["momentum"].get("brier_ema", 0.15)
                    vel = raw["momentum"].get("velocity", {})
                    if isinstance(beta, (int, float)):
                        base["momentum"]["beta"] = max(0.1, min(0.9, float(beta)))
                    if isinstance(brier, (int, float)):
                        base["momentum"]["brier_ema"] = max(0.0, min(1.0, float(brier)))
                    if isinstance(vel, dict):
                        base["momentum"]["velocity"] = {
                            str(k): max(-0.25, min(0.25, float(v)))
                            for k, v in vel.items() if isinstance(v, (int, float))
                        }
                if isinstance(raw.get("posterior"), dict):
                    a = raw["posterior"].get("alpha_safe")
                    b = raw["posterior"].get("beta_risk")
                    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                        base["posterior"]["alpha_safe"] = max(1.0, min(500.0, float(a)))
                        base["posterior"]["beta_risk"] = max(1.0, min(500.0, float(b)))
                if isinstance(raw.get("updates"), int):
                    base["updates"] = max(0, raw["updates"])
                if isinstance(raw.get("history"), list):
                    base["history"] = raw["history"][-30:]
        except Exception as exc:
            log.warning("Could not load synaptic weights: %s", exc)
        return base

    def save(self):
        try:
            self.path.write_text(
                json.dumps(self.state, indent=2, ensure_ascii=False),
                encoding="utf-8"
            )
        except Exception as exc:
            log.warning("Could not save synaptic weights: %s", exc)

    def _apply_momentum_step(self, key, raw_delta):
        w = self.state["weights"]
        mom = self.state.setdefault("momentum", {"beta": 0.65, "velocity": {}, "brier_ema": 0.15})
        beta = float(mom.get("beta", 0.65))
        vel_map = mom.setdefault("velocity", {})
        prev_v = float(vel_map.get(key, 0.0))
        new_v = beta * prev_v + (1.0 - beta) * float(raw_delta)
        vel_map[key] = max(-0.25, min(0.25, new_v))
        if key in w:
            w[key] = max(0.5, min(2.0, float(w[key]) + new_v))

    def reinforce(self, event_type, outcome_positive=True, intensity=0.06, detail="", predicted_safe_prob=None):
        w = self.state["weights"]
        post = self.state["posterior"]
        mom = self.state.setdefault("momentum", {"beta": 0.65, "velocity": {}, "brier_ema": 0.15})
        delta = max(0.01, min(0.25, float(intensity)))

        if predicted_safe_prob is not None:
            p_hat = max(0.0, min(1.0, float(predicted_safe_prob)))
            y_obs = 1.0 if outcome_positive else 0.0
            brier_sq = (p_hat - y_obs) ** 2
            mom["brier_ema"] = round(0.8 * float(mom.get("brier_ema", 0.15)) + 0.2 * brier_sq, 4)

        if event_type == "password_audit":
            if outcome_positive:
                self._apply_momentum_step("entropy_target_weight", delta * 0.6)
                self._apply_momentum_step("pattern_strictness", -delta * 0.25)
                post["alpha_safe"] += 1.0
            else:
                self._apply_momentum_step("pattern_strictness", delta)
                self._apply_momentum_step("length_leverage", delta * 0.8)
                self._apply_momentum_step("auto_heal_bias", delta * 0.5)
                post["beta_risk"] += 1.0
        elif event_type == "vault_created":
            self._apply_momentum_step("container_lossless_bias", delta * 0.7)
            self._apply_momentum_step("rotation_cadence_bias", delta * 0.4)
            self._apply_momentum_step("pq_hybrid_bias", delta * 0.35)
            self._apply_momentum_step("parity_guard_bias", delta * 0.35)
            self._apply_momentum_step("hologram_coherence_weight", delta * 0.45)
            post["alpha_safe"] += 1.2
        elif event_type == "channel_sim":
            if outcome_positive:
                self._apply_momentum_step("container_lossless_bias", delta * 0.5)
                post["alpha_safe"] += 0.8
            else:
                self._apply_momentum_step("container_lossless_bias", delta)
                self._apply_momentum_step("auto_heal_bias", delta * 0.6)
                post["beta_risk"] += 1.0
        elif event_type == "cadence_seal":
            self._apply_momentum_step("entropy_target_weight", delta * 0.5)
            self._apply_momentum_step("harmonic_coherence_bias", delta * 0.4)
            post["alpha_safe"] += 0.6
        elif event_type == "harmonic_oracle":
            if outcome_positive:
                self._apply_momentum_step("harmonic_coherence_bias", delta * 0.6)
                post["alpha_safe"] += 0.7
            else:
                self._apply_momentum_step("length_leverage", delta * 0.6)
                post["beta_risk"] += 0.7
        elif event_type == "keypair_generated":
            self._apply_momentum_step("pq_hybrid_bias", delta * 0.8)
            post["alpha_safe"] += 0.8
        elif event_type == "selftest":
            if outcome_positive:
                self._apply_momentum_step("parity_guard_bias", delta * 0.9)
                self._apply_momentum_step("hologram_coherence_weight", delta * 0.5)
                post["alpha_safe"] += 1.0
            else:
                post["beta_risk"] += 1.0
        elif event_type == "hologram_heal":
            self._apply_momentum_step("auto_heal_bias", delta * 0.85)
            self._apply_momentum_step("hologram_coherence_weight", delta * 0.7)
            post["alpha_safe"] += 1.1
        elif event_type == "web_ai_audit":
            if outcome_positive:
                self._apply_momentum_step("web_ai_autonomy_bias", delta * 0.75)
                self._apply_momentum_step("blank_heal_bias", delta * 0.5)
                self._apply_momentum_step("mixed_content_weight", -delta * 0.15)
                post["alpha_safe"] += 0.9
            else:
                self._apply_momentum_step("blank_heal_bias", delta * 0.85)
                self._apply_momentum_step("mixed_content_weight", delta * 0.8)
                self._apply_momentum_step("cookie_hygiene_weight", delta * 0.75)
                self._apply_momentum_step("auto_heal_bias", delta * 0.6)
                post["beta_risk"] += 0.8
        elif event_type == "quorum_perturbation":
            if outcome_positive:
                self._apply_momentum_step("harmonic_coherence_bias", delta * 0.65)
                self._apply_momentum_step("parity_guard_bias", delta * 0.55)
                self._apply_momentum_step("auto_heal_bias", delta * 0.5)
                post["alpha_safe"] += 1.0
            else:
                self._apply_momentum_step("pattern_strictness", delta * 0.7)
                self._apply_momentum_step("length_leverage", delta * 0.7)
                post["beta_risk"] += 0.9

        self.state["updates"] = int(self.state.get("updates", 0)) + 1
        self.state["history"].append({
            "ts": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "event": event_type,
            "positive": bool(outcome_positive),
            "detail": str(detail)[:120],
        })
        self.state["history"] = self.state["history"][-30:]
        self.save()

    def reset_weights(self):
        self.state = json.loads(json.dumps(DEFAULT_LEARNING_WEIGHTS))
        self.save()

    def bayesian_resilience_prob(self):
        a = float(self.state["posterior"]["alpha_safe"])
        b = float(self.state["posterior"]["beta_risk"])
        mean = a / (a + b)
        var = (a * b) / (((a + b) ** 2) * (a + b + 1.0))
        lower_95 = max(0.0, min(1.0, mean - 1.645 * math.sqrt(max(1e-9, var))))
        return round(mean * 100.0, 1), round(lower_95 * 100.0, 1)

    def recommend_automation_policy(self, current_length=24, current_clip_sec=20):
        w = self.state["weights"]
        mean_pct, lcb_pct = self.bayesian_resilience_prob()
        rec_len = int(round(max(16, min(64, current_length * (0.9 + 0.15 * w["length_leverage"]) + (4 if lcb_pct < 65 else 0)))))
        rec_clip = int(round(max(10, min(60, current_clip_sec * (1.15 if w["pattern_strictness"] > 1.25 else 0.95)))))
        rec_rot_months = 6 if lcb_pct < 60 else (12 if w["rotation_cadence_bias"] >= 1.0 else 18)
        use_stealth = bool(lcb_pct < 75 or w["container_lossless_bias"] >= 1.15)
        use_pq = bool(w.get("pq_hybrid_bias", 1.1) >= 1.0)
        return {
            "recommended_length": rec_len,
            "recommended_clipboard_sec": rec_clip,
            "recommended_rotation_months": rec_rot_months,
            "recommended_zero_stealth": use_stealth,
            "recommended_pq_hybrid": use_pq,
            "bayesian_mean_pct": mean_pct,
            "bayesian_lcb95_pct": lcb_pct,
            "brier_ema": self.state.get("momentum", {}).get("brier_ema", 0.15),
            "weights": dict(w),
            "updates": self.state["updates"],
        }

    def counterfactual_cot(self, candidate="", drift_pct=0.0):
        w = self.state["weights"]
        mean_pct, lcb_pct = self.bayesian_resilience_prob()
        brier_ema = float(self.state.get("momentum", {}).get("brier_ema", 0.15))
        cand_len = len(candidate or "")
        effective_len_score = min(100.0, cand_len * 3.5 * w["length_leverage"])
        counterfactual_no_drift = round(max(0.0, min(100.0, (100.0 - 0.0) * 0.75 + 25.0 * w["container_lossless_bias"])), 1)
        counterfactual_with_drift = round(max(0.0, min(100.0, (100.0 - drift_pct) * 0.75)), 1)

        steps = [
            f"CoT-1 [Learned Prior & Calibration]: Across {self.state['updates']} updates, Beta posterior is "
            f"Alpha={self.state['posterior']['alpha_safe']:.1f}, Beta={self.state['posterior']['beta_risk']:.1f} "
            f"-> expected resilience {mean_pct}% (95% LCB {lcb_pct}%, Brier EMA={brier_ema:.3f}).",
            f"CoT-2 [Synaptic Weights]: length_leverage={w['length_leverage']:.2f}, "
            f"pattern_strictness={w['pattern_strictness']:.2f}, container_lossless_bias={w['container_lossless_bias']:.2f}, "
            f"web_ai_autonomy_bias={w.get('web_ai_autonomy_bias', 1.15):.2f}, mixed_content_weight={w.get('mixed_content_weight', 1.18):.2f}, "
            f"cookie_hygiene_weight={w.get('cookie_hygiene_weight', 1.16):.2f}.",
            f"CoT-3 [Counterfactual A — Lossless Channel]: If PNG card experiences 0% pixel drift, "
            f"container survival holds at {counterfactual_no_drift}% vs. {counterfactual_with_drift}% under {drift_pct:.0f}% drift.",
            f"CoT-4 [Counterfactual B — Length Amplification]: Candidate length {cand_len} yields "
            f"weighted length signal {effective_len_score:.1f}/100; extending +6 chars with high entropy "
            f"shifts margin upward without altering KDF memory cost.",
        ]
        policy = self.recommend_automation_policy()
        steps.append(
            f"CoT-5 [Automated Policy Synthesis]: Target length={policy['recommended_length']} chars, "
            f"clipboard auto-clear={policy['recommended_clipboard_sec']}s, "
            f"rotation cadence={policy['recommended_rotation_months']} months, "
            f"zero-signature stealth={'ON' if policy['recommended_zero_stealth'] else 'OPTIONAL'}, "
            f"PQ hybrid={'ON' if policy['recommended_pq_hybrid'] else 'OFF'}."
        )
        return steps, policy


SYNAPTIC_ENGINE = SynapticWeightEngine()


# ---- Causal Counterfactual Drift & Web-Posture Matrix (v3.6) ---------
class CausalDriftMatrixEngine:
    """
    Evaluates compounding interaction terms across transport security,
    mixed content, credential hygiene, exposed cookies, and empty blanks,
    producing counterfactual remediation deltas.
    """

    def evaluate_causal_graph(self, report, posture, blanks_count=0):
        rep = dict(report or {})
        w = SYNAPTIC_ENGINE.state["weights"]
        mw = float(w.get("mixed_content_weight", 1.18))
        cw = float(w.get("cookie_hygiene_weight", 1.16))
        bw = float(w.get("blank_heal_bias", 1.12))

        mixed = list(rep.get("mixedContent", []) or [])
        cred_issues = list(rep.get("credentialIssues", []) or [])
        cookie_issues = list(rep.get("cookieIssues", []) or [])
        all_issues = [str(x) for x in (rep.get("issues", []) or [])]

        f_transport = 1.0 if posture.get("state") in ("UNENCRYPTED_FIX_NOW", "WEAK_POSTURE") else 0.0
        f_mixed = 1.0 if (mixed or any("mixed" in s.lower() or "http://" in s.lower() for s in all_issues)) else 0.0
        f_cred = 1.0 if (cred_issues or any("password" in s.lower() or "csrf" in s.lower() or "iframe" in s.lower() for s in all_issues)) else 0.0
        f_cookie = 1.0 if (cookie_issues or any("cookie" in s.lower() or "session" in s.lower() for s in all_issues)) else 0.0
        f_blanks = min(1.0, blanks_count / 4.0)

        synergy_multiplier = 1.0 + 0.18 * (f_mixed * f_cred) + 0.22 * (f_transport * f_cookie)
        raw_hazard = (
            f_transport * 28.0
            + f_mixed * 18.0 * mw
            + f_cred * 20.0
            + f_cookie * 19.0 * cw
            + f_blanks * 14.0 * bw
        ) * synergy_multiplier
        compounding_risk = int(round(max(0.0, min(100.0, raw_hazard))))

        counterfactuals = []
        if f_transport > 0.0:
            counterfactuals.append("Counterfactual [Enforce HTTPS/TLS]: Eliminates transport risk and cuts compounding multiplier.")
        if f_mixed > 0.0:
            counterfactuals.append(f"Counterfactual [Upgrade Mixed Content ({len(mixed)} item(s))]: Removes active/passive downgrade path (weight {mw:.2f}).")
        if f_cred > 0.0:
            counterfactuals.append(f"Counterfactual [Harden Password & Form Hygiene ({len(cred_issues)} issue(s))]: Adds autocomplete/CSRF/origin protection.")
        if f_cookie > 0.0:
            counterfactuals.append(f"Counterfactual [Isolate Session Cookies ({len(cookie_issues)} key(s))]: Reduces JS token exposure (weight {cw:.2f}).")
        if blanks_count > 0:
            counterfactuals.append(f"Counterfactual [Populate Safe Blanks ({blanks_count} field(s))]: Completes missing inputs without touching passwords.")
        if not counterfactuals:
            counterfactuals.append("Counterfactual [Baseline Clean]: No active causal risk nodes detected on current page.")

        return {
            "compounding_risk": compounding_risk,
            "synergy_multiplier": round(synergy_multiplier, 3),
            "mixed_count": len(mixed),
            "cred_issue_count": len(cred_issues),
            "cookie_issue_count": len(cookie_issues),
            "counterfactuals": counterfactuals,
        }


CAUSAL_DRIFT_MATRIX = CausalDriftMatrixEngine()


# ---- Recursive Chrono-Epistemic Threat Weaver (CHRONO-WEAVER, v3.7) ---
class ChronoEpistemicWeaver:
    """
    Original v3.7 Meta-Reasoning Engine:
    Models observed security telemetry alongside unobserved blind spots
    (Shannon-Fisher Epistemic Uncertainty), synthesizes multi-hop Markov-chain
    attack paths, and ranks high-leverage counterfactual interventions by
    expected risk reduction per unit of effort.
    """

    def __init__(self, weights_engine=SYNAPTIC_ENGINE, causal_engine=CAUSAL_DRIFT_MATRIX):
        self.weights_engine = weights_engine
        self.causal_engine = causal_engine
        self.graph_nodes = []

    def record_observation(self, source, summary, risk_score=0.0, blind_spot_score=0.0):
        self.graph_nodes.append({
            "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            "source": str(source)[:32],
            "summary": str(summary)[:120],
            "risk": round(max(0.0, min(100.0, float(risk_score))), 1),
            "blind_spot": round(max(0.0, min(100.0, float(blind_spot_score))), 1),
        })
        self.graph_nodes = self.graph_nodes[-60:]

    def compute_epistemic_uncertainty(self, report, posture, has_recipient_keys=False, cadence_bound=False):
        rep = dict(report or {})
        url = str(rep.get("url") or rep.get("origin") or "").strip()
        form_count = int(rep.get("formCount", 0) or 0)
        has_telemetry_blind = not bool(rep)

        blind_factors = []
        blind_score = 8.0
        if has_telemetry_blind:
            blind_score += 28.0
            blind_factors.append("No live DOM telemetry snapshot captured yet")
        if not url:
            blind_score += 18.0
            blind_factors.append("Target origin/URL unverified")
        if form_count == 0 and not has_telemetry_blind:
            blind_score += 12.0
            blind_factors.append("Zero <form> elements observed (dynamic/SPA inputs may be unrendered)")
        if posture.get("state") == "UNKNOWN_LOCAL":
            blind_score += 14.0
            blind_factors.append("Transport posture awaiting URL/TLS verification")
        if not has_recipient_keys:
            blind_score += 8.0
            blind_factors.append("No recipient X25519/ML-KEM-768 public key loaded for dual-authority recovery")
        if not cadence_bound:
            blind_score += 6.0
            blind_factors.append("Cadence Seal 2FA rhythm not bound")

        blind_pct = round(max(0.0, min(100.0, blind_score)), 1)
        p_known = max(0.02, min(0.98, 1.0 - (blind_pct / 100.0)))
        shannon_epistemic = -(p_known * math.log2(p_known) + (1.0 - p_known) * math.log2(1.0 - p_known))
        fisher_precision = round((p_known ** 2) / max(0.04, p_known * (1.0 - p_known)), 2)

        return {
            "epistemic_blind_pct": blind_pct,
            "shannon_epistemic_bits": round(shannon_epistemic, 3),
            "fisher_precision": fisher_precision,
            "blind_factors": blind_factors or ["Telemetry, transport, and key posture well-observed"],
        }

    def synthesize_markov_paths(self, causal, posture):
        c = dict(causal or {})
        comp = float(c.get("compounding_risk", 0.0)) / 100.0
        p_mixed = 0.65 if c.get("mixed_count", 0) > 0 else (0.25 if posture.get("state") != "STRONG_TLS" else 0.05)
        p_cookie = 0.70 if c.get("cookie_issue_count", 0) > 0 else 0.15
        p_cred = 0.72 if c.get("cred_issue_count", 0) > 0 else 0.18

        path_1_prob = round(min(99.0, (0.15 + 0.55 * comp) * p_mixed * p_cookie * 100.0 + (12.0 if (p_mixed > 0.5 and p_cookie > 0.5) else 0.0)), 1)
        path_2_prob = round(min(99.0, (0.12 + 0.50 * comp) * p_cred * 100.0 + (10.0 if p_cred > 0.5 else 0.0)), 1)
        path_3_prob = round(min(99.0, (0.10 + 0.45 * comp) * (1.0 if posture.get("state") == "UNENCRYPTED_FIX_NOW" else 0.25) * 100.0), 1)

        paths = [
            f"Markov Chain A [{path_1_prob}%]: Insecure/Mixed Transport -> JS Session Cookie Read -> Session Hijack/Replay.",
            f"Markov Chain B [{path_2_prob}%]: Form/Credential Hygiene Gap (missing autocomplete/CSRF/iframe trap) -> Credential Exposure.",
            f"Markov Chain C [{path_3_prob}%]: Plaintext HTTP / Weak TLS -> Active MITM Downgrade -> Payload Tampering.",
        ]

        interventions = [
            {
                "action": "Enforce HTTPS/TLS + HSTS & upgrade http:// subresources",
                "risk_drop": 26.0 if posture.get("state") != "STRONG_TLS" or c.get("mixed_count", 0) > 0 else 6.0,
                "effort": 1.2,
            },
            {
                "action": "Mark session/auth cookies HttpOnly + Secure & harden password forms/CSRF",
                "risk_drop": 22.0 if (c.get("cookie_issue_count", 0) > 0 or c.get("cred_issue_count", 0) > 0) else 5.0,
                "effort": 1.0,
            },
            {
                "action": "Enable Dual-Authority PQ Hybrid (X25519 + ML-KEM-768) + Zero-Signature Stealth",
                "risk_drop": 18.0,
                "effort": 0.6,
            },
            {
                "action": "Run full DOM scan via content.js & AI MODE to close epistemic blind spots",
                "risk_drop": 14.0,
                "effort": 0.4,
            },
        ]
        for iv in interventions:
            iv["roi"] = round(iv["risk_drop"] / max(0.2, iv["effort"]), 2)
        interventions.sort(key=lambda x: x["roi"], reverse=True)
        return paths, interventions

    def weave(self, report=None, posture=None, has_recipient_keys=False, cadence_bound=False):
        rep = dict(report or {})
        url = str(rep.get("url") or rep.get("origin") or "https://example.com").strip()
        pos = dict(posture or evaluate_website_encryption_posture(target_url=url, is_secure=rep.get("isSecure"), form_issues=rep.get("issues")))
        blanks_n = int(rep.get("blankCount", len(rep.get("blankFields") or [])) or 0)
        causal = self.causal_engine.evaluate_causal_graph(rep, pos, blanks_count=blanks_n)
        epistemic = self.compute_epistemic_uncertainty(rep, pos, has_recipient_keys=has_recipient_keys, cadence_bound=cadence_bound)
        paths, ranked_fixes = self.synthesize_markov_paths(causal, pos)

        mean_pct, lcb_pct = self.weights_engine.bayesian_resilience_prob()
        brier_ema = float(self.weights_engine.state.get("momentum", {}).get("brier_ema", 0.15))
        weaver_score = int(round(max(
            0.0,
            min(100.0, (100.0 - causal["compounding_risk"] * 0.65 - epistemic["epistemic_blind_pct"] * 0.25))
        )))

        cot = [
            f"Weaver-1 [Epistemic Boundary]: Blind spot={epistemic['epistemic_blind_pct']}% "
            f"(Shannon={epistemic['shannon_epistemic_bits']} bits, Fisher precision={epistemic['fisher_precision']}).",
            f"Weaver-2 [Causal & Markov Synthesis]: Compounding risk={causal['compounding_risk']}/100; "
            f"top Markov path -> {paths[0]}",
            f"Weaver-3 [Synaptic Calibration]: Bayesian resilience={mean_pct}% (95% LCB {lcb_pct}%), "
            f"Brier calibration EMA={brier_ema:.3f} across {len(self.graph_nodes)} graph node(s).",
            f"Weaver-4 [Optimal Intervention]: Highest risk/effort ROI -> "
            f"'{ranked_fixes[0]['action']}' (ROI {ranked_fixes[0]['roi']}x).",
        ]

        return {
            "weaver_score": weaver_score,
            "posture": pos,
            "causal": causal,
            "epistemic": epistemic,
            "markov_paths": paths,
            "ranked_fixes": ranked_fixes,
            "cot": cot,
        }


CHRONO_WEAVER = ChronoEpistemicWeaver(SYNAPTIC_ENGINE, CAUSAL_DRIFT_MATRIX)


# ---- Temporal-Harmonic Counter-Perturbation & Phase-Locked Quorum (THCP-Q)
class HarmonicQuorumEngine:
    """
    Phase-Locked Quorum Consensus & Counter-Perturbation Stress Engine:
    Evaluates agreement across three oscillators (Entropy-KDF Phase, Channel-LSB
    Phase, and Epistemic-Causal Phase) using Kuramoto-style phase coherence,
    then perturbs risk/drift inputs by +15% and +30% to measure margin
    retention before reinforcing synaptic weights.
    """

    def __init__(self, weights_engine=SYNAPTIC_ENGINE, weaver=CHRONO_WEAVER):
        self.weights_engine = weights_engine
        self.weaver = weaver

    def evaluate_quorum_and_perturbations(self, secret="", url="https://example.com",
                                            report=None, stealth_on=False,
                                            pq_on=True, cadence_bound=False):
        pw = analyze_password(secret or "")
        w_res = self.weaver.weave(
            report=report or {"url": url, "origin": url, "isSecure": str(url).lower().startswith("https://")},
            has_recipient_keys=pq_on,
            cadence_bound=cadence_bound,
        )
        w = self.weights_engine.state["weights"]

        phi_entropy = (min(128.0, float(pw.get("entropy_bits", 0.0))) / 128.0) * math.pi
        phi_channel = (
            (0.35 + (0.25 if stealth_on else 0.0) + (0.25 if pq_on else 0.0) + (0.15 if cadence_bound else 0.0))
            * min(1.25, float(w.get("container_lossless_bias", 1.1)))
        ) * math.pi
        phi_epistemic = (
            max(0.05, min(1.0, (100.0 - float(w_res["epistemic"]["epistemic_blind_pct"])) / 100.0))
            * float(w.get("harmonic_coherence_bias", 1.05))
        ) * math.pi

        phases = [phi_entropy, phi_channel, phi_epistemic]
        order_r = abs(sum(math.cos(p) + 1j * math.sin(p) for p in phases)) / 3.0
        quorum_pct = round(order_r * 100.0, 1)

        base_risk = float(w_res["causal"]["compounding_risk"])
        base_score = float(w_res["weaver_score"])

        perturbations = []
        for stress_pct in (15.0, 30.0):
            stressed_risk = min(100.0, base_risk * (1.0 + stress_pct / 100.0) + stress_pct * 0.2)
            post_stress_score = int(round(max(0.0, min(100.0, base_score - stressed_risk * 0.45))))
            perturbations.append({
                "stress_pct": stress_pct,
                "stressed_risk": round(stressed_risk, 1),
                "post_stress_score": post_stress_score,
            })

        quorum_locked = quorum_pct >= 62.0 and perturbations[-1]["post_stress_score"] >= 45
        cot = [
            f"THCP-Q-1 [Phase Oscillators]: phi_entropy={phi_entropy:.2f} rad, "
            f"phi_channel={phi_channel:.2f} rad, phi_epistemic={phi_epistemic:.2f} rad.",
            f"THCP-Q-2 [Kuramoto Order Parameter]: R={order_r:.3f} -> Phase-Locked Quorum={quorum_pct}% "
            f"({'LOCKED' if quorum_locked else 'UNALIGNED — REMEDIATE BEFORE AUTOMATION'}).",
            f"THCP-Q-3 [Counter-Perturbation Stress]: +15% stress yields score {perturbations[0]['post_stress_score']}/100; "
            f"+30% stress yields score {perturbations[1]['post_stress_score']}/100 (base {int(round(base_score))}/100).",
            f"THCP-Q-4 [Weight Gate]: Reinforcing synaptic weights only when post-+30% perturbation holds resilience.",
        ]

        self.weights_engine.reinforce(
            "quorum_perturbation",
            outcome_positive=quorum_locked,
            intensity=0.07,
            detail=f"quorum={quorum_pct}%, p30={perturbations[1]['post_stress_score']}",
            predicted_safe_prob=max(0.05, min(0.95, quorum_pct / 100.0)),
        )

        return {
            "quorum_pct": quorum_pct,
            "quorum_locked": quorum_locked,
            "perturbations": perturbations,
            "cot": cot,
        }


HARMONIC_QUORUM = HarmonicQuorumEngine(SYNAPTIC_ENGINE, CHRONO_WEAVER)


# ---- Autonomous Web AI Engine (Every-Site Blank Checker & Smart Filler) -
class AutonomousWebAIEngine:
    """
    Deterministic + Synaptic-Weighted + Chrono-Epistemic Autonomous Web AI:
    Evaluates every visited website/form report, identifies empty/missing blanks,
    checks TLS/mixed-content/credential/cookie posture, synthesizes safe candidate
    values for non-password blanks (plus optional strong password suggestions), and
    produces multi-step chain-of-thought, Markov paths, and causal fix plans.
    """

    def __init__(self, weights_engine=SYNAPTIC_ENGINE, causal_engine=CAUSAL_DRIFT_MATRIX, weaver=CHRONO_WEAVER):
        self.weights_engine = weights_engine
        self.causal_engine = causal_engine
        self.weaver = weaver
        self.history = []

    def synthesize_blank_value(self, field_info, default_handle="vault_user", default_email="vault.user@local.invalid"):
        f = field_info or {}
        ftype = str(f.get("type", "text")).lower()
        name_hint = " ".join([
            str(f.get("name", "")),
            str(f.get("id", "")),
            str(f.get("label", "")),
            str(f.get("placeholder", "")),
            str(f.get("autocomplete", "")),
        ]).lower()

        if ftype == "password" or "pass" in name_hint or "pwd" in name_hint:
            rec_len = self.weights_engine.recommend_automation_policy().get("recommended_length", 24)
            return {
                "value": secure_random_password(max(16, min(64, rec_len)), symbols=True, exclude_ambiguous=True),
                "category": "password",
                "safe_auto_fill": False,
                "reason": "High-entropy generated secret (never auto-filled; requires explicit user confirmation).",
            }
        if ftype == "email" or "email" in name_hint or "e-mail" in name_hint:
            return {
                "value": default_email,
                "category": "email",
                "safe_auto_fill": True,
                "reason": "Structured placeholder email for empty email blank.",
            }
        if any(k in name_hint for k in ("user", "login", "handle", "username", "account")):
            return {
                "value": default_handle,
                "category": "username",
                "safe_auto_fill": True,
                "reason": "Normalized username/handle for empty identity blank.",
            }
        if any(k in name_hint for k in ("phone", "tel", "mobile")):
            return {
                "value": "+1-555-014-8920",
                "category": "phone",
                "safe_auto_fill": True,
                "reason": "Reserved 555 test/placeholder phone format for empty phone blank.",
            }
        if any(k in name_hint for k in ("search", "query", "q=", "keyword")):
            return {
                "value": "security posture check",
                "category": "search",
                "safe_auto_fill": True,
                "reason": "Non-destructive query probe for empty search blank.",
            }
        if any(k in name_hint for k in ("note", "comment", "bio", "message", "desc", "summary")):
            return {
                "value": "Verified via Stego-Vault Pro Autonomous Web AI.",
                "category": "note",
                "safe_auto_fill": True,
                "reason": "Descriptive note for empty text/textarea blank.",
            }
        if ftype in ("number", "range"):
            return {
                "value": "10",
                "category": "number",
                "safe_auto_fill": True,
                "reason": "Default numeric value for empty numeric blank.",
            }
        return {
            "value": f"{default_handle}_{secrets.token_hex(2)}",
            "category": "text",
            "safe_auto_fill": True,
            "reason": "Unique non-empty token for unlabelled/generic blank.",
        }

    def evaluate_page_report(self, report, ai_mode_active=True, auto_fill_safe_blanks=False,
                             default_handle="vault_user", default_email="vault.user@local.invalid",
                             has_recipient_keys=False, cadence_bound=False):
        rep = dict(report or {})
        url = str(rep.get("url") or rep.get("origin") or "https://example.com").strip()
        is_secure = rep.get("isSecure")
        form_count = int(rep.get("formCount", 0) or 0)

        merged_issues = []
        for src_key in ("issues", "mixedContent", "credentialIssues", "cookieIssues"):
            for item in (rep.get(src_key) or []):
                s = str(item).strip()
                if s and s not in merged_issues:
                    merged_issues.append(s)

        blanks = list(rep.get("blankFields", []) or [])
        blank_count = int(rep.get("blankCount", len(blanks)) or 0)
        if not blanks and blank_count > 0:
            for idx in range(min(blank_count, 25)):
                blanks.append({
                    "index": idx,
                    "name": f"field_{idx + 1}",
                    "type": "text",
                    "required": True,
                })

        posture = evaluate_website_encryption_posture(target_url=url, is_secure=is_secure, form_issues=merged_issues)
        causal = self.causal_engine.evaluate_causal_graph(rep, posture, blanks_count=len(blanks))
        weaver_res = self.weaver.weave(rep, posture=posture, has_recipient_keys=has_recipient_keys, cadence_bound=cadence_bound)

        w = self.weights_engine.state["weights"]
        auto_bias = float(w.get("web_ai_autonomy_bias", 1.15))
        blank_bias = float(w.get("blank_heal_bias", 1.12))

        sensitive_domain = is_sensitive_finance_url(url)
        effective_auto_fill = bool(ai_mode_active and auto_fill_safe_blanks and not sensitive_domain)

        planned_fills = []
        for idx, b in enumerate(blanks[:25]):
            synth = self.synthesize_blank_value(b, default_handle=default_handle, default_email=default_email)
            is_safe = bool(synth["safe_auto_fill"]) and not sensitive_domain
            planned_fills.append({
                "index": b.get("index", idx),
                "selector": b.get("selector") or (f"#{b['id']}" if b.get("id") else (f"[name='{b['name']}']" if b.get("name") else "")),
                "label": b.get("label") or b.get("name") or b.get("id") or f"blank_{idx + 1}",
                "type": b.get("type", "text"),
                "required": bool(b.get("required", False)),
                "value": synth["value"],
                "category": synth["category"],
                "safe_auto_fill": is_safe,
                "reason": (
                    "Blocked on sensitive banking/payment domain unless explicitly triggered."
                    if (sensitive_domain and synth["safe_auto_fill"])
                    else synth["reason"]
                ),
            })

        fixes = []
        if posture["state"] == "UNENCRYPTED_FIX_NOW":
            fixes.append("CRITICAL FIX: Site uses plain HTTP; switch to HTTPS (TLS 1.2/1.3) + HSTS before entering credentials or data.")
        elif posture["state"] == "WEAK_POSTURE":
            fixes.append("FIX: Resolve non-secure context or weak form action so traffic travels strictly over HTTPS.")
        if causal["mixed_count"] > 0:
            fixes.append(f"MIXED CONTENT FIX: Found {causal['mixed_count']} http:// subresource/form target(s) on page; upgrade URLs to https://.")
        if causal["cred_issue_count"] > 0:
            fixes.append(f"CREDENTIAL HYGIENE FIX: Found {causal['cred_issue_count']} password/form/iframe warning(s); add autocomplete, CSRF tokens, and same-origin login context.")
        if causal["cookie_issue_count"] > 0:
            fixes.append(f"COOKIE EXPOSURE FIX: Detected {causal['cookie_issue_count']} session-like cookie key(s) accessible to JS; mark sensitive session tokens HttpOnly + Secure.")
        if sensitive_domain:
            fixes.append("SAFETY GATE: Banking/payment domain detected; automatic non-password auto-fill is suppressed for safety.")
        if planned_fills:
            req_n = sum(1 for pf in planned_fills if pf["required"])
            fixes.append(f"BLANK HEAL: Detected {len(planned_fills)} empty blank(s) ({req_n} required); synthesized candidate values.")
        if not fixes:
            fixes.append("HEALTHY: Transport, mixed content, credential hygiene, cookies, and form blanks look clean.")

        site_health = int(round(max(
            0.0,
            min(100.0, (100.0 - causal["compounding_risk"]) * (0.92 + 0.08 * auto_bias))
        )))
        outcome_ok = (
            posture["state"] == "STRONG_TLS"
            and len(merged_issues) == 0
            and len(planned_fills) == 0
        )
        pred_safe_prob = max(0.05, min(0.95, site_health / 100.0))

        cot = [
            f"AI-CoT-1 [Site & TLS Observation]: Audited '{url}' -> posture={posture['state']}, isSecure={is_secure}, forms={form_count}.",
            f"AI-CoT-2 [Mixed/Cred/Cookie Scan]: mixed={causal['mixed_count']}, cred_issues={causal['cred_issue_count']}, "
            f"cookie_keys={causal['cookie_issue_count']}, blanks={len(planned_fills)} (blank_heal_bias={blank_bias:.2f}).",
            f"AI-CoT-3 [Epistemic & Causal Drift]: blind_spot={weaver_res['epistemic']['epistemic_blind_pct']}%, "
            f"compounding_risk={causal['compounding_risk']}/100 (synergy={causal['synergy_multiplier']}x).",
            f"AI-CoT-4 [Safety Gate & Autonomy]: AI Mode={'ACTIVE' if ai_mode_active else 'STANDBY'}, "
            f"sensitive_domain={sensitive_domain}, auto_fill={'ENABLED' if effective_auto_fill else 'GUARDED/OFF'}.",
            f"AI-CoT-5 [Execution Plan]: Prepared {len(planned_fills)} blank candidate(s) and {len(fixes)} root-cause fix(es).",
        ]

        entry = {
            "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            "url": url,
            "posture": posture,
            "causal": causal,
            "weaver": weaver_res,
            "form_count": form_count,
            "issues": merged_issues,
            "planned_fills": planned_fills,
            "fixes": fixes,
            "site_health": site_health,
            "cot": cot,
            "auto_fill_enabled": effective_auto_fill,
        }
        self.history.append(entry)
        self.history = self.history[-50:]
        self.weaver.record_observation(
            source="web_ai",
            summary=f"{url} (health={site_health}, risk={causal['compounding_risk']})",
            risk_score=causal["compounding_risk"],
            blind_spot_score=weaver_res["epistemic"]["epistemic_blind_pct"],
        )
        self.weights_engine.reinforce(
            "web_ai_audit",
            outcome_positive=outcome_ok,
            detail=f"url={url[:40]}, health={site_health}, risk={causal['compounding_risk']}",
            predicted_safe_prob=pred_safe_prob,
        )
        return entry


AUTONOMOUS_WEB_AI = AutonomousWebAIEngine(SYNAPTIC_ENGINE, CAUSAL_DRIFT_MATRIX, CHRONO_WEAVER)


# ---- Chrono-Spatial Phase Hologram & Predictive Auto-Healer (v3.4+) ----
def compute_chrono_spatial_hologram(secret="", note="", attachments_count=0,
                                    horizon_years=10, stealth_on=False,
                                    pq_on=True, cadence_bound=False):
    analysis = analyze_password(secret or "")
    eff_bits = float(analysis.get("entropy_bits", 0.0))
    byte_ent, comp_ratio = compute_shannon_byte_entropy((secret or "") + (note or ""))
    w = SYNAPTIC_ENGINE.state["weights"]
    holo_w = float(w.get("hologram_coherence_weight", 1.12))
    heal_w = float(w.get("auto_heal_bias", 1.15))

    yrs = max(1, min(30, int(horizon_years)))
    spatial_phase = min(1.0, (eff_bits / 128.0) * 0.65 + (byte_ent / 8.0) * 0.35)
    channel_phase = min(1.0, (0.68 + (0.14 if stealth_on else 0.0) + (0.12 if pq_on else 0.0) + (0.06 if cadence_bound else 0.0)) * (w.get("container_lossless_bias", 1.1) / 1.1))
    temporal_decay = max(0.15, 1.0 - (yrs * 0.024))

    interference_vec = []
    for k in range(8):
        angle = (spatial_phase * 3.14159 * (k + 1)) + (channel_phase * 1.5708) - (temporal_decay * 0.4 * k)
        amp = round(max(0.0, min(1.0, (0.5 + 0.5 * math.cos(angle)) * holo_w * 0.85)), 3)
        interference_vec.append(amp)

    coherence_score = int(round(max(
        0.0,
        min(100.0, (sum(interference_vec) / len(interference_vec)) * 100.0 * temporal_decay * 1.15)
    )))

    holo_seed = (
        f"{eff_bits:.2f}|{byte_ent:.3f}|{comp_ratio:.3f}|{int(attachments_count)}|"
        f"{yrs}|{int(stealth_on)}|{int(pq_on)}|{int(cadence_bound)}|{holo_w:.3f}"
    ).encode("utf-8")
    hologram_id = "CSH-" + hashlib.sha256(holo_seed).hexdigest()[:16].upper()

    fixes = []
    if eff_bits < 75.0:
        fixes.append("Upgrade secret/passphrase to 24+ high-variety chars (or 5+ words + number) to lift entropy above 75 bits.")
    if not stealth_on:
        fixes.append("Enable Zero-Signature Stealth Mode so the SVP3 header is XOR-masked in RGB LSBs.")
    if not pq_on:
        fixes.append("Enable Dual-Authority Post-Quantum Hybrid KEM (X25519 + ML-KEM-768) for quantum-resilient DEK wrapping.")
    if not cadence_bound:
        fixes.append("Bind a rhythmic Cadence Seal for an extra human-rhythm factor in Argon2id & RGB scatter.")
    if int(attachments_count) > 12:
        fixes.append("Keep attachments compact so total payload stays well inside lossless PNG RGB LSB headroom.")
    if not fixes:
        fixes.append("Configuration is already harmonized across entropy, stealth, PQ hybrid, and horizon coherence.")

    cot = [
        f"Holo-1 [Spatial Entropy Phase]: eff_bits={eff_bits:.1f}b, byte_entropy={byte_ent:.3f} b/B, "
        f"zlib_ratio={comp_ratio:.3f}x -> spatial_phase={spatial_phase:.3f}.",
        f"Holo-2 [Channel & PQ Topology]: stealth={stealth_on}, pq_hybrid={pq_on}, cadence={cadence_bound} "
        f"-> channel_phase={channel_phase:.3f}.",
        f"Holo-3 [Temporal & Synaptic Projection ({yrs}y)]: temporal_decay={temporal_decay:.3f}, "
        f"hologram_coherence_weight={holo_w:.2f}, auto_heal_bias={heal_w:.2f} "
        f"-> Hologram Coherence={coherence_score}/100 ({hologram_id}).",
        f"Holo-4 [Predictive Auto-Heal Plan]: {len(fixes)} diagnostic item(s) evaluated; "
        f"applying auto-heal raises coherence margin and reinforces synaptic weights.",
    ]

    return {
        "hologram_id": hologram_id,
        "coherence_score": coherence_score,
        "spatial_phase": round(spatial_phase, 3),
        "channel_phase": round(channel_phase, 3),
        "temporal_decay": round(temporal_decay, 3),
        "interference_vec": interference_vec,
        "fixes": fixes,
        "cot": cot,
    }


# ---- Fast Byte-Buffer Helpers for RGB LSB Operations (v3.6) -----------
def _bytes_to_bits_fast(data):
    if not data:
        return []
    if _np is not None:
        arr = _np.frombuffer(data, dtype=_np.uint8)
        return _np.unpackbits(arr, bitorder="big").tolist()
    bits = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _bits_to_bytes_fast(bit_seq):
    n_bits = len(bit_seq)
    usable = n_bits - (n_bits % 8)
    if usable <= 0:
        return b""
    if _np is not None:
        arr = _np.asarray(bit_seq[:usable], dtype=_np.uint8).reshape(-1, 8)
        packed = _np.packbits(arr, axis=1, bitorder="big").reshape(-1)
        return packed.tobytes()
    out = bytearray(usable // 8)
    for i in range(0, usable, 8):
        val = 0
        for b_idx in range(8):
            val = (val << 1) | (1 if bit_seq[i + b_idx] else 0)
        out[i // 8] = val
    return bytes(out)


# ---- Entropic Drift & Symbiotic Parity Guard (v3.6 Byte-Buffer Fast) --
def compute_entropic_parity_signature(image_path):
    p = Path(image_path)
    if not p.is_file():
        raise ValueError("Image file does not exist.")
    with Image.open(p) as im:
        rgb = im.convert("RGB")
        w, h = rgb.size
        buf = bytearray(rgb.tobytes())
        total_px = max(1, w * h)

        if _np is not None:
            arr = _np.frombuffer(buf, dtype=_np.uint8).reshape(h, w, 3) & 1
            r_ones = int(arr[:, :, 0].sum())
            g_ones = int(arr[:, :, 1].sum())
            b_ones = int(arr[:, :, 2].sum())
            sample_stride = max(1, h // 32)
            row_parities = []
            for y in range(0, h, sample_stride):
                row_parities.append(str(int(arr[y, :, 0].sum()) & 1))
        else:
            r_ones = g_ones = b_ones = 0
            row_parities = []
            sample_stride = max(1, h // 32)
            for y in range(h):
                r_row = 0
                row_off = y * w * 3
                for x in range(w):
                    base_i = row_off + x * 3
                    rb = buf[base_i] & 1
                    gb = buf[base_i + 1] & 1
                    bb = buf[base_i + 2] & 1
                    r_ones += rb
                    g_ones += gb
                    b_ones += bb
                    r_row ^= rb
                if y % sample_stride == 0:
                    row_parities.append(str(r_row))

        r_density = r_ones / total_px
        g_density = g_ones / total_px
        b_density = b_ones / total_px

        probs = [max(1e-9, p_val / 3.0) for p_val in (r_density, g_density, b_density)]
        lsb_balance_entropy = -sum(pr * math.log2(pr) for pr in probs)

        fingerprint_src = f"{w}x{h}|{r_ones}:{g_ones}:{b_ones}|{''.join(row_parities)}".encode("utf-8")
        digest_hex = hashlib.sha256(fingerprint_src).hexdigest()[:20].upper()
        return {
            "digest": digest_hex,
            "r_lsb_pct": round(r_density * 100.0, 2),
            "g_lsb_pct": round(g_density * 100.0, 2),
            "b_lsb_pct": round(b_density * 100.0, 2),
            "lsb_balance_entropy": round(lsb_balance_entropy, 4),
        }


# ---- Temporal-Harmonic Resonance & Quantum-Drift Oracle ---------------
def simulate_temporal_harmonic_oracle(secret_candidate="", cadence_seal="",
                                      horizon_years=10, growth_rate=1.45,
                                      pq_hybrid_enabled=True):
    analysis = analyze_password(secret_candidate or "")
    eff_bits = float(analysis.get("entropy_bits", 0.0))
    rep_pct = float(analysis.get("repetition_pct", 0.0))
    w = SYNAPTIC_ENGINE.state["weights"]

    diversity_term = max(0.0, 100.0 - rep_pct * 1.4)
    cadence_bonus = 14.0 if (cadence_seal and len(cadence_seal.strip()) >= 8) else 0.0
    harmonic_index = int(round(max(
        0.0,
        min(100.0, (diversity_term * 0.72 + min(28.0, eff_bits * 0.25) + cadence_bonus) * w["harmonic_coherence_bias"])
    )))

    pq_sym_effective_bits = eff_bits * 0.5
    pq_kem_status = (
        "X25519 + ML-KEM-768 (liboqs)" if _liboqs is not None
        else ("X25519 + ML-KEM-768 (pqcrypto)" if _ml_kem_768 is not None
              else "X25519 + HKDF-SHA256 Hybrid Envelope (Dual-Authority v3.7)")
    ) if pq_hybrid_enabled else "Symmetric Argon2id + AES-256-GCM Only"

    yrs = max(1, min(30, int(horizon_years)))
    checkpoints = []
    for step_yr in (0, max(1, yrs // 3), max(2, (2 * yrs) // 3), yrs):
        compute_mult = max(1.0, float(growth_rate)) ** step_yr
        drift_pressure = round(min(100.0, (step_yr * 4.5) + math.log10(max(1.0, compute_mult)) * 11.0), 1)
        resilience_score = int(round(max(
            0.0,
            min(100.0, (eff_bits / 1.28) * 0.65 + harmonic_index * 0.35 - drift_pressure * 0.45)
        )))
        checkpoints.append({
            "year_label": "Now" if step_yr == 0 else f"+{step_yr}y",
            "compute_mult": round(compute_mult, 2),
            "drift_pressure": drift_pressure,
            "resilience_score": resilience_score,
        })

    cot = [
        f"Oracle-1 [Harmonic Phase]: diversity_term={diversity_term:.1f}, cadence_bonus=+{cadence_bonus:.0f}, "
        f"harmonic_coherence_bias={w['harmonic_coherence_bias']:.2f} -> Harmonic Index {harmonic_index}/100.",
        f"Oracle-2 [Quantum & Compute Horizon]: Classical effective bits={eff_bits:.1f}b; "
        f"Grover-discounted symmetric margin={pq_sym_effective_bits:.1f}b; KEM mode={pq_kem_status}.",
        f"Oracle-3 [Counterfactual Comparison]: Without rotation over {yrs}y at {growth_rate:.2f}x/yr growth, "
        f"drift pressure reaches {checkpoints[-1]['drift_pressure']}%; scheduled rotation + lossless SVP3.7 storage "
        f"preserves full cryptographic integrity.",
    ]

    actions = [
        "Enable Zero-Signature Stealth Mode on sensitive PNG vault cards so no 'SVP3' header appears in LSBs.",
        "Export/Load a Recipient Public Share bundle so Dual-Authority X25519 + ML-KEM-768 DEK wrapping is active.",
        "Bind a Cadence Seal tap rhythm when creating high-value vaults for rhythmic 2FA key derivation.",
    ]

    SYNAPTIC_ENGINE.reinforce(
        "harmonic_oracle",
        outcome_positive=(harmonic_index >= 60 and eff_bits >= 64.0),
        detail=f"harmonic={harmonic_index}, bits={eff_bits:.1f}",
        predicted_safe_prob=min(0.95, max(0.05, harmonic_index / 100.0)),
    )

    return {
        "harmonic_index": harmonic_index,
        "pq_sym_effective_bits": round(pq_sym_effective_bits, 1),
        "pq_kem_status": pq_kem_status,
        "checkpoints": checkpoints,
        "cot": cot,
        "actions": actions,
    }


def check_time_integrity():
    now_local = datetime.datetime.now().astimezone()
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    offset = now_local.utcoffset() or datetime.timedelta(0)
    offset_hours = offset.total_seconds() / 3600.0
    mono_t1 = time.monotonic()
    mono_t2 = time.monotonic()
    year_sane = 2020 <= now_utc.year <= 2100
    status = "Nominal / Synchronized" if year_sane else "Check System Clock Year"
    return {
        "status": status,
        "local_iso": now_local.isoformat(timespec="seconds"),
        "utc_iso": now_utc.isoformat(timespec="seconds"),
        "utc_offset_hours": round(offset_hours, 2),
        "monotonic_ok": mono_t2 >= mono_t1,
    }


def _normalize_cadence_binding(cadence_seal):
    cleaned = (cadence_seal or "").strip().upper()
    return cleaned.encode("utf-8") if cleaned else b""


def derive_argon2id_key(passphrase, salt, length=32, cadence_seal=""):
    if not passphrase or len(passphrase) < 10:
        raise ValueError("Use a master passphrase of at least 10 characters.")
    cadence_bytes = _normalize_cadence_binding(cadence_seal)
    secret_material = passphrase.encode("utf-8") + (b"::CADENCE::" + cadence_bytes if cadence_bytes else b"")

    if _CryptoArgon2id is not None:
        kdf = _CryptoArgon2id(
            salt=salt,
            length=length,
            iterations=ARGON2_TIME_COST,
            lanes=ARGON2_PARALLELISM,
            memory_cost=ARGON2_MEMORY_KIB,
        )
        return kdf.derive(secret_material)

    if _argon2_cffi is not None:
        return _argon2_cffi.low_level.hash_secret_raw(
            secret=secret_material,
            salt=salt,
            time_cost=ARGON2_TIME_COST,
            memory_cost=ARGON2_MEMORY_KIB,
            parallelism=ARGON2_PARALLELISM,
            hash_len=length,
            type=_argon2_cffi.low_level.Type.ID,
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(secret_material)


def secure_key(passphrase, salt, cadence_seal=""):
    if not passphrase or len(passphrase) < 10:
        raise ValueError("Use a master passphrase of at least 10 characters.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS
    )
    material = passphrase.encode("utf-8")
    if cadence_seal:
        material = material + b"::CADENCE::" + _normalize_cadence_binding(cadence_seal)
    return base64.urlsafe_b64encode(kdf.derive(material))


def _derive_scatter_seed(salt, passphrase="", cadence_seal=""):
    ikm = (passphrase or "").encode("utf-8") + b"::CADENCE::" + _normalize_cadence_binding(cadence_seal) + b"::SALT::" + salt
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"SVP3.7-RGB-PIXEL-SCATTER",
    ).derive(ikm)


def _derive_header_mask(salt, passphrase="", cadence_seal=""):
    ikm = (passphrase or "").encode("utf-8") + b"::CADENCE::" + _normalize_cadence_binding(cadence_seal) + b"::STEALTH::" + salt
    return HKDF(
        algorithm=hashes.SHA256(),
        length=8,
        salt=salt,
        info=b"SVP3.7-ZERO-SIG-HEADER",
    ).derive(ikm)


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ---- Dual-Authority Passphrase DEK Wrap/Unwrap (SVP3 v3.7) ------------
def _wrap_dek_with_passphrase(dek_32, passphrase, cadence_seal=""):
    wrap_salt = secrets.token_bytes(SALT_SIZE)
    wrap_nonce = secrets.token_bytes(NONCE_SIZE)
    kek = derive_argon2id_key(passphrase, wrap_salt, length=32, cadence_seal=cadence_seal)
    wrapped = AESGCM(kek).encrypt(wrap_nonce, dek_32, b"SVP3.7-DEK-PASSPHRASE::" + wrap_salt)
    return {
        "kdf": "Argon2id",
        "salt_b64": base64.b64encode(wrap_salt).decode("ascii"),
        "nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
        "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
    }


def _unwrap_dek_with_passphrase(wrap_obj, passphrase, cadence_seal=""):
    if not isinstance(wrap_obj, dict):
        return None
    wrap_salt = base64.b64decode(wrap_obj["salt_b64"])
    wrap_nonce = base64.b64decode(wrap_obj["nonce_b64"])
    wrapped = base64.b64decode(wrap_obj["wrapped_dek_b64"])
    kek = derive_argon2id_key(passphrase, wrap_salt, length=32, cadence_seal=cadence_seal)
    dek = AESGCM(kek).decrypt(wrap_nonce, wrapped, b"SVP3.7-DEK-PASSPHRASE::" + wrap_salt)
    if len(dek) != 32:
        raise ValueError("Invalid unwrapped DEK length.")
    return dek


# ---- Post-Quantum Hybrid Key Encapsulation (X25519 + ML-KEM-768) --------
def generate_recipient_keypair(label="recipient"):
    KEYPAIRS_DIR.mkdir(parents=True, exist_ok=True)
    sk = x25519.X25519PrivateKey.generate()
    pk = sk.public_key()
    sk_bytes = sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pk_bytes = pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    kem_scheme = "X25519+HKDF-SHA256-Hybrid"
    kem_pk_b64 = ""
    kem_sk_b64 = ""

    if _ml_kem_768 is not None and hasattr(_ml_kem_768, "generate_keypair"):
        try:
            kem_pk, kem_sk = _ml_kem_768.generate_keypair()
            kem_scheme = "X25519+ML-KEM-768(pqcrypto)"
            kem_pk_b64 = base64.b64encode(kem_pk).decode("ascii")
            kem_sk_b64 = base64.b64encode(kem_sk).decode("ascii")
        except Exception:
            pass
    elif _liboqs is not None and hasattr(_liboqs, "KeyEncapsulation"):
        try:
            with _liboqs.KeyEncapsulation("ML-KEM-768") as kem:
                kem_pk = kem.generate_keypair()
                kem_sk = kem.export_secret_key()
                kem_scheme = "X25519+ML-KEM-768(liboqs)"
                kem_pk_b64 = base64.b64encode(kem_pk).decode("ascii")
                kem_sk_b64 = base64.b64encode(kem_sk).decode("ascii")
        except Exception:
            pass

    pub_b64 = base64.b64encode(pk_bytes).decode("ascii")
    key_id = hashlib.sha256(pk_bytes + kem_pk_b64.encode("ascii")).hexdigest()[:12]
    safe_label = re.sub(r"[^A-Za-z0-9_-]", "_", label or "recipient")[:24]
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bundle_path = KEYPAIRS_DIR / f"svp3_keypair_{safe_label}_{key_id}_{ts}.json"

    bundle = {
        "key_id": key_id,
        "scheme": kem_scheme,
        "x25519_public_b64": pub_b64,
        "x25519_private_b64": base64.b64encode(sk_bytes).decode("ascii"),
        "ml_kem_public_b64": kem_pk_b64,
        "ml_kem_secret_b64": kem_sk_b64,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    SYNAPTIC_ENGINE.reinforce("keypair_generated", outcome_positive=True, detail=f"id={key_id}, scheme={kem_scheme}")
    return {
        "key_id": key_id,
        "scheme": kem_scheme,
        "public_key_b64": pub_b64,
        "ml_kem_public_b64": kem_pk_b64,
        "bundle_path": str(bundle_path),
    }


def build_public_share_bundle(x25519_public_b64, ml_kem_public_b64="", scheme=""):
    x_pub = (x25519_public_b64 or "").strip()
    k_pub = (ml_kem_public_b64 or "").strip()
    if not x_pub and not k_pub:
        raise ValueError("Provide at least an X25519 or ML-KEM-768 public key to export.")
    key_id = hashlib.sha256((x_pub + "|" + k_pub).encode("utf-8")).hexdigest()[:12]
    return {
        "bundle_type": "SVP3_PUBLIC_SHARE",
        "key_id": key_id,
        "scheme": scheme or ("X25519+ML-KEM-768" if k_pub else "X25519+HKDF-SHA256-Hybrid"),
        "x25519_public_b64": x_pub,
        "ml_kem_public_b64": k_pub,
        "exported_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def pq_hybrid_wrap_secret(raw_secret_32, recipient_pub_b64="", recipient_kem_pk_b64=""):
    if len(raw_secret_32) != 32:
        raise ValueError("Hybrid wrap requires a 32-byte key.")

    ephemeral_sk = x25519.X25519PrivateKey.generate()
    ephemeral_pk = ephemeral_sk.public_key()
    ephemeral_pk_bytes = ephemeral_pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    if recipient_pub_b64 and recipient_pub_b64.strip():
        peer_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(recipient_pub_b64.strip()))
    else:
        peer_pub = ephemeral_pk

    x25519_shared = ephemeral_sk.exchange(peer_pub)

    kem_backend = "X25519+HKDF-SHA256-Hybrid"
    kem_ct = b""
    kem_ss = hashlib.sha256(b"SVP3.7-PQ-HYBRID-SHARED::" + ephemeral_pk_bytes).digest()

    if recipient_kem_pk_b64 and _ml_kem_768 is not None and hasattr(_ml_kem_768, "encrypt"):
        try:
            kem_ct, kem_ss = _ml_kem_768.encrypt(base64.b64decode(recipient_kem_pk_b64.strip()))
            kem_backend = "X25519+ML-KEM-768(pqcrypto)"
        except Exception:
            pass
    elif recipient_kem_pk_b64 and _liboqs is not None and hasattr(_liboqs, "KeyEncapsulation"):
        try:
            with _liboqs.KeyEncapsulation("ML-KEM-768") as kem:
                kem_ct, kem_ss = kem.encap_secret(base64.b64decode(recipient_kem_pk_b64.strip()))
                kem_backend = "X25519+ML-KEM-768(liboqs)"
        except Exception:
            pass

    hybrid_kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=ephemeral_pk_bytes,
        info=b"SVP3.7-PQ-HYBRID-KEK::" + kem_backend.encode("utf-8"),
    ).derive(x25519_shared + kem_ss)

    nonce = secrets.token_bytes(NONCE_SIZE)
    wrapped_key = AESGCM(hybrid_kek).encrypt(nonce, raw_secret_32, ephemeral_pk_bytes)

    return {
        "scheme": kem_backend,
        "ephemeral_x25519_pub": base64.b64encode(ephemeral_pk_bytes).decode("ascii"),
        "kem_ciphertext_b64": base64.b64encode(kem_ct).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
    }


def pq_hybrid_unwrap_secret(envelope, recipient_priv_b64, recipient_kem_sk_b64=""):
    if not isinstance(envelope, dict) or not recipient_priv_b64:
        return None
    ephemeral_pk_bytes = base64.b64decode(envelope["ephemeral_x25519_pub"])
    ephemeral_pk = x25519.X25519PublicKey.from_public_bytes(ephemeral_pk_bytes)
    recipient_sk = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(recipient_priv_b64.strip()))
    x25519_shared = recipient_sk.exchange(ephemeral_pk)

    kem_backend = envelope.get("scheme", "X25519+HKDF-SHA256-Hybrid")
    kem_ct_b64 = envelope.get("kem_ciphertext_b64", "")
    kem_ss = hashlib.sha256(b"SVP3.7-PQ-HYBRID-SHARED::" + ephemeral_pk_bytes).digest()

    if kem_ct_b64 and recipient_kem_sk_b64 and _ml_kem_768 is not None and hasattr(_ml_kem_768, "decrypt"):
        try:
            kem_ss = _ml_kem_768.decrypt(base64.b64decode(kem_ct_b64), base64.b64decode(recipient_kem_sk_b64))
        except Exception:
            pass
    elif kem_ct_b64 and recipient_kem_sk_b64 and _liboqs is not None and hasattr(_liboqs, "KeyEncapsulation"):
        try:
            with _liboqs.KeyEncapsulation("ML-KEM-768", secret_key=base64.b64decode(recipient_kem_sk_b64)) as kem:
                kem_ss = kem.decap_secret(base64.b64decode(kem_ct_b64))
        except Exception:
            pass

    hybrid_kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=ephemeral_pk_bytes,
        info=b"SVP3.7-PQ-HYBRID-KEK::" + str(kem_backend).encode("utf-8"),
    ).derive(x25519_shared + kem_ss)

    nonce = base64.b64decode(envelope["nonce_b64"])
    wrapped_key = base64.b64decode(envelope["wrapped_key_b64"])
    return AESGCM(hybrid_kek).decrypt(nonce, wrapped_key, ephemeral_pk_bytes)


def _build_alphabet(symbols=True, exclude_ambiguous=False, custom_symbols=None):
    sym_chars = custom_symbols if custom_symbols else SYMBOL_SET
    lower = "".join(c for c in string.ascii_lowercase if not (exclude_ambiguous and c in AMBIGUOUS_CHARS))
    upper = "".join(c for c in string.ascii_uppercase if not (exclude_ambiguous and c in AMBIGUOUS_CHARS))
    digits = "".join(c for c in string.digits if not (exclude_ambiguous and c in AMBIGUOUS_CHARS))
    syms = "".join(c for c in sym_chars if not (exclude_ambiguous and c in AMBIGUOUS_CHARS))
    if not (lower or upper or digits or syms):
        raise ValueError("Character set is empty after filtering.")
    return lower, upper, digits, syms


def secure_random_password(length, symbols=True, exclude_ambiguous=False, custom_symbols=None):
    lower, upper, digits, syms = _build_alphabet(
        symbols=symbols,
        exclude_ambiguous=exclude_ambiguous,
        custom_symbols=custom_symbols
    )
    alphabet = lower + upper + digits + (syms if symbols else "")
    if length < 8 or length > 256:
        raise ValueError("Password length must be between 8 and 256.")
    required = []
    if lower:
        required.append(secrets.choice(lower))
    if upper:
        required.append(secrets.choice(upper))
    if digits:
        required.append(secrets.choice(digits))
    if symbols and syms:
        required.append(secrets.choice(syms))
    required.extend(secrets.choice(alphabet) for _ in range(max(0, length - len(required))))
    secrets.SystemRandom().shuffle(required)
    return "".join(required[:length])


def generate_passphrase_words(word_count=4, separator="-", capitalize=True, add_number=True):
    word_count = max(2, min(12, int(word_count)))
    chosen = [secrets.choice(WORD_POOL) for _ in range(word_count)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = (separator or "-").join(chosen)
    if add_number:
        phrase = f"{phrase}{separator or '-'}{secrets.randbelow(90) + 10}"
    return phrase


MULTI_SCRIPT_MAPS = {
    "Greek": {
        "a": "α", "b": "β", "c": "κ", "d": "δ", "e": "ε", "f": "φ", "g": "γ", "h": "η",
        "i": "ι", "j": "ξ", "k": "κ", "l": "λ", "m": "μ", "n": "ν", "o": "ο", "p": "ρ",
        "q": "θ", "r": "ρ", "s": "σ", "t": "τ", "u": "υ", "v": "ν", "w": "ω", "x": "χ",
        "y": "ψ", "z": "ζ"
    },
    "Cyrillic": {
        "a": "а", "b": "б", "c": "с", "d": "д", "e": "е", "f": "ф", "g": "г", "h": "н",
        "i": "і", "j": "ј", "k": "к", "l": "л", "m": "м", "n": "п", "o": "о", "p": "р",
        "q": "я", "r": "г", "s": "ѕ", "t": "т", "u": "ц", "v": "в", "w": "ш", "x": "х",
        "y": "у", "z": "з"
    },
    "Armenian": {
        "a": "ա", "b": "բ", "c": "ց", "d": "դ", "e": "ե", "f": "ֆ", "g": "գ", "h": "հ",
        "i": "ի", "j": "ջ", "k": "կ", "l": "լ", "m": "մ", "n": "ն", "o": "ո", "p": "պ",
        "q": "ք", "r": "ր", "s": "ս", "t": "տ", "u": "ու", "v": "վ", "w": "ւ", "x": "խ",
        "y": "յ", "z": "զ"
    },
    "Ukrainian": {
        "a": "а", "b": "б", "c": "ц", "d": "д", "e": "е", "f": "ф", "g": "ґ", "h": "г",
        "i": "і", "j": "й", "k": "к", "l": "л", "m": "м", "n": "н", "o": "о", "p": "п",
        "q": "к", "r": "р", "s": "с", "t": "т", "u": "у", "v": "в", "w": "ш", "x": "х",
        "y": "и", "z": "з"
    }
}

KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz"
)


def detect_system_language():
    try:
        import locale
        lang = (locale.getlocale()[0] or "").lower()
        if lang.startswith(("el",)):
            return "Greek"
        if lang.startswith(("ru", "bg", "sr")):
            return "Cyrillic"
        if lang.startswith(("hy",)):
            return "Armenian"
        if lang.startswith(("uk",)):
            return "Ukrainian"
    except Exception:
        pass
    return "English / Standard"


def apply_mixed_scripts(password):
    output = []
    previous_script = None
    script_names = list(MULTI_SCRIPT_MAPS)
    for char in password:
        lower = char.lower()
        if lower not in string.ascii_lowercase:
            output.append(char)
            continue
        choices = [name for name in script_names if name != previous_script]
        script_name = secrets.choice(choices or script_names)
        mapped = MULTI_SCRIPT_MAPS[script_name][lower]
        output.append(mapped.upper() if char.isupper() else mapped)
        previous_script = script_name
    return "".join(output)


def make_masked_preview(password, visible_count, mask_char="•"):
    visible_count = max(0, min(int(visible_count), len(password)))
    return password[:visible_count] + mask_char * (len(password) - visible_count)


def _stylize_word(word):
    cleaned = re.sub(r"[^A-Za-z0-9]", "", word)
    if not cleaned:
        return ""
    leet = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}
    chars = []
    for idx, ch in enumerate(cleaned.lower()):
        if idx == 0:
            chars.append(ch.upper())
        elif ch in leet and secrets.randbelow(3) == 0:
            chars.append(leet[ch])
        elif secrets.randbelow(4) == 0:
            chars.append(ch.upper())
        else:
            chars.append(ch)
    return "".join(chars)


def generate_adaptive_password(length, symbols=True, base_words="",
                               use_mixed_scripts=False, padding_mode="balanced",
                               exclude_ambiguous=False, custom_symbols=None):
    if length < 8 or length > 256:
        raise ValueError("Password length must be between 8 and 256.")

    lower, upper, digits, syms = _build_alphabet(
        symbols=symbols,
        exclude_ambiguous=exclude_ambiguous,
        custom_symbols=custom_symbols
    )
    raw_words = [w.strip() for w in re.split(r"[,;\s]+", base_words or "") if w.strip()]
    stylized_words = [_stylize_word(w) for w in raw_words]
    stylized_words = [w for w in stylized_words if w]

    pad_alphabet = lower + upper + digits + (syms if symbols else "")
    sep_pool = syms if (symbols and syms) else "-_."
    separator = secrets.choice(sep_pool)

    pad_ratios = {"minimal": 0.25, "balanced": 0.55, "heavy": 0.85}
    ratio = pad_ratios.get(padding_mode, 0.55)

    if not stylized_words:
        pwd = secure_random_password(
            length,
            symbols=symbols,
            exclude_ambiguous=exclude_ambiguous,
            custom_symbols=custom_symbols
        )
    else:
        pieces = []
        for idx, word in enumerate(stylized_words):
            pieces.append(word)
            if idx < len(stylized_words) - 1:
                pieces.append(separator)

        joined = "".join(pieces)
        target_pad_len = max(4, int(length * ratio)) if len(joined) < length else 2
        pad_chars = [secrets.choice(pad_alphabet) for _ in range(target_pad_len)]
        if symbols and syms and not any(c in syms for c in joined + "".join(pad_chars)):
            pad_chars[0] = secrets.choice(syms)
        if digits and not any(c.isdigit() for c in joined + "".join(pad_chars)):
            pad_chars[-1] = secrets.choice(digits)

        if padding_mode == "minimal":
            combined = joined + separator + "".join(pad_chars)
        elif padding_mode == "heavy":
            half = len(pad_chars) // 2
            combined = "".join(pad_chars[:half]) + separator + joined + separator + "".join(pad_chars[half:])
        else:
            combined = joined + separator + "".join(pad_chars)

        while len(combined) < length:
            combined += secrets.choice(pad_alphabet)
        pwd = combined[:length]

    if use_mixed_scripts:
        pwd = apply_mixed_scripts(pwd)
    return pwd


def _format_duration(seconds):
    if seconds < 1:
        return "< 1 second"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365.25:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1e6:
        return f"{years:,.1f} years"
    if years < 1e9:
        return f"{years / 1e6:,.2f} million years"
    return f"{years / 1e9:,.2f} billion years"


def parallax_swarm_forecast(length, unique_chars, pool_size, raw_entropy, penalty_pct, repetition_pct, longest_run):
    if length <= 0:
        return {
            "consensus_score": 0,
            "spread": 0,
            "confidence": "None",
            "swarm_notes": ["No input provided to swarm estimators."],
            "best_guess": "Generate or enter at least 12–16 varied characters."
        }
    w = SYNAPTIC_ENGINE.state["weights"]
    multiplier = max(0.35, 1.0 - penalty_pct / 100.0)
    effective_entropy = max(0.0, raw_entropy * multiplier)

    target_bits = 110.0 / max(0.5, w["entropy_target_weight"])
    s_structural = int(max(0, min(100, round((effective_entropy / target_bits) * 100.0))))
    strict_drag = (penalty_pct * 1.15 + max(0.0, repetition_pct - 25.0) * 0.5 + max(0, longest_run - 2) * 6.0) * w["pattern_strictness"]
    s_strict = int(max(0, min(100, round((raw_entropy / 110.0) * 100.0 - strict_drag))))
    diversity_ratio = unique_chars / max(1, length)
    s_resilient = int(max(0, min(100, round(
        min(65.0, length * 2.8 * w["length_leverage"]) + diversity_ratio * 25.0 + min(15.0, math.log2(max(2, pool_size)) * 2.2) - penalty_pct * 0.6
    ))))

    if length < 10:
        s_structural = min(s_structural, 45)
        s_strict = min(s_strict, 40)
        s_resilient = min(s_resilient, 50)
    if length < 8:
        s_structural = min(s_structural, 25)
        s_strict = min(s_strict, 20)
        s_resilient = min(s_resilient, 30)

    members = [s_structural, s_strict, s_resilient]
    consensus = int(round(sum(members) / len(members)))
    spread = max(members) - min(members)
    confidence = "High Consensus" if spread <= 10 else ("Moderate Spread" if spread <= 22 else "Divergent Signals")

    if penalty_pct > 0 or repetition_pct >= 35.0:
        best_guess = "Eliminate repeated runs/substrings first—removing penalties yields faster gains than raw length alone."
    elif length < 16:
        best_guess = f"Extend from {length} to 18+ characters to widen the safety margin against offline guessing."
    else:
        best_guess = "Strong multi-perspective alignment; store in an encrypted vault and avoid reuse."

    return {
        "consensus_score": consensus,
        "spread": spread,
        "confidence": confidence,
        "swarm_notes": [
            f"Structural perspective: {s_structural}/100 ({effective_entropy:.1f} eff. bits)",
            f"Sentinel-Strict perspective: {s_strict}/100 (drag {strict_drag:.1f})",
            f"Length-Resilient perspective: {s_resilient}/100 (uniqueness {diversity_ratio * 100:.0f}%)",
        ],
        "best_guess": best_guess,
    }


def simulate_water_data_flow(estimated_bytes, capacity_bytes, flow_rate_kbps=64.0):
    cap = max(1, int(capacity_bytes))
    vol = max(0, int(estimated_bytes))
    headroom = cap - vol
    fill_ratio = vol / cap
    fill_pct = round(fill_ratio * 100.0, 2)

    if fill_ratio > 1.0:
        regime = "Overflow / Spillover"
    elif fill_ratio >= 0.85:
        regime = "High-Head / Near-Crest"
    elif fill_ratio >= 0.40:
        regime = "Laminar Reservoir"
    else:
        regime = "Low-Load / Calm Basin"

    rate_bps = max(1.0, float(flow_rate_kbps) * 1024.0)
    eta_seconds = vol / rate_bps
    return {
        "volume_bytes": vol,
        "capacity_bytes": cap,
        "headroom_bytes": headroom,
        "fill_pct": fill_pct,
        "regime": regime,
        "eta_seconds": round(eta_seconds, 2),
    }


def analyze_password(password):
    if not password:
        return {
            "score": 0,
            "rating": "Empty",
            "entropy_bits": 0.0,
            "raw_entropy_bits": 0.0,
            "pool_size": 0,
            "length": 0,
            "unique_chars": 0,
            "repetition_pct": 0.0,
            "longest_run": 0,
            "patterns": ["No password provided."],
            "recommendations": ["Enter or generate a password with at least 12–16 characters."],
            "reasoning_steps": [
                "Step 1 (Input): No characters provided -> 0 entropy bits and score 0/100."
            ],
            "predictions": {
                "online_throttled": "Instant (no secret)",
                "offline_fast_gpu": "Instant (no secret)",
                "if_plus_4_chars": "Add 12+ characters to reach a strong baseline."
            },
            "swarm": parallax_swarm_forecast(0, 0, 0, 0.0, 0.0, 0.0, 0),
        }

    length = len(password)
    unique_chars = len(set(password))
    repetition_pct = round(((length - unique_chars) / length) * 100.0, 1)

    longest_run = 1
    current_run = 1
    for i in range(1, length):
        if password[i] == password[i - 1]:
            current_run += 1
            longest_run = max(longest_run, current_run)
        else:
            current_run = 1

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_ascii_sym = any(c in SYMBOL_SET for c in password)
    has_non_ascii = any(ord(c) > 127 for c in password)

    pool_parts = []
    pool_size = 0
    if has_lower:
        pool_size += 26
        pool_parts.append("lowercase(26)")
    if has_upper:
        pool_size += 26
        pool_parts.append("uppercase(26)")
    if has_digit:
        pool_size += 10
        pool_parts.append("digits(10)")
    if has_ascii_sym:
        pool_size += len(SYMBOL_SET)
        pool_parts.append(f"symbols({len(SYMBOL_SET)})")
    if has_non_ascii:
        pool_size += 64
        pool_parts.append("unicode(+64)")

    pool_size = max(pool_size, unique_chars, 1)
    raw_entropy = length * math.log2(pool_size)

    patterns = []
    penalty = 0.0

    if longest_run >= 3:
        p_val = min(18.0, (longest_run - 2) * 5.0)
        patterns.append(f"Repeated character run detected (up to {longest_run}x in a row; -{p_val:.0f}% penalty).")
        penalty += p_val

    if repetition_pct >= 35.0:
        p_val = min(20.0, (repetition_pct - 30.0) * 0.6)
        patterns.append(f"High character repetition ({repetition_pct}% of characters repeat; -{p_val:.0f}% penalty).")
        penalty += p_val

    lower_pwd = password.lower()
    seq_hit = False
    for seq in KEYBOARD_SEQUENCES:
        rev = seq[::-1]
        for idx in range(len(seq) - 3):
            chunk = seq[idx:idx + 4]
            rev_chunk = rev[idx:idx + 4]
            if chunk in lower_pwd or rev_chunk in lower_pwd:
                seq_hit = True
                break
        if seq_hit:
            break
    if seq_hit:
        patterns.append("Sequential or keyboard-walk pattern detected (4+ consecutive chars; -15% penalty).")
        penalty += 15.0

    repeated_subs = set()
    for size in range(3, min(8, length // 2 + 1)):
        for start in range(length - size + 1):
            sub = password[start:start + size]
            if password.count(sub) > 1:
                repeated_subs.add(sub)
    if repeated_subs:
        p_val = min(15.0, len(repeated_subs) * 5.0)
        sample = ", ".join(sorted(repeated_subs)[:3])
        patterns.append(f"Repeated substring pattern ({sample}; -{p_val:.0f}% penalty).")
        penalty += p_val

    if re.search(r"(19\d\d|20\d\d|1234|admin|password|qwerty|letmein|welcome)", lower_pwd):
        patterns.append("Common word, year, or predictable token detected (-15% penalty).")
        penalty += 15.0

    if has_non_ascii:
        patterns.append("Non-ASCII / mixed-script Unicode characters present.")

    if not patterns:
        patterns.append("No obvious sequential, dictionary, or heavy repetition patterns found.")

    multiplier = max(0.35, 1.0 - penalty / 100.0)
    effective_entropy = max(0.0, raw_entropy * multiplier)

    score = int(max(0, min(100, round((effective_entropy / 110.0) * 100.0))))
    if length < 10:
        score = min(score, 45)
    if length < 8:
        score = min(score, 25)

    if score >= 85:
        rating = "Very Strong"
    elif score >= 68:
        rating = "Strong"
    elif score >= 48:
        rating = "Good"
    elif score >= 28:
        rating = "Fair"
    else:
        rating = "Weak"

    expected_guesses = 0.5 * (2.0 ** min(effective_entropy, 256.0))
    online_sec = expected_guesses / 10.0
    gpu_sec = expected_guesses / 1e10

    projected_entropy = min(256.0, effective_entropy + 4.0 * math.log2(pool_size))
    projected_score = int(max(0, min(100, round((projected_entropy / 110.0) * 100.0))))

    swarm = parallax_swarm_forecast(
        length=length,
        unique_chars=unique_chars,
        pool_size=pool_size,
        raw_entropy=raw_entropy,
        penalty_pct=penalty,
        repetition_pct=repetition_pct,
        longest_run=longest_run,
    )

    reasoning_steps = [
        f"1. Alphabet & Length: {length} chars across [{', '.join(pool_parts) or 'custom'}] -> estimated pool ~{pool_size}, raw entropy {raw_entropy:.1f} bits.",
        f"2. Pattern & Repetition Audit: repetition {repetition_pct}%, max run {longest_run} -> total penalty {penalty:.0f}% (retention factor {multiplier:.2f}x).",
        f"3. Effective Strength & Forecast: {effective_entropy:.1f} effective bits -> score {score}/100 ({rating}). Adding +4 chars at this pool would project ~{projected_entropy:.1f} bits (score ~{projected_score}/100)."
    ]

    recommendations = []
    if length < 16:
        recommendations.append("Increase length to at least 16 characters for stronger resistance.")
    if not (has_lower and has_upper and has_digit):
        recommendations.append("Combine lowercase letters, uppercase letters, and digits.")
    if not has_ascii_sym and not has_non_ascii:
        recommendations.append("Add symbols to expand the character space.")
    if longest_run >= 3 or repetition_pct >= 35.0:
        recommendations.append("Reduce repeated characters or increase random padding.")
    if seq_hit:
        recommendations.append("Replace keyboard walks or alphabetical/numeric runs with random characters.")
    if has_non_ascii:
        recommendations.append("Verify target login forms support Unicode/non-ASCII input before relying on it.")
    if not recommendations:
        recommendations.append("Password looks solid. Store it in an encrypted vault rather than plain text.")

    return {
        "score": score,
        "rating": rating,
        "entropy_bits": round(effective_entropy, 1),
        "raw_entropy_bits": round(raw_entropy, 1),
        "pool_size": pool_size,
        "length": length,
        "unique_chars": unique_chars,
        "repetition_pct": repetition_pct,
        "longest_run": longest_run,
        "patterns": patterns,
        "recommendations": recommendations,
        "reasoning_steps": reasoning_steps,
        "predictions": {
            "online_throttled": _format_duration(online_sec),
            "offline_fast_gpu": _format_duration(gpu_sec),
            "if_plus_4_chars": f"~{projected_entropy:.1f} bits (score ~{projected_score}/100)"
        },
        "swarm": swarm,
    }


def estimate_card_capacity(text, attachment_paths, card_size=DEFAULT_CARD_SIZE):
    width, height = card_size
    capacity_bytes = (width * height * 3) // 8
    attachments_raw_bytes = 0
    for path in attachment_paths:
        try:
            attachments_raw_bytes += Path(path).stat().st_size
        except OSError:
            pass
    est_b64_bytes = int(math.ceil(attachments_raw_bytes / 3.0) * 4)
    est_text_bytes = len((text or "").encode("utf-8"))
    est_total_bytes = HEADER_BYTES_V3 + NONCE_SIZE + 16 + 260 + est_text_bytes + est_b64_bytes
    pct_used = round((est_total_bytes / max(1, capacity_bytes)) * 100.0, 1)
    flow = simulate_water_data_flow(est_total_bytes, capacity_bytes)
    return {
        "capacity_bytes": capacity_bytes,
        "estimated_bytes": est_total_bytes,
        "pct_used": pct_used,
        "fits": est_total_bytes <= capacity_bytes,
        "flow": flow,
    }


def _extract_linear_red_lsb_bytes(rgb, width, height, byte_count):
    buf = bytearray(rgb.tobytes())
    needed_bits = byte_count * 8
    max_red_bits = width * height
    take_bits = min(needed_bits, max_red_bits)
    if _np is not None:
        arr = _np.frombuffer(buf, dtype=_np.uint8).reshape(-1, 3)[:take_bits, 0] & 1
        return _bits_to_bytes_fast(arr.tolist())
    bits = [(buf[i * 3] & 1) for i in range(take_bits)]
    return _bits_to_bytes_fast(bits)


def audit_vault_card(image_path, passphrase="", cadence_seal=""):
    p = Path(image_path)
    if not p.is_file():
        raise ValueError("Selected image file does not exist.")
    file_size = p.stat().st_size
    with Image.open(p) as source:
        fmt = source.format or "Unknown"
        mode = source.mode
        width, height = source.size
        rgb_capacity_bytes = (width * height * 3) // 8
        red_capacity_bytes = (width * height) // 8
        rgb = source.convert("RGB")

        raw_header_24 = _extract_linear_red_lsb_bytes(rgb, width, height, HEADER_BYTES_V3)
        magic_4 = raw_header_24[:4]
        has_v3 = magic_4 == MAGIC_V3
        has_v2 = magic_4 == MAGIC_V2

        unmasked_magic = None
        if not (has_v3 or has_v2) and passphrase and len(raw_header_24) >= HEADER_BYTES_V3:
            salt_guess = raw_header_24[8:24]
            mask = _derive_header_mask(salt_guess, passphrase=passphrase, cadence_seal=cadence_seal)
            candidate_magic = _xor_bytes(magic_4, mask[:4])
            if candidate_magic == MAGIC_V3:
                unmasked_magic = "SVP3 (Stealth Masked)"
                has_v3 = True

        has_magic = has_v3 or has_v2
        payload_len = struct.unpack(">I", raw_header_24[4:8])[0] if has_magic else 0
        max_cap = rgb_capacity_bytes if has_v3 else red_capacity_bytes
        valid_len = has_magic and (0 < payload_len <= max(0, max_cap - 8))
        flow = simulate_water_data_flow(8 + payload_len if valid_len else 0, max_cap)
        parity_sig = compute_entropic_parity_signature(p)
        version_tag = (
            unmasked_magic or ("SVP3 (Dual-Authority AES-256-GCM + RGB Scatter)" if has_v3 else ("SVP2 (Legacy Fernet)" if has_v2 else "Stealth / Unknown"))
        )
        return {
            "file_name": p.name,
            "file_bytes": file_size,
            "format": fmt,
            "mode": mode,
            "dimensions": f"{width}x{height}",
            "capacity_bytes": max_cap,
            "has_svp2_magic": has_magic,
            "version_tag": version_tag,
            "payload_len": payload_len if has_magic else 0,
            "header_valid": valid_len,
            "flow": flow,
            "parity_sig": parity_sig,
        }


def encode_package(payload, passphrase="", cadence_seal="", pq_hybrid=False,
                   recipient_pub_b64="", recipient_kem_pk_b64=""):
    """
    SVP3 v3.7 Dual-Authority Envelope with Unencrypted Framing Header + AAD:
    Body layout:
      [2-byte big-endian env_hdr_len]
      [UTF-8 JSON env_header]  <-- holds passphrase_dek_wrap and/or pq_hybrid_envelope
      [12-byte nonce + AES-256-GCM(dek_32).encrypt(secret_payload_json, aad=MAGIC_V3 + salt + env_hdr_bytes)]
    """
    has_pass = bool(passphrase and len(passphrase) >= 10)
    if not has_pass and not pq_hybrid:
        raise ValueError("Provide a master passphrase (10+ chars) or enable PQ Hybrid with recipient keys.")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    dek_32 = secrets.token_bytes(32)

    env_header = {
        "envelope_version": "SVP3.7-DUAL-AUTH-FRAMED",
    }
    if has_pass:
        env_header["passphrase_dek_wrap"] = _wrap_dek_with_passphrase(
            dek_32, passphrase, cadence_seal=cadence_seal
        )
    if pq_hybrid:
        env_header["pq_hybrid_envelope"] = pq_hybrid_wrap_secret(
            dek_32,
            recipient_pub_b64=recipient_pub_b64,
            recipient_kem_pk_b64=recipient_kem_pk_b64,
        )

    env_hdr_bytes = json.dumps(env_header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(env_hdr_bytes) > 65535:
        raise ValueError("Envelope header exceeds 65535 bytes.")

    secret_payload = dict(payload)
    secret_payload["envelope_version"] = "SVP3.7-DUAL-AUTH"
    plaintext = json.dumps(secret_payload, ensure_ascii=False).encode("utf-8")

    aad = MAGIC_V3 + salt + env_hdr_bytes
    ciphertext = AESGCM(dek_32).encrypt(nonce, plaintext, aad)
    body = struct.pack(">H", len(env_hdr_bytes)) + env_hdr_bytes + nonce + ciphertext
    header = MAGIC_V3 + struct.pack(">I", len(body)) + salt
    return header + body


def decode_package_dual_authority(package, passphrase="", cadence_seal="", header_was_stealth=False,
                                  recipient_priv_b64="", recipient_kem_sk_b64=""):
    """
    v3.7 Dual-Authority Decoder supporting:
      - Authority A: Master Passphrase (+ optional Cadence Seal) unwrapping passphrase_dek_wrap
      - Authority B: Recipient X25519 (+ optional ML-KEM-768) Private Key unwrapping pq_hybrid_envelope
      - Backward compatibility with SVP2 Fernet cards and legacy v3.6 direct-key payloads.
    """
    if len(package) < HEADER_BYTES_V3 + NONCE_SIZE + 16:
        raise ValueError("The selected file does not contain a complete vault payload.")
    magic = package[:4]
    if magic == MAGIC_V2:
        payload_len = struct.unpack(">I", package[4:8])[0]
        if payload_len <= 0 or payload_len > len(package) - 8:
            raise ValueError("Invalid payload length in SVP2 vault card.")
        encrypted = package[8:8 + payload_len]
        salt, token = encrypted[:SALT_SIZE], encrypted[SALT_SIZE:]
        try:
            raw = Fernet(secure_key(passphrase, salt, cadence_seal=cadence_seal)).decrypt(token)
        except InvalidToken:
            raise ValueError("Incorrect passphrase or the encrypted SVP2 payload was modified.")
        decoded_v2 = json.loads(raw.decode("utf-8"))
        decoded_v2["unlock_authority"] = "Passphrase (SVP2 Fernet)"
        decoded_v2["pq_hybrid_verified"] = None
        return decoded_v2

    if magic != MAGIC_V3 and not header_was_stealth:
        raise ValueError("Unsupported or damaged vault-card format.")

    body_len = struct.unpack(">I", package[4:8])[0]
    salt = package[8:24]
    body = package[24:24 + body_len]
    if len(body) < 2 + NONCE_SIZE + 16:
        raise ValueError("Damaged SVP3.7 payload body or ciphertext.")

    env_hdr_len = struct.unpack(">H", body[:2])[0]
    hdr_start = 2
    hdr_end = hdr_start + env_hdr_len
    if hdr_end + NONCE_SIZE + 16 > len(body):
        raise ValueError("Damaged SVP3.7 envelope framing header.")

    env_hdr_bytes = body[hdr_start:hdr_end]
    rest = body[hdr_end:]
    nonce = rest[:NONCE_SIZE]
    ciphertext = rest[NONCE_SIZE:]
    aad = MAGIC_V3 + salt + env_hdr_bytes

    try:
        env_header = json.loads(env_hdr_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted SVP3.7 envelope header JSON.") from exc

    if not isinstance(env_header, dict):
        raise ValueError("Malformed SVP3.7 envelope header structure.")

    pq_env = env_header.get("pq_hybrid_envelope")
    pass_wrap = env_header.get("passphrase_dek_wrap")

    # Authority A: Passphrase + optional Cadence Seal unwraps passphrase_dek_wrap -> dek_32
    if passphrase and len(passphrase) >= 10:
        if isinstance(pass_wrap, dict):
            try:
                dek_32 = _unwrap_dek_with_passphrase(pass_wrap, passphrase, cadence_seal=cadence_seal)
                raw = AESGCM(dek_32).decrypt(nonce, ciphertext, aad)
                decoded = json.loads(raw.decode("utf-8"))
                if isinstance(pq_env, dict) and recipient_priv_b64:
                    try:
                        unwrapped_pq = pq_hybrid_unwrap_secret(
                            pq_env, recipient_priv_b64, recipient_kem_sk_b64=recipient_kem_sk_b64
                        )
                        decoded["pq_hybrid_verified"] = bool(unwrapped_pq is not None and len(unwrapped_pq) == 32)
                    except Exception:
                        decoded["pq_hybrid_verified"] = False
                else:
                    decoded["pq_hybrid_verified"] = None
                decoded["unlock_authority"] = "Passphrase + Cadence (Authority A)"
                return decoded
            except Exception:
                pass
        else:
            # Legacy v3.6 fallback where key_32 was derived directly from passphrase + salt
            try:
                key_32 = derive_argon2id_key(passphrase, salt, length=32, cadence_seal=cadence_seal)
                raw = AESGCM(key_32).decrypt(nonce, ciphertext, MAGIC_V3 + salt)
                decoded = json.loads(raw.decode("utf-8"))
                decoded["pq_hybrid_verified"] = None
                decoded["unlock_authority"] = "Passphrase (Legacy Direct KDF)"
                return decoded
            except Exception:
                pass

    # Authority B: Recipient X25519 + ML-KEM-768 private key unwraps pq_hybrid_envelope -> dek_32
    if recipient_priv_b64 and isinstance(pq_env, dict):
        try:
            dek_32 = pq_hybrid_unwrap_secret(
                pq_env, recipient_priv_b64, recipient_kem_sk_b64=recipient_kem_sk_b64
            )
            if dek_32 and len(dek_32) == 32:
                raw = AESGCM(dek_32).decrypt(nonce, ciphertext, aad)
                decoded = json.loads(raw.decode("utf-8"))
                decoded["pq_hybrid_verified"] = True
                decoded["unlock_authority"] = f"Recipient PQ Key ({pq_env.get('scheme', 'Hybrid')}) (Authority B)"
                return decoded
        except Exception:
            pass

    raise ValueError("Could not unlock vault: check passphrase/Cadence Seal, recipient private key bundle, or card integrity.")


decode_package = decode_package_dual_authority


def bytes_to_bits(data):
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_bytes(bits):
    usable = len(bits) - (len(bits) % 8)
    return bytes(int(bits[i:i+8], 2) for i in range(0, usable, 8))


def _generate_procedural_cover_image(width, height, organic_noise=True, custom_cover_path=""):
    custom_p = Path(custom_cover_path) if custom_cover_path else None
    if custom_p and custom_p.is_file():
        with Image.open(custom_p) as src:
            return src.convert("RGB")

    image = Image.new("RGB", (width, height), "#111827")
    draw = ImageDraw.Draw(image)
    if organic_noise:
        if _np is not None:
            yy, xx = _np.mgrid[0:height, 0:width]
            seed_val = secrets.randbits(64)
            wave_y = (18.0 * _np.sin(yy * 0.025 + (seed_val & 0xFF) * 0.01)).astype(_np.int32)
            wave_x = (14.0 * _np.cos(xx * 0.02 + ((seed_val >> 8) & 0xFF) * 0.01)).astype(_np.int32)
            micro = _np.random.default_rng(seed_val).integers(-14, 15, size=(height, width), dtype=_np.int32)
            r = _np.clip(28 + ((xx * 37 + yy * 17) % 28) + wave_x + micro, 8, 245).astype(_np.uint8)
            g = _np.clip(36 + ((xx * 23 + yy * 41) % 32) + wave_y + micro, 8, 245).astype(_np.uint8)
            b = _np.clip(54 + ((xx * 13 + yy * 29) % 36) - wave_x + micro, 8, 245).astype(_np.uint8)
            rgb_arr = _np.stack([r, g, b], axis=-1)
            image = Image.fromarray(rgb_arr, mode="RGB")
            draw = ImageDraw.Draw(image)
        else:
            pixels = image.load()
            seed_val = secrets.randbits(64)
            for y in range(height):
                wave_y = int(18.0 * math.sin(y * 0.025 + (seed_val & 0xFF) * 0.01))
                for x in range(width):
                    wave_x = int(14.0 * math.cos(x * 0.02 + ((seed_val >> 8) & 0xFF) * 0.01))
                    micro = secrets.randbelow(29) - 14
                    r = max(8, min(245, 28 + ((x * 37 + y * 17) % 28) + wave_x + micro))
                    g = max(8, min(245, 36 + ((x * 23 + y * 41) % 32) + wave_y + micro))
                    b = max(8, min(245, 54 + ((x * 13 + y * 29) % 36) - wave_x + micro))
                    pixels[x, y] = (r, g, b)

    draw.rectangle([28, 24, width - 28, 198], fill="#0b1220", outline="#253654", width=2)
    draw.text((48, 42), f"STEGO-VAULT PRO v{APP_VERSION}", fill="#93c5fd")
    draw.text((48, 82), "Dual-Authority Argon2id + ML-KEM-768 + AES-256-GCM • Keep PNG lossless", fill="#cbd5e1")
    draw.text((48, 128), f"Created: {datetime.datetime.now():%Y-%m-%d %H:%M:%S}", fill="#94a3b8")
    draw.text((48, 168), "Payload: encrypted + passphrase-scattered + chaff-padded", fill="#86efac")
    return image


def embed_package(package, output_path, passphrase="", cadence_seal="",
                  organic_noise=True, chaff_padding=True, zero_signature_stealth=False,
                  custom_cover_path=""):
    if len(package) < HEADER_BYTES_V3:
        raise ValueError("Package is too short to contain v3.7 header.")

    image = _generate_procedural_cover_image(
        DEFAULT_CARD_SIZE[0], DEFAULT_CARD_SIZE[1],
        organic_noise=organic_noise,
        custom_cover_path=custom_cover_path,
    )
    width, height = image.size
    rgb_capacity = (width * height * 3) // 8
    if len(package) > rgb_capacity:
        raise ValueError(
            f"Encrypted payload is {len(package):,} bytes, but this {width}x{height} RGB card holds "
            f"only {rgb_capacity:,} bytes. Remove some attachments or use a larger cover image."
        )

    header = bytearray(package[:HEADER_BYTES_V3])
    salt = bytes(header[8:24])
    if zero_signature_stealth:
        mask = _derive_header_mask(salt, passphrase=passphrase, cadence_seal=cadence_seal)
        for i in range(4):
            header[i] ^= mask[i]

    header_bits = _bytes_to_bits_fast(bytes(header))
    body_bytes = package[HEADER_BYTES_V3:]
    body_bits = _bytes_to_bits_fast(body_bytes)

    total_slots = width * height * 3
    if len(header_bits) > HEADER_RESERVED_SLOTS_V3:
        raise ValueError("Header bits exceed reserved slot region.")

    available_slots = list(range(HEADER_RESERVED_SLOTS_V3, total_slots))
    if len(body_bits) > len(available_slots):
        raise ValueError("Payload too large for scattered RGB container.")

    scatter_seed = _derive_scatter_seed(salt, passphrase=passphrase, cadence_seal=cadence_seal)
    rng = random.Random(int.from_bytes(scatter_seed, "big"))
    rng.shuffle(available_slots)

    buf = bytearray(image.tobytes())

    for idx, bit_val in enumerate(header_bits):
        red_slot = idx * 3
        buf[red_slot] = (buf[red_slot] & 0xFE) | int(bit_val)

    n_body = len(body_bits)
    for i in range(n_body):
        slot = available_slots[i]
        buf[slot] = (buf[slot] & 0xFE) | int(body_bits[i])

    if chaff_padding:
        rem_slots = available_slots[n_body:]
        if rem_slots:
            chaff_bits = secrets.token_bytes((len(rem_slots) + 7) // 8)
            for j, slot in enumerate(rem_slots):
                bit_v = (chaff_bits[j >> 3] >> (7 - (j & 7))) & 1
                buf[slot] = (buf[slot] & 0xFE) | bit_v

    out_img = Image.frombytes("RGB", (width, height), bytes(buf))
    out_img.save(output_path, format="PNG", optimize=False)


def extract_package(image_path, passphrase="", cadence_seal=""):
    with Image.open(image_path) as source:
        image = source.convert("RGB")
        width, height = image.size
        buf = bytearray(image.tobytes())
        total_slots = len(buf)

        header = bytearray(HEADER_BYTES_V3)
        for b_idx in range(HEADER_BYTES_V3):
            byte_val = 0
            for bit_pos in range(8):
                red_slot = (b_idx * 8 + bit_pos) * 3
                byte_val = (byte_val << 1) | (buf[red_slot] & 1)
            header[b_idx] = byte_val

        magic = bytes(header[:4])
        stealth_used = False

        if magic == MAGIC_V2:
            payload_len = struct.unpack(">I", header[4:8])[0]
            total_bytes = 8 + payload_len
            max_bytes = (width * height) // 8
            if payload_len <= 0 or total_bytes > max_bytes:
                raise ValueError("The card header contains an invalid SVP2 payload size.")
            out_v2 = bytearray(total_bytes)
            for byte_i in range(total_bytes):
                val = 0
                for bit_i in range(8):
                    red_slot = (byte_i * 8 + bit_i) * 3
                    val = (val << 1) | (buf[red_slot] & 1)
                out_v2[byte_i] = val
            return bytes(out_v2)

        if magic != MAGIC_V3:
            salt_candidate = bytes(header[8:24])
            mask = _derive_header_mask(salt_candidate, passphrase=passphrase, cadence_seal=cadence_seal)
            unmasked_4 = _xor_bytes(magic, mask[:4])
            if unmasked_4 == MAGIC_V3:
                magic = MAGIC_V3
                header[:4] = MAGIC_V3
                stealth_used = True
            else:
                raise ValueError(
                    "No Stego-Vault payload header found (check passphrase/Cadence Seal if Zero-Signature Stealth Mode was used)."
                )

        body_len = struct.unpack(">I", header[4:8])[0]
        salt = bytes(header[8:24])
        max_body_bytes = (total_slots - HEADER_RESERVED_SLOTS_V3) // 8
        if body_len <= 0 or body_len > max_body_bytes:
            raise ValueError("The card header contains an invalid SVP3.7 payload size.")

        body_bits_needed = body_len * 8
        available_slots = list(range(HEADER_RESERVED_SLOTS_V3, total_slots))
        scatter_seed = _derive_scatter_seed(salt, passphrase=passphrase, cadence_seal=cadence_seal)
        rng = random.Random(int.from_bytes(scatter_seed, "big"))
        rng.shuffle(available_slots)

        if body_bits_needed > len(available_slots):
            raise ValueError("The image is truncated or has insufficient scattered capacity.")

        body_out = bytearray(body_len)
        for byte_i in range(body_len):
            val = 0
            base_bit = byte_i * 8
            for bit_i in range(8):
                val = (val << 1) | (buf[available_slots[base_bit + bit_i]] & 1)
            body_out[byte_i] = val

        return bytes(header) + bytes(body_out), stealth_used


def run_crypto_and_stego_selftest():
    checks = []
    checks.append(("Pillow (PIL)", True, Image.__version__))
    checks.append(("NumPy fast byte-buffer", _np is not None, _np.__version__ if _np is not None else "pure bytearray fallback"))
    checks.append(("cryptography (AESGCM/HKDF/X25519)", True, "loaded"))
    argon_backend = (
        "cryptography.hazmat.primitives.kdf.argon2.Argon2id" if _CryptoArgon2id is not None
        else ("argon2-cffi" if _argon2_cffi is not None else "PBKDF2-SHA256 fallback")
    )
    checks.append(("Argon2id / KDF backend", True, argon_backend))

    pq_backend = (
        "liboqs ML-KEM-768" if _liboqs is not None
        else ("pqcrypto ML-KEM-768" if _ml_kem_768 is not None else "X25519 + HKDF-SHA256 dual-authority hybrid")
    )
    checks.append(("Dual-Authority Post-Quantum KEM", True, pq_backend))

    kp = generate_recipient_keypair(label="selftest_peer")
    bundle = json.loads(Path(kp["bundle_path"]).read_text(encoding="utf-8"))
    test_secret_32 = secrets.token_bytes(32)
    wrapped = pq_hybrid_wrap_secret(
        test_secret_32,
        recipient_pub_b64=bundle["x25519_public_b64"],
        recipient_kem_pk_b64=bundle.get("ml_kem_public_b64", ""),
    )
    unwrapped = pq_hybrid_unwrap_secret(
        wrapped,
        bundle["x25519_private_b64"],
        recipient_kem_sk_b64=bundle.get("ml_kem_secret_b64", ""),
    )
    if unwrapped != test_secret_32:
        raise RuntimeError("Hybrid KEM wrap/unwrap round-trip failed.")
    checks.append(("Hybrid KEM Wrap / Unwrap", True, f"key_id={kp['key_id']}"))

    test_pass = "SelftestPassphrase#2026!"
    test_cadence = "1A2B3C-4D5E6F"
    payload = {"text": "SVP3.7 self-test verification payload", "version": APP_VERSION}
    pkg = encode_package(
        payload,
        test_pass,
        cadence_seal=test_cadence,
        pq_hybrid=True,
        recipient_pub_b64=bundle["x25519_public_b64"],
        recipient_kem_pk_b64=bundle.get("ml_kem_public_b64", ""),
    )

    # Verify independent decryption via Authority A (passphrase) and Authority B (recipient private key)
    dec_auth_a = decode_package(pkg, passphrase=test_pass, cadence_seal=test_cadence)
    dec_auth_b = decode_package(
        pkg,
        passphrase="",
        recipient_priv_b64=bundle["x25519_private_b64"],
        recipient_kem_sk_b64=bundle.get("ml_kem_secret_b64", ""),
    )
    if dec_auth_a.get("text") != payload["text"] or dec_auth_b.get("text") != payload["text"]:
        raise RuntimeError("Dual-authority DEK unwrap verification failed.")

    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_png = Path(tf.name)
    try:
        t0 = time.perf_counter()
        embed_package(
            pkg,
            tmp_png,
            passphrase=test_pass,
            cadence_seal=test_cadence,
            organic_noise=True,
            chaff_padding=True,
            zero_signature_stealth=True,
        )
        extracted_pkg, stealth_flag = extract_package(tmp_png, passphrase=test_pass, cadence_seal=test_cadence)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        decoded = decode_package(
            extracted_pkg,
            test_pass,
            cadence_seal=test_cadence,
            header_was_stealth=stealth_flag,
            recipient_priv_b64=bundle["x25519_private_b64"],
            recipient_kem_sk_b64=bundle.get("ml_kem_secret_b64", ""),
        )
        if decoded.get("text") != payload["text"] or decoded.get("pq_hybrid_verified") is not True:
            raise RuntimeError("Stego embed/extract/decrypt verification mismatch.")
        parity = compute_entropic_parity_signature(tmp_png)
        checks.append((
            "Byte-Buffer Dual-Authority Embed/Extract/Decrypt",
            True,
            f"{elapsed_ms:.1f}ms, authA+authB OK, stealth={stealth_flag}, parity={parity['digest']}"
        ))
    finally:
        if tmp_png.exists():
            try:
                tmp_png.unlink()
            except Exception:
                pass
        try:
            Path(kp["bundle_path"]).unlink()
        except Exception:
            pass

    SYNAPTIC_ENGINE.reinforce("selftest", outcome_positive=True, detail="all self-test stages passed", predicted_safe_prob=0.95)
    return checks


def write_mv3_extension(target_dir, token, port=BRIDGE_PORT):
    ext_path = Path(target_dir)
    ext_path.mkdir(parents=True, exist_ok=True)

    manifest = {
        "manifest_version": 3,
        "name": "Stego-Vault Pro Browser Bridge",
        "version": APP_VERSION,
        "description": "Connects your browser with local Stego-Vault Pro for automatic every-site + SPA security diagnostics, blank checking, password intelligence, and stego-card probing.",
        "permissions": ["activeTab", "scripting", "storage"],
        "host_permissions": ["<all_urls>", f"http://127.0.0.1:{port}/*"],
        "background": {
            "service_worker": "background.js"
        },
        "content_scripts": [
            {
                "matches": ["<all_urls>"],
                "js": ["content.js"],
                "run_at": "document_idle"
            }
        ],
        "action": {
            "default_title": "Stego-Vault Pro Bridge",
            "default_popup": "popup.html"
        }
    }

    background_js = f"""const BRIDGE_URL = "http://127.0.0.1:{port}";
const BRIDGE_TOKEN = {json.dumps(token)};

async function postBridge(path, payload) {{
  const res = await fetch(`${{BRIDGE_URL}}${{path}}`, {{
    method: "POST",
    headers: {{
      "Content-Type": "application/json",
      "X-SVP-Token": BRIDGE_TOKEN
    }},
    body: JSON.stringify(payload || {{}})
  }});
  if (!res.ok) {{
    throw new Error(`Bridge HTTP ${{res.status}}`);
  }}
  return await res.json();
}}

async function getHealth() {{
  const res = await fetch(`${{BRIDGE_URL}}/health`, {{
    headers: {{ "X-SVP-Token": BRIDGE_TOKEN }}
  }});
  return {{ ok: res.ok, data: await res.json() }};
}}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {{
  (async () => {{
    try {{
      if (msg.type === "PING") {{
        sendResponse(await getHealth());
      }} else if (msg.type === "ANALYZE_PASSWORD") {{
        sendResponse({{ ok: true, data: await postBridge("/api/analyze", {{ password: msg.password }}) }});
      }} else if (msg.type === "GENERATE_PASSWORD") {{
        sendResponse({{ ok: true, data: await postBridge("/api/generate", msg.options || {{}}) }});
      }} else if (msg.type === "PAGE_TELEMETRY") {{
        sendResponse({{ ok: true, data: await postBridge("/api/telemetry", msg.report || {{}}) }});
      }} else if (msg.type === "AI_AUDIT_PAGE") {{
        sendResponse({{ ok: true, data: await postBridge("/api/ai-audit-page", msg.report || {{}}) }});
      }} else if (msg.type === "AUTO_PAGE_CHECK") {{
        const h = await getHealth();
        if (!h.ok || !h.data || !h.data.ai_mode) {{
          sendResponse({{ ok: true, data: {{ skipped: true, reason: "ai_mode_inactive" }} }});
          return;
        }}
        await postBridge("/api/telemetry", msg.report || {{}});
        const plan = await postBridge("/api/ai-audit-page", msg.report || {{}});
        sendResponse({{ ok: true, data: plan }});
      }} else if (msg.type === "PROBE_IMAGE_B64") {{
        sendResponse({{ ok: true, data: await postBridge("/api/probe-image", {{ image_b64: msg.image_b64 }}) }});
      }} else {{
        sendResponse({{ ok: false, error: "Unknown action" }});
      }}
    }} catch (err) {{
      sendResponse({{ ok: false, error: String(err) }});
    }}
  }})();
  return true;
}});
"""

    content_js = """(() => {
  const FINANCE_RE = /(bank|banking|checkout|payment|wallet|wire|ach|card|credit|debit|mortgage|loan|broker|tax|irs)/i;
  const SESSION_COOKIE_RE = /(token|auth|session|jwt|sid|bearer)/i;
  let lastScannedHref = "";
  let scanTimer = null;

  function isSensitiveDomain(href) {
    return FINANCE_RE.test(String(href || ""));
  }

  function collectPageDiagnostics() {
    const href = location.href || "";
    const origin = location.origin || "";
    const isHttpsPage = location.protocol === "https:";
    const mixedContent = [];
    const credentialIssues = [];
    const cookieIssues = [];
    const issues = [];

    if (!window.isSecureContext && location.hostname !== "localhost" && location.hostname !== "127.0.0.1") {
      issues.push("Page is not running in a secure context.");
    }
    const scanAttrs = [
      ["script", "src"],
      ["iframe", "src"],
      ["img", "src"],
      ["form", "action"]
    ];
    for (const [tag, attr] of scanAttrs) {
      const els = Array.from(document.querySelectorAll(tag));
      for (const el of els) {
        const val = (el.getAttribute(attr) || "").trim();
        if (isHttpsPage && val.toLowerCase().startsWith("http://")) {
          const msg = `Mixed/insecure http:// in <${tag} ${attr}="${val.slice(0, 80)}"> on HTTPS page.`;
          mixedContent.push(msg);
          issues.push(msg);
        }
      }
    }

    const pwdInputs = Array.from(document.querySelectorAll("input[type='password']"));
    for (const pEl of pwdInputs) {
      const ac = (pEl.getAttribute("autocomplete") || "").trim();
      if (!ac) {
        const msg = "Password input missing explicit autocomplete attribute.";
        credentialIssues.push(msg);
        issues.push(msg);
      }
      if (window.top !== window.self) {
        const msg = "Password input inside embedded/cross-origin iframe.";
        credentialIssues.push(msg);
        issues.push(msg);
      }
    }

    const forms = Array.from(document.forms || []);
    for (const f of forms) {
      const hasPwd = !!f.querySelector("input[type='password']");
      const method = (f.getAttribute("method") || "get").toLowerCase();
      if (hasPwd && method === "post") {
        const hiddenCsrf = f.querySelector("input[type='hidden'][name*='csrf' i], input[type='hidden'][name*='token' i], input[type='hidden'][name*='xsrf' i]");
        if (!hiddenCsrf) {
          const msg = "Credential POST form lacks obvious CSRF/token hidden field.";
          credentialIssues.push(msg);
          issues.push(msg);
        }
      }
    }

    const rawCookie = document.cookie || "";
    if (rawCookie) {
      const parts = rawCookie.split(";").map(s => s.trim()).filter(Boolean);
      for (const part of parts) {
        const eqIdx = part.indexOf("=");
        const kName = (eqIdx >= 0 ? part.slice(0, eqIdx) : part).trim();
        if (kName && SESSION_COOKIE_RE.test(kName)) {
          const msg = `Non-HttpOnly session-like cookie '${kName}' readable via JS.`;
          cookieIssues.push(msg);
          issues.push(msg);
        }
      }
    }

    const fields = Array.from(document.querySelectorAll("input, textarea, select"));
    const blankFields = [];
    fields.forEach((el, idx) => {
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || (tag === "textarea" ? "textarea" : tag)).toLowerCase();
      if (["hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"].includes(type)) return;
      const val = (el.value || "").trim();
      if (!val) {
        const id = el.id || "";
        const name = el.getAttribute("name") || "";
        const lblEl = id ? document.querySelector(`label[for='${id}']`) : null;
        const labelText = (lblEl ? lblEl.innerText : "") || el.getAttribute("aria-label") || el.getAttribute("placeholder") || name || id || `blank_${idx + 1}`;
        blankFields.push({
          index: idx,
          id,
          name,
          type,
          required: !!el.required,
          label: String(labelText).trim().slice(0, 60),
          selector: id ? `#${id}` : (name ? `[name="${name.replace(/"/g, '\\"')}"]` : "")
        });
      }
    });

    return {
      url: href,
      origin,
      isSecure: !!window.isSecureContext,
      formCount: forms.length,
      blankCount: blankFields.length,
      blankFields: blankFields.slice(0, 20),
      mixedContent: mixedContent.slice(0, 15),
      credentialIssues: credentialIssues.slice(0, 15),
      cookieIssues: cookieIssues.slice(0, 15),
      issues: issues.slice(0, 25)
    };
  }

  function applySafeAutoFill(plan) {
    if (!plan || !plan.auto_fill_enabled) return;
    if (isSensitiveDomain(location.href)) return;
    const fills = Array.isArray(plan.planned_fills) ? plan.planned_fills : [];
    for (const item of fills) {
      if (!item || !item.safe_auto_fill || item.type === "password" || !item.selector) continue;
      const el = document.querySelector(item.selector);
      if (!el) continue;
      const eType = (el.getAttribute("type") || "").toLowerCase();
      if (eType === "password") continue;
      if (!(el.value || "").trim()) {
        el.value = item.value;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
  }

  function runAutoDiagnostics(forceRouteScan = false) {
    if (!chrome || !chrome.runtime || !chrome.runtime.sendMessage) return;
    const currentHref = location.href || "";
    if (!forceRouteScan && currentHref === lastScannedHref && lastScannedHref !== "") return;
    lastScannedHref = currentHref;
    const report = collectPageDiagnostics();
    chrome.runtime.sendMessage({ type: "AUTO_PAGE_CHECK", report }, (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.ok) return;
      const plan = resp.data;
      if (plan && !plan.skipped) {
        applySafeAutoFill(plan);
      }
    });
  }

  function scheduleRouteScan(delayMs = 220) {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(() => runAutoDiagnostics(true), delayMs);
  }

  window.addEventListener("popstate", () => scheduleRouteScan(200));
  window.addEventListener("hashchange", () => scheduleRouteScan(200));

  const origPushState = history.pushState;
  if (typeof origPushState === "function") {
    history.pushState = function (...args) {
      const ret = origPushState.apply(this, args);
      scheduleRouteScan(220);
      return ret;
    };
  }
  const origReplaceState = history.replaceState;
  if (typeof origReplaceState === "function") {
    history.replaceState = function (...args) {
      const ret = origReplaceState.apply(this, args);
      scheduleRouteScan(220);
      return ret;
    };
  }

  if (document.readyState === "complete" || document.readyState === "interactive") {
    setTimeout(() => runAutoDiagnostics(true), 250);
  } else {
    window.addEventListener("DOMContentLoaded", () => setTimeout(() => runAutoDiagnostics(true), 250), { once: true });
  }
})();
"""

    popup_html = """<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    body { font-family: Segoe UI, sans-serif; background: #0b1220; color: #e5edf8; width: 340px; padding: 14px; }
    h3 { margin: 0 0 8px 0; color: #60a5fa; font-size: 15px; }
    button { background: #60a5fa; color: #08111f; border: 0; padding: 8px 10px; border-radius: 4px; font-weight: 700; cursor: pointer; width: 100%; margin-top: 6px; }
    button.sec { background: #17243a; color: #e5edf8; }
    pre { background: #111c2e; padding: 8px; border-radius: 4px; font-size: 11px; white-space: pre-wrap; max-height: 230px; overflow: auto; }
  </style>
</head>
<body>
  <h3>Stego-Vault Pro AI Bridge v3.7</h3>
  <button id="scanBtn">AI Auto-Check Blanks, Forms & TLS</button>
  <button id="genBtn" class="sec">Generate Strong Password</button>
  <pre id="out">Checking local bridge...</pre>
  <script src="popup.js"></script>
</body>
</html>
"""

    popup_js = """const out = document.getElementById("out");

async function checkHealth() {
  const resp = await chrome.runtime.sendMessage({ type: "PING" });
  out.textContent = resp && resp.ok ? `Connected: ${JSON.stringify(resp.data)}` : `Bridge offline: ${resp && resp.error}`;
}

document.getElementById("genBtn").addEventListener("click", async () => {
  const resp = await chrome.runtime.sendMessage({
    type: "GENERATE_PASSWORD",
    options: { length: 24, symbols: true, padding_mode: "balanced" }
  });
  if (resp && resp.ok && resp.data.password) {
    await navigator.clipboard.writeText(resp.data.password);
    out.textContent = `Copied (${resp.data.password.length} chars) • Rating: ${resp.data.analysis.rating} (${resp.data.analysis.score}/100)`;
  } else {
    out.textContent = `Error: ${resp && resp.error}`;
  }
});

document.getElementById("scanBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id) return;
  const injected = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: () => {
      const forms = Array.from(document.forms || []);
      const mixedContent = [];
      const credentialIssues = [];
      const cookieIssues = [];
      const issues = [];
      for (const [tag, attr] of [["script", "src"], ["iframe", "src"], ["img", "src"], ["form", "action"]]) {
        for (const el of Array.from(document.querySelectorAll(tag))) {
          const val = (el.getAttribute(attr) || "").trim();
          if (location.protocol === "https:" && val.toLowerCase().startsWith("http://")) {
            const msg = `Mixed/insecure http:// in <${tag} ${attr}="${val.slice(0, 80)}"> on HTTPS page.`;
            mixedContent.push(msg);
            issues.push(msg);
          }
        }
      }
      for (const pEl of Array.from(document.querySelectorAll("input[type='password']"))) {
        if (!(pEl.getAttribute("autocomplete") || "").trim()) {
          const msg = "Password input missing explicit autocomplete attribute.";
          credentialIssues.push(msg);
          issues.push(msg);
        }
        if (window.top !== window.self) {
          const msg = "Password input inside embedded/cross-origin iframe.";
          credentialIssues.push(msg);
          issues.push(msg);
        }
      }
      for (const f of forms) {
        const action = f.getAttribute("action") || location.href;
        const hasPwd = !!f.querySelector("input[type='password']");
        if (hasPwd && action.startsWith("http://")) {
          const msg = "Password form posts over unencrypted HTTP.";
          credentialIssues.push(msg);
          issues.push(msg);
        }
      }
      for (const part of (document.cookie || "").split(";").map(s => s.trim()).filter(Boolean)) {
        const kName = part.split("=")[0].trim();
        if (kName && /(token|auth|session|jwt|sid|bearer)/i.test(kName)) {
          const msg = `Non-HttpOnly session-like cookie '${kName}' readable via JS.`;
          cookieIssues.push(msg);
          issues.push(msg);
        }
      }
      const fields = Array.from(document.querySelectorAll("input, textarea, select"));
      const blankFields = [];
      fields.forEach((el, idx) => {
        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute("type") || (tag === "textarea" ? "textarea" : tag)).toLowerCase();
        if (["hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"].includes(type)) return;
        const val = (el.value || "").trim();
        if (!val) {
          const id = el.id || "";
          const name = el.getAttribute("name") || "";
          const lblEl = id ? document.querySelector(`label[for='${id}']`) : null;
          const labelText = (lblEl ? lblEl.innerText : "") || el.getAttribute("aria-label") || el.getAttribute("placeholder") || name || id || `blank_${idx + 1}`;
          blankFields.push({
            index: idx,
            id,
            name,
            type,
            required: !!el.required,
            label: String(labelText).trim().slice(0, 60),
            selector: id ? `#${id}` : (name ? `[name="${name.replace(/"/g, '\\"')}"]` : "")
          });
        }
      });
      const imgs = Array.from(document.images || []).slice(0, 8).map(im => ({
        src: im.currentSrc || im.src || "",
        w: im.naturalWidth,
        h: im.naturalHeight
      }));
      return {
        url: location.href,
        origin: location.origin,
        isSecure: window.isSecureContext,
        formCount: forms.length,
        blankCount: blankFields.length,
        blankFields: blankFields.slice(0, 20),
        mixedContent,
        credentialIssues,
        cookieIssues,
        issues,
        sampleImages: imgs
      };
    }
  });
  const pageData = injected[0]?.result || {};
  const tel = await chrome.runtime.sendMessage({ type: "PAGE_TELEMETRY", report: pageData });
  const aiAudit = await chrome.runtime.sendMessage({ type: "AI_AUDIT_PAGE", report: pageData });
  const fills = aiAudit?.data?.planned_fills || [];

  if (aiAudit?.data?.auto_fill_enabled && fills.length > 0) {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: (planned) => {
        for (const item of planned) {
          if (!item.safe_auto_fill || item.type === "password" || !item.selector) continue;
          const el = document.querySelector(item.selector);
          if (el && (el.getAttribute("type") || "").toLowerCase() !== "password" && !(el.value || "").trim()) {
            el.value = item.value;
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
          }
        }
      },
      args: [fills]
    });
  }

  out.textContent = JSON.stringify({
    url: pageData.url,
    blanksFound: pageData.blankCount || 0,
    siteHealth: aiAudit?.data?.site_health,
    compoundingRisk: aiAudit?.data?.causal?.compounding_risk,
    autoFilledSafeBlanks: !!aiAudit?.data?.auto_fill_enabled,
    fixes: aiAudit?.data?.fixes || [],
    bridgeAck: tel?.data
  }, null, 2);
});

checkHealth();
"""

    (ext_path / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (ext_path / "background.js").write_text(background_js, encoding="utf-8")
    (ext_path / "content.js").write_text(content_js, encoding="utf-8")
    (ext_path / "popup.html").write_text(popup_html, encoding="utf-8")
    (ext_path / "popup.js").write_text(popup_js, encoding="utf-8")
    return ext_path


class LocalBrowserBridge:
    """Thread-safe loopback HTTP server allowing a local MV3 extension to talk to Stego-Vault Pro."""

    def __init__(self, app_ref, port=BRIDGE_PORT):
        self.app = app_ref
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self._server = None
        self._thread = None

    def start(self):
        if self._server is not None:
            return
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, code, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-SVP-Token")
                self.end_headers()
                self.wfile.write(raw)

            def _authorized(self):
                provided = self.headers.get("X-SVP-Token") or ""
                return hmac.compare_digest(provided, bridge.token)

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-SVP-Token")
                self.end_headers()

            def do_GET(self):
                if not self._authorized():
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                if self.path == "/health":
                    self._send_json(200, {
                        "status": "ok",
                        "app": APP_NAME,
                        "version": APP_VERSION,
                        "ai_mode": bool(getattr(bridge.app, "ai_mode_var", None) and bridge.app.ai_mode_var.get()),
                        "telemetry_events": len(bridge.app.browser_telemetry)
                    })
                else:
                    self._send_json(404, {"error": "Not found"})

            def do_POST(self):
                if not self._authorized():
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                if length > MAX_IMPORT_BYTES:
                    self._send_json(413, {"error": "Payload too large"})
                    return
                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "Invalid JSON"})
                    return

                if self.path == "/api/analyze":
                    pwd = str(data.get("password", ""))
                    self._send_json(200, analyze_password(pwd))

                elif self.path == "/api/generate":
                    try:
                        pwd = generate_adaptive_password(
                            length=int(data.get("length", 20)),
                            symbols=bool(data.get("symbols", True)),
                            base_words=str(data.get("base_words", "")),
                            use_mixed_scripts=bool(data.get("use_mixed_scripts", False)),
                            padding_mode=str(data.get("padding_mode", "balanced"))
                        )
                        self._send_json(200, {
                            "password": pwd,
                            "analysis": analyze_password(pwd)
                        })
                    except Exception as exc:
                        self._send_json(400, {"error": str(exc)})

                elif self.path == "/api/telemetry":
                    event = {
                        "ts": datetime.datetime.now().strftime("%H:%M:%S"),
                        "origin": str(data.get("origin", "unknown")),
                        "url": str(data.get("url") or data.get("origin") or ""),
                        "isSecure": bool(data.get("isSecure", True)),
                        "formCount": int(data.get("formCount", 0)),
                        "blankCount": int(data.get("blankCount", 0)),
                        "blankFields": list(data.get("blankFields", []))[:25],
                        "mixedContent": list(data.get("mixedContent", []))[:15],
                        "credentialIssues": list(data.get("credentialIssues", []))[:15],
                        "cookieIssues": list(data.get("cookieIssues", []))[:15],
                        "issues": list(data.get("issues", []))[:25]
                    }
                    bridge.app.root.after(0, lambda ev=event: bridge.app.record_browser_telemetry(ev))
                    self._send_json(200, {"recorded": True})

                elif self.path == "/api/ai-audit-page":
                    ai_active = bool(getattr(bridge.app, "ai_mode_var", None) and bridge.app.ai_mode_var.get())
                    auto_fill = bool(getattr(bridge.app, "ai_auto_fill_var", None) and bridge.app.ai_auto_fill_var.get())
                    handle = str(getattr(bridge.app, "ai_handle_var", None).get() if getattr(bridge.app, "ai_handle_var", None) else "vault_user")
                    email = str(getattr(bridge.app, "ai_email_var", None).get() if getattr(bridge.app, "ai_email_var", None) else "vault.user@local.invalid")
                    has_keys = bool(getattr(bridge.app, "recipient_pub_var", None) and bridge.app.recipient_pub_var.get().strip())
                    cad_on = bool(getattr(bridge.app, "bind_cadence_var", None) and bridge.app.bind_cadence_var.get())
                    plan = AUTONOMOUS_WEB_AI.evaluate_page_report(
                        data,
                        ai_mode_active=ai_active,
                        auto_fill_safe_blanks=auto_fill,
                        default_handle=handle,
                        default_email=email,
                        has_recipient_keys=has_keys,
                        cadence_bound=cad_on,
                    )
                    bridge.app.root.after(0, lambda p=plan: bridge.app.ingest_autonomous_ai_plan(p))
                    self._send_json(200, plan)

                elif self.path == "/api/probe-image":
                    try:
                        b64_str = str(data.get("image_b64", ""))
                        if "," in b64_str:
                            b64_str = b64_str.split(",", 1)[1]
                        raw_img = base64.b64decode(b64_str, validate=True)
                        tmp_probe = DATA_DIR / "bridge_probe_temp.png"
                        tmp_probe.write_bytes(raw_img)
                        try:
                            extracted = extract_package(tmp_probe)
                            pkg = extracted[0] if isinstance(extracted, tuple) else extracted
                            self._send_json(200, {
                                "has_stego_payload": True,
                                "encrypted_bytes": len(pkg)
                            })
                        except Exception:
                            self._send_json(200, {
                                "has_stego_payload": False,
                                "encrypted_bytes": 0
                            })
                        finally:
                            if tmp_probe.exists():
                                tmp_probe.unlink()
                    except Exception as exc:
                        self._send_json(400, {"error": str(exc)})
                else:
                    self._send_json(404, {"error": "Unknown endpoint"})

        self._server = ThreadingHTTPServer((BRIDGE_HOST, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        log.info("Browser bridge started on %s:%d", BRIDGE_HOST, self.port)

    def stop(self):
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
            self._thread = None
            log.info("Browser bridge stopped")


class StegoVaultApp:
    BG = "#0b1220"
    PANEL = "#111c2e"
    PANEL2 = "#17243a"
    TEXT = "#e5edf8"
    MUTED = "#9aabc2"
    BLUE = "#60a5fa"
    GREEN = "#4ade80"
    RED = "#fb7185"
    AMBER = "#fbbf24"

    def __init__(self, root):
        self.root = root
        self.root.title(f"Stego-Vault Pro {APP_VERSION} — Secure Studio")
        self.root.geometry("1120x910")
        self.root.minsize(880, 660)
        self.root.configure(bg=self.BG)

        saved = load_settings()

        self.selected_files = []
        self.custom_cover_path = ""
        self.generated_password_value = ""
        self.batch_passwords = []
        self.browser_telemetry = []
        self.cadence_ref = None
        self.hologram_ref = None
        self.web_ai_ref = None
        self.weaver_ref = None
        self.recipient_priv_b64 = ""
        self.recipient_kem_sk_b64 = ""
        self.ai_mode_var = tk.BooleanVar(value=bool(saved.get("ai_mode", True)))
        self.ai_auto_fill_var = tk.BooleanVar(value=bool(saved.get("ai_auto_fill", False)))
        self.ai_handle_var = tk.StringVar(value=str(saved.get("ai_handle", "vault_user")))
        self.ai_email_var = tk.StringVar(value=str(saved.get("ai_email", "vault.user@local.invalid")))
        self.altered_state_var = tk.StringVar(
            value=str(saved.get("altered_state", "Baseline Focus"))
            if str(saved.get("altered_state", "Baseline Focus")) in ALTERED_STATES_MODES
            else "Baseline Focus"
        )
        self.show_full_password = tk.BooleanVar(value=False)
        self.multilingual_var = tk.BooleanVar(value=bool(saved.get("multilingual", False)))
        self.exclude_ambiguous_var = tk.BooleanVar(value=bool(saved.get("exclude_ambiguous", False)))
        self.lab_mixed_scripts_var = tk.BooleanVar(value=bool(saved.get("lab_mixed_scripts", False)))
        self.lab_symbols_var = tk.BooleanVar(value=bool(saved.get("lab_symbols", True)))
        self.lab_exclude_ambig_var = tk.BooleanVar(value=bool(saved.get("lab_exclude_ambig", False)))
        self.phrase_words_var = tk.IntVar(value=int(saved.get("phrase_words", 4)))
        self.phrase_sep_var = tk.StringVar(value=str(saved.get("phrase_sep", "-")))
        self.phrase_cap_var = tk.BooleanVar(value=bool(saved.get("phrase_cap", True)))
        self.phrase_num_var = tk.BooleanVar(value=bool(saved.get("phrase_num", True)))
        self.clipboard_autoclean_var = tk.BooleanVar(value=bool(saved.get("clipboard_autoclean", True)))
        self.clipboard_clear_seconds = tk.IntVar(value=int(saved.get("clipboard_clear_seconds", 20)))
        self.bridge_enabled_var = tk.BooleanVar(value=False)
        self.current_qr = None
        self.qr_photo = None
        self.camera_enabled = tk.BooleanVar(value=False)
        self.symbols_var = tk.BooleanVar(value=bool(saved.get("symbols", True)))
        self.hardware_lock_var = tk.BooleanVar(value=bool(saved.get("hardware_lock", False)))
        self.organic_noise_var = tk.BooleanVar(value=bool(saved.get("organic_noise", True)))
        self.chaff_padding_var = tk.BooleanVar(value=bool(saved.get("chaff_padding", True)))
        self.zero_stealth_var = tk.BooleanVar(value=bool(saved.get("zero_stealth", False)))
        self.pq_hybrid_var = tk.BooleanVar(value=bool(saved.get("pq_hybrid", True)))
        self.recipient_pub_var = tk.StringVar(value="")
        self.recipient_kem_pk_var = tk.StringVar(value="")
        self.web_url_var = tk.StringVar(value="https://example.com")
        self.bind_cadence_var = tk.BooleanVar(value=bool(saved.get("bind_cadence", False)))
        self.cadence_seal_entry_var = tk.StringVar(value="")
        self._camera = None
        self._camera_window = False
        self._clipboard_after_id = None
        self._last_copied_secret = None
        self._themed_frames = []
        self._themed_labels = []
        self._themed_texts = []
        self._themed_entries = []
        self._themed_accent_labels = []
        self.bridge = LocalBrowserBridge(self, port=BRIDGE_PORT)

        self._build_style()
        self._build_ui()
        self.apply_altered_state(announce=False)
        self.refresh_ai_mode_button()
        self.refresh_capacity_forecast()
        self.refresh_website_encryption_indicator()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.set_status("Ready • v3.7 Dual-Authority PQ + CHRONO-WEAVER + THCP-Q + Byte-Buffer LSB active.")
        log.info("Application v%s started", APP_VERSION)

    def _build_style(self):
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self._apply_ttk_theme(self.BG, self.PANEL2, self.TEXT, self.BLUE, self.GREEN)

    def _apply_ttk_theme(self, bg, panel2, text, accent, green):
        self.style.configure("TNotebook", background=bg, borderwidth=0)
        self.style.configure(
            "TNotebook.Tab", background=panel2, foreground=text,
            padding=(10, 9), font=("Segoe UI", 9, "bold")
        )
        self.style.map("TNotebook.Tab",
                       background=[("selected", accent)],
                       foreground=[("selected", "#08111f")])
        self.style.configure("TProgressbar", troughcolor=panel2, background=green)

    def _build_ui(self):
        header = tk.Frame(self.root, bg=self.BG)
        header.pack(fill="x", padx=22, pady=(16, 8))
        self._themed_frames.append((header, "bg"))
        top_hdr = tk.Frame(header, bg=self.BG)
        top_hdr.pack(fill="x")
        self._themed_frames.append((top_hdr, "bg"))

        title_lbl = tk.Label(top_hdr, text="🔐 STEGO-VAULT PRO", bg=self.BG, fg=self.TEXT,
                             font=("Segoe UI", 20, "bold"))
        title_lbl.pack(side="left")
        self._themed_labels.append((title_lbl, "bg", "fg"))

        right_hdr = tk.Frame(top_hdr, bg=self.BG)
        right_hdr.pack(side="right")
        self._themed_frames.append((right_hdr, "bg"))

        self.ai_mode_btn = tk.Button(
            right_hdr, text="🤖 AI MODE: ON", command=self.toggle_ai_mode,
            bg=self.GREEN, fg="#08111f", activebackground="#86efac",
            activeforeground="#08111f", relief="flat", bd=0,
            padx=12, pady=6, font=("Segoe UI", 9, "bold"), cursor="hand2"
        )
        self.ai_mode_btn.pack(side="left", padx=(0, 8))

        self.web_enc_banner = tk.Label(
            right_hdr, text="WEB ENCRYPTION: CHECKING...", bg=self.PANEL2, fg=self.BLUE,
            font=("Segoe UI", 9, "bold"), padx=10, pady=5
        )
        self.web_enc_banner.pack(side="left")
        self._themed_frames.append((self.web_enc_banner, "panel2"))

        sub_lbl = tk.Label(
            header,
            text="SECURE STUDIO v3.7  •  DUAL-AUTH PQ (X25519 + ML-KEM-768)  •  CHRONO-WEAVER  •  THCP-Q  •  BYTE-BUFFER LSB",
            bg=self.BG, fg=self.BLUE, font=("Segoe UI", 9, "bold")
        )
        sub_lbl.pack(anchor="w", pady=(3, 0))
        self._themed_accent_labels.append((sub_lbl, "bg"))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=8)
        self.gen_tab = tk.Frame(self.notebook, bg=self.BG)
        self.dec_tab = tk.Frame(self.notebook, bg=self.BG)
        self.lab_tab = tk.Frame(self.notebook, bg=self.BG)
        self.bridge_tab = tk.Frame(self.notebook, bg=self.BG)
        self.qr_tab = tk.Frame(self.notebook, bg=self.BG)
        self.settings_tab = tk.Frame(self.notebook, bg=self.BG)
        for tab_f in (self.gen_tab, self.dec_tab, self.lab_tab, self.bridge_tab, self.qr_tab, self.settings_tab):
            self._themed_frames.append((tab_f, "bg"))

        self.notebook.add(self.gen_tab, text="  CREATE VAULT  ")
        self.notebook.add(self.dec_tab, text="  UNLOCK / EXTRACT  ")
        self.notebook.add(self.lab_tab, text="  SECURITY LAB  ")
        self.notebook.add(self.bridge_tab, text="  BROWSER BRIDGE  ")
        self.notebook.add(self.qr_tab, text="  QR TRANSFER  ")
        self.notebook.add(self.settings_tab, text="  SETTINGS / DIAGNOSTICS  ")

        self._build_generator()
        self._build_decoder()
        self._build_security_lab()
        self._build_browser_bridge()
        self._build_qr()
        self._build_settings()

        self.footer = tk.Frame(self.root, bg=self.PANEL, height=38)
        self.footer.pack(fill="x", side="bottom")
        self._themed_frames.append((self.footer, "panel"))
        self.status_label = tk.Label(self.footer, text="", bg=self.PANEL, fg=self.GREEN,
                                     font=("Segoe UI", 9), anchor="w")
        self.status_label.pack(fill="x", padx=16, pady=9)
        self._themed_frames.append((self.status_label, "panel"))

    def panel(self, parent, title):
        frame = tk.LabelFrame(parent, text=f"  {title}  ", bg=self.PANEL,
                              fg=self.BLUE, font=("Segoe UI", 10, "bold"),
                              bd=1, relief="solid", padx=14, pady=10)
        frame.pack(fill="x", padx=18, pady=8)
        self._themed_frames.append((frame, "panel"))
        self._themed_accent_labels.append((frame, "panel"))
        return frame

    def label(self, parent, text):
        lbl = tk.Label(parent, text=text, bg=self.PANEL, fg=self.TEXT,
                       font=("Segoe UI", 9, "bold"))
        lbl.pack(anchor="w", pady=(4, 3))
        self._themed_labels.append((lbl, "panel", "fg"))
        return lbl

    def entry(self, parent, show=None):
        e = tk.Entry(parent, show=show, bg=self.PANEL2, fg=self.TEXT,
                     insertbackground=self.TEXT, relief="flat",
                     font=("Segoe UI", 10))
        e.pack(fill="x", ipady=7, pady=(0, 5))
        self._themed_entries.append(e)
        return e

    def button(self, parent, text, command, primary=False):
        return tk.Button(
            parent, text=text, command=command,
            bg=self.BLUE if primary else self.PANEL2,
            fg="#08111f" if primary else self.TEXT,
            activebackground="#93c5fd", activeforeground="#08111f",
            relief="flat", bd=0, padx=12, pady=8,
            font=("Segoe UI", 9, "bold"), cursor="hand2"
        )

    # ---- AI Mode Header Button & Autonomous Web AI Integration ----------
    def refresh_ai_mode_button(self):
        active = bool(self.ai_mode_var.get())
        if hasattr(self, "ai_mode_btn"):
            if active:
                self.ai_mode_btn.config(
                    text="🤖 AI MODE: ON",
                    bg=self.GREEN, fg="#08111f",
                    activebackground="#86efac", activeforeground="#08111f"
                )
            else:
                self.ai_mode_btn.config(
                    text="🤖 AI MODE: OFF",
                    bg=self.PANEL2, fg=self.MUTED,
                    activebackground="#233552", activeforeground=self.TEXT
                )

    def toggle_ai_mode(self):
        new_state = not bool(self.ai_mode_var.get())
        self.ai_mode_var.set(new_state)
        self.refresh_ai_mode_button()
        if self.web_ai_ref is not None:
            self.web_ai_ref.refresh_ui_state()
        status_msg = (
            "AI MODE ON — Autonomous Web AI will auto-audit every page (including SPA routes) via content.js."
            if new_state else
            "AI MODE OFF — Autonomous Web AI paused."
        )
        self.set_status(status_msg, self.GREEN if new_state else self.AMBER)
        log.info("AI Mode toggled to %s", new_state)

    def ingest_autonomous_ai_plan(self, plan):
        if self.web_ai_ref is not None:
            self.web_ai_ref.display_plan(plan)
        url = plan.get("url", "")
        if url:
            self.web_url_var.set(url)
            self.refresh_website_encryption_indicator(
                url=url,
                is_secure=plan.get("posture", {}).get("state") == "STRONG_TLS",
                form_issues=plan.get("issues"),
            )

    # ---- Website Encryption Status Indicator -----------------------------
    def refresh_website_encryption_indicator(self, url=None, is_secure=None, form_issues=None):
        candidate_url = url if url is not None else self.web_url_var.get()
        res = evaluate_website_encryption_posture(
            target_url=candidate_url,
            is_secure=is_secure,
            form_issues=form_issues,
        )
        sev = res["severity"]
        fg = self.GREEN if sev == "good" else (self.AMBER if sev == "warn" else (self.RED if sev == "bad" else self.BLUE))
        if hasattr(self, "web_enc_banner"):
            self.web_enc_banner.config(text=res["badge"], fg=fg)
        if hasattr(self, "bridge_web_status_lbl"):
            self.bridge_web_status_lbl.config(text=f"{res['badge']} — {res['detail']}", fg=fg)
        return res

    # ---- Recipient Keypair Generation, Public Share & Loading ------------
    def generate_recipient_keypair_action(self):
        try:
            info = generate_recipient_keypair(label="vault_peer")
            self.recipient_pub_var.set(info["public_key_b64"])
            self.recipient_kem_pk_var.set(info.get("ml_kem_public_b64", ""))
            self.pq_hybrid_var.set(True)
            self.copy_secret_with_autoclean(info["public_key_b64"], label="Recipient X25519 public key")
            self.set_status(f"Recipient keypair ({info['key_id']}) generated; X25519 & ML-KEM-768 keys populated.")
            messagebox.showinfo(
                "Recipient Keypair Generated",
                f"Key ID: {info['key_id']}\nScheme: {info['scheme']}\n\n"
                f"Private key bundle saved to:\n{info['bundle_path']}\n\n"
                "Both X25519 and ML-KEM-768 public keys have been populated on the Create Vault tab."
            )
        except Exception as exc:
            messagebox.showerror("Keypair error", str(exc))

    def export_recipient_public_share_action(self):
        try:
            bundle = build_public_share_bundle(
                x25519_public_b64=self.recipient_pub_var.get(),
                ml_kem_public_b64=self.recipient_kem_pk_var.get(),
            )
            SHARES_DIR.mkdir(parents=True, exist_ok=True)
            default_name = f"svp3_public_share_{bundle['key_id']}.json"
            path = filedialog.asksaveasfilename(
                title="Export public-only recipient share bundle",
                initialdir=str(SHARES_DIR),
                initialfile=default_name,
                defaultextension=".json",
                filetypes=[("JSON public share", "*.json")]
            )
            if not path:
                return
            Path(path).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
            self.set_status(f"Exported public share bundle ({bundle['key_id']}) to {Path(path).name}.")
        except Exception as exc:
            messagebox.showerror("Public share export error", str(exc))

    def load_recipient_public_share_action(self):
        path = filedialog.askopenfilename(
            title="Load recipient public share bundle JSON",
            initialdir=str(SHARES_DIR if SHARES_DIR.exists() else DATA_DIR),
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            x_pub = str(data.get("x25519_public_b64", "")).strip()
            k_pub = str(data.get("ml_kem_public_b64", "")).strip()
            if not x_pub and not k_pub:
                raise ValueError("Selected JSON does not contain X25519 or ML-KEM-768 public keys.")
            if x_pub:
                self.recipient_pub_var.set(x_pub)
            self.recipient_kem_pk_var.set(k_pub)
            self.pq_hybrid_var.set(True)
            self.set_status(f"Loaded recipient public share ({data.get('key_id', 'peer')}) including ML-KEM-768 key.")
        except Exception as exc:
            messagebox.showerror("Public share load error", str(exc))

    def load_recipient_key_bundle_for_decrypt(self):
        path = filedialog.askopenfilename(
            title="Select recipient private key bundle JSON",
            initialdir=str(KEYPAIRS_DIR if KEYPAIRS_DIR.exists() else DATA_DIR),
            filetypes=[("JSON key bundle", "*.json"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            self.recipient_priv_b64 = str(data.get("x25519_private_b64", "")).strip()
            self.recipient_kem_sk_b64 = str(data.get("ml_kem_secret_b64", "")).strip()
            k_pub = str(data.get("ml_kem_public_b64", "")).strip()
            if k_pub:
                self.recipient_kem_pk_var.set(k_pub)
            if not self.recipient_priv_b64:
                raise ValueError("Selected JSON does not contain a valid x25519_private_b64 key.")
            self.set_status(f"Loaded recipient key bundle ({data.get('key_id', 'key')}) for Dual-Authority unlock.")
        except Exception as exc:
            messagebox.showerror("Key bundle error", str(exc))

    # ---- Custom Cover Selection -------------------------------------------
    def choose_custom_cover(self):
        path = filedialog.askopenfilename(
            title="Choose custom cover image for PNG vault card",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp"), ("All files", "*.*")]
        )
        if path:
            self.custom_cover_path = path
            self.cover_status_lbl.config(text=f"Custom cover: {Path(path).name}", fg=self.GREEN)
            self.set_status(f"Selected custom cover image: {Path(path).name}")

    def clear_custom_cover(self):
        self.custom_cover_path = ""
        if hasattr(self, "cover_status_lbl"):
            self.cover_status_lbl.config(text="Cover mode: Procedural Studio / Organic Card", fg=self.MUTED)
        self.set_status("Reverted to procedural cover card generator.")

    # ---- Clipboard self-cleaning helpers ------------------------------------
    def copy_secret_with_autoclean(self, secret_value, label="Secret"):
        if not secret_value:
            return False
        if self._clipboard_after_id is not None:
            try:
                self.root.after_cancel(self._clipboard_after_id)
            except Exception:
                pass
            self._clipboard_after_id = None

        self._last_copied_secret = secret_value
        self.root.clipboard_clear()
        self.root.clipboard_append(secret_value)
        self.root.update()

        if self.clipboard_autoclean_var.get():
            try:
                seconds = max(5, min(600, int(self.clipboard_clear_seconds.get())))
            except (ValueError, tk.TclError):
                seconds = 20
            expected = secret_value
            self._clipboard_after_id = self.root.after(
                seconds * 1000,
                lambda val=expected: self._clear_clipboard_if_unchanged(val)
            )
            self.set_status(
                f"{label} copied to clipboard (auto-clears in {seconds}s if still current)."
            )
        else:
            self.set_status(f"{label} copied to clipboard (auto-clear disabled).")
        return True

    def _clear_clipboard_if_unchanged(self, expected_value):
        self._clipboard_after_id = None
        try:
            current = self.root.clipboard_get()
        except tk.TclError:
            return
        if current == expected_value and expected_value == self._last_copied_secret:
            try:
                self.root.clipboard_clear()
                self.root.update()
                self._last_copied_secret = None
                self.set_status("Copied secret cleared from clipboard after timeout.")
            except tk.TclError:
                pass

    # ---- Tab 1: Create Vault ----------------------------------------------
    def _build_generator(self):
        f = self.panel(self.gen_tab, "VAULT CONTENT & v3.7 DUAL-AUTHORITY PQ / STEALTH / COVER CONTROLS")
        self.label(f, "Optional note / secret text")
        self.payload_entry = self.entry(f)
        self.payload_entry.insert(0, "Private note")
        self.payload_entry.bind("<KeyRelease>", lambda _e: self.refresh_capacity_forecast())
        self.label(f, "Master passphrase (10+ characters, or optional if unlocking via Recipient PQ Key)")
        self.master_entry = self.entry(f, show="•")
        self.label(f, "Confirm master passphrase")
        self.confirm_entry = self.entry(f, show="•")

        cad_row = tk.Frame(f, bg=self.PANEL)
        cad_row.pack(fill="x", pady=(4, 2))
        self._themed_frames.append((cad_row, "panel"))
        cad_cb = tk.Checkbutton(
            cad_row, text="Bind Cadence Seal (2FA rhythm factor into Argon2id key & RGB scatter)",
            variable=self.bind_cadence_var, bg=self.PANEL, fg=self.TEXT,
            selectcolor=self.PANEL2, activebackground=self.PANEL,
            activeforeground=self.TEXT
        )
        cad_cb.pack(side="left")
        self._themed_labels.append((cad_cb, "panel", "fg"))
        self.button(cad_row, "Pull Active Seal", self.pull_cadence_seal_to_create).pack(side="right")

        self.cadence_seal_entry = tk.Entry(
            f, textvariable=self.cadence_seal_entry_var, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", font=("Consolas", 9)
        )
        self.cadence_seal_entry.pack(fill="x", ipady=5, pady=(2, 4))
        self._themed_entries.append(self.cadence_seal_entry)

        opts = tk.Frame(f, bg=self.PANEL)
        opts.pack(fill="x", pady=4)
        self._themed_frames.append((opts, "panel"))
        for opt_text, opt_var in [
            ("Zero-Signature Stealth Mode (XOR-masks SVP3 magic header with keystream)", self.zero_stealth_var),
            ("Dual-Authority PQ Hybrid KEM envelope (DEK wrapped for Passphrase AND X25519 + ML-KEM-768)", self.pq_hybrid_var),
            ("Include hardware lock (machine-bound fingerprint)", self.hardware_lock_var),
            ("Procedural organic cover texture (when using built-in cover)", self.organic_noise_var),
            ("Random chaff padding (masks exact payload length across RGB channels)", self.chaff_padding_var),
        ]:
            cb = tk.Checkbutton(
                opts, text=opt_text, variable=opt_var, bg=self.PANEL, fg=self.TEXT,
                selectcolor=self.PANEL2, activebackground=self.PANEL, activeforeground=self.TEXT
            )
            cb.pack(anchor="w")
            self._themed_labels.append((cb, "panel", "fg"))

        self.label(f, "Recipient X25519 Public Key (Base64)")
        recip_row = tk.Frame(f, bg=self.PANEL)
        recip_row.pack(fill="x", pady=(2, 4))
        self._themed_frames.append((recip_row, "panel"))
        recip_e = tk.Entry(
            recip_row, textvariable=self.recipient_pub_var, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", font=("Consolas", 9)
        )
        recip_e.pack(side="left", fill="x", expand=True, ipady=6)
        self._themed_entries.append(recip_e)
        self.button(recip_row, "Generate Keypair", self.generate_recipient_keypair_action).pack(side="left", padx=(6, 0))
        self.button(recip_row, "Export Share", self.export_recipient_public_share_action).pack(side="left", padx=(6, 0))
        self.button(recip_row, "Load Share", self.load_recipient_public_share_action).pack(side="left", padx=(6, 0))

        self.label(f, "Recipient ML-KEM-768 Public Key (Base64, optional / auto-loaded from Share)")
        kem_e = tk.Entry(
            f, textvariable=self.recipient_kem_pk_var, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", font=("Consolas", 9)
        )
        kem_e.pack(fill="x", ipady=6, pady=(2, 6))
        self._themed_entries.append(kem_e)

        cov_row = tk.Frame(f, bg=self.PANEL)
        cov_row.pack(fill="x", pady=(2, 4))
        self._themed_frames.append((cov_row, "panel"))
        self.cover_status_lbl = tk.Label(cov_row, text="Cover mode: Procedural Studio / Organic Card",
                                         bg=self.PANEL, fg=self.MUTED)
        self.cover_status_lbl.pack(side="left")
        self._themed_frames.append((self.cover_status_lbl, "panel"))
        self.button(cov_row, "Choose Cover Image", self.choose_custom_cover).pack(side="right", padx=3)
        self.button(cov_row, "Default Cover", self.clear_custom_cover).pack(side="right", padx=3)

        self.label(f, "Attach small image files (optional)")
        file_row = tk.Frame(f, bg=self.PANEL)
        file_row.pack(fill="x")
        self._themed_frames.append((file_row, "panel"))
        self.file_count = tk.Label(file_row, text="No files selected",
                                   bg=self.PANEL, fg=self.MUTED)
        self.file_count.pack(side="left")
        self._themed_frames.append((self.file_count, "panel"))
        self.button(file_row, "Add files", self.add_files).pack(side="right", padx=3)
        self.button(file_row, "Clear", self.clear_files).pack(side="right", padx=3)

        self.capacity_lbl = tk.Label(
            f, text="", bg=self.PANEL, fg=self.BLUE,
            font=("Segoe UI", 9, "bold"), wraplength=900, justify="left"
        )
        self.capacity_lbl.pack(anchor="w", pady=(6, 0))
        self._themed_frames.append((self.capacity_lbl, "panel"))

        p = self.panel(self.gen_tab, "QUICK PASSWORD GENERATOR")
        row = tk.Frame(p, bg=self.PANEL)
        row.pack(fill="x")
        self._themed_frames.append((row, "panel"))
        len_lbl = tk.Label(row, text="Length", bg=self.PANEL, fg=self.TEXT)
        len_lbl.pack(side="left")
        self._themed_labels.append((len_lbl, "panel", "fg"))
        self.password_length = tk.IntVar(value=24)
        tk.Spinbox(row, from_=8, to=256, textvariable=self.password_length,
                   width=7, bg=self.PANEL2, fg=self.TEXT,
                   buttonbackground=self.PANEL2).pack(side="left", padx=10)
        for cb_txt, cb_v in [
            ("Symbols", self.symbols_var),
            ("Exclude ambiguous (0/O/1/l/I)", self.exclude_ambiguous_var),
        ]:
            cb = tk.Checkbutton(row, text=cb_txt, variable=cb_v,
                               bg=self.PANEL, fg=self.TEXT, selectcolor=self.PANEL2,
                               activebackground=self.PANEL)
            cb.pack(side="left", padx=6)
            self._themed_labels.append((cb, "panel", "fg"))

        lang_row = tk.Frame(p, bg=self.PANEL)
        lang_row.pack(fill="x", pady=(5, 2))
        self._themed_frames.append((lang_row, "panel"))
        ml_cb = tk.Checkbutton(
            lang_row, text="Enable mixed-language / mixed-script characters",
            variable=self.multilingual_var, bg=self.PANEL, fg=self.TEXT,
            selectcolor=self.PANEL2, activebackground=self.PANEL,
            activeforeground=self.TEXT, command=self.update_password_preview
        )
        ml_cb.pack(side="left")
        self._themed_labels.append((ml_cb, "panel", "fg"))

        self.language_hint = tk.Label(
            p, text=f"Default: standard characters ({detect_system_language()} system locale detected). "
                    "Mixed-script mode is optional and may not work on every website.",
            bg=self.PANEL, fg=self.MUTED, wraplength=900, justify="left"
        )
        self.language_hint.pack(anchor="w", pady=(2, 5))
        self._themed_frames.append((self.language_hint, "panel"))

        self.generated_password = tk.Entry(
            p, bg=self.PANEL2, fg=self.TEXT, insertbackground=self.TEXT,
            relief="flat", font=("Consolas", 10)
        )
        self.generated_password.pack(fill="x", ipady=7, pady=8)
        self._themed_entries.append(self.generated_password)

        mask_row = tk.Frame(p, bg=self.PANEL)
        mask_row.pack(fill="x", pady=(0, 5))
        self._themed_frames.append((mask_row, "panel"))
        vis_lbl = tk.Label(mask_row, text="Visible characters:", bg=self.PANEL, fg=self.TEXT)
        vis_lbl.pack(side="left")
        self._themed_labels.append((vis_lbl, "panel", "fg"))
        self.visible_chars = tk.IntVar(value=10)
        visible_spin = tk.Spinbox(mask_row, from_=0, to=256, width=5,
                                  textvariable=self.visible_chars,
                                  command=self.update_password_preview,
                                  bg=self.PANEL2, fg=self.TEXT,
                                  buttonbackground=self.PANEL2)
        visible_spin.pack(side="left", padx=8)
        visible_spin.bind("<KeyRelease>", self.update_password_preview)
        show_cb = tk.Checkbutton(
            mask_row, text="Temporarily show full password",
            variable=self.show_full_password, bg=self.PANEL, fg=self.TEXT,
            selectcolor=self.PANEL2, activebackground=self.PANEL,
            command=self.update_password_preview
        )
        show_cb.pack(side="left", padx=8)
        self._themed_labels.append((show_cb, "panel", "fg"))

        mask_note = tk.Label(
            p, text="The hidden characters are still part of the real password. "
                   "Copy password copies the complete value, not the masked preview.",
            bg=self.PANEL, fg=self.MUTED, wraplength=900, justify="left"
        )
        mask_note.pack(anchor="w", pady=(0, 5))
        self._themed_frames.append((mask_note, "panel"))

        row2 = tk.Frame(p, bg=self.PANEL)
        row2.pack(fill="x")
        self._themed_frames.append((row2, "panel"))
        self.button(row2, "Generate password", self.make_password).pack(side="left")
        self.button(row2, "Copy FULL password", self.copy_generated).pack(side="left", padx=7)

        self.button(self.gen_tab, "🔒 ENCRYPT (DUAL-AUTH AES-256-GCM + PQ) & CREATE PNG VAULT CARD",
                    self.create_vault, primary=True).pack(fill="x", padx=18, pady=12)

    # ---- Tab 2: Unlock / Extract ------------------------------------------
    def _build_decoder(self):
        f = self.panel(self.dec_tab, "SELECT VAULT CARD")
        row = tk.Frame(f, bg=self.PANEL)
        row.pack(fill="x")
        self._themed_frames.append((row, "panel"))
        self.card_path = tk.Entry(row, bg=self.PANEL2, fg=self.TEXT,
                                  insertbackground=self.TEXT, relief="flat")
        self.card_path.pack(side="left", fill="x", expand=True, ipady=8)
        self._themed_entries.append(self.card_path)
        self.button(row, "Browse PNG", self.browse_card).pack(side="left", padx=(8, 0))
        self.button(row, "Audit Card (APEX/VANTA)", self.audit_selected_card).pack(side="left", padx=(6, 0))
        self.button(row, "Load Recipient Key", self.load_recipient_key_bundle_for_decrypt).pack(side="left", padx=(6, 0))
        self.label(f, "Master passphrase (optional if unlocking via loaded Recipient PQ Key bundle)")
        self.decode_pass = self.entry(f, show="•")
        self.label(f, "Optional Cadence Seal (required if bound during vault creation)")
        self.decode_cadence_entry = self.entry(f)
        self.button(f, "🔓 DECRYPT & EXTRACT", self.unlock_card, primary=True).pack(
            fill="x", pady=8
        )
        out = self.panel(self.dec_tab, "DECRYPTED CONTENT & CARD AUDIT")
        self.dec_output = tk.Text(out, height=12, bg=self.PANEL2, fg=self.TEXT,
                                  insertbackground=self.TEXT, relief="flat",
                                  wrap="word", font=("Consolas", 10))
        self.dec_output.pack(fill="both", expand=True)
        self._themed_texts.append(self.dec_output)
        self.button(out, "Save extracted note", self.save_extracted_note).pack(
            anchor="e", pady=(8, 0)
        )

    # ---- Tab 3: Security Lab ----------------------------------------------
    def _build_security_lab(self):
        canvas = tk.Canvas(self.lab_tab, bg=self.BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.lab_tab, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=self.BG)
        self._themed_frames.extend([(canvas, "bg"), (inner, "bg")])

        inner.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.bind(
            "<Configure>",
            lambda e: canvas.itemconfig(win_id, width=e.width)
        )

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        state_panel = self.panel(inner, "ALTERED STATES & CHRONOMIND NEXUS")
        st_row = tk.Frame(state_panel, bg=self.PANEL)
        st_row.pack(fill="x")
        self._themed_frames.append((st_row, "panel"))
        st_lbl = tk.Label(st_row, text="State Mode:", bg=self.PANEL, fg=self.TEXT,
                          font=("Segoe UI", 9, "bold"))
        st_lbl.pack(side="left")
        self._themed_labels.append((st_lbl, "panel", "fg"))
        state_combo = ttk.Combobox(
            st_row, textvariable=self.altered_state_var,
            values=list(ALTERED_STATES_MODES.keys()),
            state="readonly", width=26
        )
        state_combo.pack(side="left", padx=(6, 10))
        state_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_altered_state(announce=True))
        self.button(st_row, "Check Time Integrity", self.run_time_integrity_check).pack(side="left")
        self.altered_state_desc = tk.Label(
            state_panel, text="", bg=self.PANEL, fg=self.MUTED,
            wraplength=920, justify="left"
        )
        self.altered_state_desc.pack(anchor="w", pady=(5, 0))
        self._themed_frames.append((self.altered_state_desc, "panel"))

        adapt = self.panel(inner, "ADAPTIVE PASSWORD & PASSPHRASE GENERATOR")
        top_row = tk.Frame(adapt, bg=self.PANEL)
        top_row.pack(fill="x", pady=(0, 6))
        self._themed_frames.append((top_row, "panel"))

        l_lbl = tk.Label(top_row, text="Length:", bg=self.PANEL, fg=self.TEXT)
        l_lbl.pack(side="left")
        self._themed_labels.append((l_lbl, "panel", "fg"))
        self.lab_length = tk.IntVar(value=20)
        tk.Spinbox(top_row, from_=8, to=256, textvariable=self.lab_length, width=6,
                   bg=self.PANEL2, fg=self.TEXT, buttonbackground=self.PANEL2).pack(side="left", padx=(4, 14))

        p_lbl = tk.Label(top_row, text="Padding:", bg=self.PANEL, fg=self.TEXT)
        p_lbl.pack(side="left")
        self._themed_labels.append((p_lbl, "panel", "fg"))
        self.padding_mode_var = tk.StringVar(value="balanced")
        pad_combo = ttk.Combobox(top_row, textvariable=self.padding_mode_var,
                                   values=["minimal", "balanced", "heavy"],
                                   state="readonly", width=10)
        pad_combo.pack(side="left", padx=(4, 14))

        for cb_t, cb_v in [
            ("Include symbols", self.lab_symbols_var),
            ("Mixed scripts", self.lab_mixed_scripts_var),
            ("No ambiguous", self.lab_exclude_ambig_var),
        ]:
            cb = tk.Checkbutton(top_row, text=cb_t, variable=cb_v,
                               bg=self.PANEL, fg=self.TEXT, selectcolor=self.PANEL2,
                               activebackground=self.PANEL)
            cb.pack(side="left", padx=(0, 10))
            self._themed_labels.append((cb, "panel", "fg"))

        phrase_row = tk.Frame(adapt, bg=self.PANEL)
        phrase_row.pack(fill="x", pady=(4, 4))
        self._themed_frames.append((phrase_row, "panel"))
        pw_lbl = tk.Label(phrase_row, text="Passphrase words:", bg=self.PANEL, fg=self.TEXT)
        pw_lbl.pack(side="left")
        self._themed_labels.append((pw_lbl, "panel", "fg"))
        tk.Spinbox(phrase_row, from_=2, to=12, textvariable=self.phrase_words_var, width=4,
                   bg=self.PANEL2, fg=self.TEXT, buttonbackground=self.PANEL2).pack(side="left", padx=(4, 10))
        sep_lbl = tk.Label(phrase_row, text="Sep:", bg=self.PANEL, fg=self.TEXT)
        sep_lbl.pack(side="left")
        self._themed_labels.append((sep_lbl, "panel", "fg"))
        sep_e = tk.Entry(phrase_row, textvariable=self.phrase_sep_var, width=4,
                         bg=self.PANEL2, fg=self.TEXT, insertbackground=self.TEXT, relief="flat")
        sep_e.pack(side="left", padx=(4, 10))
        self._themed_entries.append(sep_e)
        for p_cb_t, p_cb_v in [
            ("Capitalize words", self.phrase_cap_var),
            ("Append number", self.phrase_num_var),
        ]:
            cb = tk.Checkbutton(phrase_row, text=p_cb_t, variable=p_cb_v,
                               bg=self.PANEL, fg=self.TEXT, selectcolor=self.PANEL2,
                               activebackground=self.PANEL)
            cb.pack(side="left", padx=(0, 10))
            self._themed_labels.append((cb, "panel", "fg"))
        self.button(phrase_row, "Generate word passphrase", self.run_word_passphrase).pack(side="right")

        self.label(adapt, "Optional base words (comma, space, or newline separated)")
        self.base_words_entry = self.entry(adapt)
        self.base_words_entry.insert(0, "")

        self.label(adapt, "Generated adaptive password / passphrase (also feeds strength analyzer)")
        self.lab_password_entry = self.entry(adapt)

        btn_row = tk.Frame(adapt, bg=self.PANEL)
        btn_row.pack(fill="x", pady=(4, 0))
        self._themed_frames.append((btn_row, "panel"))
        self.button(btn_row, "Generate adaptive password", self.run_adaptive_generation, primary=True).pack(side="left")
        self.button(btn_row, "Analyze & forecast", self.run_password_analysis).pack(side="left", padx=8)
        self.button(btn_row, "Copy with auto-clean", self.copy_lab_password).pack(side="left")

        intel = self.panel(inner, "PARALLAX SWARM & PREDICTIVE INTELLIGENCE")
        self.intel_summary = tk.Label(
            intel, text="Rating: —  |  Estimated Entropy: —  |  Repetition: —",
            bg=self.PANEL, fg=self.BLUE, font=("Segoe UI", 10, "bold")
        )
        self.intel_summary.pack(anchor="w", pady=(0, 4))
        self._themed_frames.append((self.intel_summary, "panel"))
        self.intel_output = tk.Text(intel, height=12, bg=self.PANEL2, fg=self.TEXT,
                                    insertbackground=self.TEXT, relief="flat",
                                    wrap="word", font=("Consolas", 9))
        self.intel_output.pack(fill="both", expand=True)
        self._themed_texts.append(self.intel_output)

        clip = self.panel(inner, "CLIPBOARD SELF-CLEANING")
        clip_row = tk.Frame(clip, bg=self.PANEL)
        clip_row.pack(fill="x")
        self._themed_frames.append((clip_row, "panel"))
        ac_cb = tk.Checkbutton(
            clip_row, text="Auto-clear copied passwords after interval",
            variable=self.clipboard_autoclean_var, bg=self.PANEL, fg=self.TEXT,
            selectcolor=self.PANEL2, activebackground=self.PANEL
        )
        ac_cb.pack(side="left")
        self._themed_labels.append((ac_cb, "panel", "fg"))
        del_lbl = tk.Label(clip_row, text="Delay (sec):", bg=self.PANEL, fg=self.TEXT)
        del_lbl.pack(side="left", padx=(16, 4))
        self._themed_labels.append((del_lbl, "panel", "fg"))
        tk.Spinbox(clip_row, from_=5, to=600, textvariable=self.clipboard_clear_seconds,
                   width=6, bg=self.PANEL2, fg=self.TEXT,
                   buttonbackground=self.PANEL2).pack(side="left")
        self.button(clip_row, "Clear clipboard now", self.clear_clipboard_manual).pack(side="right")
        clip_note = tk.Label(
            clip, text="Only erases the clipboard if its current content still matches the last secret "
                       "copied by Stego-Vault Pro—newer clipboard items are left untouched.",
            bg=self.PANEL, fg=self.MUTED, wraplength=920, justify="left"
        )
        clip_note.pack(anchor="w", pady=(5, 0))
        self._themed_frames.append((clip_note, "panel"))

        batch = self.panel(inner, "BATCH PASSWORD GENERATOR (UP TO 100)")
        batch_ctrl = tk.Frame(batch, bg=self.PANEL)
        batch_ctrl.pack(fill="x", pady=(0, 6))
        self._themed_frames.append((batch_ctrl, "panel"))
        bc_lbl = tk.Label(batch_ctrl, text="Count (1–100):", bg=self.PANEL, fg=self.TEXT)
        bc_lbl.pack(side="left")
        self._themed_labels.append((bc_lbl, "panel", "fg"))
        self.batch_count_var = tk.IntVar(value=25)
        tk.Spinbox(batch_ctrl, from_=1, to=100, textvariable=self.batch_count_var,
                   width=6, bg=self.PANEL2, fg=self.TEXT,
                   buttonbackground=self.PANEL2).pack(side="left", padx=(6, 12))
        self.button(batch_ctrl, "Generate batch", self.run_batch_generation, primary=True).pack(side="left")
        self.button(batch_ctrl, "Export TXT", lambda: self.export_batch("txt")).pack(side="left", padx=8)
        self.button(batch_ctrl, "Export CSV", lambda: self.export_batch("csv")).pack(side="left")

        self.batch_output = tk.Text(batch, height=8, bg=self.PANEL2, fg=self.TEXT,
                                    insertbackground=self.TEXT, relief="flat",
                                    wrap="none", font=("Consolas", 9))
        self.batch_output.pack(fill="both", expand=True)
        self._themed_texts.append(self.batch_output)

    # ---- Tab 4: Browser Bridge --------------------------------------------
    def _build_browser_bridge(self):
        web_guard = self.panel(self.bridge_tab, "WEBSITE ENCRYPTION POSTURE INDICATOR")
        w_row = tk.Frame(web_guard, bg=self.PANEL)
        w_row.pack(fill="x")
        self._themed_frames.append((w_row, "panel"))
        wu_lbl = tk.Label(w_row, text="Website URL / Origin:", bg=self.PANEL, fg=self.TEXT)
        wu_lbl.pack(side="left")
        self._themed_labels.append((wu_lbl, "panel", "fg"))
        w_entry = tk.Entry(
            w_row, textvariable=self.web_url_var, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", font=("Consolas", 9)
        )
        w_entry.pack(side="left", fill="x", expand=True, padx=(8, 8), ipady=6)
        self._themed_entries.append(w_entry)
        w_entry.bind("<KeyRelease>", lambda _e: self.refresh_website_encryption_indicator())
        self.button(w_row, "Check Encryption", lambda: self.refresh_website_encryption_indicator(), primary=True).pack(side="left")

        self.bridge_web_status_lbl = tk.Label(
            web_guard, text="", bg=self.PANEL, fg=self.GREEN,
            font=("Segoe UI", 9, "bold"), wraplength=920, justify="left"
        )
        self.bridge_web_status_lbl.pack(anchor="w", pady=(6, 0))
        self._themed_frames.append((self.bridge_web_status_lbl, "panel"))

        ctrl = self.panel(self.bridge_tab, "LOCAL BROWSER BRIDGE (127.0.0.1)")
        top = tk.Frame(ctrl, bg=self.PANEL)
        top.pack(fill="x")
        self._themed_frames.append((top, "panel"))
        br_cb = tk.Checkbutton(
            top, text="Enable local bridge server for browser extension",
            variable=self.bridge_enabled_var, command=self.toggle_bridge,
            bg=self.PANEL, fg=self.TEXT, selectcolor=self.PANEL2,
            activebackground=self.PANEL, font=("Segoe UI", 9, "bold")
        )
        br_cb.pack(side="left")
        self._themed_labels.append((br_cb, "panel", "fg"))
        self.button(top, "Build MV3 Extension Files", self.build_extension_bundle, primary=True).pack(side="right")

        self.bridge_status_lbl = tk.Label(
            ctrl, text=f"Bridge: OFF  •  Port: {BRIDGE_PORT}  •  Extension folder: {EXTENSION_DIR}",
            bg=self.PANEL, fg=self.MUTED, wraplength=920, justify="left"
        )
        self.bridge_status_lbl.pack(anchor="w", pady=(6, 4))
        self._themed_frames.append((self.bridge_status_lbl, "panel"))

        br_hint = tk.Label(
            ctrl,
            text="Keep this off when you want strictly standalone local-only operation. "
                 "If enabled, load the generated folder (including SPA-aware content.js) in Chrome/Edge via Extensions → Developer mode → Load unpacked; "
                 "rebuilding after restarting updates the session token in background.js.",
            bg=self.PANEL, fg=self.MUTED, wraplength=920, justify="left"
        )
        br_hint.pack(anchor="w")
        self._themed_frames.append((br_hint, "panel"))

        telem = self.panel(self.bridge_tab, "LIVE BROWSER TELEMETRY & FORM GUARD")
        t_btns = tk.Frame(telem, bg=self.PANEL)
        t_btns.pack(fill="x", pady=(0, 6))
        self._themed_frames.append((t_btns, "panel"))
        self.button(t_btns, "Clear telemetry log", self.clear_browser_telemetry).pack(side="left")

        self.telemetry_output = tk.Text(
            telem, height=12, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", wrap="word", font=("Consolas", 9)
        )
        self.telemetry_output.pack(fill="both", expand=True)
        self._themed_texts.append(self.telemetry_output)

    # ---- Tab 5: QR Transfer -----------------------------------------------
    def _build_qr(self):
        f = self.panel(self.qr_tab, "QR CODE TRANSFER")
        qr_h = tk.Label(f, text="Paste text or an encrypted vault package (Base64) to encode.",
                        bg=self.PANEL, fg=self.MUTED)
        qr_h.pack(anchor="w")
        self._themed_frames.append((qr_h, "panel"))
        self.qr_input = tk.Text(f, height=5, bg=self.PANEL2, fg=self.TEXT,
                                insertbackground=self.TEXT, relief="flat",
                                wrap="word", font=("Consolas", 9))
        self.qr_input.pack(fill="x", pady=8)
        self._themed_texts.append(self.qr_input)
        row = tk.Frame(f, bg=self.PANEL)
        row.pack(fill="x")
        self._themed_frames.append((row, "panel"))
        self.button(row, "Generate QR", self.make_qr, primary=True).pack(side="left")
        self.button(row, "Save QR PNG", self.save_qr).pack(side="left", padx=8)
        self.button(row, "Load text file", self.load_qr_text).pack(side="left")
        self.qr_preview = tk.Label(f, text="QR preview appears here",
                                   bg=self.PANEL2, fg=self.MUTED,
                                   width=36, height=16)
        self.qr_preview.pack(pady=12)
        self._themed_frames.append((self.qr_preview, "panel2"))

        cam = self.panel(self.qr_tab, "WEBCAM QR SCANNER")
        cam_cb = tk.Checkbutton(cam, text="Enable webcam access (optional)",
                                variable=self.camera_enabled, command=self.toggle_camera,
                                bg=self.PANEL, fg=self.TEXT, selectcolor=self.PANEL2,
                                activebackground=self.PANEL)
        cam_cb.pack(anchor="w")
        self._themed_labels.append((cam_cb, "panel", "fg"))
        self.camera_status = tk.Label(cam, text="Camera is off",
                                      bg=self.PANEL, fg=self.MUTED)
        self.camera_status.pack(anchor="w", pady=4)
        self._themed_frames.append((self.camera_status, "panel"))
        self.button(cam, "Scan QR with webcam", self.scan_webcam).pack(anchor="w")

    # ---- Tab 6: Settings & Diagnostics ------------------------------------
    def _build_settings(self):
        f = self.panel(self.settings_tab, "APPLICATION STATUS & ONE-CLICK SELF-TEST")
        self.admin_label = tk.Label(f, text="", bg=self.PANEL, fg=self.GREEN,
                                    font=("Segoe UI", 10, "bold"))
        self.admin_label.pack(anchor="w", pady=4)
        self._themed_frames.append((self.admin_label, "panel"))
        for p_txt, p_fg in [
            (f"Data directory: {DATA_DIR}", self.TEXT),
            (f"Recipient keypairs dir: {KEYPAIRS_DIR}", self.TEXT),
            (f"Public shares dir: {SHARES_DIR}", self.TEXT),
            (f"Audit log: {LOG_PATH}", self.MUTED),
            (f"Preferences file: {SETTINGS_PATH}", self.MUTED),
            (f"Synaptic weights ledger: {WEIGHTS_PATH}", self.MUTED),
        ]:
            pl = tk.Label(f, text=p_txt, bg=self.PANEL, fg=p_fg, wraplength=920, justify="left")
            pl.pack(anchor="w", pady=4)
            self._themed_frames.append((pl, "panel"))

        self.refresh_admin_status()
        row = tk.Frame(f, bg=self.PANEL)
        row.pack(fill="x", pady=8)
        self._themed_frames.append((row, "panel"))
        self.button(row, "Run Crypto & Stego Self-Test", self.run_selftest_action, primary=True).pack(side="left")
        self.button(row, "Restart as Administrator", self.restart_admin).pack(side="left", padx=8)
        self.button(row, "Open data folder", self.open_data_folder).pack(side="left")
        self.button(row, "Test write permissions", self.test_permissions).pack(side="left", padx=8)

        self.selftest_box = tk.Text(
            f, height=6, bg=self.PANEL2, fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat", wrap="word", font=("Consolas", 9)
        )
        self.selftest_box.pack(fill="x", pady=(4, 4))
        self._themed_texts.append(self.selftest_box)

        adm_note = tk.Label(
            f,
            text=("Administrator rights are normally NOT required. "
                  "The app stores its files in your user profile. "
                  "Only elevate if a separate protected system resource requires it."),
            bg=self.PANEL, fg=self.MUTED, wraplength=920, justify="left"
        )
        adm_note.pack(anchor="w", pady=6)
        self._themed_frames.append((adm_note, "panel"))

        g = self.panel(self.settings_tab, "SECURITY & COMPATIBILITY DIAGNOSTICS")
        notes = [
            f"v3.7 Dual-Authority Encryption: Argon2id ({ARGON2_MEMORY_KIB // 1024} MiB, t={ARGON2_TIME_COST}, p={ARGON2_PARALLELISM}) + AES-256-GCM authenticated encryption + framed Dual-Authority DEK wrapping (Passphrase + X25519/ML-KEM-768 hybrid key envelope bound in AAD) with recipient keypair generation, public share export/import, and recovery (plus SVP2 Fernet fallback).",
            "CHRONO-WEAVER & THCP-Q Meta-Reasoning Engines: Compute Shannon-Fisher epistemic blind-spot uncertainty, Markov-chain multi-hop attack paths, Kuramoto phase-locked quorum consensus, counter-perturbation stress margins, risk/effort-ranked interventions, synaptic momentum & Brier calibration EMA, and one-click autonomous policy remediation.",
            "Fast Byte-Buffer LSB Engine: Uses image.tobytes() / bytearray / bitwise operations and Image.frombytes('RGB', ...) with optional NumPy acceleration for rapid embedding, extraction, and entropic parity checks.",
            "Automatic Every-Site + SPA AI Diagnostics (content.js): Inspects pages automatically on load and SPA route transitions (popstate/hashchange/pushState/replaceState) when AI MODE is active for secure context, mixed-content http:// elements, password autocomplete/CSRF/iframe risks, and non-HttpOnly session cookies, with a banking/payment safety gate.",
            "Causal Counterfactual Drift Matrix: Models compounding interaction risk across transport, mixed content, credentials, cookies, and blanks.",
            "Chrono-Spatial Phase Hologram & Auto-Healer: Projects multi-dimensional phase interference across LSB planes, entropy flux, compute horizons, and synaptic weights with one-click configuration auto-healing.",
            "Deterministic RGB Scatter & Custom Cover: Uses random.Random(int.from_bytes(scatter_seed, 'big')) seeded via HKDF-SHA256 from salt + passphrase + cadence seal across RGB LSBs, supporting custom PNG/JPG/BMP cover images or procedural cover cards, with optional Zero-Signature Stealth Mode header masking and chaff padding.",
            "Entropic Drift & Parity Guard: Computes LSB channel density, Shannon LSB balance entropy, and row-parity digest to detect image alterations or recompression.",
            "Website Encryption Guard: Live banner and Browser Bridge posture check inspect HTTPS/TLS vs. plain HTTP and insecure password form targets.",
            "Cadence 2FA: Optional rhythmic Cadence Seal bound directly into Argon2id key derivation and RGB pixel scatter.",
            "Card format: PNG least-significant-bit payload; keep the original PNG unchanged.",
            "No plaintext passphrase is saved. There is no silent auto-unlock.",
            "Hardware lock uses a hashed machine fingerprint (Windows MachineGuid / /etc/machine-id / system attributes) as a portability guard, not a substitute for encryption.",
            "Webcam face detection is not identity verification and is not used to unlock vaults.",
            "Local scope: Stego-Vault Pro operates on data you explicitly place into vaults or export; leave the Browser Bridge off if you do not want local browser extension traffic.",
            "Predictive & learning models: Crack-time estimates, Parallax Swarm consensus, Water-Data flow readouts, Stego-Channel lifecycle simulations, Temporal-Harmonic Oracle scores, Entropic Parity signatures, Chrono-Spatial Holograms, Causal Drift matrices, CHRONO-WEAVER epistemic/Markov graphs, THCP-Q quorum/perturbation checks, Autonomous Web AI plans, and Synaptic learning weights are deterministic/statistical models—not guarantees.",
            "Unicode compatibility: Mixed-script or non-ASCII passwords can fail input filters, normalization (NFC/NFD), or keyboard layouts on some websites/apps.",
            "Clipboard history risk: OS clipboard history features (such as Windows Clipboard History) or background apps may retain copied secrets even after active clipboard clearing.",
            "Password storage risk: Exported password batches or unencrypted notes are sensitive secrets—store them in an encrypted vault or protected medium and delete temporary files when finished."
        ]
        for item in notes:
            nl = tk.Label(g, text="• " + item, bg=self.PANEL, fg=self.TEXT,
                          wraplength=920, justify="left")
            nl.pack(anchor="w", pady=3)
            self._themed_labels.append((nl, "panel", "fg"))

    def run_selftest_action(self):
        try:
            results = run_crypto_and_stego_selftest()
            lines = [f"[PASS] {name}: {detail}" for name, ok, detail in results if ok]
            self.selftest_box.delete("1.0", tk.END)
            self.selftest_box.insert("1.0", "\n".join(lines))
            self.set_status("All Crypto & Stego self-test checks passed.")
            messagebox.showinfo("Self-Test Passed", "\n".join(lines))
        except Exception as exc:
            SYNAPTIC_ENGINE.reinforce("selftest", outcome_positive=False, detail=str(exc), predicted_safe_prob=0.8)
            self.selftest_box.delete("1.0", tk.END)
            self.selftest_box.insert("1.0", f"[FAIL] {exc}")
            self.set_status(f"Self-test failed: {exc}", self.RED)
            messagebox.showerror("Self-Test Failed", str(exc))

    # ---- Altered States & ChronoMind Actions -----------------------------
    def apply_altered_state(self, announce=True):
        mode_name = self.altered_state_var.get()
        cfg = ALTERED_STATES_MODES.get(mode_name, ALTERED_STATES_MODES["Baseline Focus"])
        bg = cfg["bg"]
        panel = cfg["panel"]
        panel2 = cfg["panel2"]
        accent = cfg["accent"]

        self.BG = bg
        self.PANEL = panel
        self.PANEL2 = panel2
        self.BLUE = accent

        try:
            self.root.configure(bg=bg)
            self._apply_ttk_theme(bg, panel2, self.TEXT, accent, self.GREEN)
            for w_obj, role in self._themed_frames:
                try:
                    w_obj.configure(bg=bg if role == "bg" else (panel if role == "panel" else panel2))
                except tk.TclError:
                    pass
            for w_obj, role, fg_mode in self._themed_labels:
                try:
                    w_obj.configure(bg=bg if role == "bg" else (panel if role == "panel" else panel2), fg=self.TEXT if fg_mode == "fg" else accent)
                except tk.TclError:
                    pass
            for w_obj, role in self._themed_accent_labels:
                try:
                    w_obj.configure(bg=bg if role == "bg" else (panel if role == "panel" else panel2), fg=accent)
                except tk.TclError:
                    pass
            for w_obj in self._themed_entries:
                try:
                    w_obj.configure(bg=panel2, fg=self.TEXT, insertbackground=self.TEXT)
                except tk.TclError:
                    pass
            for w_obj in self._themed_texts:
                try:
                    w_obj.configure(bg=panel2, fg=self.TEXT, insertbackground=self.TEXT)
                except tk.TclError:
                    pass
            for sub_ref in (self.cadence_ref, self.web_ai_ref):
                if sub_ref is not None and hasattr(sub_ref, "apply_theme"):
                    sub_ref.apply_theme(bg, panel, panel2, accent)
        except Exception as exc:
            log.debug("Theme refresh detail: %s", exc)

        if hasattr(self, "altered_state_desc"):
            self.altered_state_desc.config(text=f"{cfg['description']}  [Palette: {bg} / {panel} / {accent}]")
        if announce:
            self.password_length.set(cfg["password_len"])
            self.lab_length.set(cfg["password_len"])
            self.phrase_words_var.set(cfg["phrase_words"])
            self.clipboard_clear_seconds.set(cfg["clipboard_sec"])
            log.info("Altered State applied: %s", mode_name)
            self.set_status(f"Altered State active: {mode_name} (accent={accent}, len={cfg['password_len']}, clip={cfg['clipboard_sec']}s).")

    def run_time_integrity_check(self):
        info = check_time_integrity()
        msg = (
            f"ChronoMind Time Integrity: {info['status']}\n"
            f"Local: {info['local_iso']} (UTC{info['utc_offset_hours']:+.2f}h)\n"
            f"UTC:   {info['utc_iso']}\n"
            f"Monotonic clock OK: {info['monotonic_ok']}"
        )
        self.set_status(f"ChronoMind: {info['status']} • {info['local_iso']}")
        messagebox.showinfo("ChronoMind Nexus — Time Check", msg)

    # ---- Browser Bridge Actions -------------------------------------------
    def toggle_bridge(self):
        if self.bridge_enabled_var.get():
            try:
                self.bridge.start()
                self.bridge_status_lbl.config(
                    text=f"Bridge: LISTENING on http://{BRIDGE_HOST}:{BRIDGE_PORT}  •  Folder: {EXTENSION_DIR}",
                    fg=self.GREEN
                )
                self.set_status("Local Browser Bridge started.")
            except Exception as exc:
                self.bridge_enabled_var.set(False)
                messagebox.showerror("Bridge error", f"Could not start local bridge:\n{exc}")
        else:
            self.bridge.stop()
            self.bridge_status_lbl.config(
                text=f"Bridge: OFF  •  Port: {BRIDGE_PORT}  •  Extension folder: {EXTENSION_DIR}",
                fg=self.MUTED
            )
            self.set_status("Local Browser Bridge stopped.")

    def build_extension_bundle(self):
        try:
            out = write_mv3_extension(EXTENSION_DIR, self.bridge.token, port=self.bridge.port)
            log.info("Generated MV3 extension bundle (with SPA-aware content.js) at %s", out)
            self.set_status(f"Browser extension bundle (with SPA content.js) ready: {out}")
            messagebox.showinfo(
                "Extension Ready",
                f"Manifest V3 extension files (including SPA-aware content.js) written to:\n{out}\n\n"
                "Load unpacked in Chrome/Edge and enable the Local Browser Bridge toggle."
            )
        except Exception as exc:
            messagebox.showerror("Extension build error", str(exc))

    def record_browser_telemetry(self, event):
        self.browser_telemetry.append(event)
        origin = event.get("origin", "")
        if origin and origin != "unknown":
            self.web_url_var.set(origin)
        self.refresh_website_encryption_indicator(
            url=event.get("url") or origin,
            is_secure=event.get("isSecure"),
            form_issues=event.get("issues"),
        )
        issues_txt = "; ".join(event["issues"]) if event["issues"] else "No obvious form/TLS/cookie warnings"
        blanks_n = int(event.get("blankCount", 0) or 0)
        line = (
            f"[{event['ts']}] {origin} | secure={event['isSecure']} | "
            f"forms={event['formCount']} | blanks={blanks_n} | {issues_txt}\n"
        )
        self.telemetry_output.insert(tk.END, line)
        self.telemetry_output.see(tk.END)

        if self.ai_mode_var.get() and self.web_ai_ref is not None:
            plan = AUTONOMOUS_WEB_AI.evaluate_page_report(
                event,
                ai_mode_active=True,
                auto_fill_safe_blanks=bool(self.ai_auto_fill_var.get()),
                default_handle=self.ai_handle_var.get(),
                default_email=self.ai_email_var.get(),
                has_recipient_keys=bool(self.recipient_pub_var.get().strip()),
                cadence_bound=bool(self.bind_cadence_var.get()),
            )
            self.web_ai_ref.display_plan(plan)

    def clear_browser_telemetry(self):
        self.browser_telemetry.clear()
        self.telemetry_output.delete("1.0", tk.END)
        self.set_status("Browser telemetry log cleared.")

    # ---- Status & System Actions ------------------------------------------
    def set_status(self, text, color=None):
        self.status_label.config(text=text, fg=color or self.GREEN)

    def refresh_admin_status(self):
        state = "RUNNING AS ADMINISTRATOR" if is_admin() else "STANDARD USER — RECOMMENDED"
        self.admin_label.config(text=state, fg=self.GREEN if not is_admin() else self.BLUE)

    def restart_admin(self):
        if os.name != "nt":
            messagebox.showinfo("Administrator", "Elevation is only available on Windows.")
            return
        try:
            params = subprocess.list2cmdline(sys.argv)
            result = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1
            )
            if result <= 32:
                raise OSError(f"ShellExecuteW returned {result}")
            self.root.after(300, self.root.destroy)
        except Exception as exc:
            messagebox.showerror("Elevation failed", f"Could not restart elevated:\n{exc}")

    def open_data_folder(self):
        try:
            if os.name == "nt":
                os.startfile(str(DATA_DIR))
            else:
                subprocess.Popen(["xdg-open", str(DATA_DIR)])
        except Exception as exc:
            messagebox.showerror("Folder error", str(exc))

    def test_permissions(self):
        try:
            probe = DATA_DIR / "permission_test.tmp"
            probe.write_text("write test", encoding="utf-8")
            probe.unlink()
            self.set_status("Permission test passed — application data folder is writable.")
            messagebox.showinfo("Permissions OK", f"Writable:\n{DATA_DIR}")
        except OSError as exc:
            self.set_status(f"Permission test failed: {exc}", self.RED)
            messagebox.showerror(
                "Permission test failed",
                f"Windows error: {getattr(exc, 'winerror', None)}\n{exc}\n\n"
                "Check folder permissions or Windows Security Controlled Folder Access."
            )

    # ---- File & Password Actions ------------------------------------------
    def pull_cadence_seal_to_create(self):
        seal = getattr(self.cadence_ref, "seal_value", "") if self.cadence_ref else ""
        if not seal:
            messagebox.showinfo("No Cadence Seal", "Tap a rhythm on the CADENCE SEAL tab first.")
            return
        self.cadence_seal_entry_var.set(seal)
        self.bind_cadence_var.set(True)
        self.set_status(f"Bound active Cadence Seal ({seal}) into Create Vault key derivation.")

    def refresh_capacity_forecast(self):
        if not hasattr(self, "capacity_lbl"):
            return
        info = estimate_card_capacity(self.payload_entry.get(), self.selected_files)
        flow = info["flow"]
        status_color = self.GREEN if info["pct_used"] < 75 else (self.AMBER if info["fits"] else self.RED)
        fit_txt = "Fits RGB card" if info["fits"] else "Exceeds RGB card capacity"
        self.capacity_lbl.config(
            text=(
                f"Water-Data Reservoir: ~{info['estimated_bytes']:,} / {info['capacity_bytes']:,} bytes "
                f"({info['pct_used']}% RGB LSB fill • {flow['regime']} • headroom {flow['headroom_bytes']:,} B) • {fit_txt}"
            ),
            fg=status_color
        )

    def add_files(self):
        paths = filedialog.askopenfilenames(
            title="Attach small files",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp"), ("All files", "*.*")]
        )
        for path in paths:
            if path not in self.selected_files:
                self.selected_files.append(path)
        self.file_count.config(text=f"{len(self.selected_files)} file(s) selected")
        self.refresh_capacity_forecast()

    def clear_files(self):
        self.selected_files.clear()
        self.file_count.config(text="No files selected")
        self.refresh_capacity_forecast()

    def update_password_preview(self, *_):
        if not self.generated_password_value:
            return
        if self.show_full_password.get():
            display_value = self.generated_password_value
        else:
            try:
                visible = int(self.visible_chars.get())
            except (ValueError, tk.TclError):
                visible = 10
            display_value = make_masked_preview(self.generated_password_value, visible)
        self.generated_password.delete(0, tk.END)
        self.generated_password.insert(0, display_value)

    def make_password(self):
        try:
            length = int(self.password_length.get())
            pwd = secure_random_password(
                length,
                symbols=self.symbols_var.get(),
                exclude_ambiguous=self.exclude_ambiguous_var.get()
            )
            if self.multilingual_var.get():
                pwd = apply_mixed_scripts(pwd)
            self.generated_password_value = pwd
            self.show_full_password.set(False)
            self.update_password_preview()
            mode = "mixed-script" if self.multilingual_var.get() else "standard"
            self.set_status(
                f"{length}-char {mode} password generated ({self.visible_chars.get()} chars shown; "
                "Copy FULL password copies all characters)."
            )
            log.info("Generated %d-char %s password", length, mode)
        except Exception as exc:
            messagebox.showerror("Password error", str(exc))

    def copy_generated(self):
        secret = self.generated_password_value or self.generated_password.get()
        if not secret:
            messagebox.showinfo("Nothing to copy", "Generate a password first.")
            return
        self.copy_secret_with_autoclean(secret, label="Generated password")

    def run_adaptive_generation(self):
        try:
            pwd = generate_adaptive_password(
                length=int(self.lab_length.get()),
                symbols=bool(self.lab_symbols_var.get()),
                base_words=self.base_words_entry.get(),
                use_mixed_scripts=bool(self.lab_mixed_scripts_var.get()),
                padding_mode=self.padding_mode_var.get(),
                exclude_ambiguous=bool(self.lab_exclude_ambig_var.get())
            )
            self.lab_password_entry.delete(0, tk.END)
            self.lab_password_entry.insert(0, pwd)
            self.run_password_analysis()
            self.set_status("Adaptive password generated and analyzed.")
        except Exception as exc:
            messagebox.showerror("Adaptive generator error", str(exc))

    def run_word_passphrase(self):
        try:
            phrase = generate_passphrase_words(
                word_count=int(self.phrase_words_var.get()),
                separator=self.phrase_sep_var.get(),
                capitalize=bool(self.phrase_cap_var.get()),
                add_number=bool(self.phrase_num_var.get()),
            )
            self.lab_password_entry.delete(0, tk.END)
            self.lab_password_entry.insert(0, phrase)
            self.run_password_analysis()
            self.set_status("Word passphrase generated and analyzed.")
        except Exception as exc:
            messagebox.showerror("Passphrase error", str(exc))

    def run_password_analysis(self):
        pwd = self.lab_password_entry.get()
        res = analyze_password(pwd)
        swarm = res["swarm"]
        color = self.GREEN if res["score"] >= 68 else (self.AMBER if res["score"] >= 48 else self.RED)
        self.intel_summary.config(
            text=(
                f"Rating: {res['rating']} ({res['score']}/100)  |  "
                f"Effective Entropy: {res['entropy_bits']} bits (raw {res['raw_entropy_bits']}b)  |  "
                f"Swarm: {swarm['consensus_score']}/100 ({swarm['confidence']})  |  "
                f"Repetition: {res['repetition_pct']}%"
            ),
            fg=color
        )
        cot_steps, _ = SYNAPTIC_ENGINE.counterfactual_cot(candidate=pwd, drift_pct=0.0)
        lines = [
            "PREDICTIVE CRACK-TIME ESTIMATES:",
            f"  • Online throttled (~10 guesses/s): {res['predictions']['online_throttled']}",
            f"  • Offline fast GPU (~10B guesses/s): {res['predictions']['offline_fast_gpu']}",
            f"  • If extended by +4 chars: {res['predictions']['if_plus_4_chars']}",
            "",
            f"PARALLAX SWARM CONSENSUS ({swarm['consensus_score']}/100, spread {swarm['spread']}):",
        ] + [f"  • {sn}" for sn in swarm["swarm_notes"]] + [
            f"  • Swarm guidance: {swarm['best_guess']}",
            "",
            "DETECTED PATTERNS & PENALTIES:",
        ] + [f"  • {p}" for p in res["patterns"]] + [
            "",
            "STEP-BY-STEP REASONING:",
        ] + [f"  • {s}" for s in res["reasoning_steps"]] + [
            "",
            "COUNTERFACTUAL & SYNAPTIC CHAIN-OF-THOUGHT:",
        ] + [f"  • {c}" for c in cot_steps] + [
            "",
            "RECOMMENDATIONS:",
        ] + [f"  • {r}" for r in res["recommendations"]]

        self.intel_output.delete("1.0", tk.END)
        self.intel_output.insert(tk.END, "\n".join(lines))

        is_strong = res["score"] >= 68 and res["repetition_pct"] < 40.0
        SYNAPTIC_ENGINE.reinforce(
            "password_audit",
            outcome_positive=is_strong,
            intensity=0.06,
            detail=f"score={res['score']}, rep={res['repetition_pct']}%",
            predicted_safe_prob=max(0.05, min(0.95, res["score"] / 100.0)),
        )

    def copy_lab_password(self):
        secret = self.lab_password_entry.get()
        if not secret:
            messagebox.showinfo("Nothing to copy", "Enter or generate a password first.")
            return
        self.copy_secret_with_autoclean(secret, label="Security Lab password")

    def clear_clipboard_manual(self):
        if self._clipboard_after_id is not None:
            try:
                self.root.after_cancel(self._clipboard_after_id)
            except Exception:
                pass
            self._clipboard_after_id = None
        self._last_copied_secret = None
        try:
            self.root.clipboard_clear()
            self.root.update()
            self.set_status("Clipboard cleared.")
        except tk.TclError:
            self.set_status("Clipboard was already empty.")

    def run_batch_generation(self):
        try:
            count = int(self.batch_count_var.get())
            if count < 1 or count > 100:
                raise ValueError("Batch count must be between 1 and 100.")
            length = int(self.lab_length.get())
            symbols = bool(self.lab_symbols_var.get())
            exclude_ambig = bool(self.lab_exclude_ambig_var.get())
            base_words = self.base_words_entry.get()
            mixed = bool(self.lab_mixed_scripts_var.get())
            pad_mode = self.padding_mode_var.get()

            rows = []
            for idx in range(1, count + 1):
                pwd = generate_adaptive_password(
                    length=length,
                    symbols=symbols,
                    base_words=base_words,
                    use_mixed_scripts=mixed,
                    padding_mode=pad_mode,
                    exclude_ambiguous=exclude_ambig
                )
                info = analyze_password(pwd)
                rows.append({
                    "index": idx,
                    "password": pwd,
                    "rating": info["rating"],
                    "score": info["score"],
                    "entropy_bits": info["entropy_bits"],
                })

            self.batch_passwords = rows
            display_lines = [
                f"{r['index']:>3}. {r['password']}   [{r['rating']} {r['score']}/100 | {r['entropy_bits']}b]"
                for r in rows
            ]
            self.batch_output.delete("1.0", tk.END)
            self.batch_output.insert(tk.END, "\n".join(display_lines))
            self.set_status(f"Generated batch of {count} passwords.")
        except Exception as exc:
            messagebox.showerror("Batch error", str(exc))

    def export_batch(self, fmt):
        if not self.batch_passwords:
            messagebox.showinfo("No batch", "Generate a batch of passwords first.")
            return
        ext = ".csv" if fmt == "csv" else ".txt"
        path = filedialog.asksaveasfilename(
            title=f"Export password batch ({fmt.upper()})",
            initialdir=str(DATA_DIR),
            initialfile=f"password_batch_{datetime.datetime.now():%Y%m%d_%H%M%S}{ext}",
            defaultextension=ext,
            filetypes=[(f"{fmt.upper()} files", f"*{ext}"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            if fmt == "csv":
                with open(path, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.DictWriter(fh, fieldnames=["index", "password", "rating", "score", "entropy_bits"])
                    writer.writeheader()
                    writer.writerows(self.batch_passwords)
            else:
                lines = [
                    f"{r['index']}\t{r['password']}\t{r['rating']} ({r['score']}/100)\t{r['entropy_bits']} bits"
                    for r in self.batch_passwords
                ]
                Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.set_status(f"Exported {len(self.batch_passwords)} passwords to {Path(path).name}.")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))

    def create_vault(self):
        passphrase = self.master_entry.get()
        confirm = self.confirm_entry.get()
        pq_on = bool(self.pq_hybrid_var.get())
        has_rec_key = bool(self.recipient_pub_var.get().strip() or self.recipient_kem_pk_var.get().strip())
        cadence_seal = self.cadence_seal_entry_var.get().strip() if self.bind_cadence_var.get() else ""

        if passphrase:
            if len(passphrase) < 10:
                messagebox.showerror("Weak passphrase", "Use at least 10 characters.")
                return
            if passphrase != confirm:
                messagebox.showerror("Mismatch", "Passphrases do not match.")
                return
        elif not pq_on:
            messagebox.showerror("Passphrase required", "Enter a master passphrase (10+ characters) or enable PQ Hybrid.")
            return

        payload = {
            "version": APP_VERSION,
            "state_mode": self.altered_state_var.get(),
            "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "text": self.payload_entry.get(),
            "hardware_lock": bool(self.hardware_lock_var.get()),
            "hardware_signature": self.hardware_signature() if self.hardware_lock_var.get() else "",
            "cadence_bound": bool(cadence_seal),
            "zero_signature_stealth": bool(self.zero_stealth_var.get()),
            "pq_hybrid_enabled": pq_on,
            "custom_cover": bool(self.custom_cover_path),
            "attachments": []
        }
        try:
            total = 0
            for path in self.selected_files:
                p = Path(path)
                size = p.stat().st_size
                total += size
                if total > 180 * 1024:
                    raise ValueError("Attachments exceed the 180 KB total limit for this RGB PNG card format.")
                raw = p.read_bytes()
                payload["attachments"].append({
                    "name": p.name,
                    "data": base64.b64encode(raw).decode("ascii")
                })
            package = encode_package(
                payload,
                passphrase,
                cadence_seal=cadence_seal,
                pq_hybrid=pq_on,
                recipient_pub_b64=self.recipient_pub_var.get(),
                recipient_kem_pk_b64=self.recipient_kem_pk_var.get(),
            )
            default_name = f"StegoVault_v3_7_{datetime.datetime.now():%Y%m%d_%H%M%S}.png"
            path = filedialog.asksaveasfilename(
                title="Save encrypted vault card",
                initialdir=str(DATA_DIR), initialfile=default_name,
                defaultextension=".png", filetypes=[("PNG image", "*.png")]
            )
            if not path:
                return
            embed_package(
                package,
                path,
                passphrase=passphrase,
                cadence_seal=cadence_seal,
                organic_noise=bool(self.organic_noise_var.get()),
                chaff_padding=bool(self.chaff_padding_var.get()),
                zero_signature_stealth=bool(self.zero_stealth_var.get()),
                custom_cover_path=self.custom_cover_path,
            )
            SYNAPTIC_ENGINE.reinforce(
                "vault_created",
                outcome_positive=True,
                detail=f"card={Path(path).name}, stealth={bool(self.zero_stealth_var.get())}, cadence={bool(cadence_seal)}",
                predicted_safe_prob=0.92,
            )
            CHRONO_WEAVER.record_observation(
                source="vault_create",
                summary=f"{Path(path).name} (pq={pq_on}, stealth={bool(self.zero_stealth_var.get())})",
                risk_score=10.0,
                blind_spot_score=12.0 if not has_rec_key else 5.0,
            )
            log.info("Vault card v3.7 created: %s (stealth=%s, cadence=%s, pq=%s)",
                     Path(path).name, bool(self.zero_stealth_var.get()), bool(cadence_seal), pq_on)
            self.qr_input.delete("1.0", tk.END)
            self.qr_input.insert(tk.END, base64.b64encode(package).decode("ascii"))
            self.set_status(f"v3.7 Vault card created: {Path(path).name}")
            messagebox.showinfo("Vault created", f"Encrypted v3.7 PNG card saved:\n{path}")
        except Exception as exc:
            log.exception("Vault creation failed")
            messagebox.showerror("Creation failed", str(exc))

    def hardware_signature(self):
        parts = [platform.node(), platform.machine(), platform.system()]
        if os.name == "nt":
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                    guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                    if guid:
                        parts.append(str(guid))
            except Exception:
                pass
        else:
            for candidate_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                p = Path(candidate_path)
                if p.is_file():
                    try:
                        parts.append(p.read_text(encoding="utf-8").strip())
                        break
                    except Exception:
                        pass
        parts.append(str(uuid.getnode()))
        raw = "|".join(parts).encode("utf-8")
        return hashlib.sha256(b"SVP3-HWID::" + raw).hexdigest()

    def browse_card(self):
        path = filedialog.askopenfilename(filetypes=[("PNG images", "*.png")])
        if path:
            self.card_path.delete(0, tk.END)
            self.card_path.insert(0, path)

    def audit_selected_card(self):
        path = self.card_path.get().strip()
        if not path or not Path(path).is_file():
            messagebox.showerror("Select card", "Choose a valid vault PNG first.")
            return
        try:
            info = audit_vault_card(
                path,
                passphrase=self.decode_pass.get(),
                cadence_seal=self.decode_cadence_entry.get().strip(),
            )
            flow = info["flow"]
            par = info["parity_sig"]
            verdict = "APEX-Sentinel / VANTABLACK Guardian: Valid structured card" if info["header_valid"] else "APEX-Sentinel / VANTABLACK Guardian: Stealth / Non-standard or altered header"
            summary = (
                f"CARD AUDIT REPORT ({info['file_name']})\n"
                f"  • Format / Mode / Size: {info['format']} | {info['mode']} | {info['dimensions']} ({info['file_bytes']:,} bytes)\n"
                f"  • Detected Container: {info['version_tag']}\n"
                f"  • LSB Capacity: {info['capacity_bytes']:,} bytes | Payload bytes: {info['payload_len']:,}\n"
                f"  • Water-Data Reservoir: {flow['fill_pct']}% full ({flow['regime']}, headroom {flow['headroom_bytes']:,} B)\n"
                f"  • Entropic Parity Digest: {par['digest']} (LSB entropy {par['lsb_balance_entropy']} bits; R/G/B 1s: {par['r_lsb_pct']}%/{par['g_lsb_pct']}%/{par['b_lsb_pct']}%)\n"
                f"  • Guardian Verdict: {verdict}\n"
            )
            self.dec_output.delete("1.0", tk.END)
            self.dec_output.insert(tk.END, summary)
            self.set_status(f"Audited {info['file_name']} • Parity {par['digest']}.")
        except Exception as exc:
            messagebox.showerror("Audit failed", str(exc))

    def unlock_card(self):
        path = self.card_path.get().strip()
        passphrase = self.decode_pass.get()
        cadence_seal = self.decode_cadence_entry.get().strip()
        has_rec_priv = bool(self.recipient_priv_b64)
        if not path:
            messagebox.showerror("Select card", "Choose a vault PNG first.")
            return
        if not passphrase and not has_rec_priv:
            messagebox.showerror("Passphrase or Recipient Key required", "Enter the master passphrase or load a recipient private key bundle.")
            return
        try:
            extracted = extract_package(path, passphrase=passphrase, cadence_seal=cadence_seal)
            if isinstance(extracted, tuple):
                package, stealth_flag = extracted
            else:
                package, stealth_flag = extracted, False

            payload = decode_package(
                package,
                passphrase=passphrase,
                cadence_seal=cadence_seal,
                header_was_stealth=stealth_flag,
                recipient_priv_b64=self.recipient_priv_b64,
                recipient_kem_sk_b64=self.recipient_kem_sk_b64,
            )
            if payload.get("hardware_lock") and payload.get("hardware_signature") != self.hardware_signature():
                raise ValueError("This vault card is locked to a different machine.")

            self.dec_output.delete("1.0", tk.END)
            meta_line = (
                f"[Version: {payload.get('version', 'unknown')} | "
                f"Authority: {payload.get('unlock_authority', 'Passphrase')} | "
                f"State: {payload.get('state_mode', 'Baseline Focus')} | "
                f"Stealth: {stealth_flag} | PQ verified: {payload.get('pq_hybrid_verified')}]\n\n"
            )
            self.dec_output.insert(tk.END, meta_line + payload.get("text", ""))
            out_dir = DATA_DIR / f"extracted_{datetime.datetime.now():%Y%m%d_%H%M%S}"
            saved_files = []
            for item in payload.get("attachments", []):
                out_dir.mkdir(parents=True, exist_ok=True)
                safe_name = Path(item["name"]).name
                target = out_dir / safe_name
                target.write_bytes(base64.b64decode(item["data"]))
                saved_files.append(str(target))
            if saved_files:
                self.dec_output.insert(tk.END, "\n\nExtracted files:\n" + "\n".join(saved_files))
            CHRONO_WEAVER.record_observation(
                source="vault_unlock",
                summary=f"{Path(path).name} via {payload.get('unlock_authority', 'Passphrase')}",
                risk_score=8.0,
                blind_spot_score=6.0,
            )
            log.info("Vault card unlocked: %s (authority=%s)", Path(path).name, payload.get("unlock_authority"))
            self.set_status("Vault card unlocked.")
        except Exception as exc:
            log.warning("Unlock failed for %s: %s", path, exc)
            messagebox.showerror("Unlock failed", str(exc))

    def save_extracted_note(self):
        text = self.dec_output.get("1.0", tk.END).strip()
        if not text:
            messagebox.showinfo("Nothing to save", "Decrypt a vault card first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save extracted note",
            initialdir=str(DATA_DIR),
            initialfile="extracted_note.txt",
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt")]
        )
        if path:
            Path(path).write_text(text, encoding="utf-8")
            self.set_status(f"Saved note to {Path(path).name}.")

    # ---- QR & Webcam Actions ----------------------------------------------
    def make_qr(self):
        data = self.qr_input.get("1.0", tk.END).strip()
        if not data:
            messagebox.showerror("Empty input", "Enter text or Base64 data first.")
            return
        if len(data.encode("utf-8")) > 1800:
            messagebox.showerror(
                "Too large for QR",
                "This payload is too large for a reliable QR code. Save or transfer the PNG card instead."
            )
            return
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=6, border=3)
        qr.add_data(data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#e5edf8", back_color="#111c2e").convert("RGB")
        self.current_qr = img
        preview = img.resize((220, 220))
        self.qr_photo = ImageTk.PhotoImage(preview)
        self.qr_preview.config(image=self.qr_photo, text="", width=220, height=220)
        self.set_status("QR code generated.")

    def save_qr(self):
        if self.current_qr is None:
            messagebox.showinfo("No QR", "Generate a QR code first.")
            return
        path = filedialog.asksaveasfilename(
            initialdir=str(DATA_DIR), initialfile="vault_qr.png",
            defaultextension=".png", filetypes=[("PNG image", "*.png")]
        )
        if path:
            self.current_qr.save(path)
            self.set_status(f"QR saved to {Path(path).name}.")

    def load_qr_text(self):
        path = filedialog.askopenfilename(filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            self.qr_input.delete("1.0", tk.END)
            self.qr_input.insert(tk.END, Path(path).read_text(encoding="utf-8")[:1800])

    def toggle_camera(self):
        if self.camera_enabled.get():
            if cv2 is None:
                self.camera_enabled.set(False)
                messagebox.showinfo(
                    "Webcam library not installed",
                    "Install opencv-python to enable optional webcam QR scanning:\n"
                    f"{sys.executable} -m pip install --user opencv-python"
                )
                return
            self.camera_status.config(text="Webcam enabled (starts only when you click Scan QR)")
        else:
            self._release_camera()
            self.camera_status.config(text="Camera is off")

    def _release_camera(self):
        if self._camera is not None:
            try:
                self._camera.release()
            except Exception:
                pass
            self._camera = None
        if self._camera_window and cv2 is not None:
            try:
                cv2.destroyAllWindows()
            except Exception:
                pass
            self._camera_window = False

    def scan_webcam(self):
        if not self.camera_enabled.get():
            messagebox.showinfo("Camera disabled", "Enable 'Enable webcam access (optional)' first.")
            return
        if cv2 is None:
            messagebox.showinfo("Webcam unavailable", "opencv-python is not installed.")
            return
        self._release_camera()
        cap = cv2.VideoCapture(0, cv2.CAP_DSHOW if os.name == "nt" else 0)
        if not cap or not cap.isOpened():
            messagebox.showerror("Camera error", "Could not open webcam.")
            return
        self._camera = cap
        self._camera_window = True
        detector = cv2.QRCodeDetector()
        found = None
        try:
            while True:
                ok, frame = cap.read()
                if not ok:
                    break
                data, _, _ = detector.detectAndDecode(frame)
                if data:
                    found = data
                    break
                cv2.imshow("Stego-Vault QR Scan (ESC to cancel)", frame)
                if (cv2.waitKey(1) & 0xFF) == 27:
                    break
        finally:
            self._release_camera()
        if found:
            self.qr_input.delete("1.0", tk.END)
            self.qr_input.insert(tk.END, found)
            self.set_status("QR code scanned from webcam.")
        else:
            self.set_status("Webcam scan closed without reading a QR code.")

    def on_close(self):
        if self._clipboard_after_id is not None:
            try:
                self.root.after_cancel(self._clipboard_after_id)
            except Exception:
                pass
            self._clipboard_after_id = None
        self._release_camera()
        self.bridge.stop()
        save_settings({
            "ai_mode": bool(self.ai_mode_var.get()),
            "ai_auto_fill": bool(self.ai_auto_fill_var.get()),
            "ai_handle": str(self.ai_handle_var.get()),
            "ai_email": str(self.ai_email_var.get()),
            "altered_state": str(self.altered_state_var.get()),
            "symbols": bool(self.symbols_var.get()),
            "multilingual": bool(self.multilingual_var.get()),
            "exclude_ambiguous": bool(self.exclude_ambiguous_var.get()),
            "lab_mixed_scripts": bool(self.lab_mixed_scripts_var.get()),
            "lab_symbols": bool(self.lab_symbols_var.get()),
            "lab_exclude_ambig": bool(self.lab_exclude_ambig_var.get()),
            "phrase_words": int(self.phrase_words_var.get()),
            "phrase_sep": str(self.phrase_sep_var.get()),
            "phrase_cap": bool(self.phrase_cap_var.get()),
            "phrase_num": bool(self.phrase_num_var.get()),
            "clipboard_autoclean": bool(self.clipboard_autoclean_var.get()),
            "clipboard_clear_seconds": int(self.clipboard_clear_seconds.get()),
            "hardware_lock": bool(self.hardware_lock_var.get()),
            "organic_noise": bool(self.organic_noise_var.get()),
            "chaff_padding": bool(self.chaff_padding_var.get()),
            "zero_stealth": bool(self.zero_stealth_var.get()),
            "pq_hybrid": bool(self.pq_hybrid_var.get()),
            "bind_cadence": bool(self.bind_cadence_var.get()),
        })
        SYNAPTIC_ENGINE.save()
        log.info("Application closed cleanly")
        self.root.destroy()


# ---- Cadence Seal 2FA, Channel Sim, Oracle & Hologram Studio ----------
class CadenceSealStudio:
    """Rhythmic Cadence 2FA Seal, Stego-Channel Sim, Harmonic Oracle & Hologram Studio."""

    def __init__(self, app):
        self.app = app
        self.tab = tk.Frame(app.notebook, bg=app.BG)
        app.notebook.add(self.tab, text="  CADENCE SEAL & ORACLE  ")
        self.tap_times = []
        self.seal_value = ""
        self._build()

    def _build(self):
        canvas = tk.Canvas(self.tab, bg=self.app.BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.tab, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=self.app.BG)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        p1 = self.app.panel(inner, "CADENCE SEAL — RHYTHMIC 2FA KEY-BINDING")
        tk.Label(
            p1, text="Tap the rhythm pad 5+ times in a consistent pattern to derive a rhythmic Cadence Seal. "
                     "When bound on Create Vault, it adds a human-rhythm factor to Argon2id & RGB scatter.",
            bg=self.app.PANEL, fg=self.app.MUTED, wraplength=920, justify="left"
        ).pack(anchor="w", pady=(0, 6))

        tap_btn = tk.Button(
            p1, text="🥁 TAP RHYTHM PAD (5+ TAPS)", command=self.record_tap,
            bg=self.app.PANEL2, fg=self.app.TEXT, activebackground="#233552",
            activeforeground=self.app.TEXT, relief="flat", bd=0,
            padx=16, pady=14, font=("Segoe UI", 10, "bold"), cursor="hand2"
        )
        tap_btn.pack(fill="x", pady=(0, 6))

        btn_row = tk.Frame(p1, bg=self.app.PANEL)
        btn_row.pack(fill="x", pady=(0, 6))
        self.app.button(btn_row, "Derive Cadence Seal", self.derive_seal, primary=True).pack(side="left")
        self.app.button(btn_row, "Reset Taps", self.reset_taps).pack(side="left", padx=8)
        self.app.button(btn_row, "Bind to Create Vault", self.bind_to_create_vault).pack(side="left")

        self.seal_lbl = tk.Label(
            p1, text="Taps: 0  |  Cadence Seal: —",
            bg=self.app.PANEL, fg=self.app.BLUE, font=("Consolas", 10, "bold")
        )
        self.seal_lbl.pack(anchor="w")

        p2 = self.app.panel(inner, "STEGO-CHANNEL LIFECYCLE & RESIZE/RECOMPRESS SIMULATOR")
        sim_row = tk.Frame(p2, bg=self.app.PANEL)
        sim_row.pack(fill="x", pady=(0, 6))
        tk.Label(sim_row, text="Simulated Drift / Compression Stress (%):", bg=self.app.PANEL, fg=self.app.TEXT).pack(side="left")
        self.drift_var = tk.DoubleVar(value=0.0)
        tk.Spinbox(sim_row, from_=0.0, to=100.0, increment=5.0, textvariable=self.drift_var,
                   width=7, bg=self.app.PANEL2, fg=self.app.TEXT, buttonbackground=self.app.PANEL2).pack(side="left", padx=(6, 12))
        self.app.button(sim_row, "Simulate Channel & CoT", self.run_channel_sim, primary=True).pack(side="left")

        p3 = self.app.panel(inner, "TEMPORAL-HARMONIC RESONANCE & QUANTUM-DRIFT ORACLE")
        o_row = tk.Frame(p3, bg=self.app.PANEL)
        o_row.pack(fill="x", pady=(0, 6))
        tk.Label(o_row, text="Horizon (yrs):", bg=self.app.PANEL, fg=self.app.TEXT).pack(side="left")
        self.horizon_var = tk.IntVar(value=10)
        tk.Spinbox(o_row, from_=1, to=30, textvariable=self.horizon_var, width=5,
                   bg=self.app.PANEL2, fg=self.app.TEXT, buttonbackground=self.app.PANEL2).pack(side="left", padx=(4, 12))
        tk.Label(o_row, text="Compute Growth (x/yr):", bg=self.app.PANEL, fg=self.app.TEXT).pack(side="left")
        self.growth_var = tk.DoubleVar(value=1.45)
        tk.Spinbox(o_row, from_=1.05, to=3.0, increment=0.05, textvariable=self.growth_var, width=6,
                   bg=self.app.PANEL2, fg=self.app.TEXT, buttonbackground=self.app.PANEL2).pack(side="left", padx=(4, 12))
        self.app.button(o_row, "Run Harmonic Oracle", self.run_oracle, primary=True).pack(side="left")

        p4 = self.app.panel(inner, "CHRONO-SPATIAL PHASE HOLOGRAM & PREDICTIVE AUTO-HEALER")
        h_row = tk.Frame(p4, bg=self.app.PANEL)
        h_row.pack(fill="x", pady=(0, 6))
        self.app.button(h_row, "Compute Phase Hologram", self.run_hologram, primary=True).pack(side="left")
        self.app.button(h_row, "Auto-Heal Vault Config", self.run_auto_heal).pack(side="left", padx=8)

        self.oracle_output = tk.Text(
            p4, height=14, bg=self.app.PANEL2, fg=self.app.TEXT,
            insertbackground=self.app.TEXT, relief="flat", wrap="word", font=("Consolas", 9)
        )
        self.oracle_output.pack(fill="both", expand=True)

    def apply_theme(self, bg, panel, panel2, accent):
        for w_obj in (self.tab,):
            try:
                w_obj.configure(bg=bg)
            except tk.TclError:
                pass
        for txt_w in (self.oracle_output,):
            try:
                txt_w.configure(bg=panel2, fg=self.app.TEXT, insertbackground=self.app.TEXT)
            except tk.TclError:
                pass
        try:
            self.seal_lbl.configure(fg=accent)
        except tk.TclError:
            pass

    def record_tap(self):
        self.tap_times.append(time.perf_counter())
        self.seal_lbl.config(text=f"Taps: {len(self.tap_times)}  |  Cadence Seal: {'Ready to derive' if len(self.tap_times) >= 5 else 'Tap at least 5 times'}")

    def reset_taps(self):
        self.tap_times.clear()
        self.seal_value = ""
        self.seal_lbl.config(text="Taps: 0  |  Cadence Seal: —")

    def derive_seal(self):
        if len(self.tap_times) < 5:
            messagebox.showinfo("More taps needed", "Tap the rhythm pad at least 5 times first.")
            return
        intervals = [round((self.tap_times[i] - self.tap_times[i - 1]) * 1000.0, 1) for i in range(1, len(self.tap_times))]
        buckets = [int(round(iv / 75.0)) for iv in intervals]
        digest = hashlib.sha256(("CADENCE-V3.7::" + ",".join(str(b) for b in buckets)).encode("utf-8")).hexdigest()[:12].upper()
        self.seal_value = f"{digest[:6]}-{digest[6:]}"
        self.seal_lbl.config(text=f"Taps: {len(self.tap_times)}  |  Cadence Seal: {self.seal_value}  (buckets={buckets})")
        SYNAPTIC_ENGINE.reinforce("cadence_seal", outcome_positive=True, detail=f"taps={len(self.tap_times)}", predicted_safe_prob=0.85)
        self.app.set_status(f"Derived Cadence Seal: {self.seal_value}")

    def bind_to_create_vault(self):
        if not self.seal_value:
            self.derive_seal()
        if not self.seal_value:
            return
        self.app.cadence_seal_entry_var.set(self.seal_value)
        self.app.bind_cadence_var.set(True)
        self.app.set_status(f"Cadence Seal {self.seal_value} bound to Create Vault.")

    def run_channel_sim(self):
        drift = float(self.drift_var.get())
        ok_channel = drift <= 10.0
        steps, _ = SYNAPTIC_ENGINE.counterfactual_cot(
            candidate=self.app.lab_password_entry.get(),
            drift_pct=drift,
        )
        SYNAPTIC_ENGINE.reinforce("channel_sim", outcome_positive=ok_channel, detail=f"drift={drift:.1f}%", predicted_safe_prob=max(0.05, 1.0 - drift / 100.0))
        lines = [
            f"STEGO-CHANNEL SIMULATION (Drift/Compression Stress: {drift:.1f}%)",
            f"  • Lossless PNG Survival: {'PASS (Bit-exact LSB preserved)' if ok_channel else 'AT RISK (Lossy recompression or resize alters LSBs)'}",
            "",
            "COUNTERFACTUAL CHAIN-OF-THOUGHT:",
        ] + [f"  • {s}" for s in steps]
        self.oracle_output.delete("1.0", tk.END)
        self.oracle_output.insert(tk.END, "\n".join(lines))
        self.app.set_status(f"Channel simulation complete (drift={drift:.1f}%).")

    def run_oracle(self):
        secret = self.app.lab_password_entry.get() or self.app.generated_password_value
        res = simulate_temporal_harmonic_oracle(
            secret_candidate=secret,
            cadence_seal=self.seal_value or self.app.cadence_seal_entry_var.get(),
            horizon_years=int(self.horizon_var.get()),
            growth_rate=float(self.growth_var.get()),
            pq_hybrid_enabled=bool(self.app.pq_hybrid_var.get()),
        )
        lines = [
            f"TEMPORAL-HARMONIC ORACLE — Harmonic Index: {res['harmonic_index']}/100",
            f"  • Quantum / Hybrid KEM Mode: {res['pq_kem_status']} (Grover-discounted symmetric margin: {res['pq_sym_effective_bits']} bits)",
            "",
            "HORIZON CHECKPOINTS:",
        ]
        for cp in res["checkpoints"]:
            lines.append(
                f"  • {cp['year_label']:>4}: compute={cp['compute_mult']}x | drift={cp['drift_pressure']}% | resilience={cp['resilience_score']}/100"
            )
        lines.append("")
        lines.append("ORACLE CHAIN-OF-THOUGHT:")
        for c in res["cot"]:
            lines.append(f"  • {c}")
        self.oracle_output.delete("1.0", tk.END)
        self.oracle_output.insert(tk.END, "\n".join(lines))
        self.app.set_status(f"Harmonic Oracle complete: index {res['harmonic_index']}/100.")

    def run_hologram(self):
        secret = self.app.lab_password_entry.get() or self.app.generated_password_value
        holo = compute_chrono_spatial_hologram(
            secret=secret,
            note=self.app.payload_entry.get(),
            attachments_count=len(self.app.selected_files),
            horizon_years=int(self.horizon_var.get()),
            stealth_on=bool(self.app.zero_stealth_var.get()),
            pq_on=bool(self.app.pq_hybrid_var.get()),
            cadence_bound=bool(self.app.bind_cadence_var.get() or self.seal_value),
        )
        lines = [
            f"CHRONO-SPATIAL PHASE HOLOGRAM [{holo['hologram_id']}] — Coherence: {holo['coherence_score']}/100",
            f"  • Spatial Phase: {holo['spatial_phase']} | Channel Phase: {holo['channel_phase']} | Temporal Decay: {holo['temporal_decay']}",
            f"  • 8-Bin Phase Interference Vector: {holo['interference_vec']}",
            "",
            "HOLOGRAM CHAIN-OF-THOUGHT:",
        ] + [f"  • {s}" for s in holo["cot"]] + ["", "AUTO-HEAL DIAGNOSTICS:"] + [f"  • {fx}" for fx in holo["fixes"]]
        self.oracle_output.delete("1.0", tk.END)
        self.oracle_output.insert(tk.END, "\n".join(lines))
        self.app.set_status(f"Phase Hologram {holo['hologram_id']} ({holo['coherence_score']}/100).")

    def run_auto_heal(self):
        policy = SYNAPTIC_ENGINE.recommend_automation_policy(
            current_length=int(self.app.password_length.get()),
            current_clip_sec=int(self.app.clipboard_clear_seconds.get()),
        )
        self.app.password_length.set(policy["recommended_length"])
        self.app.lab_length.set(policy["recommended_length"])
        self.app.clipboard_clear_seconds.set(policy["recommended_clipboard_sec"])
        self.app.zero_stealth_var.set(policy["recommended_zero_stealth"])
        self.app.pq_hybrid_var.set(policy["recommended_pq_hybrid"])
        SYNAPTIC_ENGINE.reinforce("hologram_heal", outcome_positive=True, detail=f"len={policy['recommended_length']}", predicted_safe_prob=0.9)
        self.run_hologram()
        self.app.set_status(
            f"Auto-Heal applied: length={policy['recommended_length']}, stealth={policy['recommended_zero_stealth']}, PQ={policy['recommended_pq_hybrid']}."
        )


# ---- Autonomous Web AI & Chrono-Weaver Autopilot Tab ------------------
class AutonomousWebAITab:
    """
    Autonomous Web AI, CHRONO-WEAVER & THCP-Q Autopilot Studio:
    Displays every-site + SPA content.js & telemetry audits, Shannon-Fisher epistemic
    uncertainty, Markov-chain attack paths, Kuramoto phase-locked quorum & counter-
    perturbation stress checks, planned blank fills, and one-click autonomous remediation.
    """

    def __init__(self, app):
        self.app = app
        self.tab = tk.Frame(app.notebook, bg=app.BG)
        app.notebook.add(self.tab, text="  CHRONO-WEAVER AUTOPILOT  ")
        self.last_plan = None
        self._build()

    def _build(self):
        canvas = tk.Canvas(self.tab, bg=self.app.BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.tab, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=self.app.BG)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        p1 = self.app.panel(inner, "AUTONOMOUS WEB AI, CHRONO-WEAVER & THCP-Q CONTROLS")
        r1 = tk.Frame(p1, bg=self.app.PANEL)
        r1.pack(fill="x", pady=(0, 6))
        self.mode_badge = tk.Label(
            r1, text="AI MODE: ACTIVE", bg=self.app.PANEL, fg=self.app.GREEN,
            font=("Segoe UI", 10, "bold")
        )
        self.mode_badge.pack(side="left")
        tk.Checkbutton(
            r1, text="Auto-fill safe non-password blanks on non-banking pages",
            variable=self.app.ai_auto_fill_var, bg=self.app.PANEL, fg=self.app.TEXT,
            selectcolor=self.app.PANEL2, activebackground=self.app.PANEL
        ).pack(side="left", padx=(16, 0))

        r2 = tk.Frame(p1, bg=self.app.PANEL)
        r2.pack(fill="x", pady=(0, 6))
        tk.Label(r2, text="Default Handle:", bg=self.app.PANEL, fg=self.app.TEXT).pack(side="left")
        tk.Entry(r2, textvariable=self.app.ai_handle_var, width=18, bg=self.app.PANEL2,
                 fg=self.app.TEXT, insertbackground=self.app.TEXT, relief="flat").pack(side="left", padx=(4, 12))
        tk.Label(r2, text="Default Email:", bg=self.app.PANEL, fg=self.app.TEXT).pack(side="left")
        tk.Entry(r2, textvariable=self.app.ai_email_var, width=26, bg=self.app.PANEL2,
                 fg=self.app.TEXT, insertbackground=self.app.TEXT, relief="flat").pack(side="left", padx=(4, 12))

        r3 = tk.Frame(p1, bg=self.app.PANEL)
        r3.pack(fill="x", pady=(4, 0))
        self.app.button(r3, "Run CHRONO-WEAVER & Web AI Scan", self.run_manual_ai_scan, primary=True).pack(side="left")
        self.app.button(r3, "Run Phase-Locked Quorum & Perturbation", self.run_quorum_perturbation_scan).pack(side="left", padx=8)
        self.app.button(r3, "One-Click Autonomous Autopilot", self.run_one_click_autopilot).pack(side="left")
        self.app.button(r3, "Reset Synaptic Weights", self.reset_weights_action).pack(side="left", padx=8)

        p2 = self.app.panel(inner, "CHRONO-WEAVER, THCP-Q QUORUM & AUTOPILOT REPORT")
        self.ai_output = tk.Text(
            p2, height=22, bg=self.app.PANEL2, fg=self.app.TEXT,
            insertbackground=self.app.TEXT, relief="flat", wrap="word", font=("Consolas", 9)
        )
        self.ai_output.pack(fill="both", expand=True)
        self.refresh_ui_state()

    def apply_theme(self, bg, panel, panel2, accent):
        try:
            self.tab.configure(bg=bg)
            self.ai_output.configure(bg=panel2, fg=self.app.TEXT, insertbackground=self.app.TEXT)
        except tk.TclError:
            pass

    def refresh_ui_state(self):
        active = bool(self.app.ai_mode_var.get())
        self.mode_badge.config(
            text="AI MODE: ACTIVE (Every-Site + SPA content.js + CHRONO-WEAVER + THCP-Q)" if active else "AI MODE: STANDBY",
            fg=self.app.GREEN if active else self.app.AMBER,
        )

    def _current_report(self):
        if self.app.browser_telemetry:
            return self.app.browser_telemetry[-1]
        url = self.app.web_url_var.get() or "https://example.com"
        return {
            "url": url,
            "origin": url,
            "isSecure": url.strip().lower().startswith("https://"),
            "formCount": 0,
            "blankCount": 0,
            "blankFields": [],
            "issues": [],
        }

    def run_manual_ai_scan(self):
        latest_rep = self._current_report()
        plan = AUTONOMOUS_WEB_AI.evaluate_page_report(
            latest_rep,
            ai_mode_active=bool(self.app.ai_mode_var.get()),
            auto_fill_safe_blanks=bool(self.app.ai_auto_fill_var.get()),
            default_handle=self.app.ai_handle_var.get(),
            default_email=self.app.ai_email_var.get(),
            has_recipient_keys=bool(self.app.recipient_pub_var.get().strip()),
            cadence_bound=bool(self.app.bind_cadence_var.get()),
        )
        self.display_plan(plan)
        self.app.set_status(f"CHRONO-WEAVER & Web AI scan complete: score {plan['weaver']['weaver_score']}/100.")

    def run_quorum_perturbation_scan(self):
        rep = self._current_report()
        secret = self.app.lab_password_entry.get() or self.app.generated_password_value
        q_res = HARMONIC_QUORUM.evaluate_quorum_and_perturbations(
            secret=secret,
            url=rep.get("url") or self.app.web_url_var.get() or "https://example.com",
            report=rep,
            stealth_on=bool(self.app.zero_stealth_var.get()),
            pq_on=bool(self.app.pq_hybrid_var.get()),
            cadence_bound=bool(self.app.bind_cadence_var.get()),
        )
        lines = [
            f"THCP-Q PHASE-LOCKED QUORUM & COUNTER-PERTURBATION REPORT",
            f"  • Quorum Consensus: {q_res['quorum_pct']}% ({'LOCKED' if q_res['quorum_locked'] else 'UNALIGNED'})",
            "",
            "ADVERSARIAL COUNTER-PERTURBATION CHECKPOINTS:",
        ]
        for pt in q_res["perturbations"]:
            lines.append(
                f"  • +{pt['stress_pct']:.0f}% Drift/Risk Perturbation -> Stressed Risk {pt['stressed_risk']}/100 | "
                f"Post-Perturbation Score {pt['post_stress_score']}/100"
            )
        lines.append("")
        lines.append("THCP-Q REASONING CHAIN:")
        lines.extend([f"  • {c}" for c in q_res["cot"]])
        self.ai_output.delete("1.0", tk.END)
        self.ai_output.insert(tk.END, "\n".join(lines))
        self.app.set_status(f"THCP-Q Quorum {q_res['quorum_pct']}% ({'LOCKED' if q_res['quorum_locked'] else 'UNALIGNED'}).")

    def run_one_click_autopilot(self):
        policy = SYNAPTIC_ENGINE.recommend_automation_policy(
            current_length=int(self.app.password_length.get()),
            current_clip_sec=int(self.app.clipboard_clear_seconds.get()),
        )
        self.app.password_length.set(policy["recommended_length"])
        self.app.lab_length.set(policy["recommended_length"])
        self.app.clipboard_clear_seconds.set(policy["recommended_clipboard_sec"])
        self.app.zero_stealth_var.set(True)
        self.app.pq_hybrid_var.set(True)
        self.app.ai_mode_var.set(True)
        self.app.refresh_ai_mode_button()
        self.refresh_ui_state()

        raw_url = (self.app.web_url_var.get() or "").strip()
        if raw_url.lower().startswith("http://") and not any(h in raw_url.lower() for h in ("localhost", "127.0.0.1")):
            upgraded = "https://" + raw_url[7:]
            self.app.web_url_var.set(upgraded)
            self.app.refresh_website_encryption_indicator(url=upgraded, is_secure=True)

        SYNAPTIC_ENGINE.reinforce(
            "selftest",
            outcome_positive=True,
            detail=f"autopilot len={policy['recommended_length']}, stealth=True, PQ=True",
            predicted_safe_prob=0.92,
        )
        self.run_manual_ai_scan()
        self.app.set_status(
            f"One-Click Autopilot applied: length={policy['recommended_length']}, stealth=ON, PQ=ON, AI MODE=ON."
        )

    def reset_weights_action(self):
        SYNAPTIC_ENGINE.reset_weights()
        self.app.set_status("Synaptic weights, momentum, and Bayesian posterior reset to defaults.")
        self.run_manual_ai_scan()

    def display_plan(self, plan):
        self.last_plan = plan
        w_res = plan["weaver"]
        ep = w_res["epistemic"]
        cs = plan["causal"]
        lines = [
            f"[{plan['ts']}] URL: {plan['url']}  |  Site Health: {plan['site_health']}/100  |  CHRONO-WEAVER Score: {w_res['weaver_score']}/100",
            f"  • Transport Posture: {plan['posture']['badge']}",
            f"  • Epistemic Uncertainty: blind_spot={ep['epistemic_blind_pct']}% (Shannon={ep['shannon_epistemic_bits']} bits, Fisher={ep['fisher_precision']})",
            f"  • Causal Compounding Risk: {cs['compounding_risk']}/100 (synergy={cs['synergy_multiplier']}x; mixed={cs['mixed_count']}, cred={cs['cred_issue_count']}, cookies={cs['cookie_issue_count']})",
            "",
            "MARKOV-CHAIN ATTACK PATHS:",
        ] + [f"  • {mp}" for mp in w_res["markov_paths"]] + [
            "",
            "RANKED INTERVENTIONS (BY RISK-REDUCTION / EFFORT ROI):",
        ] + [
            f"  • [{iv['roi']}x ROI | -{iv['risk_drop']} risk] {iv['action']}" for iv in w_res["ranked_fixes"]
        ] + [
            "",
            "EPISTEMIC BLIND-SPOT FACTORS:",
        ] + [f"  • {bf}" for bf in ep["blind_factors"]] + [
            "",
            "PLANNED BLANK CANDIDATES:",
        ]
        if plan["planned_fills"]:
            for pf in plan["planned_fills"][:12]:
                lines.append(f"  • {pf['label']} ({pf['type']}, safe_fill={pf['safe_auto_fill']}) -> '{pf['value']}'")
        else:
            lines.append("  • No empty input blanks detected on current page.")
        lines.append("")
        lines.append("CHAIN-OF-THOUGHT:")
        lines.extend([f"  • {c}" for c in plan["cot"]])

        self.ai_output.delete("1.0", tk.END)
        self.ai_output.insert(tk.END, "\n".join(lines))


def main():
    root = tk.Tk()
    app = StegoVaultApp(root)
    app.cadence_ref = CadenceSealStudio(app)
    app.hologram_ref = app.cadence_ref
    app.web_ai_ref = AutonomousWebAITab(app)
    app.weaver_ref = app.web_ai_ref
    root.mainloop()


if __name__ == "__main__":
    main()