#!/usr/bin/env python3
# auth_client.py — Platoboost/PlatoRelay solver core
# AES-CTR payload builder + auto-fetch x-client-version + session pool

import re
import time
import json
import base64
import threading
import urllib.parse
import requests
import urllib3
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Constantes ────────────────────────────────────────────────────────────────
AUTH_API       = "https://auth.platorelay.com/api"
FRONTEND_URL   = "https://auth.platorelay.com"          # de onde puxa o JS com a versão
SERVICE        = 3
FALLBACK_VER   = "8.1.2"                                # fallback se fetch falhar
MIN_TICKET_LEN = 33
UA_ANDROID     = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Mobile Safari/537.36"
)

# ── Versão automática ─────────────────────────────────────────────────────────
_version_lock    = threading.Lock()
_current_version = FALLBACK_VER
_version_fetched_at = 0.0
VERSION_TTL      = 3600  # re-fetch a cada hora


def _fetch_version_from_upstream() -> str:
    """Extrai x-client-version do bundle JS do Platoboost."""
    try:
        r = requests.get(FRONTEND_URL, timeout=10, verify=False,
                         headers={"User-Agent": UA_ANDROID})
        # Procura script src no HTML
        scripts = re.findall(r'src="(/assets/[^"]+\.js)"', r.text)
        for src in scripts:
            js_url = FRONTEND_URL + src
            jr = requests.get(js_url, timeout=10, verify=False,
                              headers={"User-Agent": UA_ANDROID})
            # padrões conhecidos: "version":"8.x.x" ou clientVersion="8.x.x"
            m = re.search(
                r'(?:clientVersion|["\']version["\'])\s*[=:]\s*["\'](\d+\.\d+\.\d+)["\']',
                jr.text
            )
            if m:
                return m.group(1)
    except Exception:
        pass
    return FALLBACK_VER


def get_client_version() -> str:
    global _current_version, _version_fetched_at
    with _version_lock:
        if time.time() - _version_fetched_at > VERSION_TTL:
            v = _fetch_version_from_upstream()
            _current_version    = v
            _version_fetched_at = time.time()
        return _current_version


def force_refresh_version() -> str:
    global _version_fetched_at
    with _version_lock:
        _version_fetched_at = 0.0
    return get_client_version()


# ── Session pool ──────────────────────────────────────────────────────────────
_session: requests.Session | None = None
_session_lock = threading.Lock()


def create_session() -> requests.Session:
    global _session
    with _session_lock:
        if _session is None:
            s = requests.Session()
            s.headers.update({
                "User-Agent":        UA_ANDROID,
                "Accept":            "application/json, text/plain, */*",
                "Accept-Language":   "pt-BR,pt;q=0.9",
                "x-client-name":     "platoboost webclient",
                "Origin":            "https://auth.platorelay.com",
                "Referer":           "https://auth.platorelay.com/",
            })
            s.verify = False
            _session = s
        return _session


# ── AES-CTR manual ────────────────────────────────────────────────────────────
def _aes_ctr(plaintext: str, key: bytes, iv: bytes) -> str:
    data = plaintext.encode("utf-8")
    ctr  = bytearray(iv)
    out  = bytearray()
    for i in range(0, len(data), 16):
        keystream = AES.new(bytes(key), AES.MODE_ECB).encrypt(bytes(ctr))
        chunk     = data[i:i + 16]
        out      += bytes(a ^ b for a, b in zip(chunk, keystream))
        # incrementa counter
        for j in range(15, -1, -1):
            ctr[j] = (ctr[j] + 1) & 0xFF
            if ctr[j] != 0:
                break
    return out.hex()


def build_meta_stream(ticket: str, now_ms: int | None = None):
    """Retorna (meta_hex, stream_hex) ou (None, None) se ticket curto."""
    if len(ticket) < MIN_TICKET_LEN:
        return None, None
    if now_ms is None:
        now_ms = int(time.time() * 1000)

    key_meta  = ticket[:16].encode()
    ctr_meta  = ticket[16:32].encode()
    key_stream = ticket[1:17].encode()
    ctr_stream = ticket[17:33].encode()

    meta_plain   = json.dumps(
        {"browserInfo": [{"screen": "393x852", "ua": UA_ANDROID, "time": now_ms}]},
        separators=(",", ":")
    )
    stream_plain = json.dumps(
        {"events": [{"event": 1, "data": {"time": now_ms}}]},
        separators=(",", ":")
    )

    meta   = _aes_ctr(meta_plain,   key_meta,   ctr_meta)
    stream = _aes_ctr(stream_plain, key_stream, ctr_stream)
    return meta, stream


# ── Extração de ticket ────────────────────────────────────────────────────────
def extract_ticket(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("http"):
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
            if "d" in qs:
                return qs["d"][0]
        except Exception:
            pass
    return raw


# ── API calls ─────────────────────────────────────────────────────────────────
def do_step(ticket: str, service: int = SERVICE) -> dict:
    meta, stream = build_meta_stream(ticket)
    if meta is None:
        return {"success": False, "error": "ticket_too_short"}

    ver = get_client_version()
    s   = create_session()
    s.headers["x-client-version"] = ver

    url  = f"{AUTH_API}/session/step"
    params = {"ticket": ticket, "service": service}
    body   = json.dumps({"captcha": None, "meta": meta, "stream": stream, "resolved": True})

    try:
        r = s.put(url, params=params, data=body,
                  headers={"Content-Type": "application/json"},
                  timeout=15)
        d = r.json()
        # outdated client → força refresh e retorna erro pra retentar
        if not d.get("success"):
            msg = str(d.get("message") or "").lower()
            if "outdated" in msg or "clear your browser" in msg:
                force_refresh_version()
                d["_outdated"] = True
        return d
    except Exception as e:
        return {"success": False, "error": str(e)}


def poll_key(ticket: str, service: int = SERVICE, tries: int = 10) -> str | None:
    s   = create_session()
    url = f"{AUTH_API}/session/status"
    for _ in range(tries):
        try:
            r = s.get(url, params={"ticket": ticket, "service": service}, timeout=10)
            d = r.json()
            k = (d.get("data") or {}).get("key", "")
            if k and k != "KEY_NOT_FOUND":
                return k
        except Exception:
            pass
        time.sleep(0.15)
    return None


# ── Decode callback URL ───────────────────────────────────────────────────────
def decode_callback_url(loot_url: str) -> str | None:
    try:
        u      = urllib.parse.urlparse(loot_url)
        qs     = urllib.parse.parse_qs(u.query)
        r_param = qs.get("r", [""])[0]
        if not r_param:
            return None
        b64 = r_param.replace("-", "+").replace("_", "/")
        pad = (4 - len(b64) % 4) % 4
        dec = base64.b64decode(b64 + "=" * pad).decode("utf-8")
        return dec if dec.startswith("http") else None
    except Exception:
        return None


def extract_ticket_from_callback(cb: str | None) -> str | None:
    if not cb:
        return None
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(cb).query)
        return qs.get("d", [None])[0]
    except Exception:
        return None
