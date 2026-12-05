#!/usr/bin/env python3
# server.py — API HTTP do Delta bypass
# Endpoint: GET /delta?url=<auth_url>
# CORS aberto pra qualquer origem (necessário pro HTML chamar de outro domínio)

import os
import json
import time
import hashlib
import logging
import threading
from flask import Flask, request, jsonify
from flask_cors import CORS
from solver import solve
from auth_client import extract_ticket, get_client_version

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("server")

app   = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

# ── Cache 24h ──────────────────────────────────────────────────────────────────
CACHE_FILE = ".key_cache.json"
CACHE_TTL  = 86400   # 24 horas
_cache: dict = {}
_cache_lock  = threading.Lock()

# ticket em progresso → evento (evita duplicar requests)
_in_progress: dict[str, threading.Event] = {}
_progress_lock = threading.Lock()


def _load_cache():
    global _cache
    try:
        with open(CACHE_FILE) as f:
            raw = json.load(f)
        now = time.time()
        _cache = {k: v for k, v in raw.items() if now - v["ts"] < CACHE_TTL}
    except Exception:
        _cache = {}


def _save_cache():
    try:
        with open(CACHE_FILE, "w") as f:
            json.dump(_cache, f)
    except Exception:
        pass


def _cache_key(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()[:16]


def _get_cached(ticket: str):
    ck = _cache_key(ticket)
    with _cache_lock:
        entry = _cache.get(ck)
        if entry and time.time() - entry["ts"] < CACHE_TTL:
            return entry["key"]
    return None


def _set_cached(ticket: str, key: str):
    ck = _cache_key(ticket)
    with _cache_lock:
        _cache[ck] = {"key": key, "ts": time.time()}
        _save_cache()


# ── Endpoints ──────────────────────────────────────────────────────────────────
@app.route("/health")
def health():
    return jsonify({"ok": True, "version": get_client_version()})


@app.route("/delta")
def delta():
    raw = request.args.get("url", "").strip()
    if not raw:
        return jsonify({"key": None, "error": "url_ausente"}), 400

    ticket = extract_ticket(raw)
    if len(ticket) < 33:
        return jsonify({"key": None, "error": "ticket_invalido_ou_curto"}), 400

    # cache hit
    cached = _get_cached(ticket)
    if cached:
        log.info(f"cache hit: {ticket[:20]}...")
        return jsonify({"key": cached, "cached": True, "error": None})

    # deduplicação: se já tem alguém resolvendo esse ticket, espera
    with _progress_lock:
        if ticket in _in_progress:
            ev = _in_progress[ticket]
        else:
            ev = threading.Event()
            _in_progress[ticket] = ev
            ev = None   # esse request vai resolver

    if ev is not None:
        log.info(f"aguardando resolução paralela: {ticket[:20]}...")
        ev.wait(timeout=90)
        # depois de esperar, tenta o cache
        cached = _get_cached(ticket)
        if cached:
            return jsonify({"key": cached, "cached": True, "error": None})
        return jsonify({"key": None, "cached": False, "error": "parallel_solve_failed"}), 500

    # esse request resolve
    t0  = time.time()
    res = solve(raw)
    elapsed = round(time.time() - t0, 1)

    # sinaliza quem estava esperando
    with _progress_lock:
        done_ev = _in_progress.pop(ticket, None)
    if done_ev:
        done_ev.set()

    if res["key"]:
        _set_cached(ticket, res["key"])
        return jsonify({"key": res["key"], "cached": False, "error": None, "time": f"{elapsed}s"})
    else:
        return jsonify({"key": None, "cached": False, "error": res["error"], "time": f"{elapsed}s"}), 500


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    _load_cache()
    port = int(os.environ.get("PORT", 8080))
    log.info(f"servidor iniciando na porta {port}")
    # Railway injeta PORT automaticamente
    app.run(host="0.0.0.0", port=port, threaded=True)
