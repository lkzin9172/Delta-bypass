#!/usr/bin/env python3
# solver.py — loop de resolução Platoboost

import time
import logging
from auth_client import (
    extract_ticket, do_step, poll_key,
    decode_callback_url, extract_ticket_from_callback,
    MIN_TICKET_LEN
)

log = logging.getLogger("solver")

MIN_STEP_GAP        = 5.1   # segundos — rate-limit do server (não baixar)
MAX_ROUNDS          = 12
STEP_THROTTLE_SLEEP = 2.5
POLL_OVERLAP_DELAY  = 0.05


def solve(raw_link: str) -> dict:
    """
    Resolve um link auth.platorelay.com e retorna:
      {"key": str, "error": None}  ou  {"key": None, "error": str}
    """
    t0     = time.time()
    ticket = extract_ticket(raw_link)

    if len(ticket) < MIN_TICKET_LEN:
        return {"key": None, "error": "ticket_invalido_ou_curto"}

    log.info(f"ticket: {ticket[:30]}...")

    seen      = set()
    last_step = 0.0

    for rnd in range(MAX_ROUNDS):
        if ticket in seen:
            log.warning("ticket repetido — parando")
            break
        seen.add(ticket)

        # ── rate-limit ────────────────────────────────────────────
        elapsed = time.time() - last_step
        if last_step and elapsed < MIN_STEP_GAP:
            wait = MIN_STEP_GAP - elapsed
            log.info(f"aguardando {wait:.1f}s (rate-limit)...")
            time.sleep(wait)

        log.info(f"round {rnd + 1} — do_step...")
        r        = do_step(ticket)
        last_step = time.time()

        if not r.get("success"):
            msg = str(r.get("message") or r.get("error") or "").lower()

            # outdated client: auth_client já forçou refresh, tenta de novo
            if r.get("_outdated"):
                log.warning("versão desatualizada — versão atualizada, retentando...")
                time.sleep(1.0)
                continue

            if "too fast" in msg or "slow down" in msg or "finishing checkpoints" in msg:
                log.warning(f"throttled — aguardando {STEP_THROTTLE_SLEEP}s...")
                time.sleep(STEP_THROTTLE_SLEEP)
                continue

            # ticket inválido/expirado — sem retry
            if any(x in msg for x in ("invalid payload", "expired", "not found", "invalid ticket")):
                return {"key": None, "error": f"ticket_invalido: {msg}"}

            log.warning(f"step falhou: {msg}")
            time.sleep(1.5)
            continue

        data = r.get("data") or {}
        k    = data.get("key", "")
        if k and k != "KEY_NOT_FOUND":
            log.info(f"key obtida em {time.time()-t0:.1f}s")
            return {"key": k, "error": None}

        url = data.get("url", "")
        log.info(f"url: {url[:80]}")

        if url in ("about:blank", "") or not url:
            log.info("polling key...")
            time.sleep(POLL_OVERLAP_DELAY)
            pk = poll_key(ticket)
            if pk:
                log.info(f"key (poll) em {time.time()-t0:.1f}s")
                return {"key": pk, "error": None}
            break

        # decode callback → próximo ticket
        cb = decode_callback_url(url)
        nt = extract_ticket_from_callback(cb)
        if nt and len(nt) >= MIN_TICKET_LEN:
            log.info(f"→ novo ticket: {nt[:30]}...")
            ticket = nt
        else:
            log.info("sem novo ticket — polling...")
            pk = poll_key(ticket)
            if pk:
                return {"key": pk, "error": None}
            break

    elapsed_total = time.time() - t0
    return {"key": None, "error": f"solve_failed apos {elapsed_total:.1f}s"}
