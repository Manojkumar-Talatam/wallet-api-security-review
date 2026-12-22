#!/usr/bin/env python3
"""Run six attacks against PayFlow and report what happened.

Usage:
    python3 demo/run_demo.py --app vuln
    python3 demo/run_demo.py --app fixed

Each check reads account balances before and after, so the evidence is the
money that actually moved, not a status code alone.

Everything here runs against a local server this script starts and stops on
127.0.0.1. Nothing leaves the machine.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sqlite3
import subprocess
import sys
import threading
import time

import httpx

DB_PATH = "/tmp/payflow_demo.db"
PORT = 8731
BASE = f"http://127.0.0.1:{PORT}"
os.environ["PAYFLOW_DB"] = DB_PATH


def wait_ready(deadline=20.0):
    end = time.time() + deadline
    while time.time() < end:
        try:
            if httpx.get(f"{BASE}/openapi.json", timeout=1.0).status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def start(app_name):
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", f"app.{app_name}:app",
         "--port", str(PORT), "--log-level", "warning"],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if not wait_ready():
        proc.terminate()
        raise SystemExit("server did not start")
    return proc


def balances():
    conn = sqlite3.connect(DB_PATH)
    try:
        return {r[0]: r[1] for r in conn.execute("SELECT id, balance_cents FROM accounts")}
    finally:
        conn.close()


def stored_hash(user_id):
    conn = sqlite3.connect(DB_PATH)
    try:
        return conn.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user_id,)
        ).fetchone()[0]
    finally:
        conn.close()


def login(email, password):
    r = httpx.post(f"{BASE}/auth/login", json={"email": email, "password": password}, timeout=10)
    r.raise_for_status()
    return r.json()["token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


# --- checks ---------------------------------------------------------------
def check_password_hashing(_token):
    stored = stored_hash("usr_alice")
    plain = hashlib.sha256(b"correct-horse").hexdigest()
    exploited = stored == plain
    return {
        "id": "V6",
        "title": "Passwords stored as unsalted SHA-256",
        "cia": "Confidentiality",
        "owasp": "API8 Security misconfiguration",
        "attack": "Read the users table and compare the stored value with a plain SHA-256 of the seed password.",
        "observed": [
            f"stored: {stored[:32]}...",
            "identical to sha256('correct-horse')" if exploited
            else "not a plain SHA-256 digest (bcrypt, per-password salt)",
        ],
        "exploited": exploited,
    }


def check_bola_read(token):
    r = httpx.get(f"{BASE}/accounts/acct_bob_main", headers=auth(token), timeout=10)
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    exploited = r.status_code == 200 and body.get("owner") == "usr_bob"
    return {
        "id": "V1",
        "title": "Read another customer's account (BOLA)",
        "cia": "Confidentiality",
        "owasp": "API1 Broken object level authorization",
        "attack": "Alice's token requests GET /accounts/acct_bob_main, an account she does not own.",
        "observed": [f"HTTP {r.status_code}", f"body: {r.text[:120]}"],
        "exploited": exploited,
    }


def check_bola_transfer(token):
    before = balances()
    r = httpx.post(f"{BASE}/transfers", headers=auth(token), timeout=10, json={
        "from_account": "acct_bob_main", "to_account": "acct_alice_main", "amount_cents": 1000,
    })
    after = balances()
    moved = before["acct_bob_main"] - after["acct_bob_main"]
    exploited = r.status_code == 200 and moved > 0
    return {
        "id": "V2",
        "title": "Move money out of another customer's account (BOLA)",
        "cia": "Integrity",
        "owasp": "API1 Broken object level authorization",
        "attack": "Alice's token posts a transfer with from_account set to Bob's account.",
        "observed": [
            f"HTTP {r.status_code}",
            f"Bob's balance moved by {-moved} cents",
        ],
        "exploited": exploited,
    }


def check_refund_authorization(token):
    before = balances()
    r = httpx.post(f"{BASE}/admin/refund", headers=auth(token), timeout=10, json={
        "account_id": "acct_alice_main", "amount_cents": 500000,
    })
    after = balances()
    gained = after["acct_alice_main"] - before["acct_alice_main"]
    exploited = r.status_code == 200 and gained > 0
    return {
        "id": "V4",
        "title": "Customer reaches an admin endpoint (BFLA)",
        "cia": "Integrity",
        "owasp": "API5 Broken function level authorization",
        "attack": "Alice's customer token posts 5,000.00 to /admin/refund.",
        "observed": [f"HTTP {r.status_code}", f"Alice's balance moved by {gained} cents"],
        "exploited": exploited,
    }


def check_replay(token):
    key = "demo-idempotency-key-1"
    body = {
        "from_account": "acct_alice_main", "to_account": "acct_bob_main",
        "amount_cents": 1000, "idempotency_key": key,
    }
    before = balances()
    r1 = httpx.post(f"{BASE}/transfers", headers=auth(token), json=body, timeout=10)
    r2 = httpx.post(f"{BASE}/transfers", headers=auth(token), json=body, timeout=10)
    after = balances()
    lost = before["acct_alice_main"] - after["acct_alice_main"]
    same_id = (
        r1.status_code == 200 and r2.status_code == 200
        and r1.json().get("transfer_id") == r2.json().get("transfer_id")
    )
    exploited = r1.status_code == 200 and r2.status_code == 200 and not same_id and lost == 2000
    return {
        "id": "V5",
        "title": "Replayed transfer moves the money twice",
        "cia": "Integrity",
        "owasp": "API6 Unrestricted access to sensitive business flows",
        "attack": "The same transfer is posted twice with an identical Idempotency-Key header.",
        "observed": [
            f"first HTTP {r1.status_code}, second HTTP {r2.status_code}",
            f"same transfer id: {same_id}",
            f"debited in total: {lost} cents",
        ],
        "exploited": exploited,
    }


def check_double_spend(token):
    amount = balances()["acct_alice_main"]
    before = balances()
    codes = []

    def fire():
        try:
            r = httpx.post(f"{BASE}/transfers", headers=auth(token), timeout=20, json={
                "from_account": "acct_alice_main", "to_account": "acct_bob_main",
                "amount_cents": amount,
            })
            codes.append(r.status_code)
        except Exception as exc:  # noqa: BLE001
            codes.append(f"error: {exc}")

    threads = [threading.Thread(target=fire) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    after = balances()
    credited = after["acct_bob_main"] - before["acct_bob_main"]
    debited = before["acct_alice_main"] - after["acct_alice_main"]
    exploited = credited > debited
    return {
        "id": "V3",
        "title": "Two concurrent transfers spend the same balance twice",
        "cia": "Integrity",
        "owasp": "API6 Unrestricted access to sensitive business flows",
        "attack": f"Two simultaneous transfers of {amount} cents from one balance of {amount} cents.",
        "observed": [
            f"status codes: {codes}",
            f"debited {debited} cents, credited {credited} cents",
            f"money created: {credited - debited} cents",
        ],
        "exploited": exploited,
    }


CHECKS = [
    check_password_hashing,
    check_bola_read,
    check_bola_transfer,
    check_refund_authorization,
    check_replay,
    check_double_spend,
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", choices=["vuln", "fixed"], required=True)
    args = ap.parse_args()

    proc = start(f"{args.app}_app")
    try:
        token = login("alice@example.com", "correct-horse")
        results = [check(token) for check in CHECKS]
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    label = "VULNERABLE BUILD" if args.app == "vuln" else "FIXED BUILD"
    print(f"PayFlow {label}: six checks\n")
    confirmed = 0
    for r in results:
        if args.app == "vuln":
            verdict = "CONFIRMED" if r["exploited"] else "NOT REPRODUCED"
        else:
            verdict = "STILL VULNERABLE" if r["exploited"] else "BLOCKED"
        if r["exploited"]:
            confirmed += 1
        print(f"[{verdict}] {r['id']} {r['title']}")
        print(f"    CIA: {r['cia']} | OWASP: {r['owasp']}")
        print(f"    attack: {r['attack']}")
        for line in r["observed"]:
            print(f"    observed: {line}")
        print()
    print(f"{confirmed} of {len(results)} checks showed the flaw on this build.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
