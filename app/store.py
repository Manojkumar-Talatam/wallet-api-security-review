"""Shared schema, seed data and token handling for the PayFlow demo.

Both app versions import from here, so the only difference between the
vulnerable build and the fixed build is the security logic itself. That is
deliberate: a review should be able to diff the two files and see every
security decision in one place.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import uuid
from datetime import datetime, timezone

DB_PATH = os.environ.get("PAYFLOW_DB", "/tmp/payflow.db")
TOKEN_SECRET = b"payflow-demo-secret-not-for-production"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'customer'
);
CREATE TABLE IF NOT EXISTS accounts (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id),
    label         TEXT NOT NULL,
    balance_cents INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transfers (
    id              TEXT PRIMARY KEY,
    from_account    TEXT NOT NULL,
    to_account      TEXT NOT NULL,
    amount_cents    INTEGER NOT NULL,
    idempotency_key TEXT,
    created_at      TEXT NOT NULL
);
"""

SEED_USERS = [
    ("usr_alice", "alice@example.com", "correct-horse", "customer"),
    ("usr_bob", "bob@example.com", "battery-staple", "customer"),
    ("usr_admin", "admin@example.com", "admin-demo-pass", "admin"),
]

SEED_ACCOUNTS = [
    ("acct_alice_main", "usr_alice", "Alice main", 10000),
    ("acct_bob_main", "usr_bob", "Bob main", 5000),
    ("acct_fees", "usr_admin", "Fee account", 0),
]


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(hash_password, reset=True):
    if reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = connect()
    conn.executescript(SCHEMA)
    for user_id, email, password, role in SEED_USERS:
        conn.execute(
            "INSERT OR REPLACE INTO users (id, email, password_hash, role) VALUES (?,?,?,?)",
            (user_id, email, hash_password(password), role),
        )
    for account_id, user_id, label, balance in SEED_ACCOUNTS:
        conn.execute(
            "INSERT OR REPLACE INTO accounts (id, user_id, label, balance_cents) VALUES (?,?,?,?)",
            (account_id, user_id, label, balance),
        )
    conn.close()


def issue_token(user_id: str) -> str:
    sig = hmac.new(TOKEN_SECRET, user_id.encode(), hashlib.sha256).hexdigest()[:24]
    return f"{user_id}.{sig}"


def read_token(token: str):
    try:
        user_id, sig = token.split(".", 1)
    except ValueError:
        return None
    expected = hmac.new(TOKEN_SECRET, user_id.encode(), hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(sig, expected):
        return None
    return user_id


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
