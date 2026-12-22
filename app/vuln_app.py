"""PayFlow, the vulnerable build.

Every vulnerability here is intentional and marked with a Vn comment. The
fixed build in fixed_app.py differs only in those marked places, so the two
files diff cleanly.
"""
from __future__ import annotations

import hashlib
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import store


def hash_password(password: str) -> str:
    # V6: unsalted SHA-256. Fast, deterministic and rainbow-table friendly.
    return hashlib.sha256(password.encode()).hexdigest()


@asynccontextmanager
async def lifespan(_app):
    store.init_db(hash_password)
    yield


app = FastAPI(title="PayFlow (vulnerable build)", lifespan=lifespan)


class LoginIn(BaseModel):
    email: str
    password: str


class TransferIn(BaseModel):
    from_account: str
    to_account: str
    amount_cents: int
    idempotency_key: str | None = None


class RefundIn(BaseModel):
    account_id: str
    amount_cents: int


def current_user(authorization: str = Header(default="")) -> str:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    user_id = store.read_token(authorization[7:])
    if not user_id:
        raise HTTPException(401, "invalid token")
    return user_id


@app.post("/auth/login")
def login(body: LoginIn):
    conn = store.connect()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (body.email,)).fetchone()
    conn.close()
    if row is None or row["password_hash"] != hash_password(body.password):
        raise HTTPException(401, "bad credentials")
    return {"token": store.issue_token(row["id"]), "user_id": row["id"], "role": row["role"]}


@app.get("/accounts/{account_id}")
def get_account(account_id: str, user_id: str = Depends(current_user)):
    conn = store.connect()
    row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(404, "account not found")
    # V1: the caller is authenticated but never checked against the object.
    return {"id": row["id"], "owner": row["user_id"], "balance_cents": row["balance_cents"]}


@app.post("/transfers")
def create_transfer(body: TransferIn, user_id: str = Depends(current_user)):
    conn = store.connect()
    src = conn.execute("SELECT * FROM accounts WHERE id = ?", (body.from_account,)).fetchone()
    dst = conn.execute("SELECT * FROM accounts WHERE id = ?", (body.to_account,)).fetchone()
    if src is None or dst is None:
        conn.close()
        raise HTTPException(404, "account not found")

    # V2: nothing checks that src belongs to the caller.
    # V3: read, decide, sleep, then write. Two requests interleave here.
    if src["balance_cents"] < body.amount_cents:
        conn.close()
        raise HTTPException(400, "insufficient funds")
    time.sleep(0.05)
    conn.execute(
        "UPDATE accounts SET balance_cents = ? WHERE id = ?",
        (src["balance_cents"] - body.amount_cents, body.from_account),
    )
    conn.execute(
        "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
        (body.amount_cents, body.to_account),
    )

    # V5: the idempotency key is stored but never consulted.
    transfer_id = store.new_id("txn")
    conn.execute(
        "INSERT INTO transfers (id, from_account, to_account, amount_cents, idempotency_key, created_at)"
        " VALUES (?,?,?,?,?,?)",
        (transfer_id, body.from_account, body.to_account, body.amount_cents,
         body.idempotency_key, store.now()),
    )
    conn.close()
    return {"transfer_id": transfer_id, "amount_cents": body.amount_cents}


@app.post("/admin/refund")
def refund(body: RefundIn, user_id: str = Depends(current_user)):
    # V4: authentication is enforced, authorization is not. Any logged-in
    # customer can mint money into any account.
    conn = store.connect()
    conn.execute(
        "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
        (body.amount_cents, body.account_id),
    )
    conn.close()
    return {"refunded_cents": body.amount_cents, "account_id": body.account_id}
