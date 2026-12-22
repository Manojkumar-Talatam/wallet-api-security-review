"""PayFlow, the fixed build.

Same endpoints as vuln_app.py. Each change is marked Fn and corresponds to the
Vn finding of the same number in README.md.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

import bcrypt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import store


def hash_password(password: str) -> str:
    # F6: bcrypt, per-password salt, deliberately slow.
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, stored: str) -> bool:
    return bcrypt.checkpw(password.encode(), stored.encode())


@asynccontextmanager
async def lifespan(_app):
    store.init_db(hash_password)
    conn = store.connect()
    # F5: the database, not the application, guarantees one transfer per key.
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS transfers_idem"
        " ON transfers(idempotency_key) WHERE idempotency_key IS NOT NULL"
    )
    conn.close()
    yield


app = FastAPI(title="PayFlow (fixed build)", lifespan=lifespan)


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


def role_of(user_id: str) -> str:
    conn = store.connect()
    row = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row["role"] if row else ""


@app.post("/auth/login")
def login(body: LoginIn):
    conn = store.connect()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (body.email,)).fetchone()
    conn.close()
    if row is None or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(401, "bad credentials")
    return {"token": store.issue_token(row["id"]), "user_id": row["id"], "role": row["role"]}


@app.get("/accounts/{account_id}")
def get_account(account_id: str, user_id: str = Depends(current_user)):
    conn = store.connect()
    row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(404, "account not found")
    # F1: object-level authorization. Not found and not yours look the same.
    if row["user_id"] != user_id and role_of(user_id) != "admin":
        raise HTTPException(403, "not your account")
    return {"id": row["id"], "owner": row["user_id"], "balance_cents": row["balance_cents"]}


@app.post("/transfers")
def create_transfer(body: TransferIn, user_id: str = Depends(current_user)):
    if body.amount_cents <= 0:
        raise HTTPException(400, "amount must be positive")

    conn = store.connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        # F5: a repeated key returns the original transfer instead of moving
        # money again.
        if body.idempotency_key:
            prior = conn.execute(
                "SELECT * FROM transfers WHERE idempotency_key = ?",
                (body.idempotency_key,),
            ).fetchone()
            if prior is not None:
                conn.execute("COMMIT")
                return {
                    "transfer_id": prior["id"],
                    "amount_cents": prior["amount_cents"],
                    "replayed": True,
                }

        src = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (body.from_account,)
        ).fetchone()
        dst = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (body.to_account,)
        ).fetchone()
        if src is None or dst is None:
            raise HTTPException(404, "account not found")

        # F2: the source account must belong to the caller.
        if src["user_id"] != user_id:
            raise HTTPException(403, "not your account")

        # F3: check and debit are one atomic statement. Two concurrent
        # requests cannot both pass the balance test.
        cur = conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents - ?"
            " WHERE id = ? AND balance_cents >= ?",
            (body.amount_cents, body.from_account, body.amount_cents),
        )
        if cur.rowcount != 1:
            raise HTTPException(400, "insufficient funds")

        conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
            (body.amount_cents, body.to_account),
        )
        transfer_id = store.new_id("txn")
        conn.execute(
            "INSERT INTO transfers (id, from_account, to_account, amount_cents, idempotency_key, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (transfer_id, body.from_account, body.to_account, body.amount_cents,
             body.idempotency_key, store.now()),
        )
        conn.execute("COMMIT")
    except HTTPException:
        conn.execute("ROLLBACK")
        conn.close()
        raise
    except Exception:
        conn.execute("ROLLBACK")
        conn.close()
        raise
    conn.close()
    return {"transfer_id": transfer_id, "amount_cents": body.amount_cents}


@app.post("/admin/refund")
def refund(body: RefundIn, user_id: str = Depends(current_user)):
    # F4: function-level authorization.
    if role_of(user_id) != "admin":
        raise HTTPException(403, "admin only")
    conn = store.connect()
    conn.execute(
        "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
        (body.amount_cents, body.account_id),
    )
    conn.close()
    return {"refunded_cents": body.amount_cents, "account_id": body.account_id}
