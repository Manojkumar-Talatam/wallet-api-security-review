# PayFlow: a wallet API security review

A small payments API built twice. The first build is deliberately vulnerable.
The second is the same API with six fixes, and it differs from the first only in
the lines that matter.

The point of the project is the review, not the app: find the flaw, prove it with
evidence, fix it, then prove the fix holds.

## Findings

| ID | Finding | CIA impact | OWASP API Top 10 | Vulnerable build | Fixed build |
|---|---|---|---|---|---|
| V1 | Read another customer's account | Confidentiality | API1 BOLA | HTTP 200, Bob's balance returned | HTTP 403 |
| V2 | Move money out of another customer's account | Integrity | API1 BOLA | HTTP 200, 1,000 cents left Bob | HTTP 403, 0 cents moved |
| V3 | Two concurrent transfers spend one balance twice | Integrity | API6 Business flows | 2 x 200, 509,000 cents created | 200 + 400, 0 cents created |
| V4 | Customer reaches an admin endpoint | Integrity | API5 BFLA | HTTP 200, 500,000 cents minted | HTTP 403, 0 cents |
| V5 | Replayed transfer moves the money twice | Integrity | API6 Business flows | 2 transfers, 2,000 cents debited | same transfer id, 1,000 cents |
| V6 | Passwords stored as unsalted SHA-256 | Confidentiality | API8 Misconfiguration | hash equals plain SHA-256 | bcrypt, per-password salt |

Full output: `evidence/vulnerable_run.txt` and `evidence/fixed_run.txt`.

## The six findings

### V1: broken object level authorization on account read

The endpoint authenticates the caller and then never asks whether the object
belongs to them. Alice's token fetched `/accounts/acct_bob_main` and got Bob's
balance.

**Fix (F1).** Compare the account's `user_id` to the caller, and allow admins.
Not-yours returns 403 rather than 404 here because the account ids are not
secrets; if they were, 404 would leak less.

### V2: broken object level authorization on transfer source

The same gap on the write path, which is far worse. The transfer endpoint took
`from_account` from the request body and never checked ownership, so any
customer could debit any other customer's account.

**Fix (F2).** Load the source account and require `src.user_id == caller`.

### V3: double spend through a read-then-write race

The vulnerable code reads the balance, decides, sleeps while it does its
"processing", then writes back `balance - amount`. Two requests that arrive
together both read the same balance, both pass the check, and both write. The
counterparty is credited twice while the source is only debited once: money is
created out of nothing.

Reproduced with two threads, both transferring the full balance. Both returned
200. 509,000 cents were debited and 1,018,000 credited.

**Fix (F3).** Make the check and the debit one statement:

```sql
UPDATE accounts SET balance_cents = balance_cents - ?
 WHERE id = ? AND balance_cents >= ?
```

`rowcount` then tells you whether the debit happened. Wrapped in
`BEGIN IMMEDIATE` so SQLite takes the write lock before the read. The same
pattern in Postgres is `SELECT ... FOR UPDATE` or a conditional update with a
`RETURNING` clause.

### V4: broken function level authorization

`/admin/refund` required a valid token and nothing else. Any logged-in customer
could credit any account by any amount. Alice minted 500,000 cents.

**Fix (F4).** Check the caller's role before the handler runs, ideally as a
dependency on the whole router rather than a line inside each handler.

### V5: replay

The API accepted an `Idempotency-Key` header, stored it, and never looked at it
again. The same request sent twice moved the money twice. This is how a client
retry after a timeout becomes a double charge.

**Fix (F5).** A unique index on the key, checked inside the same transaction as
the transfer. A repeat returns the original transfer instead of creating a new
one. The database enforces it, not the application, so two concurrent retries
cannot both slip through.

### V6: password storage

Passwords were hashed with plain SHA-256. That is fast, unsalted and
deterministic: identical passwords produce identical hashes, and a GPU tries
billions of candidates per second.

**Fix (F6).** bcrypt with a per-password salt and a work factor of 12.

Hashing is not encryption. A hash is one way by design, which is what you want
for a password: you never need to recover it, only to check a candidate against
it. Encryption is reversible by design, which is exactly what you do not want,
because the key becomes the thing worth stealing. AES is the right tool for data
you must read back, and the wrong tool for passwords, because it is fast and
reversible.

## Run it

```bash
pip install -r requirements.txt

python3 demo/run_demo.py --app vuln     # six checks, six confirmed
python3 demo/run_demo.py --app fixed    # six checks, all blocked
```

The demo starts its own server on 127.0.0.1, seeds a fresh database, runs the
checks and shuts the server down. Nothing leaves the machine and no third party
is involved.

## Reading the code

```bash
diff app/vuln_app.py app/fixed_app.py
```

Every change is marked `Vn` in the vulnerable build and `Fn` in the fixed one,
so the diff is the review.

## What I would do next

1. Rate-limit authentication and add lockout with exponential backoff.
2. Add a double-entry ledger table so a transfer cannot exist without balanced
   entries, instead of relying on two updates in one transaction.
3. Replace the demo HMAC token with short-lived signed tokens plus refresh
   rotation.
4. Add authorization tests to CI so a future change that removes an ownership
   check fails the build.
