# JWKS Server Project 2 (SQLite-backed)

This version extends the basic JWKS server by storing RSA private keys in SQLite.

## Features
- SQLite database file: `totally_not_my_privateKeys.db`
- Table schema:
  ```sql
  CREATE TABLE IF NOT EXISTS keys(
      kid INTEGER PRIMARY KEY AUTOINCREMENT,
      key BLOB NOT NULL,
      exp INTEGER NOT NULL
  )
  ```
- Creates one expired key and one valid key automatically
- `POST /auth` returns a JWT signed with:
  - a valid key by default
  - an expired key when `?expired=1` is present
- `GET /.well-known/jwks.json` returns all valid public keys as JWKS
- Uses parameterized SQLite queries to avoid SQL injection

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
```bash
python3 main.py
```

Server runs on `http://localhost:8080`

## Test
```bash
pytest --cov=main --cov-report=term-missing
```

## Notes
- The server intentionally mocks authentication for the gradebot.
- The DB file is created in the current working directory so the test client can see it.
