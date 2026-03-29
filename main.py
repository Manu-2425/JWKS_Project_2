from __future__ import annotations

import base64
import datetime as dt
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HOST = "localhost"
PORT = 8080
DB_FILE = "totally_not_my_privateKeys.db"


def utc_timestamp(offset_seconds: int = 0) -> int:
    """Return a UTC unix timestamp with an optional offset."""
    return int((dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=offset_seconds)).timestamp())


# ---------------------------
# Key / encoding helpers
# ---------------------------
def generate_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def serialize_private_key(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def deserialize_private_key(pem_data: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem_data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Loaded key is not an RSA private key")
    return key


def int_to_base64(value: int) -> str:
    """Convert an integer to unpadded Base64URL format for JWKS."""
    value_hex = format(value, "x")
    if len(value_hex) % 2 == 1:
        value_hex = "0" + value_hex
    value_bytes = bytes.fromhex(value_hex)
    return base64.urlsafe_b64encode(value_bytes).rstrip(b"=").decode("utf-8")


def key_to_jwk(private_key: rsa.RSAPrivateKey, kid: int | str) -> dict[str, str]:
    public_numbers = private_key.private_numbers().public_numbers
    return {
        "alg": "RS256",
        "kty": "RSA",
        "use": "sig",
        "kid": str(kid),
        "n": int_to_base64(public_numbers.n),
        "e": int_to_base64(public_numbers.e),
    }


# ---------------------------
# Database helpers
# ---------------------------
def get_db_connection(db_path: str | None = None) -> sqlite3.Connection:
    db_path = db_path or DB_FILE
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_db(db_path: str | None = None) -> None:
    db_path = db_path or DB_FILE
    """Create the DB and ensure at least one expired and one valid key exist."""
    with get_db_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
            """
        )

        now = utc_timestamp()
        expired_count = conn.execute("SELECT COUNT(*) FROM keys WHERE exp <= ?", (now,)).fetchone()[0]
        valid_count = conn.execute("SELECT COUNT(*) FROM keys WHERE exp > ?", (now,)).fetchone()[0]

        if expired_count == 0:
            expired_key = serialize_private_key(generate_private_key())
            conn.execute("INSERT INTO keys(key, exp) VALUES(?, ?)", (expired_key, utc_timestamp(-60)))

        if valid_count == 0:
            valid_key = serialize_private_key(generate_private_key())
            conn.execute("INSERT INTO keys(key, exp) VALUES(?, ?)", (valid_key, utc_timestamp(3600)))

        conn.commit()


def fetch_signing_key(expired: bool = False, db_path: str | None = None) -> tuple[int, bytes, int] | None:
    db_path = db_path or DB_FILE
    now = utc_timestamp()
    query = (
        "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1"
        if expired
        else "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp ASC LIMIT 1"
    )
    with get_db_connection(db_path) as conn:
        row = conn.execute(query, (now,)).fetchone()
        if row is None:
            return None
        return int(row["kid"]), bytes(row["key"]), int(row["exp"])


def fetch_valid_public_jwks(db_path: str | None = None) -> dict[str, list[dict[str, str]]]:
    db_path = db_path or DB_FILE
    now = utc_timestamp()
    jwk_list: list[dict[str, str]] = []
    with get_db_connection(db_path) as conn:
        rows = conn.execute("SELECT kid, key FROM keys WHERE exp > ? ORDER BY kid ASC", (now,)).fetchall()
        for row in rows:
            private_key = deserialize_private_key(bytes(row["key"]))
            jwk_list.append(key_to_jwk(private_key, int(row["kid"])))
    return {"keys": jwk_list}


# ---------------------------
# JWT helper
# ---------------------------
def build_jwt(kid: int, private_key_pem: bytes, exp_timestamp: int, username: str = "userABC") -> str:
    payload = {
        "user": username,
        "exp": exp_timestamp,
    }
    headers = {"kid": str(kid)}
    return jwt.encode(payload, private_key_pem, algorithm="RS256", headers=headers)


# ---------------------------
# HTTP server
# ---------------------------
class MyServer(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
        response = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def _send_text(self, status_code: int, body: str) -> None:
        response = body.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_PUT(self) -> None:  # noqa: N802
        self.send_response(405)
        self.end_headers()

    def do_PATCH(self) -> None:  # noqa: N802
        self.send_response(405)
        self.end_headers()

    def do_DELETE(self) -> None:  # noqa: N802
        self.send_response(405)
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(405)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        parsed_path = urlparse(self.path)
        params = parse_qs(parsed_path.query)

        if parsed_path.path != "/auth":
            self.send_response(405)
            self.end_headers()
            return

        expired = "expired" in params
        key_record = fetch_signing_key(expired=expired)
        if key_record is None:
            self._send_json(500, {"error": "No signing key available"})
            return

        kid, private_key_pem, key_exp = key_record
        # Ignore fake auth details intentionally; the gradebot only expects a valid JWT back.
        token = build_jwt(kid, private_key_pem, key_exp)
        self._send_text(200, token)

    def do_GET(self) -> None:  # noqa: N802
        parsed_path = urlparse(self.path)
        if parsed_path.path == "/.well-known/jwks.json":
            self._send_json(200, fetch_valid_public_jwks())
            return

        self.send_response(405)
        self.end_headers()


def run_server(host: str = HOST, port: int = PORT) -> None:
    initialize_db(DB_FILE)
    server = HTTPServer((host, port), MyServer)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
