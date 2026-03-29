import json
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import main


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    db_path = tmp_path / "totally_not_my_privateKeys.db"
    monkeypatch.setattr(main, "DB_FILE", str(db_path))
    main.initialize_db(str(db_path))
    return db_path


def test_initialize_db_creates_file_and_required_rows(temp_db):
    assert temp_db.exists()
    with main.get_db_connection(str(temp_db)) as conn:
        rows = conn.execute("SELECT kid, key, exp FROM keys ORDER BY kid").fetchall()
    assert len(rows) >= 2
    now = main.utc_timestamp()
    assert any(row["exp"] <= now for row in rows)
    assert any(row["exp"] > now for row in rows)


def test_int_to_base64_returns_string():
    assert main.int_to_base64(65537) == "AQAB"


def test_serialize_and_deserialize_roundtrip():
    key = main.generate_private_key()
    pem = main.serialize_private_key(key)
    loaded = main.deserialize_private_key(pem)
    assert isinstance(loaded, rsa.RSAPrivateKey)


def test_fetch_signing_keys(temp_db):
    valid = main.fetch_signing_key(expired=False, db_path=str(temp_db))
    expired = main.fetch_signing_key(expired=True, db_path=str(temp_db))
    assert valid is not None
    assert expired is not None
    assert valid[2] > main.utc_timestamp()
    assert expired[2] <= main.utc_timestamp()


def test_fetch_valid_public_jwks_only_returns_unexpired_keys(temp_db):
    jwks = main.fetch_valid_public_jwks(str(temp_db))
    assert "keys" in jwks
    assert len(jwks["keys"]) >= 1
    for key in jwks["keys"]:
        assert key["kty"] == "RSA"
        assert key["use"] == "sig"
        assert key["alg"] == "RS256"
        assert "kid" in key and "n" in key and "e" in key


def test_build_jwt_contains_expected_kid_and_user(temp_db):
    kid, pem, exp = main.fetch_signing_key(expired=False, db_path=str(temp_db))
    token = main.build_jwt(kid, pem, exp)
    header = jwt.get_unverified_header(token)
    payload = jwt.decode(token, options={"verify_signature": False})
    assert header["kid"] == str(kid)
    assert payload["user"] == "userABC"


@pytest.fixture()
def running_server(temp_db, monkeypatch):
    monkeypatch.setattr(main, "HOST", "127.0.0.1")
    monkeypatch.setattr(main, "PORT", 8765)
    server = main.HTTPServer((main.HOST, main.PORT), main.MyServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)
    yield (main.HOST, main.PORT)
    server.shutdown()
    server.server_close()
    thread.join(timeout=1)


def test_get_jwks_endpoint(running_server):
    host, port = running_server
    conn = HTTPConnection(host, port)
    conn.request("GET", "/.well-known/jwks.json")
    response = conn.getresponse()
    body = response.read().decode()
    data = json.loads(body)
    assert response.status == 200
    assert "keys" in data
    assert len(data["keys"]) >= 1


def test_post_auth_returns_jwt(running_server):
    host, port = running_server
    conn = HTTPConnection(host, port)
    conn.request("POST", "/auth")
    response = conn.getresponse()
    token = response.read().decode()
    payload = jwt.decode(token, options={"verify_signature": False})
    assert response.status == 200
    assert payload["user"] == "userABC"


def test_post_auth_expired_returns_expired_jwt(running_server):
    host, port = running_server
    conn = HTTPConnection(host, port)
    conn.request("POST", "/auth?expired=1")
    response = conn.getresponse()
    token = response.read().decode()
    payload = jwt.decode(token, options={"verify_signature": False})
    assert response.status == 200
    assert payload["exp"] <= main.utc_timestamp()


def test_unsupported_methods_return_405(running_server):
    host, port = running_server
    conn = HTTPConnection(host, port)
    conn.request("PUT", "/auth")
    response = conn.getresponse()
    assert response.status == 405


def test_unknown_get_returns_405(running_server):
    host, port = running_server
    conn = HTTPConnection(host, port)
    conn.request("GET", "/")
    response = conn.getresponse()
    assert response.status == 405
