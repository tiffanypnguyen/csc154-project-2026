from __future__ import annotations

import json
import os
import socket
import struct
import threading
import time

from crypto_utils import (
    compute_key_fingerprint,
    export_public_key_pem,
    generate_and_save_keypair,
    load_private_key,
    load_public_key,
    sign_record,
)

HOST = "127.0.0.1"
PORT = 5353
PRIVATE_KEY_PATH = "keys/server_private.pem"
PUBLIC_KEY_PATH = "keys/server_public.pem"
TTL_SECONDS = 60
VALIDITY_WINDOW_SECONDS = 300

DNS_RECORDS = {
    ("www.example.com", "A"): "192.168.1.10",
    ("mail.example.com", "A"): "192.168.1.20",
}

SUPPORTED_TYPES = {"A"}


def send_msg(conn: socket.socket, payload: dict) -> None:
    raw = json.dumps(payload).encode("utf-8")
    header = struct.pack("!I", len(raw))
    conn.sendall(header + raw)


def recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(conn: socket.socket) -> dict | None:
    header = recv_exact(conn, 4)
    if not header:
        return None
    (msg_len,) = struct.unpack("!I", header)
    if msg_len <= 0 or msg_len > 1_000_000:
        raise ValueError(f"Invalid message length: {msg_len}")
    raw = recv_exact(conn, msg_len)
    if raw is None:
        return None
    return json.loads(raw.decode("utf-8"))


def init_keys():
    if not (os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH)):
        generate_and_save_keypair(PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)
    priv_key = load_private_key(PRIVATE_KEY_PATH)
    pub_key = load_public_key(PUBLIC_KEY_PATH)
    fingerprint = compute_key_fingerprint(pub_key)
    pub_pem = export_public_key_pem(pub_key)
    return priv_key, pub_pem, fingerprint


def handle_query(query: dict, priv_key, pub_pem: str, fingerprint: str) -> dict:
    msg_type = query.get("type")
    tx_id = query.get("transaction_id", "")
    name = str(query.get("name", "")).strip()
    record_type = str(query.get("record_type", "")).strip().upper()
    nonce = query.get("nonce", "")

    if msg_type != "DNS_QUERY" or not tx_id or not name or not record_type or not nonce:
        return {
            "type": "DNS_ERROR",
            "transaction_id": tx_id,
            "nonce": nonce,
            "question": {"name": name, "record_type": record_type},
            "status": "ERROR",
            "error": "Malformed DNS_QUERY message",
        }

    if record_type not in SUPPORTED_TYPES:
        return {
            "type": "DNS_ERROR",
            "transaction_id": tx_id,
            "nonce": nonce,
            "question": {"name": name, "record_type": record_type},
            "status": "ERROR",
            "error": f"Unsupported record type: {record_type}",
        }

    address = DNS_RECORDS.get((name, record_type))
    if address is None:
        return {
            "type": "DNS_ERROR",
            "transaction_id": tx_id,
            "nonce": nonce,
            "question": {"name": name, "record_type": record_type},
            "status": "ERROR",
            "error": f"Unknown domain name: {name}",
        }

    now_ts = int(time.time())
    valid_from = now_ts
    valid_until = now_ts + VALIDITY_WINDOW_SECONDS

    signature_b64 = sign_record(
        private_key=priv_key,
        name=name,
        record_type=record_type,
        rdata=address,
        key_id=fingerprint,
        valid_from=valid_from,
        valid_until=valid_until,
    )

    return {
        "type": "DNS_RESPONSE",
        "transaction_id": tx_id,
        "nonce": nonce,
        "question": {"name": name, "record_type": record_type},
        "name": name,
        "record_type": record_type,
        "address": address,
        "ttl": TTL_SECONDS,
        "key_id": fingerprint,
        "public_key": pub_pem,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "signature": signature_b64,
        "status": "SUCCESS",
    }


def client_thread(conn: socket.socket, addr, priv_key, pub_pem: str, fingerprint: str) -> None:
    with conn:
        try:
            query = recv_msg(conn)
            if query is None:
                return
            print(
                f"[QUERY] from={addr} tx_id={query.get('transaction_id')} "
                f"name={query.get('name')} type={query.get('record_type')} nonce={query.get('nonce')}"
            )
            response = handle_query(query, priv_key, pub_pem, fingerprint)
            safe_resp_summary = {k: v for k, v in response.items() if k != "public_key"}
            print(f"[RESPONSE] to={addr} status={response.get('status')} summary={safe_resp_summary}")
            send_msg(conn, response)
        except Exception as exc:
            print(f"[ERROR] handling client {addr}: {exc}")


def main() -> None:
    priv_key, pub_pem, fingerprint = init_keys()
    print(f"Authoritative DNS Server starting on {HOST}:{PORT}")
    print(f"Trusted Public Key Fingerprint (key_id): {fingerprint}")
    print("Loaded records:")
    for (name, rtype), ip in DNS_RECORDS.items():
        print(f"  {name} | {rtype} | {ip}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=client_thread,
                args=(conn, addr, priv_key, pub_pem, fingerprint),
                daemon=True,
            )
            t.start()


if __name__ == "__main__":
    main()
