from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import struct
import time

from crypto_utils import compute_key_fingerprint, load_public_key, verify_dns_response

HOST = "127.0.0.1"
PORT = 5353
DEFAULT_PUBLIC_KEY_PATH = "keys/server_public.pem"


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


def load_trust_anchor_fingerprint(fingerprint_arg: str | None, pub_key_path: str) -> str:
    if fingerprint_arg:
        return fingerprint_arg.strip().lower()
    env_fp = os.environ.get("DNS_TRUST_ANCHOR_FINGERPRINT", "").strip().lower()
    if env_fp:
        return env_fp
    pub_key = load_public_key(pub_key_path)
    return compute_key_fingerprint(pub_key)


def query_dns(name: str, record_type: str, trusted_fingerprint: str, host: str = HOST, port: int = PORT) -> None:
    tx_id = secrets.token_hex(6)
    nonce = secrets.token_hex(8)

    query = {
        "type": "DNS_QUERY",
        "transaction_id": tx_id,
        "name": name.strip(),
        "record_type": record_type.strip().upper(),
        "nonce": nonce,
    }

    with socket.create_connection((host, port), timeout=5.0) as sock:
        send_msg(sock, query)
        response = recv_msg(sock)

    if response is None:
        print("[REJECTED] Empty response from server.")
        return

    if response.get("type") == "DNS_ERROR" or response.get("status") != "SUCCESS":
        print(f"[REJECTED / SERVER ERROR] {response.get('error', 'Unknown server error')}")
        return

    is_valid, reason = verify_dns_response(
        response=response,
        expected_tx_id=tx_id,
        expected_nonce=nonce,
        trusted_fingerprint=trusted_fingerprint,
        now_ts=int(time.time()),
    )

    if is_valid:
        print(
            f"[VERIFIED] {response['name']} ({response['record_type']}) -> {response['address']} "
            f"(TTL={response.get('ttl')}s, status={reason})"
        )
    else:
        print(f"[REJECTED - UNTRUSTED RESPONSE] Reason: {reason}")


def main() -> None:
    parser = argparse.ArgumentParser(description="DNSSEC Simulation Client")
    parser.add_argument("--name", help="Domain name to query, e.g., www.example.com")
    parser.add_argument("--type", default="A", dest="record_type", help="Record type (default: A)")
    parser.add_argument("--fingerprint", help="Trusted SHA-256 public key fingerprint (trust anchor)")
    parser.add_argument("--pubkey", default=DEFAULT_PUBLIC_KEY_PATH, help="Fallback public key path to derive trust anchor")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()

    trusted_fp = load_trust_anchor_fingerprint(args.fingerprint, args.pubkey)

    if args.name:
        query_dns(args.name, args.record_type, trusted_fp, args.host, args.port)
        return

    print("Interactive DNS Client started. Type 'exit' or 'quit' to stop.")
    print("Example query format: www.example.com A")
    while True:
        try:
            line = input("dns> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting client.")
            break
        if not line:
            continue
        if line.lower() in {"exit", "quit"}:
            break
        parts = line.split()
        q_name = parts[0]
        q_type = parts[1] if len(parts) > 1 else "A"
        query_dns(q_name, q_type, trusted_fp, args.host, args.port)


if __name__ == "__main__":
    main()
