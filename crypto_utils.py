from __future__ import annotations

import base64
import hashlib
import os
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_and_save_keypair(private_key_path: str, public_key_path: str) -> None:
    os.makedirs(os.path.dirname(private_key_path) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(public_key_path) or ".", exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(private_key_path, "wb") as f:
        f.write(private_pem)
    with open(public_key_path, "wb") as f:
        f.write(public_pem)


def load_private_key(private_key_path: str):
    with open(private_key_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(public_key_path: str):
    with open(public_key_path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_public_key_from_pem_str(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


def export_public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def compute_key_fingerprint(public_key) -> str:
    der_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der_bytes).hexdigest()


def canonicalize_record(
    name: str,
    record_type: str,
    rdata: str,
    key_id: str,
    valid_from: int,
    valid_until: int,
) -> bytes:
    canonical_str = (
        f"{name.strip()}|{record_type.strip().upper()}|{rdata.strip()}|"
        f"{key_id.strip()}|{int(valid_from)}|{int(valid_until)}"
    )
    return canonical_str.encode("utf-8")


def sign_record(
    private_key,
    name: str,
    record_type: str,
    rdata: str,
    key_id: str,
    valid_from: int,
    valid_until: int,
) -> str:
    canonical_bytes = canonicalize_record(
        name=name,
        record_type=record_type,
        rdata=rdata,
        key_id=key_id,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    signature_bytes = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature_bytes).decode("utf-8")


def verify_dns_response(
    response: dict,
    expected_tx_id: str,
    expected_nonce: str,
    trusted_fingerprint: str,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    if now_ts is None:
        now_ts = int(time.time())

    if response.get("status") != "SUCCESS":
        return False, f"Server returned non-success status: {response.get('status')}"

    if response.get("transaction_id") != expected_tx_id:
        return False, "Transaction ID mismatch"

    if response.get("nonce") != expected_nonce:
        return False, "Nonce mismatch (possible replay or spoofed response)"

    public_key_pem = response.get("public_key")
    if not public_key_pem:
        return False, "Missing public key in response"

    try:
        resp_pub_key = load_public_key_from_pem_str(public_key_pem)
    except Exception as exc:
        return False, f"Invalid public key format: {exc}"

    actual_fingerprint = compute_key_fingerprint(resp_pub_key)
    if actual_fingerprint != trusted_fingerprint:
        return False, "Trust anchor mismatch: public key fingerprint is not trusted"

    key_id = response.get("key_id", "")
    if key_id != actual_fingerprint:
        return False, "Key ID does not match public key fingerprint"

    try:
        valid_from = int(response["valid_from"])
        valid_until = int(response["valid_until"])
    except (KeyError, TypeError, ValueError):
        return False, "Missing or invalid signature validity timestamps"

    if now_ts < valid_from:
        return False, "Signature is not yet valid (inception time in future)"
    if now_ts > valid_until:
        return False, "Signature has expired (stale response)"

    sig_b64 = response.get("signature")
    if not sig_b64:
        return False, "Missing digital signature"

    try:
        signature_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False, "Signature is not valid base64"

    name = response.get("name", "")
    record_type = response.get("record_type", "")
    rdata = response.get("address", "")

    canonical_bytes = canonicalize_record(
        name=name,
        record_type=record_type,
        rdata=rdata,
        key_id=key_id,
        valid_from=valid_from,
        valid_until=valid_until,
    )

    try:
        resp_pub_key.verify(signature_bytes, canonical_bytes, ec.ECDSA(hashes.SHA256()))
    except Exception:
        return False, "Digital signature verification failed (record or signature tampered)"

    return True, "VALID"
