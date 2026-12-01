from __future__ import annotations

import time
from cryptography.hazmat.primitives.asymmetric import ec

from crypto_utils import (
    compute_key_fingerprint,
    export_public_key_pem,
    generate_and_save_keypair,
    load_private_key,
    load_public_key,
    sign_record,
    verify_dns_response,
)


def make_valid_response(priv_key, pub_pem, fingerprint, now_ts):
    name = "www.example.com"
    rtype = "A"
    addr = "192.168.1.10"
    valid_from = now_ts - 10
    valid_until = now_ts + 290
    tx_id = "tx_12345"
    nonce = "nonce_abcdef"

    sig = sign_record(priv_key, name, rtype, addr, fingerprint, valid_from, valid_until)
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": tx_id,
        "nonce": nonce,
        "name": name,
        "record_type": rtype,
        "address": addr,
        "ttl": 60,
        "key_id": fingerprint,
        "public_key": pub_pem,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "signature": sig,
        "status": "SUCCESS",
    }


def main() -> None:
    now_ts = int(time.time())
    generate_and_save_keypair("keys/test_priv.pem", "keys/test_pub.pem")

    priv_key = load_private_key("keys/test_priv.pem")
    pub_key = load_public_key("keys/test_pub.pem")
    pub_pem = export_public_key_pem(pub_key)
    trusted_fp = compute_key_fingerprint(pub_key)

    # 1. Valid signature
    valid_resp = make_valid_response(priv_key, pub_pem, trusted_fp, now_ts)
    ok, msg = verify_dns_response(valid_resp, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[1. Valid Response] -> {ok} ({msg})")
    assert ok

    # 2. Modified IP address (tampered record)
    tampered_ip = dict(valid_resp, address="10.0.0.99")
    ok, msg = verify_dns_response(tampered_ip, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[2. Tampered IP] -> {ok} ({msg})")
    assert not ok

    # 3. Modified domain name
    tampered_name = dict(valid_resp, name="evil.example.com")
    ok, msg = verify_dns_response(tampered_name, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[3. Tampered Domain] -> {ok} ({msg})")
    assert not ok

    # 4. Wrong / substituted public key
    other_priv = ec.generate_private_key(ec.SECP256R1())
    other_pub_pem = export_public_key_pem(other_priv.public_key())
    wrong_key_resp = dict(valid_resp, public_key=other_pub_pem)
    ok, msg = verify_dns_response(wrong_key_resp, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[4. Key Substitution] -> {ok} ({msg})")
    assert not ok

    # 5. Corrupted signature
    bad_sig = dict(valid_resp, signature="AAAA" + valid_resp["signature"][4:])
    ok, msg = verify_dns_response(bad_sig, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[5. Corrupted Signature] -> {ok} ({msg})")
    assert not ok

    # 6. Stale / expired signature
    expired_resp = dict(valid_resp, valid_until=now_ts - 1)
    ok, msg = verify_dns_response(expired_resp, "tx_12345", "nonce_abcdef", trusted_fp, now_ts)
    print(f"[6. Stale / Expired Signature] -> {ok} ({msg})")
    assert not ok

    # 7. Replayed / wrong nonce
    ok, msg = verify_dns_response(valid_resp, "tx_12345", "wrong_nonce", trusted_fp, now_ts)
    print(f"[7. Nonce / Replay Mismatch] -> {ok} ({msg})")
    assert not ok

    print("\nAll security & validation tests passed!")


if __name__ == "__main__":
    main()
