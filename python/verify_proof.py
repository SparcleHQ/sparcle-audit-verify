#!/usr/bin/env python3
"""Independent reference verifier for Sparcle audit proof bundles (Boltex / Aeira / Gateway).

Reads only the bundle JSON and optional out-of-band 32-byte Ed25519 public key (hex).
No database, no KMS, no network access.

Hash domains (matching `sparcle-audit-proof` byte-for-byte):
  V1 (8 fields):  action, at, decision, principal, reason, resource, tenant_id, trace_id
  V2 (10 fields): + lawful_basis, purpose
  V3 (12 fields): + policy_version, serving_region
Merkle tree: RFC 6962-style domain separation (leaf=0x00, node=0x01; odd node promoted).
"""
import argparse
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone


def fmt_nanos_utc(iso_str: str) -> str:
    s = iso_str.replace("Z", "+00:00")
    frac = 0
    if "." in s:
        head, tail = s.split(".", 1)
        tz_pos = max(tail.find("+"), tail.find("-"))
        fstr, tz = (tail[:tz_pos], tail[tz_pos:]) if tz_pos >= 0 else (tail, "+00:00")
        frac = int((fstr + "000000000")[:9])
        dt = datetime.fromisoformat(head + tz).astimezone(timezone.utc)
    else:
        dt = datetime.fromisoformat(s).astimezone(timezone.utc)
    return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac:09d}Z"


def to_unix_micros(iso_str: str) -> int:
    s = iso_str.replace("Z", "+00:00")
    dt = datetime.fromisoformat(s).astimezone(timezone.utc)
    return int(round(dt.timestamp() * 1_000_000))


def canonical_event_hash(ev: dict, hash_version: int) -> bytes:
    at = fmt_nanos_utc(ev["at"])
    obj = {
        "action": ev["action"],
        "at": at,
        "decision": ev["decision"],
        "principal": ev["principal"],
        "reason": ev.get("reason"),
        "resource": ev["resource"],
        "tenant_id": ev["tenant_id"],
        "trace_id": ev.get("trace_id"),
    }
    if hash_version >= 2:
        obj["lawful_basis"] = ev.get("lawful_basis")
        obj["purpose"] = ev.get("purpose")
    if hash_version >= 3:
        obj["policy_version"] = ev.get("policy_version")
        obj["serving_region"] = ev.get("serving_region")
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return b"\x00" * 32
    layer = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer) - 1, 2):
            nxt.append(hashlib.sha256(b"\x01" + layer[i] + layer[i + 1]).digest())
        if len(layer) % 2 == 1:
            nxt.append(layer[-1])
        layer = nxt
    return layer[0]


def verify_ed25519(pubkey_bytes: bytes, sig_bytes: bytes, msg: bytes) -> str:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pubkey_bytes).verify(sig_bytes, msg)
        return "VALID"
    except ImportError:
        try:
            from nacl.signing import VerifyKey
            VerifyKey(pubkey_bytes).verify(msg, sig_bytes)
            return "VALID"
        except ImportError:
            return "SKIPPED (install `cryptography` or `pynacl` for Ed25519 signature check)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--pubkey-file")
    args = ap.parse_args()

    bundle = json.load(open(args.bundle, encoding="utf-8"))
    pk = bytes.fromhex(open(args.pubkey_file, encoding="utf-8").read().strip()) if args.pubkey_file else None
    events = bundle["events"]
    roots = bundle["roots"]
    ok = True

    if "sha256_of_event_hashes" in bundle:
        raw_hashes = b"".join(bytes.fromhex(e["event_hash_hex"]) for e in events)
        digest_raw = hashlib.sha256(raw_hashes).hexdigest()
        if digest_raw != bundle["sha256_of_event_hashes"]:
            print(f"bundle digest check: MISMATCH (expected {bundle['sha256_of_event_hashes'][:16]}...)")
            ok = False

    for i, root in enumerate(roots, 1):
        start_us = to_unix_micros(root["start"])
        end_us = to_unix_micros(root["end"])
        rid = root.get("id")
        if rid and any("merkle_root_id" in e for e in events):
            subset = [e for e in events if e.get("merkle_root_id") == rid]
        else:
            subset = [e for e in events if start_us <= to_unix_micros(e["at"]) < end_us]
        leaves = []
        versions = set()
        for e in subset:
            hv = int(e.get("hash_version", root.get("hash_version", 1)))
            if hv not in (1, 2, 3):
                print(f"root {i}: UNSUPPORTED hash_version={hv}")
                return 7
            versions.add(hv)
            leaves.append(canonical_event_hash(e, hv))
        derived = merkle_root(leaves).hex()
        merkle_ok = derived == root["root_hex"]
        sig_status = "NOT_CHECKED"
        if pk is not None and merkle_ok:
            root_bytes = bytes.fromhex(root["root_hex"])
            if "signature_hex" in root:
                sig_bytes = bytes.fromhex(root["signature_hex"])
            elif isinstance(root.get("signature"), list):
                sig_bytes = bytes(root["signature"])
            else:
                sig_bytes = bytes.fromhex(root["signature"])
            payload = root_bytes + struct.pack(">qq", start_us, end_us)
            try:
                sig_status = verify_ed25519(pk, sig_bytes, payload)
            except Exception as exc:
                sig_status = f"INVALID ({exc})"
                ok = False
        if not merkle_ok:
            ok = False
        vlabel = ",".join(f"v{v}" for v in sorted(versions)) or "v?"
        print(f"root {i} ({vlabel}): merkle={'PASS' if merkle_ok else 'FAIL'} leaves={len(leaves)} sig={sig_status}")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
