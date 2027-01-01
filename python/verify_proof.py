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
import re
import struct
import sys
from datetime import datetime, timedelta, timezone

SIGN_PAYLOAD_SCHEME_LEGACY = "bolt/v1-binary48"
SIGN_PAYLOAD_SCHEME_CHAINED = "bolt/v1-binary48+chain-v1"
ROOT_PAYLOAD_LABEL_V1 = b"bolt-audit-root/v1"
EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)

_RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
PROOF_BUNDLE_VERSION = 1


def decode_strict_hex(value: object, expected_bytes: int | None = None) -> bytes | None:
    """Decode hex without tolerating whitespace, prefixes, or wrong lengths."""
    if not isinstance(value, str) or not value or not _HEX_RE.fullmatch(value):
        return None
    if len(value) % 2 != 0:
        return None
    if expected_bytes is not None and len(value) != expected_bytes * 2:
        return None
    return bytes.fromhex(value)


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def load_bundle_json(text: str) -> dict:
    data = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError("proof bundle root must be a JSON object")
    return data


def parse_rfc3339_utc(iso_str: str) -> tuple[datetime, int, bool]:
    """Parse RFC 3339 timestamp with lowercase t/z, leap seconds (:60), and <=9 fractional digits.

    Returns `(utc_dt_without_subsec, subsec_nanos, is_leap_second)`.
    """
    if not isinstance(iso_str, str):
        raise ValueError(f"timestamp must be a string, got {type(iso_str).__name__}")
    m = _RFC3339_RE.match(iso_str)
    if not m:
        raise ValueError(f"invalid RFC 3339 timestamp: {iso_str!r}")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac_str = m.group(7) or ""
    if len(frac_str) > 9:
        raise ValueError(
            f"timestamp {iso_str!r} has {len(frac_str)} fractional-second digits (max 9 for nanoseconds)"
        )
    frac_ns = int((frac_str + "000000000")[:9])
    tz_str = m.group(8)
    if tz_str in ("Z", "z"):
        tz = timezone.utc
    else:
        sign = 1 if tz_str[0] == "+" else -1
        tz_h, tz_m = int(tz_str[1:3]), int(tz_str[4:6])
        if tz_h > 23 or tz_m > 59:
            raise ValueError(f"invalid timezone offset in timestamp: {iso_str!r}")
        tz = timezone(timedelta(minutes=sign * (tz_h * 60 + tz_m)))

    is_leap = second == 60
    if is_leap:
        # RFC 3339 permits :60 only at UTC 23:59:60 (minute 59 in UTC after offset conversion).
        dt_base = datetime(year, month, day, hour, minute, 59, tzinfo=tz).astimezone(timezone.utc)
        if dt_base.minute != 59:
            raise ValueError(f"leap second only valid at minute 59 in UTC: {iso_str!r}")
        return dt_base, frac_ns, True

    dt_utc = datetime(year, month, day, hour, minute, second, tzinfo=tz).astimezone(timezone.utc)
    return dt_utc, frac_ns, False


def fmt_nanos_utc(iso_str: str) -> str:
    dt_utc, frac_ns, is_leap = parse_rfc3339_utc(iso_str)
    if is_leap:
        base = dt_utc.strftime("%Y-%m-%dT%H:%M:60")
        return f"{base}.{frac_ns:09d}Z"
    return f"{dt_utc.strftime('%Y-%m-%dT%H:%M:%S')}.{frac_ns:09d}Z"


def to_unix_micros_and_nanos(iso_str: str) -> tuple[int, int]:
    dt_utc, frac_ns, is_leap = parse_rfc3339_utc(iso_str)
    delta = dt_utc - EPOCH_UTC
    whole_secs = delta.days * 86_400 + delta.seconds
    if is_leap:
        # Follow POSIX/chrono convention: 23:59:60 maps to 00:00:00 next second in Unix epoch.
        whole_secs += 1
    return whole_secs * 1_000_000 + (frac_ns // 1_000), frac_ns


def to_unix_micros(iso_str: str) -> int:
    us, _ = to_unix_micros_and_nanos(iso_str)
    return us


def to_unix_nanos(iso_str: str) -> int:
    dt_utc, frac_ns, is_leap = parse_rfc3339_utc(iso_str)
    delta = dt_utc - EPOCH_UTC
    whole_secs = delta.days * 86_400 + delta.seconds
    if is_leap:
        whole_secs += 1
    return whole_secs * 1_000_000_000 + frac_ns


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


def root_sign_payload(
    root_bytes: bytes,
    start_us: int,
    end_us: int,
    link: tuple[bytes, int] | None,
) -> bytes:
    if link is None:
        return root_bytes + struct.pack(">qq", start_us, end_us)
    prev_root_bytes, seal_seq = link
    return (
        ROOT_PAYLOAD_LABEL_V1
        + root_bytes
        + struct.pack(">qq", start_us, end_us)
        + prev_root_bytes
        + struct.pack(">Q", seal_seq)
    )


def parse_root_link(root: dict) -> tuple[tuple[bytes, int] | None, str | None]:
    has_seq = root.get("seal_seq") is not None
    has_prev = root.get("prev_root_hex") is not None
    if not has_seq and not has_prev:
        return None, None
    if has_seq != has_prev:
        return None, "seal_seq and prev_root_hex must be both present or both absent"
    seq = root["seal_seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        return None, f"seal_seq {seq!r} is not a positive sequence number"
    prev_bytes = decode_strict_hex(root.get("prev_root_hex"), 32)
    if prev_bytes is None:
        return None, "prev_root_hex is not 32 bytes of hex"
    return (prev_bytes, seq), None


_ED25519_FIELD_PRIME = (1 << 255) - 19
_ED25519_SMALL_ORDER_POINTS = frozenset({
    # All 8 canonical Ed25519 torsion points (orders 1, 2, 4, 8):
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
})


def is_weak_ed25519_pubkey(pubkey_bytes: bytes) -> bool:
    """Return True if pubkey_bytes is malformed, non-canonical, or small-order."""
    if len(pubkey_bytes) != 32:
        return True
    y = int.from_bytes(pubkey_bytes, "little") & ((1 << 255) - 1)
    if y >= _ED25519_FIELD_PRIME:
        return True
    # Mask the sign bit so non-canonical sign=1 encodings of x=0 torsion points are rejected too.
    canonical = pubkey_bytes[:31] + bytes([pubkey_bytes[31] & 0x7F])
    return canonical in _ED25519_SMALL_ORDER_POINTS


def verify_ed25519(pubkey_bytes: bytes, sig_bytes: bytes, msg: bytes) -> str:
    if is_weak_ed25519_pubkey(pubkey_bytes):
        return "UNSUPPORTED (Ed25519 verifying key is weak or non-canonical)"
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
            return "UNSUPPORTED (no Ed25519 library installed; install cryptography or pynacl)"


def verify_bundle(
    bundle: dict,
    pk: bytes | None = None,
    require_genesis: bool = False,
) -> tuple[int, dict]:
    events = bundle["events"]
    roots = bundle["roots"]
    scheme = bundle.get("sign_payload_scheme", SIGN_PAYLOAD_SCHEME_LEGACY)
    chained_scheme = scheme == SIGN_PAYLOAD_SCHEME_CHAINED
    scheme_ok = chained_scheme or scheme == SIGN_PAYLOAD_SCHEME_LEGACY

    # 1. Re-hash events and check hash domain versions.
    unsupported_versions: list[int] = []
    recomputed: list[bytes] = []
    for e in events:
        hv = e.get("hash_version", 1)
        if not isinstance(hv, int) or isinstance(hv, bool) or hv not in (1, 2, 3):
            if hv not in unsupported_versions:
                unsupported_versions.append(hv)
            recomputed.append(b"\xff" * 32)
            continue
        recomputed.append(canonical_event_hash(e, hv))

    if unsupported_versions:
        return 7, {
            "verdict": "unsupported_hash_domain",
            "unsupported_hash_versions": unsupported_versions,
            "summary": f"unsupported hash domain version(s): {unsupported_versions}",
        }

    # 2. Bundle digest over carried hashes + event_hash_hex / envelope consistency checks.
    expected_digest = bundle.get("sha256_of_event_hashes")
    expected_digest_bytes = decode_strict_hex(expected_digest, 32)
    event_hash_mismatches = 0
    if expected_digest_bytes is None or expected_digest != expected_digest.lower():
        digest_ok = False
    else:
        digest_ok = True
        raw_parts = []
        for idx, e in enumerate(events):
            raw_hex = e.get("event_hash_hex")
            b = decode_strict_hex(raw_hex, 32)
            if b is None:
                digest_ok = False
                event_hash_mismatches += 1
                continue
            if raw_hex != recomputed[idx].hex():
                event_hash_mismatches += 1
            raw_parts.append(b)
        if digest_ok:
            digest_ok = hashlib.sha256(b"".join(raw_parts)).hexdigest() == expected_digest

    # Also catch event_hash_hex mismatches even when expected_digest was invalid/missing.
    if expected_digest_bytes is None or expected_digest != expected_digest.lower():
        for idx, e in enumerate(events):
            raw_hex = e.get("event_hash_hex")
            if decode_strict_hex(raw_hex, 32) is None or raw_hex != recomputed[idx].hex():
                event_hash_mismatches += 1

    # 3. Validate bundle range & envelope/event consistency (matching Rust).
    bundle_version = bundle.get("version")
    n_events_field = bundle.get("n_events")
    has_named_roots = bool(roots) and all(isinstance(r.get("id"), str) and r.get("id") for r in roots)
    events_sealed_consistent = all(
        not (e.get("merkle_root_id") is not None and e.get("sealed") is not True)
        and not (e.get("sealed") is True and e.get("merkle_root_id") is None and has_named_roots)
        for e in events
    )
    envelope_ok = (
        isinstance(bundle_version, int)
        and not isinstance(bundle_version, bool)
        and bundle_version == PROOF_BUNDLE_VERSION
        and isinstance(n_events_field, int)
        and not isinstance(n_events_field, bool)
        and n_events_field == len(events)
        and events_sealed_consistent
    )
    integrity_ok = True
    bundle_range = bundle.get("range")
    if not (isinstance(bundle_range, dict) and "from" in bundle_range and "to" in bundle_range):
        raise ValueError("bundle must include a 'range' object with 'from' and 'to' timestamps")
    range_from_ns = to_unix_nanos(bundle_range["from"])
    range_to_ns = to_unix_nanos(bundle_range["to"])
    if range_from_ns > range_to_ns:
        integrity_ok = False

    # 4. Per-root checks (coverage, Merkle, signature, sub-microsecond window edges).
    chain_findings: list[dict] = []
    unattested_tolerated = 0
    coverage_ok = True
    signatures_ok = pk is not None and len(roots) > 0
    conclusive_sig_failed = False
    root_results: list[dict] = []

    root_windows: list[tuple[dict, int, int, tuple[bytes, int] | None]] = []
    windows_ns: list[tuple[int, int, str, str]] = []
    root_ids = {r.get("id") for r in roots if r.get("id")}
    all_roots_ordered = True

    for r in roots:
        start_us, start_ns = to_unix_micros_and_nanos(r["start"])
        end_us, end_ns = to_unix_micros_and_nanos(r["end"])
        start_ns_total = to_unix_nanos(r["start"])
        end_ns_total = to_unix_nanos(r["end"])
        windows_ns.append((start_ns_total, end_ns_total, r["start"], r["end"]))
        if start_ns_total > end_ns_total:
            integrity_ok = False
            all_roots_ordered = False
        if start_ns % 1_000 != 0:
            chain_findings.append({
                "kind": "sub_microsecond_root_window",
                "root_id": r.get("id", ""),
                "field": "start",
                "nanos": start_ns,
            })
        if end_ns % 1_000 != 0:
            chain_findings.append({
                "kind": "sub_microsecond_root_window",
                "root_id": r.get("id", ""),
                "field": "end",
                "nanos": end_ns,
            })
        link, link_err = parse_root_link(r)
        if link_err is not None:
            chain_findings.append({
                "kind": "malformed_link",
                "root_id": r.get("id", ""),
                "detail": link_err,
            })
        root_windows.append((r, start_us, end_us, link))

        rid = r.get("id") or ""
        subset_leaves = [
            recomputed[idx]
            for idx, e in enumerate(events)
            if rid and e.get("merkle_root_id") == rid
        ]
        leaves_used = len(subset_leaves)
        derived = merkle_root(subset_leaves).hex()
        merkle_ok = derived == r.get("root_hex")

        carried_root = decode_strict_hex(r.get("root_hex"), 32)
        if carried_root is None:
            integrity_ok = False

        claimed = r.get("event_count", 0)
        if not isinstance(claimed, int) or isinstance(claimed, bool) or claimed <= 0:
            coverage = "unknown"
            coverage_ok = False
            conclusive = True
        elif leaves_used == claimed:
            coverage = "complete"
            conclusive = True
        elif leaves_used < claimed:
            coverage = "truncated"
            coverage_ok = False
            conclusive = False
        else:
            coverage = "excess"
            coverage_ok = False
            conclusive = True

        if not merkle_ok and conclusive:
            integrity_ok = False

        if pk is None:
            sig_status = "NOT_CHECKED"
        elif not scheme_ok:
            sig_status = f"UNSUPPORTED (unknown sign_payload_scheme {scheme!r})"
        elif r.get("seal_seq") is not None and not chained_scheme:
            sig_status = "UNSUPPORTED (chained root in legacy scheme bundle)"
        elif chained_scheme and not str(r.get("kid", "")).strip():
            sig_status = "UNSUPPORTED (root is missing signing key id)"
        elif link_err is not None:
            sig_status = f"UNSUPPORTED ({link_err})"
        elif carried_root is None:
            sig_status = "UNSUPPORTED (root_hex is not 32 bytes of hex)"
        else:
            sig_bytes = decode_strict_hex(r.get("signature_hex"), 64)
            if sig_bytes is None:
                sig_status = "UNSUPPORTED (signature_hex must be 64 bytes of hex)"
            elif len(pk) != 32:
                sig_status = "UNSUPPORTED (Ed25519 requires 32-byte key and 64-byte signature)"
            else:
                try:
                    # Always verify over the carried root_hex, independent of
                    # leaf re-derivation and unsigned event_count coverage.
                    payload = root_sign_payload(carried_root, start_us, end_us, link)
                    sig_status = verify_ed25519(pk, sig_bytes, payload)
                except Exception as exc:
                    sig_status = f"INVALID ({exc})"

        if sig_status != "VALID":
            signatures_ok = False
            if pk is not None:
                conclusive_sig_failed = True

        root_results.append({
            "merkle_ok": merkle_ok,
            "leaves_used": leaves_used,
            "event_count_claimed": max(0, claimed) if isinstance(claimed, int) else 0,
            "coverage": coverage,
            "signature": sig_status,
        })

    # 5. Event-to-root structural checks (mirroring Rust `chain_findings()`).
    seen_root_ids: set[str] = set()
    for r in roots:
        rid = r.get("id")
        if isinstance(rid, str) and rid:
            if rid in seen_root_ids:
                chain_findings.append({"kind": "duplicate_root_id", "root_id": rid})
            else:
                seen_root_ids.add(rid)

    for idx, e in enumerate(events):
        rid = e.get("merkle_root_id")
        if rid is not None:
            if rid not in root_ids:
                chain_findings.append({
                    "kind": "orphan_event",
                    "index": idx,
                    "merkle_root_id": rid,
                })
        else:
            ev_us = to_unix_micros(e["at"])
            tolerate = False
            finding = False
            in_any_window = False
            for r, start_us, end_us, _ in root_windows:
                if start_us <= ev_us < end_us:
                    in_any_window = True
                    if r.get("seal_seq") is None:
                        tolerate = True
                    else:
                        finding = True
            if finding:
                chain_findings.append({"kind": "unsealed_in_sealed_range", "index": idx})
            elif tolerate:
                unattested_tolerated += 1
            elif roots and not in_any_window:
                chain_findings.append({"kind": "unsealed_outside_sealed_range", "index": idx})

    # 6. Contiguous range coverage + chained root sequence, prev_root, window gaps/overlaps, and legacy cutoff.
    if roots and all_roots_ordered and range_from_ns <= range_to_ns:
        windows_ns.sort(key=lambda w: (w[0], w[1]))
        covered_from_ns, covered_end_ns, covered_from_str, covered_to_str = windows_ns[0]
        has_gap = False
        for w_start_ns, w_end_ns, _, w_end_str in windows_ns[1:]:
            if w_start_ns > covered_end_ns:
                has_gap = True
                break
            if w_end_ns > covered_end_ns:
                covered_end_ns = w_end_ns
                covered_to_str = w_end_str
        if has_gap or covered_from_ns > range_from_ns or covered_end_ns < range_to_ns:
            chain_findings.append({
                "kind": "range_uncovered",
                "range_from": bundle_range["from"],
                "range_to": bundle_range["to"],
                "covered_from": covered_from_str,
                "covered_to": covered_to_str,
            })

    legacy = [(r, s, e) for r, s, e, l in root_windows if l is None and parse_root_link(r)[1] is None]
    chained = [(r, s, e, l) for r, s, e, l in root_windows if l is not None]
    if chained:
        chained.sort(key=lambda item: item[3][1])
        first_r, first_s, first_e, (first_prev, first_seq) = chained[0]
        anchor = None
        if first_seq == 1 and first_prev != b"\x00" * 32:
            for lr, ls, le in legacy:
                try:
                    if bytes.fromhex(lr.get("root_hex", "")) == first_prev:
                        anchor = (lr, ls, le)
                        break
                except ValueError:
                    pass
        legacy_cutoff = anchor[2] if anchor is not None else first_s
        for lr, ls, le in legacy:
            if le > legacy_cutoff:
                chain_findings.append({"kind": "legacy_root_after_chain", "root_id": lr.get("id", "")})

        if (legacy or require_genesis) and first_seq != 1:
            chain_findings.append({"kind": "seq_gap", "expected": 1, "found": first_seq})
        elif first_seq == 1 and first_prev != b"\x00" * 32 and anchor is None:
            chain_findings.append({"kind": "prev_root_mismatch", "seal_seq": 1})

        covered_to = anchor[2] if anchor is not None else (max((le for _, _, le in legacy), default=None))
        chained_to = None
        prev_item = None
        for r, s, e, (prev_bytes, seq) in chained:
            if chained_to is not None and s < chained_to:
                chain_findings.append({"kind": "window_overlap", "seal_seq": seq})
            chained_to = e if chained_to is None else max(chained_to, e)
            if prev_item is not None:
                pr, _, _, (_, pseq) = prev_item
                if seq == pseq:
                    chain_findings.append({"kind": "duplicate_seq", "seal_seq": seq})
                elif seq != pseq + 1:
                    chain_findings.append({"kind": "seq_gap", "expected": pseq + 1, "found": seq})
                else:
                    try:
                        expected_prev = bytes.fromhex(pr.get("root_hex", ""))
                    except ValueError:
                        expected_prev = None
                    if expected_prev != prev_bytes:
                        chain_findings.append({"kind": "prev_root_mismatch", "seal_seq": seq})
            if covered_to is not None and s > covered_to:
                chain_findings.append({"kind": "window_gap", "seal_seq": seq})
            covered_to = e if covered_to is None else max(covered_to, e)
            prev_item = (r, s, e, (prev_bytes, seq))

    non_tampering = {"unsealed_in_sealed_range", "unsealed_outside_sealed_range"}
    chain_tampered = any(f["kind"] not in non_tampering for f in chain_findings)
    leaves_total = sum(rr["leaves_used"] for rr in root_results)
    attested_event_count = sum(
        1 for e in events if isinstance(e.get("merkle_root_id"), str) and e.get("merkle_root_id") in root_ids
    )
    has_unattested_leaves = bool(roots) and attested_event_count < len(events)

    if not roots and not chain_tampered:
        code, verdict = 6, "unsealed"
    elif not integrity_ok:
        code, verdict = 2, "integrity_failed"
    elif chain_tampered:
        code, verdict = 8, "chain_broken"
    elif conclusive_sig_failed:
        code, verdict = 3, "signature_failed"
    elif not coverage_ok:
        code, verdict = 4, "incomplete"
    elif pk is not None and not signatures_ok:
        code, verdict = 3, "signature_failed"
    elif not digest_ok:
        code, verdict = 9, "bundle_digest_mismatch"
    elif not envelope_ok or event_hash_mismatches > 0:
        code, verdict = 2, "integrity_failed"
    elif chain_findings:
        code, verdict = 10, "unattested_events"
    elif pk is None:
        code, verdict = 5, "verified_unsigned"
    elif unattested_tolerated > 0:
        code, verdict = 11, "verified_with_unattested"
    elif has_unattested_leaves:
        code, verdict = 10, "unattested_events"
    else:
        code, verdict = 0, "verified"

    if leaves_total < len(events):
        summary = (
            f"{len(events)} events ({leaves_total} attested across {len(roots)} sealed root(s), "
            f"{len(events) - leaves_total} unattested): {verdict}"
        )
    else:
        summary = f"{len(events)} events across {len(roots)} sealed root(s): {verdict}"

    return code, {
        "verdict": verdict,
        "events_total": len(events),
        "event_hash_mismatches": event_hash_mismatches,
        "leaves_attested": leaves_total,
        "roots_total": len(roots),
        "root_results": root_results,
        "chain_findings": chain_findings,
        "unattested_tolerated": unattested_tolerated,
        "bundle_digest_ok": digest_ok,
        "coverage_ok": coverage_ok,
        "integrity_ok": integrity_ok,
        "signatures_ok": signatures_ok,
        "summary": summary,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--pubkey-file")
    ap.add_argument(
        "--require-genesis",
        action="store_true",
        help="Require chained roots to start at seal_seq 1 (reject mid-chain slices).",
    )
    args = ap.parse_args()

    try:
        with open(args.bundle, encoding="utf-8") as fh:
            bundle = load_bundle_json(fh.read())
        pk = None
        if args.pubkey_file:
            pk_hex = open(args.pubkey_file, encoding="utf-8").read().strip()
            pk = decode_strict_hex(pk_hex, 32)
            if pk is None:
                raise ValueError("pubkey file must contain 32 bytes of hex")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        code, report = verify_bundle(bundle, pk, require_genesis=args.require_genesis)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    for i, rr in enumerate(report.get("root_results", []), 1):
        print(
            f"root {i}: merkle={'PASS' if rr['merkle_ok'] else 'FAIL'} "
            f"coverage={rr['coverage']} leaves={rr['leaves_used']}/{rr['event_count_claimed']} "
            f"sig={rr['signature']}"
        )
    print(f"verdict: {report['verdict']} — {report['summary']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
