#!/usr/bin/env python3
"""Regression tests for python/verify_proof.py."""
import builtins
import copy
import hashlib
import json
import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import verify_proof as vp  # noqa: E402


GOLDEN_BUNDLE = ROOT / "testdata" / "golden_main_bundle.json"
GOLDEN_PUBKEY = ROOT / "testdata" / "golden_main_bundle.pubkey"


def load_golden() -> tuple[dict, bytes]:
    bundle = vp.load_bundle_json(GOLDEN_BUNDLE.read_text(encoding="utf-8"))
    pk = bytes.fromhex(GOLDEN_PUBKEY.read_text(encoding="utf-8").strip())
    return bundle, pk


def recompute_digest(bundle: dict) -> None:
    raw = b"".join(bytes.fromhex(e["event_hash_hex"]) for e in bundle["events"])
    bundle["sha256_of_event_hashes"] = hashlib.sha256(raw).hexdigest()
    bundle["n_events"] = len(bundle["events"])


def has_ed25519_backend() -> bool:
    try:
        import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401
        return True
    except ImportError:
        try:
            import nacl.signing  # noqa: F401
            return True
        except ImportError:
            return False


HAS_ED25519 = has_ed25519_backend()


class VerifyProofParityTests(unittest.TestCase):
    def test_golden_bundle_verifies_with_and_without_key(self) -> None:
        bundle, pk = load_golden()
        code_unsigned, report_unsigned = vp.verify_bundle(bundle, None)
        self.assertEqual(code_unsigned, 5, report_unsigned)
        self.assertEqual(report_unsigned["verdict"], "verified_unsigned")

        code, report = vp.verify_bundle(bundle, pk)
        if HAS_ED25519:
            self.assertEqual(code, 0, report)
            self.assertEqual(report["verdict"], "verified")
        else:
            self.assertEqual(code, 3, report)
            self.assertEqual(report["verdict"], "signature_failed")
            self.assertIn("UNSUPPORTED", report["root_results"][0]["signature"])

    def test_unattested_event_outside_every_window_never_verifies(self) -> None:
        bundle, pk = load_golden()
        ev = copy.deepcopy(bundle["events"][-1])
        ev["at"] = "2026-10-30T00:00:00.000000Z"
        ev["action"] = "outside"
        ev["sealed"] = False
        ev["merkle_root_id"] = None
        ev["event_hash_hex"] = vp.canonical_event_hash(ev, ev["hash_version"]).hex()
        bundle["events"].append(ev)
        recompute_digest(bundle)

        code, report = vp.verify_bundle(bundle, pk if HAS_ED25519 else None)
        self.assertEqual(code, 10, report)
        self.assertEqual(report["verdict"], "unattested_events")
        self.assertIn("unattested", report["summary"])
        self.assertTrue(
            any(f["kind"] == "unsealed_outside_sealed_range" for f in report["chain_findings"])
        )

    def test_event_count_coverage_enforced(self) -> None:
        bundle, pk = load_golden()
        bundle["roots"][0]["event_count"] = 99
        code, report = vp.verify_bundle(bundle, pk if HAS_ED25519 else None)
        self.assertEqual(code, 4, report)
        self.assertEqual(report["verdict"], "incomplete")
        self.assertFalse(report["coverage_ok"])

    def test_duplicate_json_keys_rejected(self) -> None:
        raw = '{"version":1,"version":2,"events":[],"roots":[]}'
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            vp.load_bundle_json(raw)

    def test_rfc3339_lowercase_t_z_and_leap_second(self) -> None:
        formatted = vp.fmt_nanos_utc("2026-10-25t13:14:50.301364z")
        self.assertEqual(formatted, "2026-10-25T13:14:50.301364000Z")
        leap = vp.fmt_nanos_utc("2016-12-31t23:59:60.5z")
        self.assertEqual(leap, "2016-12-31T23:59:60.500000000Z")
        us, ns = vp.to_unix_micros_and_nanos("2016-12-31T23:59:60.000001Z")
        self.assertEqual(ns, 1_000)
        self.assertGreater(us, 0)

    def test_more_than_9_fractional_digits_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "fractional-second digits"):
            vp.parse_rfc3339_utc("2026-10-25T13:14:50.1234567891Z")

    def test_sub_microsecond_root_window_edge_rejected(self) -> None:
        bundle, pk = load_golden()
        bundle["roots"][0]["end"] = "2026-10-26T13:14:50.301364042Z"
        code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 8, report)
        self.assertEqual(report["verdict"], "chain_broken")
        self.assertTrue(
            any(f["kind"] == "sub_microsecond_root_window" for f in report["chain_findings"])
        )

    def test_chained_scheme_seq_gap_window_gap_and_overlap(self) -> None:
        bundle, pk = load_golden()
        bundle["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_CHAINED
        r0, r1 = bundle["roots"][0], bundle["roots"][1]
        r0["seal_seq"] = 1
        r0["prev_root_hex"] = "00" * 32
        r1["seal_seq"] = 3  # seq gap
        r1["prev_root_hex"] = "ff" * 32  # wrong prev
        r1["start"] = "2026-10-26T13:14:40.000000Z"  # overlap with r0 end
        code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 8, report)
        kinds = {f["kind"] for f in report["chain_findings"]}
        self.assertIn("seq_gap", kinds)
        self.assertIn("window_overlap", kinds)

        # Window gap check
        r1["seal_seq"] = 2
        r1["prev_root_hex"] = r0["root_hex"]
        r1["start"] = "2026-10-26T14:00:00.000000Z"
        r1["end"] = "2026-10-26T15:00:00.000000Z"
        code2, report2 = vp.verify_bundle(bundle, pk)
        self.assertEqual(code2, 8, report2)
        self.assertIn("window_gap", {f["kind"] for f in report2["chain_findings"]})

    def test_chained_root_rejected_under_legacy_scheme(self) -> None:
        bundle, pk = load_golden()
        bundle["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_LEGACY
        bundle["roots"][0]["seal_seq"] = 1
        bundle["roots"][0]["prev_root_hex"] = "00" * 32
        code, report = vp.verify_bundle(bundle, pk)
        self.assertNotEqual(code, 0, report)
        self.assertIn("UNSUPPORTED", report["root_results"][0]["signature"])

    def test_chained_root_sign_payload_matches_spec(self) -> None:
        root_b = b"\x11" * 32
        prev_b = b"\x22" * 32
        payload = vp.root_sign_payload(root_b, 100, 200, (prev_b, 7))
        self.assertTrue(payload.startswith(b"bolt-audit-root/v1"))
        self.assertEqual(len(payload), len(b"bolt-audit-root/v1") + 32 + 16 + 32 + 8)

    def test_cli_golden_vector_and_duplicate_keys(self) -> None:
        code = vp.main_args if hasattr(vp, "main_args") else None
        self.assertIsNone(code)
        # Ensure JSON serialized without duplicate keys round-trips cleanly.
        text = GOLDEN_BUNDLE.read_text(encoding="utf-8")
        self.assertEqual(json.loads(text)["n_events"], vp.load_bundle_json(text)["n_events"])

    def test_missing_ed25519_backend_fails_closed(self) -> None:
        bundle, pk = load_golden()
        real_import = builtins.__import__

        def block_ed25519(name, *args, **kwargs):
            if name.startswith("cryptography") or name.startswith("nacl"):
                raise ImportError(f"blocked {name}")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=block_ed25519):
            code, report = vp.verify_bundle(bundle, pk)
            self.assertEqual(code, 3, report)
            self.assertEqual(report["verdict"], "signature_failed")
            self.assertFalse(report["signatures_ok"])
            self.assertIn("UNSUPPORTED", report["root_results"][0]["signature"])

            # Forged signature must also fail closed, never return 0.
            forged = copy.deepcopy(bundle)
            forged["roots"][0]["signature_hex"] = "aa" * 64
            f_code, f_report = vp.verify_bundle(forged, pk)
            self.assertEqual(f_code, 3, f_report)
            self.assertEqual(f_report["verdict"], "signature_failed")

            # Unsigned verification still returns 5.
            u_code, u_report = vp.verify_bundle(bundle, None)
            self.assertEqual(u_code, 5, u_report)
            self.assertEqual(u_report["verdict"], "verified_unsigned")

            # Missing Ed25519 backend must still return exit 3 even when all roots are truncated.
            trunc = copy.deepcopy(bundle)
            for r in trunc["roots"]:
                r["event_count"] = 99
            t_code, t_report = vp.verify_bundle(trunc, pk)
            self.assertEqual(t_code, 3, t_report)
            self.assertEqual(t_report["verdict"], "signature_failed")
            self.assertFalse(t_report["signatures_ok"])

    def test_dropping_legacy_anchor_fails_with_original_and_rewritten_range(self) -> None:
        bundle, _ = load_golden()
        bundle["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_CHAINED
        bundle["roots"][0]["seal_seq"] = 1
        bundle["roots"][0]["prev_root_hex"] = "ab" * 32  # points at dropped legacy anchor
        bundle["roots"][1]["seal_seq"] = 2
        bundle["roots"][1]["prev_root_hex"] = bundle["roots"][0]["root_hex"]

        # Rewritten range starts at seq 1: prev_root_mismatch must still fire.
        code, report = vp.verify_bundle(bundle, None)
        self.assertEqual(code, 8, report)
        self.assertEqual(report["verdict"], "chain_broken")
        self.assertIn("prev_root_mismatch", {f["kind"] for f in report["chain_findings"]})

        # Original wider range: both prev_root_mismatch and range_uncovered fire.
        bundle["range"]["from"] = "2026-10-24T00:00:00.000000Z"
        code2, report2 = vp.verify_bundle(bundle, None)
        self.assertEqual(code2, 8, report2)
        kinds2 = {f["kind"] for f in report2["chain_findings"]}
        self.assertIn("prev_root_mismatch", kinds2)
        self.assertIn("range_uncovered", kinds2)

    def test_dropping_prefix_or_suffix_root_with_original_range_fails(self) -> None:
        # Prefix omission: drop first root, keep original range.
        bundle, pk = load_golden()
        drop_id = bundle["roots"][0]["id"]
        bundle["roots"] = bundle["roots"][1:]
        bundle["events"] = [e for e in bundle["events"] if e.get("merkle_root_id") != drop_id]
        recompute_digest(bundle)
        code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 8, report)
        self.assertEqual(report["verdict"], "chain_broken")
        self.assertIn("range_uncovered", {f["kind"] for f in report["chain_findings"]})

        # Suffix omission: drop last root, keep original range.
        bundle2, pk2 = load_golden()
        drop_last = bundle2["roots"][-1]["id"]
        bundle2["roots"] = bundle2["roots"][:-1]
        bundle2["events"] = [e for e in bundle2["events"] if e.get("merkle_root_id") != drop_last]
        recompute_digest(bundle2)
        code2, report2 = vp.verify_bundle(bundle2, pk2)
        self.assertEqual(code2, 8, report2)
        self.assertEqual(report2["verdict"], "chain_broken")
        self.assertIn("range_uncovered", {f["kind"] for f in report2["chain_findings"]})

    def test_missing_range_when_roots_exist_fails_closed(self) -> None:
        bundle, pk = load_golden()
        del bundle["range"]
        with self.assertRaisesRegex(ValueError, "range"):
            vp.verify_bundle(bundle, pk)

        # Empty-roots bundle without `range` must also fail closed (matching Rust exit 1).
        empty = copy.deepcopy(bundle)
        empty["roots"] = []
        empty["events"] = []
        with self.assertRaisesRegex(ValueError, "range"):
            vp.verify_bundle(empty, None)

    def test_inverted_root_window_does_not_emit_bogus_range_uncovered(self) -> None:
        bundle, _ = load_golden()
        r0 = bundle["roots"][0]
        r0["start"], r0["end"] = r0["end"], r0["start"]
        code, report = vp.verify_bundle(bundle, None)
        self.assertEqual(code, 2, report)
        self.assertEqual(report["verdict"], "integrity_failed")
        self.assertNotIn("range_uncovered", {f["kind"] for f in report["chain_findings"]})

    def test_partial_slice_allowed_by_default_and_rejected_with_require_genesis(self) -> None:
        bundle, _ = load_golden()
        bundle["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_CHAINED
        r0, r1 = bundle["roots"][0], bundle["roots"][1]
        r0["seal_seq"] = 2
        r0["prev_root_hex"] = "cd" * 32
        r1["seal_seq"] = 3
        r1["prev_root_hex"] = r0["root_hex"]

        # Unsigned check (golden sigs are legacy-scheme) verifies chain cleanly by default.
        code, report = vp.verify_bundle(bundle, None)
        self.assertEqual(code, 5, report)
        self.assertEqual(report["verdict"], "verified_unsigned")
        self.assertEqual(report["chain_findings"], [])

        # With require_genesis=True, starting at seq 2 is rejected as seq_gap.
        code2, report2 = vp.verify_bundle(bundle, None, require_genesis=True)
        self.assertEqual(code2, 8, report2)
        self.assertEqual(report2["verdict"], "chain_broken")
        self.assertTrue(
            any(f["kind"] == "seq_gap" and f["expected"] == 1 and f["found"] == 2
                for f in report2["chain_findings"])
        )

    def test_v3_serving_region_and_policy_version_mutation_fails(self) -> None:
        # 1. Populated V3 fields: intact passes, isolated mutations fail.
        bundle, _ = load_golden()
        ev = bundle["events"][0]
        ev["hash_version"] = 3
        ev["serving_region"] = "us-west-2"
        ev["policy_version"] = "pol-v42"
        ev["event_hash_hex"] = vp.canonical_event_hash(ev, 3).hex()
        leaves = [bytes.fromhex(e["event_hash_hex"]) for e in bundle["events"] if e["merkle_root_id"] == bundle["roots"][0]["id"]]
        bundle["roots"][0]["root_hex"] = vp.merkle_root(leaves).hex()
        recompute_digest(bundle)

        code_ok, report_ok = vp.verify_bundle(bundle, None)
        self.assertEqual(code_ok, 5, report_ok)
        self.assertTrue(report_ok["integrity_ok"])

        bad_region = copy.deepcopy(bundle)
        bad_region["events"][0]["serving_region"] = "eu-central-1"
        self.assertEqual(vp.verify_bundle(bad_region, None)[0], 2)

        bad_policy = copy.deepcopy(bundle)
        bad_policy["events"][0]["policy_version"] = "pol-v99"
        self.assertEqual(vp.verify_bundle(bad_policy, None)[0], 2)

        # 2. Null-sealed V3 event: isolated mutations fail.
        null_b, _ = load_golden()
        nev = null_b["events"][0]
        nev["hash_version"] = 3
        nev.pop("serving_region", None)
        nev.pop("policy_version", None)
        nev["event_hash_hex"] = vp.canonical_event_hash(nev, 3).hex()
        nleaves = [bytes.fromhex(e["event_hash_hex"]) for e in null_b["events"] if e["merkle_root_id"] == null_b["roots"][0]["id"]]
        null_b["roots"][0]["root_hex"] = vp.merkle_root(nleaves).hex()
        recompute_digest(null_b)
        self.assertEqual(vp.verify_bundle(null_b, None)[0], 5)

        nr = copy.deepcopy(null_b)
        nr["events"][0]["serving_region"] = "ap-southeast-1"
        self.assertEqual(vp.verify_bundle(nr, None)[0], 2)

        np = copy.deepcopy(null_b)
        np["events"][0]["policy_version"] = "pol-tampered"
        self.assertEqual(vp.verify_bundle(np, None)[0], 2)

    def test_weak_and_non_canonical_ed25519_pubkeys_rejected(self) -> None:
        weak_keys = [
            "01" + "00" * 31,  # order 1 (identity)
            "01" + "00" * 30 + "80",  # order 1 (non-canonical sign=1 encoding of x=0)
            "ec" + "ff" * 30 + "7f",  # order 2
            "ec" + "ff" * 31,  # order 2 (non-canonical sign=1 encoding of x=0)
            "00" * 32,  # order 4 (all-zero)
            "00" * 31 + "80",  # order 4 (negative zero)
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
            "ed" + "ff" * 30 + "7f",  # non-canonical y = 2^255 - 19
            "ee" + "ff" * 30 + "7f",  # non-canonical y = 2^255 - 18
        ]
        for key_hex in weak_keys:
            bundle, _ = load_golden()
            code, report = vp.verify_bundle(bundle, bytes.fromhex(key_hex))
            self.assertEqual(code, 3, (key_hex, report))
            self.assertEqual(report["verdict"], "signature_failed", (key_hex, report))
            self.assertFalse(report["signatures_ok"], key_hex)
            self.assertIn("weak", report["root_results"][0]["signature"].lower(), key_hex)

        # Even with truncated roots, a weak public key must fail closed with exit 3.
        trunc, _ = load_golden()
        for r in trunc["roots"]:
            r["event_count"] = 99
        code, report = vp.verify_bundle(trunc, b"\x00" * 32)
        self.assertEqual(code, 3, report)
        self.assertEqual(report["verdict"], "signature_failed")
        self.assertFalse(report["signatures_ok"])
        self.assertIn("weak", report["root_results"][0]["signature"].lower())

    def test_missing_or_empty_sha256_of_event_hashes_fails_closed(self) -> None:
        # Completely omitted field.
        missing, _ = load_golden()
        del missing["sha256_of_event_hashes"]
        code, report = vp.verify_bundle(missing, None)
        self.assertEqual(code, 9, report)
        self.assertEqual(report["verdict"], "bundle_digest_mismatch")
        self.assertFalse(report["bundle_digest_ok"])

        # Null, empty string, and non-string values.
        for bad_val in (None, "", 12345):
            bundle, _ = load_golden()
            bundle["sha256_of_event_hashes"] = bad_val
            code, report = vp.verify_bundle(bundle, None)
            self.assertEqual(code, 9, (bad_val, report))
            self.assertEqual(report["verdict"], "bundle_digest_mismatch", (bad_val, report))
            self.assertFalse(report["bundle_digest_ok"], bad_val)

    def test_deleted_interior_legacy_root_fails_range_uncovered(self) -> None:
        base, _ = load_golden()
        r_mid = copy.deepcopy(base["roots"][0])
        r_mid["id"] = "mid-legacy-root"
        r_mid["start"] = "2026-10-26T13:14:50.301364Z"
        r_mid["end"] = "2026-10-26T13:14:51.301364Z"
        mid_ev = copy.deepcopy(base["events"][0])
        mid_ev["at"] = "2026-10-26T13:14:50.500000Z"
        mid_ev["action"] = "middle"
        mid_ev["merkle_root_id"] = r_mid["id"]
        mid_ev["event_hash_hex"] = vp.canonical_event_hash(mid_ev, mid_ev["hash_version"]).hex()
        r_mid["root_hex"] = vp.merkle_root([bytes.fromhex(mid_ev["event_hash_hex"])]).hex()
        r_mid["event_count"] = 1

        # Shift original root 2 forward to keep all 3 legacy roots contiguous.
        base["roots"][1]["start"] = r_mid["end"]
        base["roots"][1]["end"] = "2026-10-26T13:14:52.301364Z"
        base["roots"].insert(1, r_mid)
        base["events"].append(mid_ev)
        base["range"]["to"] = base["roots"][2]["end"]
        recompute_digest(base)

        code_ok, report_ok = vp.verify_bundle(base, None)
        self.assertEqual(code_ok, 5, report_ok)
        self.assertEqual(report_ok["verdict"], "verified_unsigned")

        # Delete the interior legacy root and its event while preserving outer range.
        stripped = copy.deepcopy(base)
        drop_id = stripped["roots"].pop(1)["id"]
        stripped["events"] = [e for e in stripped["events"] if e.get("merkle_root_id") != drop_id]
        recompute_digest(stripped)

        code, report = vp.verify_bundle(stripped, None)
        self.assertEqual(code, 8, report)
        self.assertEqual(report["verdict"], "chain_broken")
        self.assertTrue(
            any(
                f["kind"] == "range_uncovered"
                and f["covered_from"] == stripped["roots"][0]["start"]
                and f["covered_to"] == stripped["roots"][0]["end"]
                for f in report["chain_findings"]
            ),
            report["chain_findings"],
        )

    def test_carried_root_hex_verified_and_malformed_fails_closed(self) -> None:
        # 1. Forged signature + bumped event_count must stay exit 3 (signature_failed),
        #    and verify_ed25519 must receive the carried root_hex bytes (not derived).
        bundle, pk = load_golden()
        bundle["roots"][0]["event_count"] += 5
        bundle["roots"][0]["root_hex"] = "42" * 32
        seen_msgs: list[bytes] = []

        def fake_invalid(_pk: bytes, _sig: bytes, msg: bytes) -> str:
            seen_msgs.append(msg)
            return "INVALID (forged)"

        with mock.patch.object(vp, "verify_ed25519", side_effect=fake_invalid):
            code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 3, report)
        self.assertEqual(report["verdict"], "signature_failed")
        self.assertFalse(report["coverage_ok"])
        self.assertFalse(report["signatures_ok"])
        self.assertTrue(seen_msgs[0].startswith(bytes.fromhex("42" * 32)))

        # 2. Genuinely truncated export whose carried root_hex passes signature verification
        #    must still report exit 4 (incomplete).
        trunc, pk_t = load_golden()
        trunc["events"].pop()
        recompute_digest(trunc)
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            code_t, report_t = vp.verify_bundle(trunc, pk_t)
        self.assertEqual(code_t, 4, report_t)
        self.assertEqual(report_t["verdict"], "incomplete")
        self.assertTrue(report_t["integrity_ok"])
        self.assertTrue(report_t["signatures_ok"])

        # 3. Malformed root_hex (including whitespace, which bytes.fromhex ignores)
        #    + bumped event_count must fail closed as exit 2 (integrity_failed)
        #    both with and without a public key.
        for bad_hex in ("not-hex", " " + "42" * 32, "42" * 16 + "\n" + "42" * 16):
            for key in (pk, None):
                bad, _ = load_golden()
                bad["roots"][0]["event_count"] += 5
                bad["roots"][0]["root_hex"] = bad_hex
                code_b, report_b = vp.verify_bundle(bad, key)
                self.assertEqual(code_b, 2, (bad_hex, key is not None, report_b))
                self.assertEqual(report_b["verdict"], "integrity_failed")
                self.assertFalse(report_b["integrity_ok"])

        # 4. Malformed signature_hex + bumped event_count fails closed as exit 3 without mock.
        bad_sig, pk_s = load_golden()
        bad_sig["roots"][0]["event_count"] += 5
        bad_sig["roots"][0]["signature_hex"] = "zz"
        code_s, report_s = vp.verify_bundle(bad_sig, pk_s)
        self.assertEqual(code_s, 3, report_s)
        self.assertEqual(report_s["verdict"], "signature_failed")
        self.assertFalse(report_s["signatures_ok"])

    def test_0xplain_event_hash_duplicate_root_envelope_and_strict_hex_parity(self):
        # 1. Bogus event_hash_hex with recomputed bundle digest fails as exit 2 (integrity_failed).
        bad_ev, pk = load_golden()
        bad_ev["events"][0]["event_hash_hex"] = "00" * 32
        recompute_digest(bad_ev)
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            code, report = vp.verify_bundle(bad_ev, pk)
        self.assertEqual(code, 2, report)
        self.assertEqual(report["verdict"], "integrity_failed")
        self.assertEqual(report["event_hash_mismatches"], 1)

        # 2. Duplicate legacy root.id fails as exit 8 (chain_broken / duplicate_root_id).
        dup_root, pk_d = load_golden()
        dup_root["roots"].append(dict(dup_root["roots"][0]))
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            code_d, report_d = vp.verify_bundle(dup_root, pk_d)
        self.assertEqual(code_d, 8, report_d)
        self.assertEqual(report_d["verdict"], "chain_broken")
        self.assertTrue(any(f["kind"] == "duplicate_root_id" for f in report_d["chain_findings"]))

        # 3. Envelope version, n_events, and sealed flag mismatches fail closed as exit 2 (integrity_failed).
        for label, mutate in [
            ("version", lambda b: b.__setitem__("version", 99)),
            ("version_bool", lambda b: b.__setitem__("version", True)),
            ("n_events", lambda b: b.__setitem__("n_events", b["n_events"] + 1)),
            ("n_events_bool", lambda b: b.__setitem__("n_events", True)),
            ("sealed_false", lambda b: b["events"][0].__setitem__("sealed", False)),
            ("sealed_no_root", lambda b: b["events"][0].__setitem__("merkle_root_id", None)),
        ]:
            bundle, pk_m = load_golden()
            mutate(bundle)
            with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
                c, r = vp.verify_bundle(bundle, pk_m)
            self.assertEqual(c, 2, (label, r))
            self.assertEqual(r["verdict"], "integrity_failed", (label, r))
            self.assertFalse(r["integrity_ok"], (label, r))

        # 3b. Bumping unsigned event_count must not mask envelope drift or bad event_hash_hex.
        bumped, pk_b = load_golden()
        bumped["version"] = 99
        bumped["roots"][0]["event_count"] += 1
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            cb, rb = vp.verify_bundle(bumped, pk_b)
        self.assertEqual(cb, 2, rb)
        self.assertEqual(rb["verdict"], "integrity_failed")
        self.assertFalse(rb["integrity_ok"])

        # 3c. Duplicate root.id must not inflate leaves_attested when an event is unsealed.
        dup_unsealed, pk_du = load_golden()
        dup_unsealed["roots"].append(dict(dup_unsealed["roots"][0]))
        dup_unsealed["events"][2]["merkle_root_id"] = None
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            cdu, rdu = vp.verify_bundle(dup_unsealed, pk_du)
        self.assertEqual(cdu, 8, rdu)
        self.assertEqual(rdu["leaves_attested"], 2)
        self.assertIn("1 unattested", rdu["summary"])

        # 4. Strict hex rejects whitespace & uppercase in event_hash_hex / signature_hex / prev_root_hex / root_hex / pubkey file.
        ws_ev, pk_w = load_golden()
        ws_ev["events"][0]["event_hash_hex"] = " " + ws_ev["events"][0]["event_hash_hex"]
        self.assertIsNone(vp.decode_strict_hex(ws_ev["events"][0]["event_hash_hex"], 32))
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            c_ws_ev, r_ws_ev = vp.verify_bundle(ws_ev, pk_w)
        self.assertEqual(c_ws_ev, 9, r_ws_ev)
        self.assertFalse(r_ws_ev["bundle_digest_ok"])

        upper_ev, pk_u = load_golden()
        upper_ev["events"][0]["event_hash_hex"] = upper_ev["events"][0]["event_hash_hex"].upper()
        recompute_digest(upper_ev)
        with mock.patch.object(vp, "verify_ed25519", return_value="VALID"):
            cu, ru = vp.verify_bundle(upper_ev, pk_u)
        self.assertEqual(cu, 2, ru)
        self.assertEqual(ru["event_hash_mismatches"], 1)

        ws_sig, pk_ws = load_golden()
        sig = ws_sig["roots"][0]["signature_hex"]
        ws_sig["roots"][0]["signature_hex"] = sig[:10] + " " + sig[10:]
        c_ws_sig, r_ws_sig = vp.verify_bundle(ws_sig, pk_ws)
        self.assertEqual(c_ws_sig, 3, r_ws_sig)
        self.assertIn("UNSUPPORTED", r_ws_sig["root_results"][0]["signature"])

        # prev_root_hex whitespace + non-string root_hex in chained bundle do not crash or diverge.
        chained, pk_ch = load_golden()
        chained["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_CHAINED
        chained["roots"][0]["seal_seq"] = 1
        chained["roots"][0]["prev_root_hex"] = " " + "00" * 32
        _, r_ch = vp.verify_bundle(chained, pk_ch)
        self.assertTrue(any(f["kind"] == "malformed_link" for f in r_ch["chain_findings"]), r_ch)

        null_root, pk_nr = load_golden()
        null_root["sign_payload_scheme"] = vp.SIGN_PAYLOAD_SCHEME_CHAINED
        null_root["roots"][0]["root_hex"] = None
        null_root["roots"][1]["seal_seq"] = 1
        null_root["roots"][1]["prev_root_hex"] = "11" * 32
        c_nr, r_nr = vp.verify_bundle(null_root, pk_nr)
        self.assertEqual(c_nr, 2, r_nr)

        # CLI --pubkey-file rejects internal whitespace.
        import tempfile, os, subprocess, sys
        from pathlib import Path
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(("aa" * 16) + " " + ("aa" * 16))
            bad_pk_path = tf.name
        try:
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parent / "verify_proof.py"), str(GOLDEN_BUNDLE), "--pubkey-file", bad_pk_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
        finally:
            os.unlink(bad_pk_path)

        # 5. signature int-array fallback is rejected (must use signature_hex like Rust).
        arr_sig, pk_a = load_golden()
        sig_bytes = bytes.fromhex(arr_sig["roots"][0].pop("signature_hex"))
        arr_sig["roots"][0]["signature"] = list(sig_bytes)
        c_arr, r_arr = vp.verify_bundle(arr_sig, pk_a)
        self.assertEqual(c_arr, 3, r_arr)
        self.assertIn("UNSUPPORTED", r_arr["root_results"][0]["signature"])


if __name__ == "__main__":
    unittest.main()
