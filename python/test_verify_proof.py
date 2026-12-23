#!/usr/bin/env python3
"""Regression tests for python/verify_proof.py."""
import copy
import hashlib
import json
import pathlib
import sys
import unittest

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


class VerifyProofParityTests(unittest.TestCase):
    def test_golden_bundle_verifies_with_and_without_key(self) -> None:
        bundle, pk = load_golden()
        code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["verdict"], "verified")

        code_unsigned, report_unsigned = vp.verify_bundle(bundle, None)
        self.assertEqual(code_unsigned, 5, report_unsigned)
        self.assertEqual(report_unsigned["verdict"], "verified_unsigned")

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

        code, report = vp.verify_bundle(bundle, pk)
        self.assertEqual(code, 10, report)
        self.assertEqual(report["verdict"], "unattested_events")
        self.assertIn("unattested", report["summary"])
        self.assertTrue(
            any(f["kind"] == "unsealed_outside_sealed_range" for f in report["chain_findings"])
        )

    def test_event_count_coverage_enforced(self) -> None:
        bundle, pk = load_golden()
        bundle["roots"][0]["event_count"] = 99
        code, report = vp.verify_bundle(bundle, pk)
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


if __name__ == "__main__":
    unittest.main()
