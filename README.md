# `sparcle-audit-verify`

Standalone, Apache-2.0 **offline cryptographic verifier** for audit proof bundles exported by **Boltex**, **Aeira**, and **Agent Gateway**.

- **Zero database, zero KMS, zero network access.**
- Re-hashes every event canonically (`SHA-256`, RFC 3339 nanosecond UTC, hash domains `V1` / `V2` / `V3`).
- Re-derives every sealed Merkle root (RFC 6962-style domain separation: `0x00` leaf, `0x01` node, odd node promoted).
- Verifies Ed25519 signatures against the platform public key supplied **out of band**.
- Ships both the production Rust CLI (`sparcle-audit-verify`) and an independent ~120-line Python reference verifier (`python/verify_proof.py`) + golden test vectors (`testdata/`).

## Quick Start

### Rust CLI
```bash
cargo run --release -p sparcle-audit-verify -- verify testdata/golden_main_bundle.json \
  --pubkey-file testdata/golden_main_bundle.pubkey --json
```

### Independent Python Reference Verifier
```bash
python3 python/verify_proof.py testdata/golden_main_bundle.json \
  --pubkey-file testdata/golden_main_bundle.pubkey
```

## Exit Codes
`0` verified · `2` integrity failure · `3` signature failure · `4` incomplete export · `5` integrity OK (no pubkey supplied) · `6` not sealed · `7` unsupported hash domain · `8` chain broken · `9` bundle digest mismatch · `10` unattested events · `11` verified with legacy unattested windows · `12` verified with legacy precision mismatch · `14` inconclusive (precision check cap reached) · `1` I/O error · `64` usage error.
