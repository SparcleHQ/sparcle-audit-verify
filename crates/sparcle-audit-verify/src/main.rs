//! `sparcle-audit-verify` — standalone offline cryptographic audit-proof verifier
//! for **Boltex**, **Aeira**, and **Agent Gateway** evidence bundles.
//!
//! Zero database, zero KMS, zero network access.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sparcle_audit_proof::{
    verify_bundle_with_precision_cap, AuditProofBundle, ProofVerdict, RootCoverage, SignatureCheck,
};

#[derive(Parser)]
#[command(
    name = "sparcle-audit-verify",
    version,
    about = "Offline cryptographic verifier for Boltex, Aeira, and Agent Gateway audit proof bundles."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify an exported proof-bundle JSON completely offline (no DB, KMS, or network).
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// Path to the exported proof-bundle JSON.
    bundle: PathBuf,
    /// Platform Ed25519 verifying key as 64-char hex (32 bytes). Supply out of band.
    #[arg(long, conflicts_with = "pubkey_file")]
    pubkey: Option<String>,
    /// File holding the hex verifying key (surrounding whitespace ignored).
    #[arg(long)]
    pubkey_file: Option<PathBuf>,
    /// Emit machine-readable JSON verdict instead of human report.
    #[arg(long)]
    json: bool,
    /// Limit on legacy nanosecond precision checks before returning exit 14 (Inconclusive).
    #[arg(long, default_value_t = sparcle_audit_proof::MAX_PRECISION_CHECKS)]
    max_precision_checks: usize,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let usage = e.use_stderr();
            let _ = e.print();
            return if usage {
                ExitCode::from(64)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match cli.cmd {
        Cmd::Verify(args) => run_verify(args),
    }
}

fn run_verify(args: VerifyArgs) -> ExitCode {
    let bundle_json = match std::fs::read_to_string(&args.bundle) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: read bundle {}: {e}", args.bundle.display());
            return ExitCode::FAILURE;
        }
    };
    let pubkey_hex = match (&args.pubkey, &args.pubkey_file) {
        (Some(h), _) => Some(h.trim().to_string()),
        (None, Some(p)) => match std::fs::read_to_string(p) {
            Ok(s) => Some(s.trim().to_string()),
            Err(e) => {
                eprintln!("error: read pubkey file {}: {e}", p.display());
                return ExitCode::FAILURE;
            }
        },
        (None, None) => None,
    };
    let bundle: AuditProofBundle = match serde_json::from_str(&bundle_json) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: invalid audit-proof bundle JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pk_bytes = match pubkey_hex.as_deref() {
        Some(h) => match hex::decode(h) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("error: invalid hex public key: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let v =
        verify_bundle_with_precision_cap(&bundle, pk_bytes.as_deref(), args.max_precision_checks);
    if args.json {
        match serde_json::to_string_pretty(&v) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: serialize verdict: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("Sparcle audit-proof offline verification (Boltex / Aeira / Gateway)");
        println!("  bundle  : {}", args.bundle.display());
        println!("  product : {} (v{})", bundle.product, bundle.version);
        println!("  events  : {}", v.events_total);
        println!("  roots   : {}", v.root_results.len());
        for (i, r) in v.root_results.iter().enumerate() {
            let cov = match &r.coverage {
                RootCoverage::Complete => "complete",
                RootCoverage::Truncated { .. } => "TRUNCATED",
                RootCoverage::Excess { .. } => "EXCESS",
                RootCoverage::Unknown => "unknown",
            };
            let sig = match &r.signature {
                SignatureCheck::Valid => "VALID",
                SignatureCheck::NotChecked => "not checked",
                SignatureCheck::Invalid(_) => "INVALID",
                SignatureCheck::Unsupported(_) => "UNSUPPORTED",
            };
            println!(
                "  root {}  : merkle={} sig={} coverage={cov} leaves={}",
                i + 1,
                if r.merkle_ok { "PASS" } else { "FAIL" },
                sig,
                r.leaves_used
            );
        }
        println!("  verdict : {:?} — {}", v.verdict, v.summary);
    }

    match v.verdict {
        ProofVerdict::Verified => ExitCode::SUCCESS,
        ProofVerdict::IntegrityFailed => ExitCode::from(2),
        ProofVerdict::SignatureFailed => ExitCode::from(3),
        ProofVerdict::Incomplete => ExitCode::from(4),
        ProofVerdict::VerifiedUnsigned => ExitCode::from(5),
        ProofVerdict::Unsealed => ExitCode::from(6),
        ProofVerdict::UnsupportedHashDomain => ExitCode::from(7),
        ProofVerdict::ChainBroken => ExitCode::from(8),
        ProofVerdict::BundleDigestMismatch => ExitCode::from(9),
        ProofVerdict::UnattestedEvents => ExitCode::from(10),
        ProofVerdict::VerifiedWithUnattested => ExitCode::from(11),
        ProofVerdict::LegacyPrecisionMismatch => ExitCode::from(12),
        ProofVerdict::Inconclusive => ExitCode::from(14),
    }
}
