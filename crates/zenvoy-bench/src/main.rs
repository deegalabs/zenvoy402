//! Staged proving benchmark for the post-NU6.3 (Ironwood) circuit.
//!
//! Separates the two costs that Phase 0 measured together:
//! - `key_build`: building the Halo 2 proving key (paid once per process; zcash_primitives
//!   caches it process-wide via `cached_orchard_proving_key`).
//! - `prove`: creating the proof for one bundle with a warm key (paid on every payment).
//!
//! The bundle mirrors a typical payment shape: `BundleType::DEFAULT` with outputs only, padded
//! to the minimum action count with dummy spends — proof cost depends on the action count,
//! not on whether actions are real. Results (raw samples + medians + provenance) are written
//! as JSON so medians can be recomputed independently.

use std::{path::PathBuf, process::Command, time::Instant};

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use orchard::{
    builder::{Builder, BundleType},
    bundle::{BundleVersion, Flags},
    circuit::ProvingKey,
    keys::{FullViewingKey, Scope, SpendingKey},
    value::NoteValue,
    Anchor, Bundle,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde::Serialize;

#[derive(Parser)]
#[command(about = "Staged Ironwood proving benchmark (key build vs proof)")]
struct Args {
    /// Proof samples (warm key). The first is also reported separately.
    #[arg(long, default_value_t = 5)]
    samples: usize,
    /// Key-build samples (each builds a fresh, uncached key).
    #[arg(long, default_value_t = 3)]
    key_samples: usize,
    /// Number of outputs to add (bundle is padded to at least 2 actions).
    #[arg(long, default_value_t = 2)]
    outputs: usize,
    /// Directory for the JSON result file.
    #[arg(long, default_value = "results")]
    out_dir: PathBuf,
    /// Free-form machine label used in the file name (e.g. "i7-8750H-wsl2").
    #[arg(long, default_value = "local")]
    label: String,
}

#[derive(Serialize)]
struct Report {
    benchmark: &'static str,
    circuit: &'static str,
    date_utc_unix: u64,
    git_commit: String,
    label: String,
    cpu_model: String,
    threads: usize,
    os: &'static str,
    build_profile: &'static str,
    actions: usize,
    key_build_ms: Vec<f64>,
    prove_ms: Vec<f64>,
    key_build_median_ms: f64,
    prove_median_ms: f64,
    prove_first_ms: f64,
    notes: &'static str,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.samples == 0 || args.key_samples == 0 || args.outputs == 0 {
        return Err(anyhow!("samples, key-samples and outputs must be >= 1"));
    }
    let version = BundleVersion::ironwood_v3();
    let circuit = version.circuit_version();

    let mut key_build_ms = Vec::new();
    let mut pk = None;
    for i in 0..args.key_samples {
        let t = Instant::now();
        let built = ProvingKey::build(circuit);
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        eprintln!("key build {}/{}: {ms:.0} ms", i + 1, args.key_samples);
        key_build_ms.push(ms);
        pk = Some(built);
    }
    let pk = pk.ok_or_else(|| anyhow!("no proving key built"))?;

    let sk: SpendingKey = Option::<SpendingKey>::from(SpendingKey::from_bytes([7u8; 32]))
        .ok_or_else(|| anyhow!("fixture key"))?;
    let recipient = FullViewingKey::from(&sk).address_at(0u32, Scope::External);
    let anchor: Anchor = Option::<Anchor>::from(Anchor::from_bytes([0u8; 32]))
        .ok_or_else(|| anyhow!("fixture anchor"))?;

    let mut prove_ms = Vec::new();
    let mut actions = 0;
    for i in 0..args.samples {
        let mut rng = UnwrapErr(SysRng);
        let mut builder = Builder::new(BundleType::DEFAULT, version, Flags::ENABLED, anchor)
            .map_err(|e| anyhow!("builder: {e:?}"))?;
        for _ in 0..args.outputs {
            builder
                .add_output(None, recipient, NoteValue::from_raw(10), [0u8; 512])
                .map_err(|e| anyhow!("add_output: {e:?}"))?;
        }
        let (bundle, _meta): (Bundle<_, i64>, _) = builder
            .build(&mut rng)
            .map_err(|e| anyhow!("build: {e:?}"))?
            .ok_or_else(|| anyhow!("empty bundle"))?;
        actions = bundle.actions().len();
        let t = Instant::now();
        bundle
            .create_proof(&pk, &mut rng)
            .map_err(|e| anyhow!("prove: {e:?}"))?;
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "prove {}/{} ({actions} actions): {ms:.0} ms",
            i + 1,
            args.samples
        );
        prove_ms.push(ms);
    }

    let report = Report {
        benchmark: "zenvoy-bench/prove",
        circuit: "PostNu6_3 (Ironwood v3)",
        date_utc_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        git_commit: git_commit(),
        label: args.label.clone(),
        cpu_model: cpu_model(),
        threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        os: std::env::consts::OS,
        build_profile: if cfg!(debug_assertions) { "debug" } else { "release" },
        actions,
        key_build_median_ms: median(&key_build_ms),
        prove_median_ms: median(&prove_ms),
        prove_first_ms: prove_ms.first().copied().unwrap_or(0.0),
        key_build_ms,
        prove_ms,
        notes: "Native, multithreaded (orchard default features). Proof only: excludes note selection, \
                signing, serialization and broadcast. Dummy-padded actions cost the same as real ones.",
    };

    std::fs::create_dir_all(&args.out_dir)?;
    let file = args.out_dir.join(format!(
        "{}-prove-{}.json",
        report.date_utc_unix, args.label
    ));
    std::fs::write(&file, serde_json::to_string_pretty(&report)?)
        .with_context(|| format!("writing {}", file.display()))?;
    println!(
        "key build median {:.0} ms | prove median {:.0} ms ({} actions, n={}) -> {}",
        report.key_build_median_ms,
        report.prove_median_ms,
        report.actions,
        report.prove_ms.len(),
        file.display()
    );
    Ok(())
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    match s.len() {
        0 => 0.0,
        n if n % 2 == 1 => s[n / 2],
        n => (s[n / 2 - 1] + s[n / 2]) / 2.0,
    }
}

fn git_commit() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|c| {
            c.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}
