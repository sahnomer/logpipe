//! `loggen`: synthetic log generator.
//!
//! * `loggen stream` — a realistic production mix as NDJSON or plain text,
//!   optionally rate-limited (pipe it into `logpipe` or a file).
//! * `loggen scenario <variant|all> --out <scenario dir>` — writes the
//!   deterministic fixtures for `scenarios/observability/log-volume-explosion`.

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use logpipe::synth::{MixGenerator, scenarios};

#[derive(Parser)]
#[command(name = "loggen", version, about = "Synthetic log generator")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Plain,
}

#[derive(Subcommand)]
enum Cmd {
    /// Stream a realistic mix to stdout.
    Stream {
        /// Lines per second (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        rate: u64,
        /// Stop after N lines.
        #[arg(long)]
        count: Option<u64>,
        #[arg(long, value_enum, default_value_t = Format::Json)]
        format: Format,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Write scenario fixtures (logs.jsonl, metrics.json, expected.json).
    Scenario {
        /// Variant id or `all`.
        variant: String,
        /// Scenario directory; files go to `<out>/fixtures/<variant>/`.
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Stream {
            rate,
            count,
            format,
            seed,
        } => stream(rate, count.unwrap_or(u64::MAX), format, seed),
        Cmd::Scenario { variant, out } => {
            let variants: Vec<&str> = if variant == "all" {
                scenarios::VARIANTS.to_vec()
            } else {
                vec![variant.as_str()]
            };
            for v in variants {
                let f = scenarios::generate(v).with_context(|| format!("unknown variant `{v}`"))?;
                let dir = out.join("fixtures").join(v);
                std::fs::create_dir_all(&dir)?;
                let logs = f.logs_jsonl();
                std::fs::write(dir.join("logs.jsonl"), &logs)?;
                std::fs::write(dir.join("metrics.json"), compact_series(&f.metrics)?)?;
                std::fs::write(
                    dir.join("expected.json"),
                    serde_json::to_string_pretty(&f.expected)? + "\n",
                )?;
                eprintln!(
                    "{v}: {} lines, {} bytes -> {}",
                    f.logs.len(),
                    logs.len(),
                    dir.display()
                );
            }
            Ok(())
        }
    }
}

/// One series per line: readable diffs without a 2000-line file.
fn compact_series(metrics: &serde_json::Value) -> anyhow::Result<String> {
    let series = metrics["series"].as_array().context("metrics.series")?;
    let lines = series
        .iter()
        .map(|s| serde_json::to_string(s).map(|j| format!("    {j}")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!(
        "{{\n  \"series\": [\n{}\n  ]\n}}\n",
        lines.join(",\n")
    ))
}

fn stream(rate: u64, count: u64, format: Format, seed: u64) -> anyhow::Result<()> {
    let mut g = MixGenerator::new(seed);
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(1 << 16, stdout.lock());
    let start = Instant::now();
    for i in 0..count {
        if rate > 0 && i % 100 == 0 {
            let due = Duration::from_secs_f64(i as f64 / rate as f64);
            if let Some(wait) = due.checked_sub(start.elapsed()) {
                out.flush()?;
                std::thread::sleep(wait);
            }
        }
        let now = Utc::now();
        let res = match format {
            Format::Json => writeln!(out, "{}", g.next_json_line(now)),
            Format::Plain => {
                let (level, msg, _) = g.next_record(now);
                writeln!(
                    out,
                    "{} {} {msg}",
                    now.format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                    level.as_str().to_ascii_uppercase()
                )
            }
        };
        if let Err(e) = res {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(()); // `loggen | head`
            }
            return Err(e.into());
        }
    }
    out.flush()?;
    Ok(())
}
