//! `logpipe` CLI: run the agent, validate configs, analyze log files offline.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use logpipe::config::Config;
use logpipe::event::LogEvent;
use logpipe::pipeline::Pipeline;
use logpipe::reduce::engine::AnomalyKind;
use logpipe::reduce::{Analysis, DiagnosisRules, ReduceConfig, analyze};
use logpipe::transforms::Transform;
use logpipe::transforms::level::{NormalizeLevel, NormalizeLevelConfig};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "logpipe",
    version,
    about = "Log shipping agent that cuts volume at the source"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent.
    Run {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Parse and validate a config, building every component without starting it.
    Validate {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Replay a log file through the reduction engine and name the culprit.
    Analyze {
        /// NDJSON (`{ts, level, message, …}`) or plain-text lines; `-` for stdin.
        input: PathBuf,
        /// Use the `reduce:` section of this agent config.
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Custom diagnosis rules (YAML, same shape as the built-in defaults).
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        #[arg(long, default_value_t = 8)]
        top: usize,
        /// Write the reduced event stream here (NDJSON).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr) // keep stdout clean for the stdout sink
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { config } => {
            init_tracing();
            let cfg = Config::from_path(&config)?;
            let grace = cfg.pipeline.shutdown_timeout;
            let pipeline = Pipeline::new(cfg)?;
            let token = CancellationToken::new();
            let mut run = tokio::spawn(pipeline.run(token.clone()));
            let report = tokio::select! {
                res = &mut run => res??,
                _ = shutdown_signal() => {
                    tracing::info!(?grace, "shutdown requested; draining");
                    token.cancel();
                    match tokio::time::timeout(grace, run).await {
                        Ok(res) => res??,
                        Err(_) => anyhow::bail!("shutdown timed out after {grace:?}; unacknowledged data will be re-read"),
                    }
                }
            };
            if let Some(r) = report.reduction {
                tracing::info!(
                    events_in = r.events_in,
                    events_out = r.events_out,
                    reduction = format!("{:.1}%", r.event_reduction() * 100.0),
                    "pipeline stopped"
                );
            }
            Ok(())
        }
        Cmd::Validate { config } => {
            let cfg = Config::from_path(&config)?;
            logpipe::transforms::Chain::build(&cfg.transforms)?;
            for s in &cfg.sources {
                s.build()?;
            }
            println!(
                "config OK: {} source(s) [{}], {} transform(s), reduction {}, {} sink(s) [{}]",
                cfg.sources.len(),
                cfg.source_ids().join(", "),
                cfg.transforms.len(),
                if cfg.reduce.enabled { "on" } else { "off" },
                cfg.sinks.len(),
                cfg.sink_ids().join(", ")
            );
            Ok(())
        }
        Cmd::Analyze {
            input,
            config,
            rules,
            format,
            top,
            output,
        } => {
            let reduce = match config {
                Some(p) => Config::from_path(&p)?.reduce,
                None => ReduceConfig::default(),
            };
            let rules = match rules {
                Some(p) => DiagnosisRules::from_yaml(&std::fs::read_to_string(&p)?)?,
                None => DiagnosisRules::default(),
            };
            let events = read_events(&input)?;
            let analysis = analyze(events, reduce, &rules);
            if let Some(path) = output {
                let mut f = std::io::BufWriter::new(std::fs::File::create(&path)?);
                for ev in &analysis.output {
                    writeln!(f, "{}", logpipe::sinks::json_line(ev))?;
                }
            }
            match format {
                Format::Json => println!("{}", serde_json::to_string_pretty(&analysis)?),
                Format::Text => print_report(&input, &analysis, top),
            }
            Ok(())
        }
    }
}

fn read_events(input: &PathBuf) -> anyhow::Result<Vec<LogEvent>> {
    let reader: Box<dyn BufRead> = if input.as_os_str() == "-" {
        Box::new(BufReader::new(std::io::stdin()))
    } else {
        Box::new(BufReader::new(
            std::fs::File::open(input).with_context(|| format!("opening {}", input.display()))?,
        ))
    };
    let mut level = NormalizeLevel(NormalizeLevelConfig::default());
    let mut events = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let mut ev = if line.starts_with('{') {
            match serde_json::from_str(&line)
                .ok()
                .and_then(LogEvent::from_json)
            {
                // JSON without a message/msg key: mine the whole object (Drain
                // flattens JSON messages into key=value tokens)
                Some(parsed) if parsed.message.is_empty() => {
                    let mut ev = LogEvent::new(line).with_timestamp(parsed.timestamp);
                    ev.level = parsed.level;
                    ev
                }
                Some(ev) => ev,
                None => LogEvent::new(line),
            }
        } else {
            LogEvent::new(line)
        };
        level.apply(&mut ev);
        events.push(ev);
    }
    Ok(events)
}

fn human_bytes(b: u64) -> String {
    match b {
        0..1_000 => format!("{b} B"),
        1_000..1_000_000 => format!("{:.1} KB", b as f64 / 1e3),
        _ => format!("{:.2} MB", b as f64 / 1e6),
    }
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    }
}

fn print_report(input: &std::path::Path, a: &Analysis, top: usize) {
    let s = &a.stats;
    println!("logpipe analyze: {}\n", input.display());
    println!(
        "  events     {:>9} in -> {:>7} out   ({:.1}% fewer)",
        s.events_in,
        s.events_out,
        a.event_reduction() * 100.0
    );
    println!(
        "  bytes      {:>9} in -> {:>7} out   ({:.1}% smaller)",
        human_bytes(a.encoded_bytes_in),
        human_bytes(a.encoded_bytes_out),
        a.byte_reduction() * 100.0
    );
    println!(
        "  actions    kept {} (protected {}, first-seen {}), aggregated {} into {} summaries, sampled out {}, dropped {}",
        s.kept, s.protected, s.first_seen_kept, s.aggregated, s.summaries, s.sampled_out, s.dropped
    );
    if s.error_spam_aggregated > 0 {
        println!(
            "  errors     {} repeated warn/error events folded into {} error-spam summaries (every distinct template kept verbatim)",
            s.error_spam_aggregated, s.error_spam_summaries
        );
    }
    if s.stacktraces_elided > 0 {
        println!(
            "  traces     {} repeated stack traces elided ({} saved)",
            s.stacktraces_elided,
            human_bytes(s.stacktrace_bytes_saved)
        );
    }
    println!("  templates  {}\n", a.templates.len());

    println!("  top templates by input volume");
    println!(
        "  {:>6} {:>7} {:>6}  template (dominant instance)",
        "bytes", "events", "level"
    );
    for t in a.templates.iter().take(top) {
        println!(
            "  {:>5.1}% {:>7} {:>6}  {}",
            t.byte_share * 100.0,
            t.counters.events_in,
            t.dominant_level.map_or("-", |l| l.as_str()),
            shorten(&t.dominant_instance, 110)
        );
    }

    let spikes: Vec<_> = a
        .anomalies
        .iter()
        .filter(|x| x.kind == AnomalyKind::RateSpike)
        .collect();
    let new_t = a
        .anomalies
        .iter()
        .filter(|x| x.kind == AnomalyKind::NewTemplate)
        .count();
    println!(
        "\n  anomalies  {} rate spike(s), {} new template(s) after warm-up",
        spikes.len(),
        new_t
    );
    for x in spikes.iter().take(5) {
        println!(
            "    {} rate_spike  {} in window vs baseline {:.1}: {}",
            x.at.format("%H:%M:%S"),
            x.window_count,
            x.baseline,
            shorten(&x.template, 90)
        );
    }

    println!("\n  diagnosis");
    match a.findings.first() {
        None => println!("    no dominant noise source found"),
        Some(f) => {
            println!(
                "    => {} / {}  ({:.1}% of input bytes)",
                f.category,
                f.cause,
                f.byte_share * 100.0
            );
            println!("       {}", f.description);
            println!("       example: {}", shorten(&f.culprit_example, 110));
            println!("       evidence:");
            for e in &f.evidence {
                println!("         - {}", shorten(e, 140));
            }
            println!("       fix: {}", f.fix);
            for r in &f.remediation {
                println!("       also: {r}");
            }
            for other in a.findings.iter().skip(1) {
                println!(
                    "    other candidate: {} / {} ({:.1}%)",
                    other.category,
                    other.cause,
                    other.byte_share * 100.0
                );
            }
        }
    }
}
