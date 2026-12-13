//! Drain template mining and reduction-engine throughput on a realistic mix.

use std::hint::black_box;

use chrono::{DateTime, Utc};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use logpipe::event::LogEvent;
use logpipe::reduce::masking::Masker;
use logpipe::reduce::{Drain, DrainConfig, ReduceConfig, ReductionEngine, TimeSource};
use logpipe::synth::MixGenerator;

const N: usize = 100_000;

fn events() -> Vec<LogEvent> {
    let mut g = MixGenerator::new(7);
    let t0 = DateTime::<Utc>::from_timestamp(1_796_119_200, 0).unwrap();
    // ~5k events/s of event time, so windows close realistically
    (0..N)
        .map(|i| g.next_event(t0 + chrono::Duration::microseconds(i as i64 * 200)))
        .collect()
}

fn bench(c: &mut Criterion) {
    let evs = events();
    let messages: Vec<String> = evs.iter().map(|e| e.message.clone()).collect();

    let mut group = c.benchmark_group("drain");
    group.throughput(Throughput::Elements(N as u64));
    group.sample_size(20);

    group.bench_function("mask_tokenize", |b| {
        let m = Masker::default();
        b.iter(|| {
            for msg in &messages {
                black_box(m.tokenize(msg));
            }
        })
    });

    group.bench_function("drain_add_warm", |b| {
        let mut d = Drain::new(DrainConfig::default());
        for msg in &messages {
            d.add(msg);
        }
        b.iter(|| {
            for msg in &messages {
                black_box(d.add(msg));
            }
        })
    });

    group.bench_function("drain_add_cold", |b| {
        b.iter(|| {
            let mut d = Drain::new(DrainConfig::default());
            for msg in &messages {
                black_box(d.add(msg));
            }
            d.cluster_count()
        })
    });

    group.bench_function("reduction_engine", |b| {
        b.iter_batched(
            || evs.clone(),
            |input| {
                let mut e = ReductionEngine::new(ReduceConfig {
                    time_source: TimeSource::Event,
                    ..ReduceConfig::default()
                });
                let mut out = Vec::with_capacity(N / 4);
                for ev in input {
                    e.process(ev, &mut out);
                }
                e.flush(&mut out);
                out.len()
            },
            criterion::BatchSize::LargeInput,
        )
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
