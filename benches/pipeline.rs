//! End-to-end throughput: generator source -> transforms -> reduction -> blackhole,
//! through the real Tokio topology (bounded channels, sink driver, metrics).

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use logpipe::config::Config;
use logpipe::pipeline::Pipeline;
use tokio_util::sync::CancellationToken;

const N: u64 = 200_000;

fn config(dir: &std::path::Path, transforms: &str, reduce: bool) -> Config {
    Config::from_yaml(&format!(
        "data_dir: {}\nsources:\n  - type: generator\n    rate: 0\n    count: {N}\ntransforms: {transforms}\nreduce:\n  enabled: {reduce}\nsinks:\n  - type: blackhole\nmetrics:\n  enabled: false\n",
        dir.display()
    ))
    .unwrap()
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut group = c.benchmark_group("pipeline");
    group.throughput(Throughput::Elements(N));
    group.sample_size(10);
    let cases = [
        ("passthrough", "[]", false),
        ("reduce", "[]", true),
        (
            "redact+level+reduce",
            "[{type: normalize_level}, {type: redact}]",
            true,
        ),
    ];
    for (name, transforms, reduce) in cases {
        group.bench_function(name, |b| {
            b.iter(|| {
                let p = Pipeline::new(config(dir.path(), transforms, reduce)).unwrap();
                rt.block_on(p.run(CancellationToken::new())).unwrap()
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
