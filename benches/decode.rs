use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::{fs, path::Path};
use tiny_resp3::types::Value;

fn bench_cases(c: &mut Criterion) {
    let cases_dir = Path::new(env!("OUT_DIR")).join("bench_cases");
    let mut group = c.benchmark_group("decode");

    let mut entries: Vec<_> = fs::read_dir(&cases_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
        .collect();
    entries.sort_by_key(|e| e.path());

    for entry in entries {
        let path = entry.path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let buf = fs::read(&path).unwrap();

        group.throughput(Throughput::Bytes(buf.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(&name), &buf, |b, buf| {
            b.iter(|| {
                let mut offset = 0;
                while offset < buf.len() {
                    let (_, consumed) = Value::decode(&buf[offset..]).unwrap().complete().unwrap();
                    offset += consumed;
                }
            })
        });
    }

    group.finish();
}

criterion_group!(benches, bench_cases);
criterion_main!(benches);
