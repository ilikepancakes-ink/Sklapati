// SPDX-License-Identifier: GPL-3.0-only

use sklapati::opt::{optimize_dex, OptimizeOptions};
use sklapati::verify::{verify_dex, VerifyOptions};
use std::time::Instant;

fn main() -> sklapati::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: bench_dex <classes.dex> [iterations]");
        std::process::exit(2);
    }
    let iterations: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(25);
    let input = std::fs::read(&args[1]).map_err(|e| sklapati::Error::io(&args[1], e))?;
    verify_dex(&input, &VerifyOptions::default())?;

    let mut times = Vec::with_capacity(iterations);
    let mut last_report = None;
    let mut last_len = 0;
    for _ in 0..iterations.max(1) {
        let t = Instant::now();
        let (out, report) = optimize_dex(&input, &OptimizeOptions::default())?;
        times.push(t.elapsed().as_secs_f64() * 1000.0);
        last_len = out.len();
        last_report = Some(report);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    let median = times[times.len() / 2];
    let min = times[0];
    let rep = last_report.unwrap();
    println!(
        "input:            {:.2} KiB ({} bytes)",
        input.len() as f64 / 1024.0,
        input.len()
    );
    println!(
        "methods:          {} optimized / {} seen",
        rep.methods_optimized, rep.methods_seen
    );
    println!(
        "active units:     {} -> {}",
        rep.code_units_before, rep.code_units_after
    );
    println!("iterations:       {}", times.len());
    println!("min / median:     {:.3} / {:.3} ms", min, median);
    println!(
        "mean throughput:  {:.2} MiB/s (verify + optimize + strict re-verify)",
        (input.len() as f64 / (1024.0 * 1024.0)) / (mean / 1000.0)
    );
    assert_eq!(
        input.len(),
        last_len,
        "in-place optimizer must not change DEX byte length"
    );
    Ok(())
}
