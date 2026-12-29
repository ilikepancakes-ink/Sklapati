// SPDX-License-Identifier: GPL-3.0-only

use clap::{Parser, Subcommand};
use sklapati::opt::{optimize_dex, OptimizeOptions};
use sklapati::pipeline::{run_task_graph, TaskSpec};
use sklapati::verify::{verify_dex, VerifyOptions};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "sklapati",
    version,
    about = "Strict, optimizing Android DEX compiler backend"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Strictly verify DEX structure, checksums, bytecode, and exception tables.
    Verify {
        dex: PathBuf,
        #[arg(long)]
        deny_runtime_bugs: bool,
        #[arg(long)]
        json: bool,
    },
    /// Soundly optimize DEX bytecode in place and re-verify the result before writing.
    Optimize {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        deny_runtime_bugs: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run a JSON DAG of external build tasks with parallel waves and content-hash caching.
    ExecDag {
        graph: PathBuf,
        #[arg(long, default_value = ".sklapati-cache")]
        cache_dir: PathBuf,
        #[arg(long, default_value_t = num_cpus())]
        jobs: usize,
        #[arg(long)]
        json: bool,
    },
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> sklapati::Result<()> {
    match Cli::parse().command {
        Command::Verify {
            dex,
            deny_runtime_bugs,
            json,
        } => {
            let start = Instant::now();
            let bytes =
                fs::read(&dex).map_err(|e| sklapati::Error::io(dex.display().to_string(), e))?;
            verify_dex(
                &bytes,
                &VerifyOptions {
                    strict: true,
                    deny_runtime_bugs,
                },
            )?;
            let elapsed = start.elapsed().as_secs_f64() * 1000.0;
            if json {
                println!(
                    "{{\"verified\":true,\"bytes\":{},\"elapsed_ms\":{:.3}}}",
                    bytes.len(),
                    elapsed
                );
            } else {
                println!(
                    "verified {} ({} bytes) in {:.3} ms",
                    dex.display(),
                    bytes.len(),
                    elapsed
                );
            }
        }
        Command::Optimize {
            input,
            output,
            deny_runtime_bugs,
            json,
        } => {
            let bytes = fs::read(&input)
                .map_err(|e| sklapati::Error::io(input.display().to_string(), e))?;
            let (out, report) = optimize_dex(
                &bytes,
                &OptimizeOptions {
                    strict: true,
                    deny_runtime_bugs,
                    ..OptimizeOptions::default()
                },
            )?;
            if input != output {
                if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)
                        .map_err(|e| sklapati::Error::io(parent.display().to_string(), e))?;
                }
            }
            let tmp = output.with_extension("sklapati.tmp");
            fs::write(&tmp, &out).map_err(|e| sklapati::Error::io(tmp.display().to_string(), e))?;
            fs::rename(&tmp, &output)
                .map_err(|e| sklapati::Error::io(output.display().to_string(), e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "optimized {}/{} methods: {} -> {} active code units (-{}), {:.3} ms -> {}",
                    report.methods_optimized,
                    report.methods_seen,
                    report.code_units_before,
                    report.code_units_after,
                    report
                        .code_units_before
                        .saturating_sub(report.code_units_after),
                    report.elapsed_ms,
                    output.display()
                );
            }
        }
        Command::ExecDag {
            graph,
            cache_dir,
            jobs,
            json,
        } => {
            let bytes = fs::read(&graph)
                .map_err(|e| sklapati::Error::io(graph.display().to_string(), e))?;
            let tasks: Vec<TaskSpec> = serde_json::from_slice(&bytes)
                .map_err(|e| sklapati::Error::Config(format!("invalid task graph JSON: {e}")))?;
            let report = run_task_graph(&tasks, &cache_dir, jobs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "{} tasks: {} executed, {} cache hits in {:.3} ms",
                    report.total_tasks,
                    report.executed_tasks,
                    report.cached_tasks,
                    report.elapsed_ms
                );
            }
        }
    }
    Ok(())
}
