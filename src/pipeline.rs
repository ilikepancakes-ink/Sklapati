// SPDX-License-Identifier: GPL-3.0-only
//! Parallel, content-addressed DAG execution engine for Android build stages.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs: Vec<PathBuf>,
    #[serde(default)]
    pub outputs: Vec<PathBuf>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskReport {
    pub name: String,
    pub cached: bool,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphReport {
    pub total_tasks: usize,
    pub executed_tasks: usize,
    pub cached_tasks: usize,
    pub elapsed_ms: f64,
    pub tasks: Vec<TaskReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    fingerprint: String,
    outputs: Vec<(String, String)>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    entries: HashMap<String, CacheEntry>,
}

struct Outcome {
    name: String,
    cached: bool,
    duration_ms: f64,
    fingerprint: String,
    output_hashes: Vec<(String, String)>,
}

pub fn run_task_graph(tasks: &[TaskSpec], cache_dir: &Path, jobs: usize) -> Result<GraphReport> {
    if jobs == 0 {
        return Err(Error::Config("jobs must be >= 1".into()));
    }
    let mut by_name = HashMap::new();
    for t in tasks {
        if t.name.is_empty() || by_name.insert(t.name.clone(), t).is_some() {
            return Err(Error::Config(format!(
                "duplicate or empty task name `{}`",
                t.name
            )));
        }
        if t.program.is_empty() {
            return Err(Error::Config(format!(
                "task `{}` has empty program",
                t.name
            )));
        }
        for dep in &t.depends_on {
            if !tasks.iter().any(|other| &other.name == dep) {
                return Err(Error::Config(format!(
                    "task `{}` depends on unknown task `{dep}`",
                    t.name
                )));
            }
            if dep == &t.name {
                return Err(Error::Config(format!("task `{dep}` depends on itself")));
            }
        }
    }

    fs::create_dir_all(cache_dir).map_err(|e| Error::io(cache_dir.display().to_string(), e))?;
    let cache_path = cache_dir.join("tasks.json");
    let mut cache: CacheFile = match fs::read(&cache_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => CacheFile::default(),
    };

    let start = Instant::now();
    let mut completed: BTreeSet<String> = BTreeSet::new();
    let mut reports = Vec::new();
    while completed.len() < tasks.len() {
        let mut ready: Vec<&TaskSpec> = tasks
            .iter()
            .filter(|t| {
                !completed.contains(&t.name) && t.depends_on.iter().all(|d| completed.contains(d))
            })
            .collect();
        ready.sort_by(|a, b| a.name.cmp(&b.name));
        if ready.is_empty() {
            return Err(Error::Config(
                "task dependency graph contains a cycle".into(),
            ));
        }
        for wave in ready.chunks(jobs) {
            let mut outcomes: Vec<Outcome> = std::thread::scope(|scope| -> Result<Vec<Outcome>> {
                let handles: Vec<_> = wave
                    .iter()
                    .map(|task| {
                        let entry = cache.entries.get(&task.name).cloned();
                        scope.spawn(move || execute_task(task, entry))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .map_err(|_| Error::Config("task worker thread panicked".into()))?
                    })
                    .collect()
            })?;
            outcomes.sort_by(|a, b| a.name.cmp(&b.name));
            for outcome in outcomes {
                cache.entries.insert(
                    outcome.name.clone(),
                    CacheEntry {
                        fingerprint: outcome.fingerprint,
                        outputs: outcome.output_hashes,
                    },
                );
                completed.insert(outcome.name.clone());
                reports.push(TaskReport {
                    name: outcome.name,
                    cached: outcome.cached,
                    duration_ms: outcome.duration_ms,
                });
            }
            save_cache(&cache_path, &cache)?;
        }
    }
    let executed = reports.iter().filter(|r| !r.cached).count();
    Ok(GraphReport {
        total_tasks: reports.len(),
        executed_tasks: executed,
        cached_tasks: reports.len() - executed,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        tasks: reports,
    })
}

fn execute_task(task: &TaskSpec, cached_entry: Option<CacheEntry>) -> Result<Outcome> {
    let begin = Instant::now();
    let fingerprint = task_fingerprint(task)?;
    if let Some(entry) = &cached_entry {
        if entry.fingerprint == fingerprint && entry.outputs.len() == task.outputs.len() {
            let valid = entry.outputs.iter().all(|(path, expected)| {
                hash_file(Path::new(path)).ok().as_deref() == Some(expected.as_str())
            });
            if valid {
                return Ok(Outcome {
                    name: task.name.clone(),
                    cached: true,
                    duration_ms: begin.elapsed().as_secs_f64() * 1000.0,
                    fingerprint,
                    output_hashes: entry.outputs.clone(),
                });
            }
        }
    }

    let result = Command::new(&task.program)
        .args(&task.args)
        .envs(&task.env)
        .output()
        .map_err(|e| Error::io(format!("spawning {} ({})", task.program, task.name), e))?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        let tail: String = stderr
            .chars()
            .rev()
            .take(16_384)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(Error::Tool {
            tool: task.program.clone(),
            status: result.status.to_string(),
            stderr: tail,
        });
    }
    let mut output_hashes = Vec::with_capacity(task.outputs.len());
    for out in &task.outputs {
        let path = out.to_string_lossy().into_owned();
        let hash = hash_file(out).map_err(|e| {
            Error::format(
                0,
                format!(
                    "task `{}` declared output {path} is missing after success: {e}",
                    task.name
                ),
            )
        })?;
        output_hashes.push((path, hash));
    }
    Ok(Outcome {
        name: task.name.clone(),
        cached: false,
        duration_ms: begin.elapsed().as_secs_f64() * 1000.0,
        fingerprint,
        output_hashes,
    })
}

fn task_fingerprint(task: &TaskSpec) -> Result<String> {
    let mut h = Sha1::new();
    h.update(task.program.as_bytes());
    for arg in &task.args {
        h.update(arg.as_bytes());
        h.update([0]);
    }
    for (k, v) in &task.env {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update([0]);
    }
    for input in &task.inputs {
        h.update(input.to_string_lossy().as_bytes());
        let bytes = fs::read(input).map_err(|e| Error::io(input.display().to_string(), e))?;
        h.update(&bytes);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn hash_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).map_err(|e| Error::io(path.display().to_string(), e))?;
    Ok(format!("{:x}", Sha1::digest(&bytes)))
}

fn save_cache(path: &Path, cache: &CacheFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(cache).map_err(|e| Error::Config(e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes).map_err(|e| Error::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| Error::io(path.display().to_string(), e))
}
