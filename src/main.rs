//! FuzzLing — a grammar-aware fuzzer.
//!
//! Generate *structured* inputs from a grammar, mutate them, run a target and
//! detect crashes/timeouts, then minimise any crashing input. Structure-aware
//! generation reaches deep states that blind random fuzzing misses.

mod grammar;

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use grammar::Grammar;
use rand::Rng;

#[derive(Parser)]
#[command(name = "fuzzling", version, about = "Grammar-aware fuzzer")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate inputs from a grammar
    Generate {
        #[arg(long)]
        grammar: PathBuf,
        #[arg(long, default_value_t = 10)]
        count: usize,
    },
    /// Fuzz a target with grammar-guided generation + mutation
    Run {
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        grammar: PathBuf,
        #[arg(long, default_value_t = 100)]
        seeds: usize,
        #[arg(long, default_value_t = 10000)]
        iterations: usize,
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
        #[arg(long, default_value = "crashes")]
        outdir: PathBuf,
    },
    /// Minimise a crashing input (delta debugging)
    Minimize {
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Clone)]
struct RunResult {
    crashed: bool,
    hang: bool,
    exit_code: Option<i32>,
    stderr: String,
}

fn run_target(target: &Path, input: &[u8], timeout_ms: u64) -> Result<RunResult, String> {
    let mut child = Command::new(target)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot spawn {}: {e}", target.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    } // stdin dropped -> EOF

    let start = Instant::now();
    let mut hang = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if start.elapsed() > Duration::from_millis(timeout_ms) {
                    let _ = child.kill();
                    hang = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.to_string()),
        }
    };

    let mut stderr = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr);
    }
    let exit_code = status.as_ref().and_then(|s| s.code());

    // Rust panics exit 101; native crashes surface as negative NTSTATUS codes
    // (e.g. 0xC0000005) or as None (terminated by signal).
    let crashed = !hang && exit_code.map(|c| c != 0).unwrap_or(true);

    Ok(RunResult {
        crashed,
        hang,
        exit_code,
        stderr,
    })
}

fn crash_signature(r: &RunResult) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    r.exit_code.hash(&mut h);
    r.stderr.get(..256).unwrap_or(&r.stderr).hash(&mut h);
    h.finish()
}

fn mutate(input: &[u8], rng: &mut impl Rng) -> Vec<u8> {
    let mut out = input.to_vec();
    let n = rng.gen_range(1..=4);
    for _ in 0..n {
        if out.is_empty() {
            out.push(rng.gen_range(b'0'..=b'9'));
        }
        match rng.gen_range(0..4) {
            0 => {
                // flip a bit
                let i = rng.gen_range(0..out.len());
                out[i] ^= 1 << rng.gen_range(0..8);
            }
            1 => {
                // insert a byte
                let i = rng.gen_range(0..=out.len());
                out.insert(i, rng.gen_range(b'0'..=b'z'));
            }
            2 => {
                // delete a byte
                let i = rng.gen_range(0..out.len());
                out.remove(i);
            }
            _ => {
                // overwrite with a boundary-ish byte
                let i = rng.gen_range(0..out.len());
                let pool = [b'0', b'9', b' ', b'*', b'/', b'-', b'+', 0u8, 0xff];
                out[i] = pool[rng.gen_range(0..pool.len())];
            }
        }
    }
    out
}

fn cmd_generate(grammar_path: &Path, count: usize) -> Result<(), Box<dyn std::error::Error>> {
    let g = Grammar::from_json(&std::fs::read_to_string(grammar_path)?)?;
    for _ in 0..count {
        println!("{}", g.expand("<start>", 20));
    }
    Ok(())
}

fn cmd_run(
    target: &Path,
    grammar_path: &Path,
    seeds: usize,
    iterations: usize,
    timeout_ms: u64,
    outdir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let g = Grammar::from_json(&std::fs::read_to_string(grammar_path)?)?;
    std::fs::create_dir_all(outdir)?;

    // Seed corpus from the grammar.
    let corpus: Vec<Vec<u8>> = (0..seeds)
        .map(|_| g.expand("<start>", 20).into_bytes())
        .collect();
    let mut rng = rand::thread_rng();

    let mut seen = HashSet::new();
    let mut crashes = 0usize;
    let mut hangs = 0usize;

    for it in 0..iterations {
        // Occasionally generate a fresh structured input; otherwise mutate a seed.
        let candidate = if rng.gen_bool(0.2) {
            g.expand("<start>", 20).into_bytes()
        } else {
            let seed = &corpus[rng.gen_range(0..corpus.len())];
            mutate(seed, &mut rng)
        };

        let r = run_target(target, &candidate, timeout_ms)?;
        if r.crashed {
            let sig = crash_signature(&r);
            if seen.insert(sig) {
                crashes += 1;
                let name = format!("crash-{:04}.txt", crashes);
                let path = outdir.join(&name);
                std::fs::write(&path, &candidate)?;
                // Minimise the crashing input.
                let minimized = minimize(target, &candidate, timeout_ms)?;
                let mpath = outdir.join(format!("crash-{:04}.min.txt", crashes));
                std::fs::write(&mpath, &minimized)?;
                println!(
                    "[{it}] CRASH #{crashes}: exit={:?} len={} -> {} (min {} bytes)",
                    r.exit_code,
                    candidate.len(),
                    path.display(),
                    minimized.len()
                );
            }
        } else if r.hang {
            hangs += 1;
        }
    }

    println!("done: {iterations} iterations, {crashes} unique crashes, {hangs} hangs");
    Ok(())
}

fn minimize(target: &Path, input: &[u8], timeout_ms: u64) -> Result<Vec<u8>, String> {
    let mut cur = input.to_vec();
    let mut changed = true;
    while changed && cur.len() > 1 {
        changed = false;
        for i in 0..cur.len() {
            let mut candidate = cur.clone();
            candidate.remove(i);
            let r = run_target(target, &candidate, timeout_ms)?;
            if r.crashed {
                cur = candidate;
                changed = true;
                break;
            }
        }
    }
    Ok(cur)
}

fn cmd_minimize(target: &Path, input: &Path, timeout_ms: u64) -> Result<(), Box<dyn std::error::Error>> {
    let data = std::fs::read(input)?;
    let minimized = minimize(target, &data, timeout_ms)?;
    println!("original: {} bytes", data.len());
    println!("minimised: {} bytes", minimized.len());
    println!("{}", String::from_utf8_lossy(&minimized));
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Generate { grammar, count } => cmd_generate(&grammar, count),
        Cmd::Run { target, grammar, seeds, iterations, timeout_ms, outdir } => {
            cmd_run(&target, &grammar, seeds, iterations, timeout_ms, &outdir)
        }
        Cmd::Minimize { target, input, timeout_ms } => cmd_minimize(&target, &input, timeout_ms),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
