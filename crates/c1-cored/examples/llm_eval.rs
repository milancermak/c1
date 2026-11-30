#![allow(clippy::expect_used, clippy::unwrap_used)]

//! OpenRouter Live LLM Eval & KV Prefix-Cache Benchmark CLI for C1.
//!
//! Exercises real `C1CoreDaemon` + real `c1-execd` + real SQLite + real workspace tools.
//!
//! Usage examples:
//!   # Free dry run (real Core + Executor + graders, zero API spend):
//!   cargo run --release -p c1-cored --example llm_eval -- --mode faux --suite full
//!
//!   # Live OpenRouter smoke run:
//!   OPENROUTER_API_KEY=sk-or-v1-... cargo run --release -p c1-cored --example llm_eval -- \
//!     --mode live --model anthropic/claude-sonnet-4.6 --suite smoke --max-usd 0.50
//!
//!   # Compare multiple OpenRouter models & export JSON report:
//!   OPENROUTER_API_KEY=sk-or-v1-... cargo run --release -p c1-cored --example llm_eval -- \
//!     --mode live --models anthropic/claude-haiku-4.5,openai/gpt-5-mini,google/gemini-3.5-flash \
//!     --suite smoke --out scratch/evals/openrouter-smoke.json

use std::path::PathBuf;
use std::time::Duration;

use c1_cored::evals::{
    DEFAULT_MAX_USD, DEFAULT_MIN_KV_HIT_RATE, DEFAULT_OPENROUTER_MODEL, DEFAULT_TURN_TIMEOUT_SECS,
    EvalMode, EvalReport, EvalRunConfig, EvalSuiteKind, RECOMMENDED_OPENROUTER_MODELS,
    list_builtin_openrouter_models, run_eval_suite, task_ids_for_suite,
};
use zeroize::Zeroizing;

fn print_usage() {
    println!(
        "C1 OpenRouter Live LLM Eval & KV Prefix-Cache Benchmark Runner

OPTIONS:
  --mode <faux|live>            Provider mode (default: live if OPENROUTER_API_KEY is set, else faux)
  --suite <smoke|compaction|compaction_stress|full>
                                Task suite (default: smoke; smoke=4, compaction=3, compaction_stress=4, full=11)
  --model <openrouter-slug>     Single OpenRouter model (default: {DEFAULT_OPENROUTER_MODEL})
  --models <slug1,slug2,...>    Comma-separated OpenRouter models to benchmark sequentially
  --tasks <id1,id2,...>         Run only specific task IDs
  --max-usd <float>             Spend guardrail in USD before stopping (default: {DEFAULT_MAX_USD:.2})
  --min-kv-hit-rate <float>     Target steady-state KV cache hit rate (default: {DEFAULT_MIN_KV_HIT_RATE:.2})
  --strict-kv                   Fail kv_cache_multiturn if observed steady-state hit rate < --min-kv-hit-rate
  --turn-timeout-secs <u64>     Per-turn timeout in seconds (default: {DEFAULT_TURN_TIMEOUT_SECS})
  --api-key-env <ENV_VAR>       Env var containing OpenRouter API key (default: OPENROUTER_API_KEY)
  --api-key-file <PATH>         Read OpenRouter API key from a file (trimmed, zeroized)
  --use-keychain                Use C1's configured OS Keychain credential instead of env/file
  --execd-bin <PATH>            Explicit path to c1-execd binary
  --out <PATH>                  Write full JSON report to path (also honors C1_EVAL_OUT)
  --list-models                 Print recommended + built-in OpenRouter model slugs and exit
  --list-tasks                  Print available task IDs and exit
  -h, --help                    Show this help message"
    );
}

fn print_report(report: &EvalReport) {
    println!(
        "\n=== C1 LLM Eval Report (mode={}, suite={}, total_cost=${:.4}) ===",
        report.mode.as_str(),
        report.suite.as_str(),
        report.total_cost_usd
    );
    for m in &report.models {
        let kv_str = if m.kv_cache_observed_tasks > 0 {
            let rate = m
                .kv_multiturn_steady_hit_rate
                .unwrap_or(m.aggregate_steady_hit_rate);
            format!("{:.1}%", rate * 100.0)
        } else {
            "n/a".to_owned()
        };
        println!(
            "\nModel: {}/{} | pass={}/{} ({:.0}%) | KV-steady={} (alerts={}) | tools={} (err={:.1}%, fs_edit={}/{}) | turn p50/p95/p100={}ms/{}ms/{}ms | cost=${:.4}{}",
            m.provider,
            m.model_id,
            m.tasks_passed,
            m.tasks_total,
            m.pass_rate * 100.0,
            kv_str,
            m.low_hit_rate_alerts,
            m.tool_calls_total,
            m.tool_error_rate * 100.0,
            m.fs_edit_errors,
            m.fs_edit_calls,
            m.turn_latency.p50_ms,
            m.turn_latency.p95_ms,
            m.turn_latency.p100_ms,
            m.total_cost_usd,
            if m.budget_exceeded {
                " [BUDGET_CAP_REACHED]"
            } else {
                ""
            }
        );
        for t in &m.tasks {
            let status = if t.passed { "PASS" } else { "FAIL" };
            let cache_note = if t.cache_observed {
                format!(
                    "kv={:.1}% (r={}, w={})",
                    t.steady_state_hit_rate * 100.0,
                    t.cache_read_tokens,
                    t.cache_write_tokens
                )
            } else {
                "kv=n/a".to_owned()
            };
            let comp_note = match t.compaction.as_ref().filter(|c| c.checkpoint_count > 0) {
                Some(c) => {
                    let strat = c.last_strategy.as_deref().unwrap_or("?");
                    let hr = c
                        .last_decision
                        .as_ref()
                        .and_then(|d| d.compaction_hit_rate)
                        .map_or_else(
                            || "n/a".to_owned(),
                            |r| format!("{:.1}%", r * 100.0),
                        );
                    format!(" | cp={} ({strat}, comp_kv={hr})", c.checkpoint_count)
                }
                None => String::new(),
            };
            println!(
                "  [{status}] {:<26} {:>6}ms | turns={} | tools={}/{} err | {}{} | ${:.4}",
                t.task_id,
                t.duration_ms,
                t.assistant_turns,
                t.tool_errors_total,
                t.tool_calls_total,
                cache_note,
                comp_note,
                t.total_cost_usd
            );
            if let Some(ref err) = t.error {
                println!("         error: {err}");
            }
            for sample in t.tool_error_samples.iter().take(2) {
                println!("         tool_err: {}", sample.replace('\n', " "));
            }
            for c in &t.checks {
                if !c.passed {
                    println!("         [x] {}: {}", c.name, c.detail);
                }
            }
        }
    }
    println!();
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode_arg: Option<EvalMode> = None;
    let mut suite = EvalSuiteKind::Smoke;
    let mut models: Vec<String> = Vec::new();
    let mut task_filter: Vec<String> = Vec::new();
    let mut max_usd = DEFAULT_MAX_USD;
    let mut min_kv_hit_rate = DEFAULT_MIN_KV_HIT_RATE;
    let mut strict_kv = false;
    let mut turn_timeout_secs = DEFAULT_TURN_TIMEOUT_SECS;
    let mut api_key_env = "OPENROUTER_API_KEY".to_owned();
    let mut api_key_file: Option<PathBuf> = None;
    let mut use_keychain = false;
    let mut execd_bin: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = std::env::var("C1_EVAL_OUT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let mut i = 0;
    while i < args.len() {
        let next_val = |idx: &mut usize, flag: &str| -> String {
            *idx += 1;
            args.get(*idx).cloned().unwrap_or_else(|| {
                eprintln!("Missing value for {flag}");
                std::process::exit(2);
            })
        };
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--list-models" => {
                println!("Recommended current-generation OpenRouter eval models:");
                for (slug, desc) in RECOMMENDED_OPENROUTER_MODELS {
                    println!("  {slug:<34} {desc}");
                }
                let builtin = list_builtin_openrouter_models();
                let show_all = args.iter().any(|a| a == "--all");
                println!(
                    "\nBuilt-in active OpenRouter chat catalog: {} models (crates/rpi-ai/catalog-filter.toml drops only deprecated legacy models like gpt-4/claude-3/gemini-2.5; any unfiltered or brand-new OpenRouter slug also works automatically via --model/--models).",
                    builtin.len()
                );
                if show_all {
                    println!("\nAll built-in OpenRouter chat slugs:");
                    for m in builtin {
                        println!("  {}", m.id);
                    }
                } else {
                    println!("Pass `--list-models --all` to print every built-in OpenRouter slug.");
                }
                return;
            }
            "--list-tasks" => {
                println!("Smoke suite tasks:");
                for id in task_ids_for_suite(EvalSuiteKind::Smoke) {
                    println!("  {id}");
                }
                println!("\nCompaction suite tasks:");
                for id in task_ids_for_suite(EvalSuiteKind::Compaction) {
                    println!("  {id}");
                }
                println!("\nCompaction stress suite tasks:");
                for id in task_ids_for_suite(EvalSuiteKind::CompactionStress) {
                    println!("  {id}");
                }
                println!("\nFull suite tasks:");
                for id in task_ids_for_suite(EvalSuiteKind::Full) {
                    println!("  {id}");
                }
                return;
            }
            "--mode" => {
                let raw = next_val(&mut i, "--mode");
                mode_arg = Some(EvalMode::parse(&raw).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(2);
                }));
            }
            "--suite" => {
                let raw = next_val(&mut i, "--suite");
                suite = EvalSuiteKind::parse(&raw).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(2);
                });
            }
            "--model" => {
                models.push(next_val(&mut i, "--model"));
            }
            "--models" => {
                let raw = next_val(&mut i, "--models");
                models.extend(
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            "--tasks" => {
                let raw = next_val(&mut i, "--tasks");
                task_filter.extend(
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            "--max-usd" => {
                let raw = next_val(&mut i, "--max-usd");
                max_usd = raw.parse::<f64>().unwrap_or_else(|_| {
                    eprintln!("Invalid --max-usd value: {raw}");
                    std::process::exit(2);
                });
            }
            "--min-kv-hit-rate" => {
                let raw = next_val(&mut i, "--min-kv-hit-rate");
                min_kv_hit_rate = raw.parse::<f64>().unwrap_or_else(|_| {
                    eprintln!("Invalid --min-kv-hit-rate value: {raw}");
                    std::process::exit(2);
                });
            }
            "--strict-kv" => {
                strict_kv = true;
            }
            "--turn-timeout-secs" => {
                let raw = next_val(&mut i, "--turn-timeout-secs");
                turn_timeout_secs = raw.parse::<u64>().unwrap_or_else(|_| {
                    eprintln!("Invalid --turn-timeout-secs value: {raw}");
                    std::process::exit(2);
                });
            }
            "--api-key-env" => {
                api_key_env = next_val(&mut i, "--api-key-env");
            }
            "--api-key-file" => {
                api_key_file = Some(PathBuf::from(next_val(&mut i, "--api-key-file")));
            }
            "--use-keychain" => {
                use_keychain = true;
            }
            "--execd-bin" => {
                execd_bin = Some(PathBuf::from(next_val(&mut i, "--execd-bin")));
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_val(&mut i, "--out")));
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let api_key: Option<Zeroizing<String>> = if use_keychain {
        None
    } else if let Some(ref path) = api_key_file {
        let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("Failed reading --api-key-file {}: {e}", path.display());
            std::process::exit(2);
        });
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            eprintln!("--api-key-file {} is empty", path.display());
            std::process::exit(2);
        }
        Some(Zeroizing::new(trimmed))
    } else {
        std::env::var(&api_key_env)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(Zeroizing::new)
    };

    let mode = mode_arg.unwrap_or_else(|| {
        if use_keychain || api_key.is_some() {
            EvalMode::Live
        } else {
            EvalMode::Faux
        }
    });

    if models.is_empty() {
        models.push(DEFAULT_OPENROUTER_MODEL.to_owned());
    }

    let config = EvalRunConfig {
        mode,
        suite,
        models,
        task_filter,
        openrouter_api_key: api_key,
        use_keychain,
        max_usd,
        min_kv_hit_rate,
        strict_kv,
        turn_timeout: Duration::from_secs(turn_timeout_secs),
        execd_bin,
    };

    match run_eval_suite(config).await {
        Ok(report) => {
            print_report(&report);
            if let Some(ref path) = out_path {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                let json = serde_json::to_string_pretty(&report)
                    .expect("serialize EvalReport JSON");
                std::fs::write(path, json).unwrap_or_else(|e| {
                    eprintln!("Failed writing report to {}: {e}", path.display());
                    std::process::exit(1);
                });
                println!("Wrote JSON report to {}", path.display());
            }
            if !report.all_passed {
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("Eval runner failed: {err}");
            std::process::exit(1);
        }
    }
}
