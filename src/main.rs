use clap::{Parser, Subcommand};
use std::path::PathBuf;
use warden_edr::{FimEngine, WardenEngine};

#[derive(Parser)]
#[command(
    author = "0xlazorr",
    version = "0.1.0",
    about = "Warden Linux Endpoint Detection & Response (EDR)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    ScanProcesses,
    FimCreate {
        #[arg(short, long)]
        path: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        output: PathBuf,
    },
    FimVerify {
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::ScanProcesses => {
            println!("🔍 Warden EDR: Scanning /proc memory mappings for injections...");
            let report = WardenEngine::audit_system_processes_with_report();

            if report.scan_summary.skipped_permission_denied > 0 {
                eprintln!(
                    "⚠️  Skipped {} process(es) due to insufficient permissions (run as root or with CAP_SYS_PTRACE for complete visibility).",
                    report.scan_summary.skipped_permission_denied
                );
            }
            if report.scan_summary.truncated {
                eprintln!(
                    "⚠️  Process scan reached configured safety limits; results may be truncated."
                );
            }

            if report.alerts.is_empty() {
                if report.scan_summary.scanned_pids == 0 {
                    eprintln!(
                        "⚠️  No processes could be inspected; unable to confirm absence of memory injections."
                    );
                } else {
                    println!(
                        "✅ Zero unbacked RWX memory injection indicators found ({} process(es) inspected).",
                        report.scan_summary.scanned_pids
                    );
                }
            } else {
                for a in report.alerts {
                    println!("🚨 [{}] {} (PID: {:?})", a.rule_id, a.title, a.pid);
                    println!("   ↳ {}", a.details);
                }
            }
        }
        Commands::FimCreate { path, output } => {
            println!(
                "📁 Generating SHA-256 cryptographic baseline for {:?}...",
                path
            );
            let report = FimEngine::create_baseline_checked(&[path])?;
            if report.skipped_entries > 0 {
                eprintln!(
                    "⚠️  Skipped {} unreadable or inaccessible entry(ies) while indexing.",
                    report.skipped_entries
                );
            }
            if report.truncated {
                eprintln!(
                    "⚠️  Baseline file limit reached; remaining entries were not indexed."
                );
            }
            FimEngine::save_baseline(&report.baseline, &output)?;
            println!(
                "✅ Baseline recorded to {:?} ({} file(s) indexed)",
                output,
                report.baseline.files.len()
            );
        }
        Commands::FimVerify { baseline: b_path } => {
            println!("🛡️ Verifying system file integrity against {:?}...", b_path);
            let mut baseline = FimEngine::load_baseline(&b_path)?;
            let report = WardenEngine::audit_fim_integrity_mut(&mut baseline)?;
            if report.alerts.is_empty() {
                println!(
                    "✅ All baseline files verified cryptographically intact (state: {:?}).",
                    report.fim_state
                );
            } else {
                for a in report.alerts {
                    println!("🚨 [{}] {}", a.rule_id, a.title);
                    println!("   ↳ {}", a.details);
                }
                eprintln!("⚠️  Final FIM verification state: {:?}", report.fim_state);
            }
        }
    }
    Ok(())
}
