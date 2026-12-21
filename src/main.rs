mod nix;
mod report;
mod rules;
mod scan;
mod sys;
mod util;

use clap::Parser;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("sleuth supports macOS and Linux");

#[cfg(target_os = "macos")]
const WHOLE: &str = "The whole Mac (apps, /Library, /private/var, other users)";
#[cfg(target_os = "linux")]
const WHOLE: &str = "The whole root filesystem (/usr, /var, /opt, /nix, other users)";

#[cfg(target_os = "macos")]
const OUTSIDE: &str = "Space a folder walk can't see: other volumes (swap, Preboot), snapshots, unreadable folders, app containers macOS won't open";
#[cfg(target_os = "linux")]
const OUTSIDE: &str = "Space a folder walk can't see: deleted files still held open, other mounts, unreadable folders";

#[cfg(target_os = "macos")]
const ACCESS_TIP: &str = "  • Seeing \"N folders were unreadable\" or \"never answered\"? Give your terminal
    Full Disk Access: System Settings › Privacy & Security › Full Disk Access
    Without it macOS hides folders like Mail and ~/.Trash, and app containers
    (~/Library/Containers, ~/Library/Group Containers) never finish opening: sleuth
    gives up on them after a moment and says so, instead of hanging.
  • sudo sleuth / also counts root-only folders; ~ still means your home.";
#[cfg(target_os = "linux")]
const ACCESS_TIP: &str = "  • sudo sleuth / also counts root-only folders (/var/lib/docker, journals) and every
    process's deleted-but-open files; ~ still means your home.
  • Other mounts (a separate /home, /boot) are skipped unless you pass --cross-mounts.
    btrfs subvolumes of the same filesystem (Fedora's default layout) are walked.";

fn examples() -> String {
    format!(
        "\x1b[1;4mExamples:\x1b[0m
  sleuth                      Investigate your home folder
  sleuth /                    {WHOLE}
  sleuth ~/code               Drill into one folder
  sleuth -d 5 --min-pct 0.5   Deeper, finer folder tree
  sleuth --script clean.sh    Every suggestion as a script, all lines commented out
  sleuth --actions            One JSON object per suggestion, per line (for agents and scripts)
  sleuth --json | jq '.suspects[] | {{label, size}}'
  sleuth --json | jq '.nix.pins[] | {{label, unique_bytes}}'"
    )
}

fn more() -> String {
    format!(
        "\x1b[1;4mReading the report:\x1b[0m
  WHERE IT IS         Folder tree, largest first. Sizes are on-disk bytes, like du (decimal GB)
  SUSPECTS            Known space hogs (caches, containers, package managers, app data)
  PROJECT LEFTOVERS   node_modules, target/, bin/obj, venvs… flagged stale when the project is idle
  LARGEST FILES       Biggest single files, with what they probably are
  OUTSIDE THE WALK    {OUTSIDE}
  NIX STORE           If /nix exists: what keeps store paths alive (old generations, result links,
                      direnv caches, running processes) and how much each would free on its own

\x1b[1;4mSafety tags:\x1b[0m
  SAFE     Regenerates on its own (caches, build output). Clearing it costs a re-download or rebuild
  REVIEW   Probably reclaimable, but look first (Downloads, container images, VMs, old toolchains)
  YOURS    Your data. Shown so you know where the space is

\x1b[1;4mFor agents and scripts:\x1b[0m
  --actions prints one JSON object per line: {{id, kind, label, path, bytes, safety, command,
  needs_sudo, stale, note}}, SAFE first then largest first. --json is the full report with the
  same list under .actions (schema_version {schema}). Errors go to stderr; with --json/--actions
  they're a JSON object {{\"error\": …, \"path\": …}}. Exit codes: 0 ok, 1 couldn't write --script,
  2 bad path or arguments. sleuth never deletes, and every command is a suggestion.

\x1b[1;4mTips:\x1b[0m
  • sleuth never deletes. Commands it prints are suggestions you run yourself.
{ACCESS_TIP}
  • Re-run on any folder from the tree to drill in. It's fast enough to just ask again.",
        schema = report::SCHEMA_VERSION
    )
}

/// Find out what's eating your disk, fast. Read-only: it never deletes anything.
///
/// sleuth walks a folder, shows where the space went, picks out the known space hogs,
/// rates how safe each is to reclaim, and prints the exact command to run if you choose to.
#[derive(Parser)]
#[command(
    name = "sleuth",
    version,
    after_help = format!("{}\n\nMore detail: sleuth --help", examples()),
    after_long_help = format!("{}\n\n{}", examples(), more()),
)]
struct Args {
    /// Folder to investigate [default: ~]. "/" scans the whole disk
    #[arg(value_name = "PATH")]
    path: Option<PathBuf>,

    /// Folder tree depth to show
    #[arg(short, long, value_name = "N", default_value_t = 3, help_heading = "What to show")]
    depth: usize,

    /// Hide folders smaller than this % of the total
    #[arg(long, value_name = "PCT", default_value_t = 1.0, help_heading = "What to show")]
    min_pct: f64,

    /// How many of the largest files to list
    #[arg(short = 'n', long, value_name = "N", default_value_t = 15, help_heading = "What to show")]
    top: usize,

    /// Hide suspects and leftover groups smaller than this
    #[arg(long, value_name = "MB", default_value_t = 100, help_heading = "What to show")]
    min_mb: u64,

    /// Flag projects untouched for this long as stale
    #[arg(long, value_name = "DAYS", default_value_t = 90, help_heading = "What to show")]
    stale_days: u64,

    /// Write every suggestion to a shell script, with every action commented out
    #[arg(long, value_name = "FILE", help_heading = "Output")]
    script: Option<PathBuf>,

    /// Print the full report as JSON
    #[arg(long, help_heading = "Output", conflicts_with = "actions")]
    json: bool,

    /// Print only the suggested actions, one JSON object per line (NDJSON)
    #[arg(long, help_heading = "Output")]
    actions: bool,

    /// Plain text without colors (also honors NO_COLOR)
    #[arg(long, help_heading = "Output")]
    no_color: bool,

    /// Also descend into other mounted filesystems
    #[arg(long, help_heading = "Scanning")]
    cross_mounts: bool,

    /// Skip system checks (snapshots, other volumes, swap)
    #[arg(long, help_heading = "Scanning")]
    no_system: bool,

    /// Skip the Nix store analysis
    #[arg(long, help_heading = "Scanning")]
    no_nix: bool,

    /// Worker threads [default: 4 on macOS; 2 × CPU cores, at least 16, on Linux]. Find the best with --bench
    #[arg(short = 'j', long, value_name = "N", env = "SLEUTH_THREADS", help_heading = "Scanning")]
    threads: Option<usize>,

    /// Time the scan of PATH at several thread counts and recommend the fastest -j
    #[arg(long, help_heading = "Scanning")]
    bench: bool,
}

/// Print an error the way the caller can read it, then exit.
fn fail(machine: bool, code: i32, path: &std::path::Path, msg: impl std::fmt::Display) -> ! {
    if machine {
        eprintln!("{}", serde_json::json!({ "error": msg.to_string(), "path": path, "exit_code": code }));
    } else {
        eprintln!("sleuth: {}: {msg}", path.display());
    }
    std::process::exit(code);
}

/// One timed scan of root with a fresh pool of j threads: (seconds, files).
fn timed_scan(root: &std::path::Path, one_fs: bool, j: usize) -> (f64, u64) {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(j).stack_size(16 << 20).build().expect("thread pool");
    let s = scan::Scanner::new(root, one_fs, 1).unwrap_or_else(|e| fail(false, 2, root, e));
    let t = Instant::now();
    pool.install(|| s.run(root));
    (t.elapsed().as_secs_f64(), s.files.load(Relaxed))
}

/// Find the thread count that scans root fastest on this machine and filesystem.
fn bench(root: &std::path::Path, one_fs: bool, json: bool) {
    let say = |s: String| if !json { eprintln!("{s}") };
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
    let counts: Vec<usize> = [1, 2, 4, 6, 8, 12, 16, 24, 32, 48, 64].into_iter().filter(|&j| j <= (cores * 8).max(64)).collect();
    say(format!("benchmarking {} ({cores} usable cores). Warming the cache first…", util::tilde(root)));
    let (warm, files) = timed_scan(root, one_fs, 16);
    if warm < 2.0 {
        say(format!("  note: {} scans in {warm:.1}s, too fast to measure reliably. Pick a bigger folder (~ or /) for a trustworthy answer.", util::tilde(root)));
    }
    say(format!("  warm-up: {files} files in {warm:.1}s\n\n  threads     time     files/s"));
    let mut results: Vec<(usize, f64)> = Vec::new();
    let mut worse_in_a_row = 0;
    for &j in &counts {
        // best of two runs, so one noisy run doesn't decide it
        let secs = timed_scan(root, one_fs, j).0.min(timed_scan(root, one_fs, j).0);
        let best = results.iter().map(|r| r.1).fold(f64::INFINITY, f64::min);
        say(format!("  {j:>7}  {secs:>6.2}s  {:>10.0}{}", files as f64 / secs, if secs < best { "  ← fastest so far" } else { "" }));
        results.push((j, secs));
        // stop once more threads are clearly hurting
        worse_in_a_row = if secs > best * 1.15 { worse_in_a_row + 1 } else { 0 };
        if worse_in_a_row >= 2 {
            break;
        }
    }
    let best = results.iter().map(|r| r.1).fold(f64::INFINITY, f64::min);
    // the smallest count within 5% of the fastest: same speed, less contention
    let pick = results.iter().find(|r| r.1 <= best * 1.05).map(|r| r.0).unwrap_or(16);
    if json {
        let rows: Vec<_> = results.iter().map(|(j, s)| serde_json::json!({ "threads": j, "seconds": s })).collect();
        println!("{}", serde_json::json!({ "root": root, "files": files, "cores": cores, "results": rows, "recommended_threads": pick }));
    } else {
        say(format!(
            "\n  recommended: -j {pick}  (the fewest threads within 5% of the fastest, {best:.2}s)\n  → export SLEUTH_THREADS={pick}   # makes it the default\n  Times are with a warm cache; a cold first scan is slower, but the best -j is usually the same."
        ));
    }
}

fn main() {
    let args = Args::parse();
    util::init_color(args.no_color);
    let machine = args.json || args.actions;

    let mut root = args.path.clone().or_else(util::home).unwrap_or_else(|| PathBuf::from("."));
    root = std::fs::canonicalize(&root).unwrap_or_else(|e| fail(machine, 2, &root, e));
    // On modern macOS user data lives on the Data volume; "/" is the sealed system snapshot.
    if root == PathBuf::from("/") && std::path::Path::new("/System/Volumes/Data").is_dir() {
        root = PathBuf::from("/System/Volumes/Data");
    }

    if args.bench {
        bench(&root, !args.cross_mounts, args.json);
        return;
    }

    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
    // macOS: getattrlistbulk on local APFS stops scaling around 4 threads, and more only add contention.
    // Linux: the walk waits on I/O far more than CPU, so small machines and network/VM filesystems
    // (NFS, virtiofs: every stat is a round trip) gain from many threads.
    let default_threads = if cfg!(target_os = "macos") { cores.min(4) } else { (cores * 2).max(16) };
    let threads = args.threads.unwrap_or(default_threads);
    rayon::ThreadPoolBuilder::new().num_threads(threads).stack_size(16 << 20).build_global().ok();

    let scanner = match scan::Scanner::new(&root, !args.cross_mounts, args.top.max(50)) {
        Ok(s) => Arc::new(s),
        Err(e) => fail(machine, 2, &root, e),
    };

    // Kick off the slow-ish system probes (tmutil/sysctl on macOS, /proc on Linux) while we walk.
    let mut volume = sys::volume_of(&root);
    let sys_handle = if args.no_system {
        None
    } else {
        volume.clone().map(|v| std::thread::spawn(move || sys::gather(&v)))
    };

    let nix_handle = if args.no_system || args.no_nix { None } else { Some(std::thread::spawn(nix::analyze)) };

    let done = Arc::new(AtomicBool::new(false));
    let progress = if !machine && std::io::stderr().is_terminal() {
        let (s, d) = (scanner.clone(), done.clone());
        Some(std::thread::spawn(move || {
            let t = Instant::now();
            while !d.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                eprint!(
                    "\r\x1b[2K  scanning… {} files · {} · {:.1}s",
                    s.files.load(Relaxed),
                    util::human(s.bytes.load(Relaxed)),
                    t.elapsed().as_secs_f64()
                );
                let _ = std::io::stderr().flush();
            }
            eprint!("\r\x1b[2K");
        }))
    } else {
        None
    };

    let start = Instant::now();
    let res = scanner.run(&root);
    let secs = start.elapsed().as_secs_f64();
    done.store(true, Relaxed);
    if let Some(p) = progress {
        let _ = p.join();
    }
    let nix_report = nix_handle.and_then(|h| h.join().ok()).flatten();
    let system = sys_handle.and_then(|h| h.join().ok()).map(|(facts, used)| {
        if let (Some(v), Some(u)) = (volume.as_mut(), used) {
            v.used = u;
        }
        facts
    });

    let stats = scanner.stats(secs);
    let opts = report::Opts {
        home: util::home().unwrap_or_default(),
        depth: args.depth,
        min_pct: args.min_pct,
        top: args.top,
        stale_days: args.stale_days,
        min_suspect: args.min_mb * 1_000_000,
    };
    let rep = report::build(&res, &root, stats, volume, system, nix_report, &opts);

    if let Some(path) = &args.script {
        if let Err(e) = std::fs::write(path, report::script(&rep)) {
            fail(machine, 1, path, format!("could not write script: {e}"));
        }
    }
    if args.actions {
        let mut out = std::io::stdout().lock();
        for a in &rep.actions {
            let _ = writeln!(out, "{}", serde_json::to_string(a).unwrap());
        }
    } else if args.json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
    } else {
        print!("{}", report::text(&rep, args.top));
        if let Some(path) = &args.script {
            println!("\n  📝 wrote {} (every action commented out; nothing was deleted)", path.display());
        }
    }
}
