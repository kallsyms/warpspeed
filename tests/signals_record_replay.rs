use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_test_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "warpspeed-signals-test-{}-{}",
        std::process::id(),
        nanos
    ))
}

fn run_warpspeed(args: &[&str]) -> std::process::Output {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let runner = manifest_dir.join("scripts/codesign-runner.sh");
    let entitlements = manifest_dir.join("warpspeed.entitlements");
    let binary = env!("CARGO_BIN_EXE_warpspeed");

    Command::new(runner)
        .env("WARPSPEED_CODESIGN_ENTITLEMENTS", entitlements)
        .arg(binary)
        .args(args)
        .output()
        .unwrap()
}

fn build_fixture() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let status = Command::new("make")
        .arg("-C")
        .arg(manifest_dir.join("test"))
        .arg("signals")
        .status()
        .unwrap();
    assert!(status.success(), "failed to build signals fixture");
    manifest_dir.join("test/signals")
}

/// Signals delivered when recording (one at whatever instruction a busy loop was at, whose spin
/// count the fixture prints) are delivered at the same points on replay, and the syscalls they
/// interrupt and the handlers' sigreturns put the threads where they went.
#[test]
fn record_and_replay_signals_match() {
    let fixture = build_fixture();
    let test_dir = unique_test_dir();
    std::fs::create_dir_all(&test_dir).unwrap();
    let trace_path = test_dir.join("signals.trace");
    let trace_path_str = trace_path.to_str().unwrap();

    let record = run_warpspeed(&["record", trace_path_str, fixture.to_str().unwrap()]);
    assert!(
        record.status.success(),
        "record failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        record.status,
        String::from_utf8_lossy(&record.stdout),
        String::from_utf8_lossy(&record.stderr)
    );

    let replay = run_warpspeed(&["replay", trace_path_str]);
    assert!(
        replay.status.success(),
        "replay failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        replay.status,
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );

    let record_stdout = String::from_utf8(record.stdout).unwrap();
    let replay_stdout = String::from_utf8(replay.stdout).unwrap();
    for line in [
        "kill: caught 30",
        "alarm in a loop: at spin ",
        "restarted read: 1 x, alarmed 1",
        "SIGCHLD: reaped 1",
        "SIGSEGV: handled yes",
    ] {
        assert!(record_stdout.contains(line), "missing {line:?}:\n{record_stdout}");
    }
    assert_eq!(record_stdout, replay_stdout, "replay output differed");
    let replay_stderr = String::from_utf8_lossy(&replay.stderr);
    assert!(!replay_stderr.contains("ERROR"), "replay diverged:\n{replay_stderr}");

    std::fs::remove_dir_all(test_dir).unwrap();
}
