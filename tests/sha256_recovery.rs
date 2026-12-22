//! Native SHA-256 receive-pack crash recovery, checked with stock Git.
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn git(dir: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut child = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn text(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(git(dir, args, None).stdout)
        .unwrap()
        .trim()
        .to_owned()
}

fn pkt(data: &[u8], out: &mut Vec<u8>) {
    write!(out, "{:04x}", data.len() + 4).unwrap();
    out.extend_from_slice(data);
}

struct TrackedChild(Child);
impl Drop for TrackedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn receive(repo: &Path, request: &[u8], crash: Option<(&Path, &str)>) -> Vec<u8> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dengel-git"));
    cmd.arg("receive-pack")
        .arg(repo)
        .env_remove("RUSTGIT_CHECKPOINT_DIR")
        .env_remove("RUSTGIT_CRASH_AT")
        .env_remove("REFSTORE_HARNESS_CHECKPOINT_DIR")
        .env_remove("REFSTORE_HARNESS_CRASH_AT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((dir, point)) = crash {
        cmd.env("RUSTGIT_CHECKPOINT_DIR", dir)
            .env("RUSTGIT_CRASH_AT", point);
    }
    let mut child = TrackedChild(cmd.spawn().unwrap());
    child.0.stdin.take().unwrap().write_all(request).unwrap();
    if let Some((dir, point)) = crash {
        let marker = dir.join(format!("at_{point}"));
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child exited before {point}"
            );
            assert!(Instant::now() < deadline, "timed out waiting for {point}");
            std::thread::sleep(Duration::from_millis(10));
        }
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        Vec::new()
    } else {
        let status = child.0.wait().unwrap();
        let mut stdout = Vec::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(status.success(), "receive-pack failed: {stderr}");
        stdout
    }
}

#[test]
fn sha256_two_ref_push_recovers_after_native_process_kill() {
    for point in [
        "after_quarantine_write",
        "after_connectivity_ok",
        "after_promote",
        "after_rename_before_unlock",
        "after_durable_commit",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        git(
            root,
            &[
                "-c",
                "init.defaultRefFormat=files",
                "-c",
                "init.defaultRefStorageFormat=files",
                "init",
                "-q",
                "--object-format=sha256",
                "--initial-branch=main",
                "source",
            ],
            None,
        );
        let source = root.join("source");
        git(&source, &["config", "user.name", "Fixture"], None);
        git(
            &source,
            &["config", "user.email", "fixture@example.invalid"],
            None,
        );
        git(
            &source,
            &["commit", "-q", "--allow-empty", "-m", "old"],
            None,
        );
        let old = text(&source, &["rev-parse", "HEAD"]);
        git(
            root,
            &[
                "-c",
                "init.defaultRefFormat=files",
                "-c",
                "init.defaultRefStorageFormat=files",
                "clone",
                "-q",
                "--bare",
                "source",
                "server.git",
            ],
            None,
        );
        let server = root.join("server.git");
        git(&server, &["update-ref", "refs/heads/side", &old], None);
        git(
            &source,
            &["commit", "-q", "--allow-empty", "-m", "new"],
            None,
        );
        let new = text(&source, &["rev-parse", "HEAD"]);
        assert_eq!(new.len(), 64);
        let pack = git(
            &source,
            &["pack-objects", "--stdout", "--revs"],
            Some(format!("{new}\n^{old}\n").as_bytes()),
        )
        .stdout;
        let mut request = Vec::new();
        pkt(
            format!("{old} {new} refs/heads/main\0report-status atomic object-format=sha256\n")
                .as_bytes(),
            &mut request,
        );
        pkt(
            format!("{old} {new} refs/heads/side\n").as_bytes(),
            &mut request,
        );
        request.extend_from_slice(b"0000");
        request.extend_from_slice(&pack);
        let checkpoints = root.join("checkpoints");
        std::fs::create_dir(&checkpoints).unwrap();
        receive(&server, &request, Some((&checkpoints, point)));

        dengel_git_engine::receive::recover_repository(&server).unwrap();
        let main = text(&server, &["rev-parse", "refs/heads/main"]);
        let side = text(&server, &["rev-parse", "refs/heads/side"]);
        assert_eq!(main, side, "partial batch after {point}");
        if matches!(point, "after_rename_before_unlock" | "after_durable_commit") {
            assert_eq!(main, new, "committed batch after {point}");
        } else {
            assert_eq!(main, old, "uncommitted batch after {point}");
        }
        git(&server, &["fsck", "--full", "--strict"], None);
        if main == old {
            let response = receive(&server, &request, None);
            let response = String::from_utf8_lossy(&response);
            assert!(
                response.contains("ok refs/heads/main") && response.contains("ok refs/heads/side"),
                "retry failed after {point}: {response}"
            );
        }
        assert_eq!(text(&server, &["rev-parse", "refs/heads/main"]), new);
        assert_eq!(text(&server, &["rev-parse", "refs/heads/side"]), new);
        git(&server, &["fsck", "--full", "--strict"], None);
    }
}
