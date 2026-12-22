// Differential harness for spike 02 (protocol v2 client). Oracle
// helpers shell out to real git's own client/inspection commands
// (git for-each-ref, git ls-remote, git fetch-pack, git rev-list) the
// same way spike 01's harness shelled out to verify-pack/cat-file.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Ground truth ref list for P1's ls-refs oracle comparison.
///
/// New Git versions can include root refs directly. Older versions list
/// refs/ with for-each-ref and resolve HEAD separately. An unborn HEAD has no
/// object ID and is therefore omitted, just as in the wire response.
pub fn oracle_refs(repo: &Path, prefixes: &[&str]) -> BTreeSet<(String, String)> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo)
        .env("LC_ALL", "C")
        .arg("for-each-ref")
        .arg("--format=%(objectname) %(refname)");
    if prefixes.is_empty() {
        cmd.arg("--include-root-refs");
    } else {
        for p in prefixes {
            cmd.arg(p);
        }
    }
    let mut output = cmd.output().expect("failed to run git for-each-ref");
    let unsupported = !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("unknown option `include-root-refs'");
    let mut refs = BTreeSet::new();
    if prefixes.is_empty() && unsupported {
        output = Command::new("git")
            .current_dir(repo)
            .args(["for-each-ref", "--format=%(objectname) %(refname)"])
            .output()
            .expect("failed to run legacy git for-each-ref");
        let head = Command::new("git")
            .current_dir(repo)
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .output()
            .expect("failed to resolve HEAD");
        if head.status.success() {
            refs.insert((
                String::from_utf8(head.stdout)
                    .expect("invalid HEAD oid")
                    .trim()
                    .to_owned(),
                "HEAD".to_owned(),
            ));
        } else {
            assert_eq!(head.status.code(), Some(1), "git rev-parse HEAD failed");
        }
    }
    assert!(
        output.status.success(),
        "git for-each-ref failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    refs.extend(parse_oid_refname_lines(&output.stdout));
    refs
}

/// P2 oracle: the ground-truth minimal object set for a fetch of
/// `wants` given the client already has `haves`. Equivalent to what a
/// correct negotiation should produce.
/// `git rev-list --objects <wants> --not <haves>`.
pub fn oracle_object_set(repo: &Path, wants: &[String], haves: &[String]) -> BTreeSet<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo).arg("rev-list").arg("--objects");
    for w in wants {
        cmd.arg(w);
    }
    if !haves.is_empty() {
        cmd.arg("--not");
        for h in haves {
            cmd.arg(h);
        }
    }
    let output = cmd.output().expect("failed to run git rev-list --objects");
    assert!(
        output.status.success(),
        "git rev-list --objects failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Each line is "<oid>" or "<oid> <path>" (path present for blobs/trees
    // reached via a named path from a commit); we only need the oid.
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split(' ').next().unwrap().to_string())
        .collect()
}

/// Write raw pack bytes received over the wire to a scratch file and
/// build an idx for them via real `git index-pack` - a normal,
/// necessary step any git client performs after a fetch (not a
/// shortcut around anything we're testing: the OBJECT SET the pack
/// contains, produced by our own negotiation logic, is what's under
/// test here, not pack-parsing, which spike 01 already proved).
pub fn index_received_pack(pack_bytes: &[u8], scratch_name: &str) -> (PathBuf, PathBuf) {
    let pack_path = std::env::temp_dir().join(format!(
        "rustgit-proto-{}-{}.pack",
        std::process::id(),
        scratch_name
    ));
    std::fs::write(&pack_path, pack_bytes).expect("failed to write received pack to scratch file");

    let output = Command::new("git")
        .arg("index-pack")
        .arg(&pack_path)
        .output()
        .expect("failed to run git index-pack on received pack");
    assert!(
        output.status.success(),
        "git index-pack failed on received pack: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let idx_path = pack_path.with_extension("idx");
    (pack_path, idx_path)
}

fn parse_oid_refname_lines(bytes: &[u8]) -> BTreeSet<(String, String)> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut parts = l.splitn(2, ' ');
            let oid = parts.next().expect("missing oid").to_string();
            let refname = parts.next().expect("missing refname").to_string();
            (oid, refname)
        })
        .collect()
}
