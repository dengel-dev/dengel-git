use rustgit::refs::transaction::{execute_transaction, RefOp};
use std::process::Command;

#[test]
fn sha256_transaction_checks_format_and_packed_cas() {
    let dir = std::env::temp_dir().join(format!(
        "rustgit-refs-sha256-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&[
        "-c",
        "init.defaultRefFormat=files",
        "-c",
        "init.defaultRefStorageFormat=files",
        "init",
        "--bare",
        "--object-format=sha256",
    ]);
    let oid = git(&["hash-object", "-w", "--stdin"]);
    assert_eq!(oid.len(), 64);
    let create = RefOp::Create {
        refname: "refs/tags/example".into(),
        new: oid.clone(),
    };
    execute_transaction(&dir, &[create]).unwrap();
    git(&["pack-refs", "--all"]);
    let wrong = RefOp::Delete {
        refname: "refs/tags/example".into(),
        old: Some("1".repeat(40)),
    };
    assert!(execute_transaction(&dir, &[wrong]).is_err());
    let stale = RefOp::Delete {
        refname: "refs/tags/example".into(),
        old: Some("1".repeat(64)),
    };
    assert!(execute_transaction(&dir, &[stale]).is_err());
    assert_eq!(git(&["rev-parse", "refs/tags/example"]), oid);
    let delete = RefOp::Delete {
        refname: "refs/tags/example".into(),
        old: Some(oid),
    };
    execute_transaction(&dir, &[delete]).unwrap();
    assert!(!Command::new("git")
        .current_dir(&dir)
        .args(["show-ref", "--verify", "refs/tags/example"])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::remove_dir_all(dir).unwrap();
}
