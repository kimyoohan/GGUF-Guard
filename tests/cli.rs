use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "gguf-guard-cli-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn model(version: u32) -> Vec<u8> {
    let mut v = b"GGUF".to_vec();
    v.extend(version.to_le_bytes());
    v.extend([0; 16]); // vocabulary-only container header
    v
}
fn run(args: &[&str], p: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gguf-guard"))
        .args(args)
        .arg(p)
        .output()
        .unwrap()
}
fn report(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn full_folder_scan_classifies_candidates_and_ignores_plain_siblings() {
    let tmp = Fixture::new();
    fs::write(tmp.0.join("no-extension"), model(3)).unwrap();
    fs::write(tmp.0.join("incomplete.gguf"), b"GGUF").unwrap();
    fs::write(tmp.0.join("future.gguf"), model(99)).unwrap();
    fs::write(tmp.0.join("notes.txt"), b"ordinary notes").unwrap();
    let o = run(&["--json"], &tmp.0);
    assert_eq!(o.status.code(), Some(1));
    let text = report(&o);
    for key in [
        "\"status\":\"structure_ok\"",
        "\"status\":\"structural_error\"",
        "\"status\":\"inconclusive\"",
        "\"candidates\":3",
        "\"unresolved\":1",
        "\"incomplete\":true",
    ] {
        assert!(text.contains(key), "{text}");
    }
    assert!(!text.contains("notes.txt"));
}

#[test]
fn user_list_requires_hash_and_is_distinct_from_published_indicators() {
    let tmp = Fixture::new();
    let file = tmp.0.join("local.gguf");
    fs::write(&file, model(3)).unwrap();
    let list = tmp.0.join("list.txt");
    // Independently evaluated with the standard system sha256sum tool.
    fs::write(
        &list,
        "a4e5e156ddec27e286f75328784d7106b60a4eb1d246e950a001a3f944fbda99\n",
    )
    .unwrap();
    let o = run(&["--json", "--denylist", list.to_str().unwrap()], &file);
    assert_eq!(o.status.code(), Some(1));
    assert!(report(&o).contains("\"status\":\"listed\""));
    assert!(!report(&o).contains("\"status\":\"known_bad\""));
    let quick = run(&["--json", "--quick"], &file);
    assert_eq!(quick.status.code(), Some(0));
    assert!(report(&quick).contains("\"sha256\":null"));
    let conflict = run(&["--quick", "--denylist", list.to_str().unwrap()], &file);
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn empty_directory_and_nonexistent_path_are_distinct() {
    let tmp = Fixture::new();
    let empty = run(&["--json"], &tmp.0);
    assert_eq!(empty.status.code(), Some(0));
    assert!(report(&empty).contains("\"candidates\":0"));
    let missing = run(&["--json"], &tmp.0.join("absent"));
    assert_eq!(missing.status.code(), Some(2));
    assert!(report(&missing).contains("\"incomplete\":true"));
}
