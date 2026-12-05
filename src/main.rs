use gguf_guard::{discovery, hashes, json_string, label, scan, volumes, ResultRow};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const HELP: &str = r#"GGUF Guard 1.1 | 로컬 모델 검사
사용법  gguf-guard [옵션] [파일 또는 폴더 ...]
경로를 생략하면 발견된 기본 모델 저장소와 Downloads를 검색합니다.
  --all-drives     연결된 로컬 디스크와 USB의 읽을 수 있는 파일에서 GGUF를 찾습니다.
  --defaults       지정한 경로와 기본 경로를 함께 검사합니다.
  --list-roots     검색할 위치를 표시합니다. --all-drives와 함께 쓰면 드라이브 목록을 미리 봅니다.
  --quick          파일 구조만 확인하고 악성 해시 대조를 생략합니다.
  --denylist 파일  공개 해시 7개에 신뢰하는 사용자 SHA-256 목록을 추가합니다.
  --json           표준 출력에 JSON 보고서를 기록합니다.
  --help           도움말을 표시합니다.
  --               이후 인수를 모두 파일 경로로 처리합니다.
기본 모드는 각 후보 전체의 SHA-256을 계산하므로 대형 모델은 시간이 걸립니다.
종료 코드  0 검사 완료 · 1 탐지/검토 항목 · 2 오류/검사 불완전 (탐지도 있으면 1)
"#;
#[derive(Default)]
struct Options {
    roots: Vec<PathBuf>,
    defaults: bool,
    all_drives: bool,
    list: bool,
    quick: bool,
    json: bool,
    denylist: Option<PathBuf>,
    help: bool,
}
fn options(args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut args = args.peekable();
    let mut o = Options::default();
    while let Some(arg) = args.next() {
        if arg == "--" {
            o.roots.extend(args.map(PathBuf::from));
            break;
        }
        match arg.to_str() {
            Some("-h" | "--help") => o.help = true,
            Some("--all-drives") => o.all_drives = true,
            Some("--defaults") => o.defaults = true,
            Some("--list-roots") => o.list = true,
            Some("--quick") => o.quick = true,
            Some("--json") => o.json = true,
            Some("--denylist") => {
                o.denylist = Some(
                    args.next()
                        .map(PathBuf::from)
                        .ok_or("--denylist 뒤에 파일 경로가 필요합니다.")?,
                )
            }
            Some(a) if a.starts_with('-') => {
                return Err(format!(
                    "알 수 없는 옵션 {}. 경로 앞에는 -- 를 쓸 수 있습니다.",
                    json_string(a)
                ))
            }
            _ => o.roots.push(arg.into()),
        }
    }
    if o.quick && o.denylist.is_some() {
        return Err("--quick과 --denylist를 함께 사용할 수 없습니다.".into());
    }
    if o.all_drives && (o.defaults || !o.roots.is_empty()) {
        return Err("--all-drives는 기본 경로와 개별 경로를 포함할 필요가 없습니다. 전체 검사는 --all-drives만 지정하세요.".into());
    }
    Ok(o)
}
fn inspect_path(path: &Path, full: bool, local: &HashSet<String>) -> (u64, ResultRow) {
    let (mut file, before) = match discovery::safe_open_regular(path).and_then(|f| {
        let metadata = f.metadata()?;
        Ok((f, metadata))
    }) {
        Ok(pair) => pair,
        Err(e) => return (0, ResultRow::read_error(format!("파일 열기 실패. {e}"))),
    };
    let size = before.len();
    let mut row = scan(&mut file, size, full, local);
    match file.metadata() {
        Ok(after) if after.len() == size && after.modified().ok() == before.modified().ok() => (),
        _ => row.mark_changed(),
    }
    (size, row)
}
fn encode_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| json_string(&p.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(",")
}

fn encode_issues(issues: &[String]) -> String {
    issues
        .iter()
        .map(|s| json_string(s))
        .collect::<Vec<_>>()
        .join(",")
}

fn resolve_scope(opts: &Options) -> volumes::VolumePlan {
    if opts.all_drives {
        return volumes::local_volumes();
    }
    let mut roots = opts.roots.clone();
    if roots.is_empty() || opts.defaults {
        roots.extend(discovery::default_roots());
    }
    volumes::VolumePlan {
        roots,
        excluded: Vec::new(),
        warnings: Vec::new(),
    }
}

fn execute(opts: Options) -> Result<i32, String> {
    if opts.help {
        print!("{HELP}");
        return Ok(0);
    }
    let plan = resolve_scope(&opts);
    if opts.list {
        if opts.json {
            println!(
                r#"{{"roots":[{}],"excluded_mounts":[{}],"warnings":[{}]}}"#,
                encode_paths(&plan.roots),
                encode_paths(&plan.excluded),
                encode_issues(&plan.warnings)
            );
        } else {
            for p in &plan.roots {
                println!("{}", json_string(&p.to_string_lossy()));
            }
            for m in &plan.warnings {
                eprintln!("검색 안내  {}", json_string(m));
            }
            if plan.roots.is_empty() {
                eprintln!("검색 가능한 위치를 찾지 못했습니다.");
            }
        }
        return Ok(if plan.roots.is_empty() || !plan.warnings.is_empty() {
            2
        } else {
            0
        });
    }
    let local = match &opts.denylist {
        Some(p) => hashes::load_denylist(p)?,
        None => HashSet::new(),
    };
    Ok(scan_scope(&opts, plan, &local))
}

fn scan_scope(opts: &Options, plan: volumes::VolumePlan, local: &HashSet<String>) -> i32 {
    let full = !opts.quick;
    let scope = if opts.all_drives {
        "all_local_drives"
    } else {
        "selected_paths"
    };
    let empty = plan.roots.is_empty();
    let plan_warning = !plan.warnings.is_empty();
    if opts.json {
        // Stream rows. A workstation can contain far more candidates than a model cache.
        println!(
            r#"{{"version":"{}","scope":"{scope}","mode":"{}","builtin_hashes":7,"extra_hashes":{},"roots":[{}],"excluded_mounts":[{}],"results":["#,
            env!("CARGO_PKG_VERSION"),
            if full { "full" } else { "structure_only" },
            local.len(),
            encode_paths(&plan.roots),
            encode_paths(&plan.excluded)
        );
    } else {
        println!(
            "GGUF Guard | {} · {}\n검색 위치",
            if opts.all_drives {
                "로컬 드라이브 전체 검사"
            } else {
                "선택 경로 검사"
            },
            if full {
                "구조 검사 + SHA-256 대조"
            } else {
                "구조 검사"
            }
        );
        for p in &plan.roots {
            println!("  {}", json_string(&p.to_string_lossy()));
        }
    }
    let mut alerts = 0;
    let mut published_hits = 0;
    let mut hit_paths = Vec::new();
    let mut unresolved = 0;
    let mut seen = 0;
    let visit = |path: &Path| {
        let p = json_string(&path.to_string_lossy());
        if !opts.json {
            eprintln!("모델 후보 확인 중  {p}");
        }
        let (size, row) = inspect_path(path, full, local);
        let status = row.inspection.status;
        if status == "known_bad" {
            published_hits += 1;
            if !opts.json && hit_paths.len() < 16 {
                hit_paths.push(p.clone());
            }
        }
        if matches!(
            status,
            "known_bad" | "listed" | "review" | "structural_error"
        ) {
            alerts += 1;
        }
        if row.inspection.incomplete {
            unresolved += 1;
        }
        if opts.json {
            let comma = if seen == 0 { "" } else { "," };
            println!(
                r#"{comma}{{"path":{p},"size":{size},"scan":{}}}"#,
                row.json()
            );
        } else {
            println!("[{}] {p}", label(status));
            for (_, msg) in &row.inspection.findings {
                println!("  {}", json_string(msg));
            }
            if let Some(d) = row.digest {
                println!("  SHA-256  {d}");
            }
        }
        seen += 1;
    };
    let stats = if opts.all_drives {
        let mut last = Instant::now();
        discovery::discover_volumes(&plan.roots, &plan.excluded, visit, |count, path| {
            if count == 1 || last.elapsed() >= Duration::from_secs(4) {
                eprintln!(
                    "탐색 중  {count}개 항목 확인 · {}",
                    json_string(&path.to_string_lossy())
                );
                last = Instant::now();
            }
        })
    } else {
        discovery::discover(&plan.roots, visit)
    };
    let mut issues = plan.warnings;
    issues.extend(stats.issues);
    if empty {
        issues.push("검색할 위치를 찾지 못했습니다.".into());
    }
    let incomplete =
        !stats.complete || empty || plan_warning || unresolved > 0 || stats.skipped_offline > 0;
    if opts.json {
        println!(
            r#"],"summary":{{"candidates":{seen},"alerts":{alerts},"published_hash_matches":{published_hits},"unresolved":{unresolved},"incomplete":{incomplete},"entries":{},"discovery_errors":{},"skipped_links":{},"skipped_special":{},"skipped_offline":{},"skipped_mounts":{}}},"issues":[{}]}}"#,
            stats.entries,
            stats.errors,
            stats.skipped_links,
            stats.skipped_special,
            stats.skipped_offline,
            stats.skipped_mounts,
            encode_issues(&issues)
        );
    } else {
        for issue in &issues {
            eprintln!("검색 안내  {}", json_string(issue));
        }
        println!("\n탐색 {}개 항목 · GGUF 후보 {seen}개 · 탐지/검토 {alerts}개 · 미판정/일부 실패 {unresolved}개",stats.entries);
        println!("공개 악성 해시 일치 {published_hits}개");
        for path in hit_paths {
            println!("  {path}");
        }
        if published_hits > 16 {
            println!("  이 요약에는 처음 16개 경로를 표시했습니다.");
        }
        println!("탐색 오류 {}건(경로 예시 최대 32개) · 링크 {}개 · 특수 파일 {}개 · 오프라인 파일 {}개 · 건너뛴 마운트 경계 {}곳",stats.errors,stats.skipped_links,stats.skipped_special,stats.skipped_offline,stats.skipped_mounts);
        if seen == 0 {
            println!("읽을 수 있었던 범위에서 GGUF 후보를 찾지 못했습니다.");
        }
        if incomplete {
            println!("일부 위치 또는 파일을 끝까지 확인하지 못했습니다.");
        }
        println!("검사 결과는 파일의 구조와 등록된 악성 지표에 대한 것입니다.");
    }
    if alerts > 0 {
        1
    } else if incomplete {
        2
    } else {
        0
    }
}
fn main() {
    let code = match options(std::env::args_os().skip(1)).and_then(execute) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("오류  {}", json_string(&e));
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn volume_preview_accepts_json_and_does_not_start_a_scan() {
        let opts = options(
            ["--all-drives", "--list-roots", "--json"]
                .into_iter()
                .map(OsString::from),
        )
        .unwrap();
        assert!(opts.all_drives && opts.list && opts.json);
        assert!(options(["--all-drives", "/path"].into_iter().map(OsString::from)).is_err());
    }

    #[test]
    fn full_scope_hashes_hidden_extensionless_models_and_reports_unreadable_roots() {
        let tmp = std::env::temp_dir().join(format!("gguf-whole-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(tmp.clone());
        let hidden = tmp.join("unrelated-software/.cache");
        fs::create_dir_all(&hidden).unwrap();
        let mut bytes = b"GGUF".to_vec();
        bytes.extend(3u32.to_le_bytes());
        bytes.extend([0; 16]);
        fs::write(hidden.join("opaque-model"), &bytes).unwrap();
        let skip = tmp.join("network");
        fs::create_dir(&skip).unwrap();
        fs::write(skip.join("broken.gguf"), b"broken").unwrap();
        let options = Options {
            all_drives: true,
            ..Default::default()
        };
        let plan = || volumes::VolumePlan {
            roots: vec![tmp.clone()],
            excluded: vec![skip.clone()],
            warnings: vec![],
        };
        assert_eq!(scan_scope(&options, plan(), &HashSet::new()), 0);
        let list = HashSet::from([
            "a4e5e156ddec27e286f75328784d7106b60a4eb1d246e950a001a3f944fbda99".to_owned(),
        ]);
        assert_eq!(scan_scope(&options, plan(), &list), 1);
        let mut partial = plan();
        partial.roots.push(tmp.join("not-mounted-any-longer"));
        assert_eq!(scan_scope(&options, partial, &HashSet::new()), 2);
    }
}
