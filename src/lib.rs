#[cfg(not(target_arch = "wasm32"))]
pub mod discovery;
pub mod hashes;
mod parser;
#[cfg(not(target_arch = "wasm32"))]
pub mod volumes;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use parser::Inspection;
use std::collections::HashSet;
use std::fmt::Write;
use std::io::{Read, Seek, SeekFrom};

pub const INDICATORS: &str = include_str!("indicators.tsv");

pub struct ResultRow {
    pub inspection: Inspection,
    pub digest: Option<String>,
}

fn published_match(digest: &str) -> Option<&'static str> {
    INDICATORS
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find_map(|(hash, label)| (hash == digest).then_some(label))
}

fn indicator_match(
    digest: &str,
    local: &HashSet<String>,
) -> Option<(&'static str, &'static str, String)> {
    if let Some(label) = published_match(digest) {
        Some((
            "known_bad",
            "published_hash",
            format!("공개된 악성 GGUF 파일과 SHA-256 일치 ({label})."),
        ))
    } else if local.contains(digest) {
        Some((
            "listed",
            "local_hash",
            "사용자가 제공한 차단 목록의 SHA-256과 일치합니다.".into(),
        ))
    } else {
        None
    }
}

impl ResultRow {
    pub fn read_error(detail: String) -> Self {
        Self {
            digest: None,
            inspection: Inspection {
                status: "inconclusive",
                incomplete: true,
                findings: vec![("read_error".into(), detail)],
                version: None,
                tensors: None,
                metadata: None,
            },
        }
    }
    fn record_digest(&mut self, digest: String, local: &HashSet<String>) {
        if let Some((status, code, detail)) = indicator_match(&digest, local) {
            self.inspection.status = status;
            self.inspection.findings.push((code.into(), detail));
        }
        self.digest = Some(digest);
    }
    pub fn mark_changed(&mut self) {
        self.inspection.status = "inconclusive";
        self.inspection.incomplete = true;
        self.digest = None;
        self.inspection.findings.clear();
        self.inspection.findings.push((
            "file_changed".into(),
            "검사 도중 파일이 변경됐습니다. 다운로드가 끝난 뒤 다시 검사하세요.".into(),
        ));
    }
    pub fn json(&self) -> String {
        let i = &self.inspection;
        let findings = i
            .findings
            .iter()
            .map(|(c, d)| {
                format!(
                    r#"{{"code":{},"detail":{}}}"#,
                    json_string(c),
                    json_string(d)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"status":{},"incomplete":{},"version":{},"tensors":{},"metadata":{},"sha256":{},"findings":[{}]}}"#,
            json_string(i.status),
            i.incomplete,
            optional(i.version),
            optional(i.tensors),
            optional(i.metadata),
            self.digest
                .as_ref()
                .map(|s| json_string(s))
                .unwrap_or_else(|| "null".into()),
            findings
        )
    }
}

fn optional<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
}

// Escape control and direction-changing characters before displaying file-controlled text.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn scan<R: Read + Seek>(
    file: &mut R,
    size: u64,
    with_hash: bool,
    local: &HashSet<String>,
) -> ResultRow {
    let inspection = parser::inspect_gguf(file, size);
    let mut row = ResultRow {
        inspection,
        digest: None,
    };
    if with_hash {
        match file
            .seek(SeekFrom::Start(0))
            .and_then(|_| hashes::sha256_reader(file, size))
        {
            Ok(digest) => {
                row.record_digest(digest, local);
            }
            Err(e) => {
                row.inspection.incomplete = true;
                // Preserve positive structural evidence even when hashing fails.
                if row.inspection.status == "structure_ok" {
                    row.inspection.status = "inconclusive";
                }
                row.inspection.findings.push((
                    "hash_failed".into(),
                    format!("전체 파일 해시를 계산하지 못했습니다. {e}"),
                ));
            }
        }
    }
    row
}

pub fn label(status: &str) -> &'static str {
    match status {
        "known_bad" => "공개 악성 해시 일치",
        "listed" => "사용자 차단 목록 일치",
        "structural_error" => "파일 형식 이상",
        "review" => "추가 확인 필요",
        "structure_ok" => "검사 항목 이상 없음",
        _ => "판정 보류",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_indicator_takes_priority_and_preserves_incomplete_evidence() {
        let hash = "6037244a718f2afc2e9eabf6ab253f53fe7b9552792b3533956d63e43e4ac058".to_string();
        let mut row = ResultRow::read_error("test".into());
        let local = HashSet::from([hash.clone()]);
        row.record_digest(hash, &local);
        assert_eq!(row.inspection.status, "known_bad");
        assert!(row.inspection.incomplete);
        assert!(row
            .inspection
            .findings
            .iter()
            .any(|(code, _)| code == "published_hash"));
    }
    #[test]
    fn published_database_has_seven_distinct_sha256_values() {
        let entries: Vec<_> = INDICATORS.lines().filter(|s| !s.starts_with('#')).collect();
        assert_eq!(entries.len(), 7);
        let mut seen = HashSet::new();
        for entry in entries {
            let (hash, label) = entry.split_once('\t').unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(seen.insert(hash));
            assert_eq!(published_match(hash), Some(label));
        }
    }
}
