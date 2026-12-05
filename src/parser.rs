//! Bounded static checks for GGUF. No model objects are constructed.
//! The caller supplies a seekable, read-only view and the size of the same input.

use std::collections::HashSet;
use std::io::{self, BufReader, Read, Seek, SeekFrom};

const MAX_METADATA: u64 = 16_384;
const MAX_TENSORS: u64 = 65_536;
const MAX_NAME_BYTES: u64 = 8 * 1024 * 1024;
const MAX_INDEX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_VARIABLE_ITEMS: u64 = 2_000_000;
const MAX_ARRAY_DEPTH: usize = 8;
const MAX_TEMPLATE_BYTES: u64 = 1024 * 1024;
const MAX_ALL_TEMPLATE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ALIGNMENT: u64 = 1024 * 1024;

#[derive(Debug)]
pub struct Inspection {
    pub status: &'static str,
    pub incomplete: bool,
    pub findings: Vec<(String, String)>,
    pub version: Option<u32>,
    pub tensors: Option<u64>,
    pub metadata: Option<u64>,
}

impl Inspection {
    fn review(&mut self, code: &str, detail: &str) {
        self.status = "review";
        if !self.findings.iter().any(|(existing, _)| existing == code) {
            self.findings.push((code.to_owned(), detail.to_owned()));
        }
    }

    fn partial(&mut self, code: &str, detail: String) {
        self.incomplete = true;
        if self.status == "structure_ok" {
            self.status = "inconclusive";
        }
        if !self.findings.iter().any(|(existing, _)| existing == code) {
            self.findings.push((code.to_owned(), detail));
        }
    }
}

struct Problem {
    status: &'static str,
    code: &'static str,
    detail: String,
}

fn invalid(code: &'static str, detail: &str) -> Problem {
    Problem {
        status: "structural_error",
        code,
        detail: detail.to_owned(),
    }
}

fn limited(code: &'static str, detail: &str) -> Problem {
    Problem {
        status: "inconclusive",
        code,
        detail: detail.to_owned(),
    }
}

impl From<io::Error> for Problem {
    fn from(err: io::Error) -> Self {
        limited(
            "read_error",
            &format!("파일 읽기 중 오류가 발생했습니다 ({err})."),
        )
    }
}

type Checked<T> = Result<T, Problem>;

struct IndexReader<R: Read + Seek> {
    stream: BufReader<R>,
    size: u64,
    position: u64,
    big_endian: bool,
    variable_items_left: u64,
    name_bytes_left: u64,
}

impl<R: Read + Seek> IndexReader<R> {
    fn bounds(&self, bytes: u64) -> Checked<()> {
        if bytes > self.size.saturating_sub(self.position) {
            return Err(invalid(
                "unexpected_end",
                "헤더나 색인에 기록된 길이가 실제 파일 끝을 넘습니다.",
            ));
        }
        if bytes > MAX_INDEX_BYTES.saturating_sub(self.position) {
            return Err(limited(
                "index_limit",
                "헤더와 색인의 검사 한도(512 MiB)에 도달했습니다.",
            ));
        }
        Ok(())
    }

    fn read(&mut self, dest: &mut [u8]) -> Checked<()> {
        self.bounds(dest.len() as u64)?;
        self.stream.read_exact(dest)?;
        self.position += dest.len() as u64;
        Ok(())
    }

    fn skip(&mut self, bytes: u64) -> Checked<()> {
        self.bounds(bytes)?;
        self.stream.seek_relative(bytes as i64)?;
        self.position += bytes;
        Ok(())
    }

    fn u32(&mut self) -> Checked<u32> {
        let mut b = [0; 4];
        self.read(&mut b)?;
        Ok(if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    fn u64(&mut self) -> Checked<u64> {
        let mut b = [0; 8];
        self.read(&mut b)?;
        Ok(if self.big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }

    fn name(&mut self, max_len: u64) -> Checked<Vec<u8>> {
        let length = self.u64()?;
        if length > max_len {
            return Err(invalid(
                "name_length",
                "메타데이터 키 또는 텐서 이름이 GGUF 규격의 길이 한도를 넘습니다.",
            ));
        }
        self.bounds(length)?;
        self.name_bytes_left = self.name_bytes_left.checked_sub(length).ok_or_else(|| {
            limited(
                "name_limit",
                "검사할 키와 텐서 이름의 합계가 8 MiB를 넘습니다.",
            )
        })?;
        let mut value = vec![0; length as usize];
        self.read(&mut value)?;
        Ok(value)
    }

    fn booleans(&mut self, mut count: u64) -> Checked<()> {
        self.bounds(count)?;
        let mut chunk = [0; 4096];
        while count > 0 {
            let n = count.min(chunk.len() as u64) as usize;
            self.read(&mut chunk[..n])?;
            if chunk[..n].iter().any(|&b| b > 1) {
                return Err(invalid(
                    "bool_value",
                    "GGUF 불리언 값이 허용 범위(0 또는 1)를 벗어났습니다.",
                ));
            }
            count -= n as u64;
        }
        Ok(())
    }

    fn values(&mut self, kind: u32, count: u64, depth: usize) -> Checked<()> {
        let width: u64 = match kind {
            0 | 1 => 1,
            2 | 3 => 2,
            4..=6 => 4,
            10..=12 => 8,
            7 => return self.booleans(count),
            8 | 9 => 0,
            _ => {
                return Err(limited(
                    "metadata_type",
                    &format!("지원하지 않는 메타데이터 형식 번호({kind})입니다."),
                ))
            }
        };
        if width > 0 {
            let bytes = count.checked_mul(width).ok_or_else(|| {
                invalid(
                    "array_size",
                    "배열의 바이트 길이가 파일 주소 범위를 넘습니다.",
                )
            })?;
            return self.skip(bytes);
        }
        self.variable_items_left =
            self.variable_items_left.checked_sub(count).ok_or_else(|| {
                limited(
                    "item_limit",
                    "가변 길이 메타데이터의 검사 한도(200만 항목)를 넘습니다.",
                )
            })?;
        if depth > MAX_ARRAY_DEPTH {
            return Err(limited(
                "nesting_limit",
                "중첩 배열의 검사 한도에 도달했습니다.",
            ));
        }
        for _ in 0..count {
            if kind == 8 {
                let bytes = self.u64()?;
                self.skip(bytes)?; // Text and token contents are never interpreted.
            } else {
                let element_type = self.u32()?;
                let length = self.u64()?;
                self.values(element_type, length, depth + 1)?;
            }
        }
        Ok(())
    }
}

// GGML's numeric type IDs with (elements per block, bytes per block).
// Sources: ggml-org/llama.cpp, gguf-py/gguf/constants.py (GGML_QUANT_SIZES)
// and ggml/include/ggml.h. Unknown and retired layouts remain inconclusive.
fn block_layout(kind: u32) -> Option<(u64, u64)> {
    Some(match kind {
        0 | 26 => (1, 4),      // F32, I32
        1 | 25 | 30 => (1, 2), // F16, I16, BF16
        2 | 20 => (32, 18),    // Q4_0, IQ4_NL
        3 => (32, 20),         // Q4_1
        6 => (32, 22),         // Q5_0
        7 => (32, 24),         // Q5_1
        8 => (32, 34),         // Q8_0
        9 => (32, 36),         // Q8_1
        10 => (256, 84),       // Q2_K
        11 => (256, 110),      // Q3_K
        12 => (256, 144),      // Q4_K
        13 => (256, 176),      // Q5_K
        14 => (256, 210),      // Q6_K
        15 => (256, 292),      // Q8_K
        16 | 35 => (256, 66),  // IQ2_XXS, TQ2_0
        17 => (256, 74),       // IQ2_XS
        18 => (256, 98),       // IQ3_XXS
        19 => (256, 50),       // IQ1_S
        21 => (256, 110),      // IQ3_S
        22 => (256, 82),       // IQ2_S
        23 => (256, 136),      // IQ4_XS
        24 | 43 => (1, 1),     // I8, F8_E4M3
        27 | 28 => (1, 8),     // I64, F64
        29 => (256, 56),       // IQ1_M
        34 => (256, 54),       // TQ1_0
        39 => (32, 17),        // MXFP4
        40 => (64, 36),        // NVFP4
        41 => (128, 18),       // Q1_0
        42 => (64, 18),        // Q2_0
        _ => return None,
    })
}

fn tensor_bytes(dimensions: &[u64], block: u64, width: u64) -> Checked<u64> {
    if dimensions.contains(&0) {
        return Ok(0);
    }
    let (&first, rest) = dimensions.split_first().unwrap_or((&1, &[]));
    if first % block != 0 {
        return Err(invalid(
            "block_shape",
            "텐서 첫 차원이 해당 양자화 블록의 크기에 맞지 않습니다.",
        ));
    }
    let overflow = || {
        invalid(
            "tensor_size",
            "계산한 텐서 크기가 파일 주소 범위를 넘습니다.",
        )
    };
    let mut bytes = (first / block).checked_mul(width).ok_or_else(overflow)?;
    for &dimension in rest {
        bytes = bytes.checked_mul(dimension).ok_or_else(overflow)?;
    }
    Ok(bytes)
}

fn aligned(value: u64, alignment: u64) -> Checked<u64> {
    let padding = (alignment - value % alignment) % alignment;
    value.checked_add(padding).ok_or_else(|| {
        invalid(
            "offset_overflow",
            "정렬된 위치가 파일 주소 범위를 넘습니다.",
        )
    })
}

fn only_zeros<R: Read>(stream: &mut R, mut length: u64) -> Checked<bool> {
    let mut block = [0; 4096];
    while length > 0 {
        let n = length.min(block.len() as u64) as usize;
        stream.read_exact(&mut block[..n])?;
        if block[..n].iter().any(|&byte| byte != 0) {
            return Ok(false);
        }
        length -= n as u64;
    }
    Ok(true)
}

// Bounded lexical indicators only. Templates are data; never render or evaluate them.
fn check_template<R: Read + Seek>(
    r: &mut IndexReader<R>,
    remaining: &mut u64,
    out: &mut Inspection,
) -> Checked<()> {
    let bytes = r.u64()?;
    r.bounds(bytes)?;
    if bytes > MAX_TEMPLATE_BYTES || bytes > *remaining {
        out.partial(
            "template_limit",
            "채팅 템플릿의 텍스트 검사 한도(개별 1 MiB, 합계 4 MiB)를 넘은 항목이 있습니다.".into(),
        );
        return r.skip(bytes);
    }
    *remaining -= bytes;
    let mut buffer = vec![0; bytes as usize];
    r.read(&mut buffer)?;
    buffer.make_ascii_lowercase();
    let text = String::from_utf8_lossy(&buffer);
    let retrieval = [
        "curl ",
        "wget ",
        "invoke-webrequest",
        "downloadstring(",
        "downloadfile(",
        "urlopen(",
        "requests.get(",
        "invoke-restmethod",
    ];
    let execution = [
        "subprocess.",
        "os.system(",
        "os.popen(",
        "invoke-expression",
        "powershell -",
        "pwsh -",
        "/bin/sh",
        "/bin/bash",
        "bash -c",
        "sh -c",
        "| bash",
        "|bash",
        "| sh",
        "|sh",
        "iex ",
    ];
    if retrieval.iter().any(|&word| text.contains(word))
        && execution.iter().any(|&word| text.contains(word))
    {
        out.review("template_indicators", "채팅 템플릿에 다운로드와 명령 실행을 나타내는 문자열이 함께 있습니다. 설명용 예시일 수도 있으므로 배포 원본과 비교하세요.");
    }
    Ok(())
}

fn check_index<R: Read + Seek>(r: &mut IndexReader<R>, out: &mut Inspection) -> Checked<()> {
    let mut magic = [0; 4];
    r.read(&mut magic)?;
    if magic != *b"GGUF" && magic != *b"FUGG" {
        return Err(invalid(
            "wrong_magic",
            "파일 시작의 4바이트가 GGUF 서명과 일치하지 않습니다.",
        ));
    }
    let mut raw = [0; 4];
    r.read(&mut raw)?;
    let little = u32::from_le_bytes(raw);
    let big = u32::from_be_bytes(raw);
    // Some big-endian producers also reverse the magic; Ollama recognizes FUGG.
    r.big_endian = big == 3 || magic == *b"FUGG";
    let version = if r.big_endian { big } else { little };
    out.version = Some(version);
    if version != 3 && (r.big_endian || version != 2) {
        return Err(limited(
            "version",
            &format!("지원하지 않는 버전 또는 바이트 순서입니다 (버전 필드 {raw:02x?})."),
        ));
    }
    let tensors = r.u64()?;
    out.tensors = Some(tensors);
    let metadata = r.u64()?;
    out.metadata = Some(metadata);
    if metadata > MAX_METADATA || tensors > MAX_TENSORS {
        return Err(limited(
            "count_limit",
            "메타데이터 또는 텐서의 개수가 검사 한도를 넘습니다.",
        ));
    }
    let mut alignment = 32;
    let mut keys = HashSet::new();
    let mut template_budget = MAX_ALL_TEMPLATE_BYTES;
    for _ in 0..metadata {
        let key = r.name(65_535)?;
        if key.is_empty() || !key.iter().all(|b| b.is_ascii_graphic()) {
            return Err(invalid(
                "metadata_key",
                "메타데이터 키가 비어 있거나 인쇄 가능한 ASCII 범위를 벗어났습니다.",
            ));
        }
        let is_alignment = key == b"general.alignment";
        let is_template =
            key == b"tokenizer.chat_template" || key.starts_with(b"tokenizer.chat_template.");
        if !keys.insert(key) {
            return Err(invalid(
                "duplicate_key",
                "같은 메타데이터 키가 여러 번 나타납니다.",
            ));
        }
        let kind = r.u32()?;
        if is_alignment {
            if kind != 4 {
                return Err(invalid(
                    "alignment_type",
                    "general.alignment 값이 규격에 지정된 UINT32가 아닙니다.",
                ));
            }
            alignment = u64::from(r.u32()?);
            if alignment == 0 || alignment % 8 != 0 {
                return Err(invalid(
                    "alignment",
                    "general.alignment 값은 양수인 8의 배수여야 합니다.",
                ));
            }
            if alignment > MAX_ALIGNMENT {
                return Err(limited(
                    "alignment_limit",
                    "정렬 단위가 검사 한도(1 MiB)를 넘습니다.",
                ));
            }
        } else if is_template && kind == 8 {
            check_template(r, &mut template_budget, out)?;
        } else {
            if is_template {
                out.partial(
                    "template_type",
                    "채팅 템플릿 값이 문자열 이외의 형식이어서 텍스트 검사를 수행할 수 없습니다."
                        .into(),
                );
            }
            r.values(kind, 1, 0)?;
        }
    }
    drop(keys);
    let mut names = HashSet::new();
    let mut ranges = Vec::with_capacity(tensors as usize);
    let mut unknown_types = false;
    for _ in 0..tensors {
        let name = r.name(64)?;
        if name.contains(&0) || std::str::from_utf8(&name).is_err() {
            return Err(invalid(
                "tensor_name",
                "텐서 이름에 NUL 바이트가 있거나 UTF-8 인코딩이 올바르지 않습니다.",
            ));
        }
        if !names.insert(name) {
            return Err(invalid(
                "duplicate_tensor",
                "같은 텐서 이름이 여러 번 나타납니다.",
            ));
        }
        let rank = r.u32()? as usize;
        if rank > 4 {
            return Err(limited(
                "tensor_rank",
                "이 검사기가 지원하는 텐서 차원 수(최대 4)를 넘습니다.",
            ));
        }
        let mut shape = [1; 4];
        for dimension in &mut shape[..rank] {
            *dimension = r.u64()?;
        }
        if rank == 0
            || shape[..rank].contains(&0)
            || shape[..rank].iter().any(|&n| n > i64::MAX as u64)
        {
            out.partial("unusual_dimensions", "차원이 없거나 비어 있는 텐서 또는 일반적인 로더의 차원 범위를 넘는 텐서가 있습니다.".into());
        }
        let kind = r.u32()?;
        let offset = r.u64()?;
        if offset % alignment != 0 {
            return Err(invalid(
                "tensor_alignment",
                "텐서 시작 위치가 파일의 정렬 단위에 맞지 않습니다.",
            ));
        }
        let length = match block_layout(kind) {
            Some((block, width)) => Some(tensor_bytes(&shape[..rank], block, width)?),
            None => {
                if !unknown_types {
                    out.partial("tensor_type", format!("지원하지 않는 텐서 형식({kind})이 있어 데이터 범위 일부를 검증할 수 없습니다."));
                    unknown_types = true;
                }
                None
            }
        };
        ranges.push((offset, length));
    }
    drop(names);
    let start = aligned(r.position, alignment)?;
    // Vocabulary-only files may end immediately after their metadata.
    if tensors == 0 && r.size <= start {
        if !only_zeros(&mut r.stream, r.size - r.position)? {
            out.review(
                "trailing_bytes",
                "마지막 메타데이터 뒤에 0이 아닌 추가 바이트가 있습니다.",
            );
        }
        return Ok(());
    }
    if start > r.size {
        return Err(invalid(
            "tensor_data_start",
            "정렬한 텐서 데이터 시작 위치가 실제 파일 끝을 넘습니다.",
        ));
    }
    if !only_zeros(&mut r.stream, start - r.position)? {
        return Err(invalid(
            "header_padding",
            "헤더와 텐서 사이 정렬 패딩에 0이 아닌 바이트가 있습니다.",
        ));
    }
    let available = r.size - start;
    ranges.sort_unstable_by_key(|item| item.0);
    let mut last_end = 0;
    let mut has_gap = false;
    for (offset, length) in ranges {
        if offset > available {
            return Err(invalid(
                "tensor_bounds",
                "텐서 시작 위치가 실제 파일 끝을 넘습니다.",
            ));
        }
        if let Some(bytes) = length {
            if bytes == 0 {
                continue;
            }
            if bytes > available - offset {
                return Err(invalid(
                    "tensor_bounds",
                    "텐서의 선언된 범위가 실제 파일 끝을 넘습니다.",
                ));
            }
            if offset < last_end {
                return Err(invalid(
                    "tensor_overlap",
                    "두 텐서의 데이터 범위가 겹칩니다.",
                ));
            }
            if offset > aligned(last_end, alignment)? {
                has_gap = true;
            }
            last_end = offset + bytes;
        }
    }
    if !unknown_types {
        if has_gap {
            out.review(
                "unreferenced_gap",
                "텐서 데이터 영역에 정렬에 필요한 양보다 큰 미참조 구간이 있습니다.",
            );
        }
        let padded_end = aligned(last_end, alignment)?;
        let extra = if available > padded_end {
            true
        } else if available > last_end {
            r.stream.seek(SeekFrom::Start(start + last_end))?;
            !only_zeros(&mut r.stream, available - last_end)?
        } else {
            false
        };
        if extra {
            out.review(
                "trailing_bytes",
                "마지막 텐서 뒤에 일반적인 정렬 패딩으로 설명되지 않는 데이터가 있습니다.",
            );
        }
    }
    Ok(())
}

fn inspect<R: Read + Seek>(stream: R, size: u64) -> Inspection {
    let mut inspection = Inspection {
        status: "structure_ok",
        incomplete: false,
        findings: Vec::new(),
        version: None,
        tensors: None,
        metadata: None,
    };
    let mut reader = IndexReader {
        stream: BufReader::with_capacity(64 * 1024, stream),
        size,
        position: 0,
        big_endian: false,
        variable_items_left: MAX_VARIABLE_ITEMS,
        name_bytes_left: MAX_NAME_BYTES,
    };
    let result = reader
        .stream
        .seek(SeekFrom::Start(0))
        .map_err(Problem::from)
        .and_then(|_| check_index(&mut reader, &mut inspection));
    if let Err(problem) = result {
        inspection.incomplete |= problem.status == "inconclusive";
        if problem.status == "structural_error" || inspection.status != "review" {
            inspection.status = problem.status;
        }
        inspection
            .findings
            .push((problem.code.to_owned(), problem.detail));
    }
    inspection
}

pub fn inspect_gguf<R: Read + Seek>(file: &mut R, size: u64) -> Inspection {
    inspect(file, size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // A single ordinary f32 weight with the name "w".
    fn weight(big: bool, version: u32) -> Vec<u8> {
        let uint = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let long = |v: u64| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut data = b"GGUF".to_vec();
        data.extend(uint(version));
        data.extend(long(1));
        data.extend(long(0));
        data.extend(long(1));
        data.push(b'w');
        data.extend(uint(1));
        data.extend(long(1));
        data.extend(uint(0));
        data.extend(long(0));
        data.resize(64, 0);
        data.extend(uint(1.0f32.to_bits()));
        data
    }

    fn result(bytes: Vec<u8>) -> Inspection {
        let len = bytes.len() as u64;
        inspect(Cursor::new(bytes), len)
    }

    #[test]
    fn parses_normal_tensors_and_finds_interrupted_copy() {
        for (big, version) in [(false, 2), (false, 3), (true, 3)] {
            let data = weight(big, version);
            assert_eq!(result(data.clone()).status, "structure_ok");
            let mut cut = data;
            cut.pop();
            assert_eq!(result(cut).status, "structural_error");
        }
    }

    #[test]
    fn text_file_and_unsupported_version_have_different_status() {
        assert_eq!(result(b"ordinary text".to_vec()).status, "structural_error");
        assert_eq!(result(weight(false, 1)).status, "inconclusive");
    }

    fn string_metadata(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut data = b"GGUF".to_vec();
        data.extend(3u32.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        data.extend(1u64.to_le_bytes());
        data.extend((key.len() as u64).to_le_bytes());
        data.extend(key);
        data.extend(8u32.to_le_bytes());
        data.extend((value.len() as u64).to_le_bytes());
        data.extend(value);
        data
    }

    #[test]
    fn checks_template_text_only_with_two_indicator_categories() {
        let terms = b"Glossary: requests.get( and os.system(";
        assert_eq!(
            result(string_metadata(
                b"tokenizer.chat_template",
                b"Use curl for docs"
            ))
            .status,
            "structure_ok"
        );
        assert_eq!(
            result(string_metadata(b"general.description", terms)).status,
            "structure_ok"
        );
        let review = result(string_metadata(b"tokenizer.chat_template.help", terms));
        assert_eq!(review.status, "review");
        assert_eq!(review.findings[0].0, "template_indicators");
        assert!(!review.findings[0].1.contains("Glossary"));
    }

    #[test]
    fn explains_template_content_limit_and_preserves_review_findings() {
        let template = vec![b'a'; MAX_TEMPLATE_BYTES as usize + 1];
        let report = result(string_metadata(b"tokenizer.chat_template", &template));
        assert_eq!(report.status, "inconclusive");
        assert_eq!(report.findings[0].0, "template_limit");

        let mut with_tail = string_metadata(b"tokenizer.chat_template", &template);
        with_tail.extend(b"extra");
        let report = result(with_tail);
        assert_eq!(report.status, "review");
        assert_eq!(report.findings.len(), 2);
        assert!(report.incomplete);
    }

    #[test]
    fn walks_tokenizer_string_arrays_and_checks_quantized_row_size() {
        // A vocabulary-only container, with a two-entry array of normal token strings.
        let key = b"tokenizer.ggml.tokens";
        let mut data = b"GGUF".to_vec();
        data.extend(3u32.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        data.extend(1u64.to_le_bytes());
        data.extend((key.len() as u64).to_le_bytes());
        data.extend(key);
        data.extend(9u32.to_le_bytes());
        data.extend(8u32.to_le_bytes());
        data.extend(2u64.to_le_bytes());
        for token in [b"hello".as_slice(), b"world"] {
            data.extend((token.len() as u64).to_le_bytes());
            data.extend(token);
        }
        assert_eq!(result(data).status, "structure_ok");
        let mut quantized = weight(false, 3);
        quantized[37..45].copy_from_slice(&256u64.to_le_bytes());
        quantized[45..49].copy_from_slice(&12u32.to_le_bytes()); // Q4_K
        quantized.resize(64 + 144, 0);
        assert_eq!(result(quantized.clone()).status, "structure_ok");
        quantized.pop();
        assert_eq!(result(quantized).status, "structural_error");
    }

    #[test]
    fn recognizes_reversed_magic_and_an_unknown_tensor_layout() {
        let mut big = weight(true, 3);
        big[0..4].copy_from_slice(b"FUGG");
        assert_eq!(result(big).status, "structure_ok");
        let mut other = weight(false, 3);
        other[45..49].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(result(other).status, "inconclusive");
    }

    #[test]
    fn additional_data_requires_review() {
        let mut data = weight(false, 3);
        data.extend(b"extra");
        let found = result(data);
        assert_eq!(found.status, "review");
        assert_eq!(found.findings[0].0, "trailing_bytes");
    }
}
