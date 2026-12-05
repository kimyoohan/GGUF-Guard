use std::collections::HashSet;
use std::convert::TryInto;
use std::fmt::Write as _;

use std::io::{self, BufRead, Read};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

const BLOCK_SIZE: usize = 64;
const READ_BUFFER_SIZE: usize = 128 * 1024;
const MAX_DENYLIST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DENYLIST_LINE: usize = 16 * 1024;
const MAX_DENYLIST_ENTRIES: usize = 100_000;

// Initial words and round constants from FIPS 180-4, sections 5.3.3 and 4.2.2.
const INITIAL: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const ROUND: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), BLOCK_SIZE);
    let mut words = [0u32; 64];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().expect("four-byte chunk"));
    }
    for i in 16..64 {
        let a = words[i - 15];
        let b = words[i - 2];
        let sigma0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
        let sigma1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        words[i] = words[i - 16]
            .wrapping_add(sigma0)
            .wrapping_add(words[i - 7])
            .wrapping_add(sigma1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (word, constant) in words.iter().zip(ROUND.iter()) {
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(sum1)
            .wrapping_add(choose)
            .wrapping_add(*constant)
            .wrapping_add(*word);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = sum0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (old, new) in state.iter_mut().zip([a, b, c, d, e, f, g, h].iter()) {
        *old = old.wrapping_add(*new);
    }
}

pub(crate) struct Sha256 {
    words: [u32; 8],
    tail: [u8; BLOCK_SIZE],
    used: usize,
    size: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            words: INITIAL,
            tail: [0; BLOCK_SIZE],
            used: 0,
            size: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        self.size += bytes.len() as u64;
        if self.used != 0 {
            let n = (BLOCK_SIZE - self.used).min(bytes.len());
            self.tail[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            if self.used < BLOCK_SIZE {
                return;
            }
            compress(&mut self.words, &self.tail);
            bytes = &bytes[n..];
        }
        let mut chunks = bytes.chunks_exact(BLOCK_SIZE);
        for block in chunks.by_ref() {
            compress(&mut self.words, block);
        }
        let rest = chunks.remainder();
        self.used = rest.len();
        self.tail[..self.used].copy_from_slice(rest);
    }

    pub(crate) fn finish(mut self) -> String {
        let bit_length = (self.size * 8).to_be_bytes();
        self.tail[self.used] = 0x80;
        self.tail[self.used + 1..].fill(0);
        if self.used >= 56 {
            compress(&mut self.words, &self.tail);
            self.tail.fill(0);
        }
        self.tail[56..].copy_from_slice(&bit_length);
        compress(&mut self.words, &self.tail);
        let mut result = String::with_capacity(64);
        for word in &self.words {
            write!(result, "{word:08x}").expect("writing to a String");
        }
        result
    }
}

/// Hash exactly `size` bytes from the current reader position, failing on early EOF.
pub fn sha256_reader(reader: &mut impl Read, size: u64) -> io::Result<String> {
    if size > u64::MAX / 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SHA-256 길이 제한 초과",
        ));
    }
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; READ_BUFFER_SIZE];
    let mut remaining = size;
    while remaining != 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        remaining -= n as u64;
    }
    Ok(hash.finish())
}

/// Parse a bounded plain-text indicator list without resolving any embedded filenames.
pub fn parse_denylist<R: BufRead>(reader: R) -> Result<HashSet<String>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DENYLIST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("해시 목록 읽기 오류 ({error})"))?;
    if bytes.len() as u64 > MAX_DENYLIST_BYTES {
        return Err("해시 목록이 8 MiB를 초과합니다".to_string());
    }
    let mut entries = HashSet::new();
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    for (i, raw) in bytes.split(|&b| b == b'\n').enumerate() {
        let line_no = i + 1;
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.len() > MAX_DENYLIST_LINE {
            return Err(format!("해시 목록 {line_no}행이 16 KiB를 초과합니다"));
        }
        let first = line.iter().find(|&&b| b != b' ' && b != b'\t');
        if first.is_none() || first == Some(&b'#') {
            continue;
        }
        // GNU sha256sum prefixes a backslash when the filename is escaped.
        // The name is informational. It is never used as a filesystem path.
        let entry = line.strip_prefix(b"\\").unwrap_or(line);
        let escaped = entry.len() != line.len();
        let (hex, suffix) = entry.split_at(entry.len().min(64));
        let raw_digest = !escaped && suffix.is_empty();
        let checksum_record = suffix.len() >= 3
            && suffix[0] == b' '
            && (suffix[1] == b' ' || suffix[1] == b'*')
            && !suffix[2..].contains(&0);
        if hex.len() != 64
            || !hex.iter().all(u8::is_ascii_hexdigit)
            || !(raw_digest || checksum_record)
        {
            return Err(format!(
                "해시 목록 {line_no}행 형식 오류. 64자리 SHA-256 또는 sha256sum 형식이 필요합니다"
            ));
        }
        let normalized: String = hex.iter().map(|b| b.to_ascii_lowercase() as char).collect();
        entries.insert(normalized);
        if entries.len() > MAX_DENYLIST_ENTRIES {
            return Err(format!(
                "해시 목록의 고유 항목이 {MAX_DENYLIST_ENTRIES}개를 초과합니다"
            ));
        }
    }
    if entries.is_empty() {
        return Err("해시 목록에 SHA-256 값이 없습니다".to_string());
    }
    Ok(entries)
}

/// Accept one SHA-256 digest or GNU sha256sum record per line and whole-line # comments.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_denylist(path: &Path) -> Result<HashSet<String>, String> {
    let read_error = |error: io::Error| format!("해시 목록 읽기 오류 ({error})");
    let name = path.file_name().ok_or("해시 목록 파일을 선택하세요.")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = std::fs::canonicalize(parent)
        .map_err(read_error)?
        .join(name);
    let file = crate::discovery::safe_open_regular(&resolved).map_err(read_error)?;
    let meta = file.metadata().map_err(read_error)?;
    if !meta.is_file() || meta.len() > MAX_DENYLIST_BYTES {
        return Err("해시 목록은 8 MiB 이하의 일반 파일이어야 합니다".to_string());
    }
    parse_denylist(std::io::BufReader::new(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn reference_vectors() {
        for (message, digest) in [
            (
                "",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            ("abc", ABC),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(
                sha256_reader(&mut message.as_bytes(), message.len() as u64).unwrap(),
                digest
            );
        }
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_reader(&mut &million_a[..], million_a.len() as u64).unwrap(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_boundaries() {
        for (len, wanted) in [
            (
                55,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                63,
                "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            (
                65,
                "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
            ),
            (
                131073,
                "7e009ea4ef882e385b3c0bcbbfa8d009bb0a633bdd764415c09182ee0e75da73",
            ),
        ] {
            let data = vec![b'a'; len];
            let mut hash = Sha256::new();
            for part in data.chunks(13) {
                hash.update(part);
                hash.update(&[]);
            }
            assert_eq!(hash.finish(), wanted);
        }
        assert!(sha256_reader(&mut &b"x"[..], 2).is_err());
    }

    #[test]
    fn reads_compatible_list_formats() {
        let list = format!("\u{feff}# source\r\n  # imported\n\n{}\r\n{ABC}  folder/model\n{ABC} *model\n\\{ABC}  name\\nwith escape\n", ABC.to_uppercase());
        let entries = parse_denylist(list.as_bytes()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries.contains(ABC));
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_input() {
        for invalid in [
            "",
            "# empty",
            "abcd",
            &format!("{ABC} filename"),
            &format!("{ABC} *"),
            &format!("{ABC}  x\0y"),
            &format!("{}g", &ABC[..63]),
        ] {
            assert!(parse_denylist(invalid.as_bytes()).is_err());
        }
        assert!(parse_denylist(format!("{ABC}\nwrong").as_bytes())
            .unwrap_err()
            .contains("2행"));
    }
}
