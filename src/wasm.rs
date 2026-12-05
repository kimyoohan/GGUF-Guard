// The host reads ranges of the one File chosen for this operation. It writes at most
// len bytes to the live Rust slice, synchronously, and never retains the pointer.
use crate::{hashes, json_string, scan};
use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{self, BufReader, Read, Seek, SeekFrom};

#[link(wasm_import_module = "local")]
extern "C" {
    fn read_range(offset: f64, ptr: *mut u8, len: usize) -> i32;
}
struct LocalFile {
    size: u64,
    pos: u64,
}
impl Read for LocalFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.size.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        // SAFETY: read_range can access only this instance's memory and is provided
        // by the bundled synchronous, length-checked worker.
        let count = unsafe { read_range(self.pos as f64, buf.as_mut_ptr(), n) };
        if count <= 0 || count as usize > n {
            return Err(io::Error::other("로컬 파일을 읽을 수 없습니다."));
        }
        self.pos += count as u64;
        Ok(count as usize)
    }
}
impl Seek for LocalFile {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let pos = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
            SeekFrom::End(n) => self.size as i128 + n as i128,
        };
        if pos < 0 || pos > u64::MAX as i128 {
            return Err(io::Error::other("파일 위치 오류"));
        }
        self.pos = pos as u64;
        Ok(self.pos)
    }
}
thread_local! {
    static RESULT: RefCell<String> = const { RefCell::new(String::new()) };
    static LIST: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
}
fn save(s: String) -> usize {
    RESULT.with(|r| {
        r.replace(s);
        r.borrow().as_ptr() as usize
    })
}
#[no_mangle]
pub extern "C" fn result_len() -> usize {
    RESULT.with(|r| r.borrow().len())
}
#[no_mangle]
pub extern "C" fn inspect(size: f64, full: u32) -> usize {
    let mut f = LocalFile {
        size: size as u64,
        pos: 0,
    };
    let ret = LIST.with(|l| scan(&mut f, size as u64, full != 0, &l.borrow()).json());
    save(ret)
}
#[no_mangle]
pub extern "C" fn set_list(size: f64) -> usize {
    LIST.with(|l| l.borrow_mut().clear());
    let f = LocalFile {
        size: size as u64,
        pos: 0,
    };
    let res = hashes::parse_denylist(BufReader::new(f));
    match res {
        Ok(list) => {
            let n = list.len();
            LIST.with(|l| {
                l.replace(list);
            });
            save(format!(r#"{{"count":{n}}}"#))
        }
        Err(e) => save(format!(r#"{{"error":{}}}"#, json_string(&e))),
    }
}

// A bounded staging buffer allows asynchronous browser file reads to be delivered
// to the same streaming SHA-256 implementation used by the native scanner.
const TRANSFER_BYTES: usize = 1024 * 1024;
thread_local! {
    static TRANSFER: RefCell<Vec<u8>> = RefCell::new(vec![0; TRANSFER_BYTES]);
    static HASH: RefCell<hashes::Sha256> = RefCell::new(hashes::Sha256::new());
}
#[no_mangle]
pub extern "C" fn transfer_ptr() -> usize {
    TRANSFER.with(|buf| buf.borrow_mut().as_mut_ptr() as usize)
}
#[no_mangle]
pub extern "C" fn hash_start() {
    HASH.with(|state| {
        state.replace(hashes::Sha256::new());
    });
}
#[no_mangle]
pub extern "C" fn hash_update(len: usize) -> u32 {
    if len > TRANSFER_BYTES {
        return 0;
    }
    TRANSFER.with(|buf| HASH.with(|state| state.borrow_mut().update(&buf.borrow()[..len])));
    1
}
#[no_mangle]
pub extern "C" fn hash_finish() -> usize {
    let digest = HASH.with(|state| state.replace(hashes::Sha256::new()).finish());
    let fields = LIST.with(|l| {
        crate::indicator_match(&digest, &l.borrow())
            .map(|(status, code, detail)| {
                format!(
                    r#""match_status":{},"code":{},"detail":{}"#,
                    json_string(status),
                    json_string(code),
                    json_string(&detail)
                )
            })
            .unwrap_or_else(|| r#""match_status":null,"code":null,"detail":null"#.into())
    });
    save(format!(
        r#"{{"sha256":{},{} }}"#,
        json_string(&digest),
        fields
    ))
}
