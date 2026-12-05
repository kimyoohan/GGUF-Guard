//! Read-only model discovery. Only a four-byte prefix is read to find renamed
//! files. A selected file or a .gguf name is passed to the full checker even
//! if the signature is absent. No models, templates or companion code are run.
use std::collections::HashSet;
use std::env;
use std::fs::{self, File, Metadata, OpenOptions, ReadDir};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub struct DiscoveryStats {
    pub entries: usize,
    pub candidates: usize,
    pub skipped_links: usize,
    pub skipped_special: usize,
    pub skipped_offline: usize,
    pub skipped_mounts: usize,
    pub errors: usize,
    pub complete: bool,
    pub issues: Vec<String>,
}

impl Default for DiscoveryStats {
    fn default() -> Self {
        Self {
            entries: 0,
            candidates: 0,
            skipped_links: 0,
            skipped_special: 0,
            skipped_offline: 0,
            skipped_mounts: 0,
            errors: 0,
            complete: true,
            issues: Vec::new(),
        }
    }
}

impl DiscoveryStats {
    fn note(&mut self, text: String) {
        if self.issues.len() < 32 {
            self.issues.push(text);
        }
    }

    fn error(&mut self, path: &Path, message: impl std::fmt::Display) {
        self.complete = false;
        self.errors += 1;
        if self.issues.len() < 32 {
            self.note(format!("{} — {}", display_path(path), message));
        }
    }
}

/// Neutralize control and directional characters in filenames for terminals.
fn display_path(path: &Path) -> String {
    let mut text = String::new();
    for c in path.to_string_lossy().chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            text.extend(c.escape_unicode());
        } else {
            text.push(c);
        }
    }
    text
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "linux")]
fn xdg_download_path(home: &Path, config: &str) -> Option<PathBuf> {
    // Read only the documented literal forms. This is a config parser, not a shell.
    let value = config.lines().find_map(|line| {
        line.trim()
            .strip_prefix("XDG_DOWNLOAD_DIR=")?
            .strip_prefix('"')?
            .strip_suffix('"')
    })?;
    let path = if let Some(subdir) = value.strip_prefix("$HOME/") {
        home.join(subdir)
    } else {
        PathBuf::from(value)
    };
    // An XDG user-dir set to HOME means disabled. Do not widen the default scope.
    if path.is_absolute()
        && path.parent().is_some()
        && path != home
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        Some(path)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn configured_downloads(home: &Path) -> Option<PathBuf> {
    let file = env_path("XDG_CONFIG_HOME")
        .unwrap_or_else(|| home.join(".config"))
        .join("user-dirs.dirs");
    let mut text = String::new();
    let mut data = safe_open_regular(&file).ok()?.take(32 * 1024 + 1);
    if data.read_to_string(&mut text).ok()? > 32 * 1024 {
        return None;
    }
    xdg_download_path(home, &text)
}

/// Includes existing conventional caches, Downloads, and inaccessible candidates
/// (to report permission errors). An explicit override is kept even if missing.
pub fn default_roots() -> Vec<PathBuf> {
    let mut locations = Vec::new();
    let mut add = |path: PathBuf, explicit: bool| {
        let missing = matches!(fs::symlink_metadata(&path), Err(ref e) if e.kind() == io::ErrorKind::NotFound);
        if (explicit || !missing) && !locations.contains(&path) {
            locations.push(path);
        }
    };
    for name in [
        "OLLAMA_MODELS",
        "HF_HUB_CACHE",
        "HUGGINGFACE_HUB_CACHE",
        "LLAMA_CACHE",
    ] {
        if let Some(path) = env_path(name) {
            add(path, true);
        }
    }
    if let Some(path) = env_path("HF_HOME") {
        add(path.join("hub"), true);
    }
    if let Some(path) = env_path("XDG_CACHE_HOME") {
        add(path.join("huggingface/hub"), false);
        add(path.join("llama.cpp"), false);
    }
    #[cfg(windows)]
    if let Some(path) = env_path("LOCALAPPDATA") {
        add(path.join("llama.cpp"), false);
    }
    #[cfg(target_os = "linux")]
    add(PathBuf::from("/usr/share/ollama/.ollama/models"), false);
    #[cfg(windows)]
    let home = env_path("USERPROFILE");
    #[cfg(not(windows))]
    let home = env_path("HOME");
    if let Some(home) = home {
        for dir in [
            ".ollama/models",
            ".lmstudio/models",
            ".cache/lm-studio/models",
            ".cache/huggingface/hub",
            ".cache/llama.cpp",
            "Downloads",
        ] {
            add(home.join(dir), false);
        }
        #[cfg(target_os = "macos")]
        add(home.join("Library/Caches/llama.cpp"), false);
        #[cfg(target_os = "linux")]
        if let Some(path) = configured_downloads(&home) {
            add(path, false);
        }
    }
    locations
}

#[cfg(windows)]
fn is_link(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

// Offline placeholders must not be materialized by opening their contents.
#[cfg(windows)]
fn is_offline(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // RECALL_ON_OPEN shares a numeric value with FILE_ATTRIBUTE_EA and is
    // interpreted separately only for directory-enumeration metadata.
    const OFFLINE_OR_RECALL: u32 = 0x0000_1000 | 0x0040_0000;
    metadata.file_attributes() & OFFLINE_OR_RECALL != 0
}

#[cfg(target_os = "macos")]
fn is_offline(metadata: &Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    metadata.st_flags() & SF_DATALESS != 0
}

#[cfg(not(any(windows, target_os = "macos")))]
fn is_offline(_: &Metadata) -> bool {
    false
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(windows)]
fn pin_directories(path: &Path) -> io::Result<Vec<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x02000000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    let mut guards = Vec::new();
    let ancestors: Vec<_> = path.ancestors().collect();
    for parent in ancestors.into_iter().rev() {
        if parent.as_os_str().is_empty() {
            continue;
        }
        // Denying delete sharing pins each ancestor against replacement while
        // the next component is inspected. Never traverse junctions.
        let guard = OpenOptions::new()
            .access_mode(0)
            .share_mode(1 | 2)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)?;
        let metadata = guard.metadata()?;
        if is_link(&metadata) || !metadata.is_dir() {
            return Err(refused("링크 또는 일반 폴더가 아닌 경로입니다."));
        }
        guards.push(guard);
    }
    Ok(guards)
}

fn open_checked(path: &Path, directory: bool) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if is_offline(&before)
        || is_link(&before)
        || !(if directory {
            before.is_dir()
        } else {
            before.is_file()
        })
    {
        return Err(refused("일반 파일 또는 요청한 종류의 폴더가 아닙니다."));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    let _guards = match path.parent() {
        Some(parent) => pin_directories(parent)?,
        None => Vec::new(),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .custom_flags(0x02000000 | 0x00200000)
            .share_mode(1 | 2);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Non-blocking protects against a regular file being replaced by a FIFO.
        // These Linux ABIs use different O_NOFOLLOW values.
        #[cfg(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        const OPEN_FLAGS: i32 = 0o4000 | 0o100000;
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        ))]
        const OPEN_FLAGS: i32 = 0o4000 | 0o400000;
        #[cfg(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        ))]
        options.custom_flags(OPEN_FLAGS);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Darwin O_NOFOLLOW_ANY | O_NOFOLLOW | O_NONBLOCK.
        options.custom_flags(0x20000000 | 0x100 | 0x4);
    }
    let file = options.open(path)?;
    let after = file.metadata()?;
    if is_offline(&after)
        || is_link(&after)
        || !(if directory {
            after.is_dir()
        } else {
            after.is_file()
        })
    {
        return Err(refused("경로의 파일 종류가 검사 도중 바뀌었습니다."));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(refused("경로가 검사 도중 바뀌었습니다."));
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // Kernel-reported handle location catches ancestor redirections before
        // any contents are read. Paths produced by discovery are canonical.
        let expected = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()?.join(path)
        };
        if fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))? != expected {
            return Err(refused("링크가 포함되어 있거나 검사 도중 바뀐 경로입니다."));
        }
    }
    Ok(file)
}

pub fn safe_open_regular(path: &Path) -> io::Result<File> {
    open_checked(path, false)
}

struct Directory {
    entries: ReadDir,
    _guard: File,
}

fn open_directory(path: &Path) -> io::Result<Directory> {
    let guard = open_checked(path, true)?;
    #[cfg(target_os = "linux")]
    let entries = {
        use std::os::unix::io::AsRawFd;
        fs::read_dir(format!("/proc/self/fd/{}", guard.as_raw_fd()))?
    };
    #[cfg(not(target_os = "linux"))]
    let entries = fs::read_dir(path)?;
    Ok(Directory {
        entries,
        _guard: guard,
    })
}

fn is_candidate(path: &Path, explicit: bool, size: u64) -> io::Result<bool> {
    if explicit
        || path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("gguf"))
    {
        return Ok(true);
    }
    if size < 4 {
        return Ok(false);
    }
    let mut bytes = [0; 4];
    safe_open_regular(path)?.read_exact(&mut bytes)?;
    // Ollama also recognizes the reversed magic for its big-endian variant.
    Ok(&bytes == b"GGUF" || &bytes == b"FUGG")
}

pub struct DiscoveryLimits {
    pub max_entries: usize,
    pub max_candidates: usize,
    pub max_depth: usize,
}

impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            max_entries: 500_000,
            max_candidates: 10_000,
            max_depth: 64,
        }
    }
}

// Only volume roots and the current directory chain are retained during a
// whole-machine walk. The number of matched files does not grow walker memory.
struct VolumeBoundaries {
    paths: HashSet<PathBuf>,
    #[cfg(unix)]
    roots: HashSet<(u64, u64)>,
    #[cfg(unix)]
    devices: HashSet<u64>,
    #[cfg(unix)]
    current_device: Option<u64>,
    #[cfg(target_os = "linux")]
    current_mount: Option<u64>,
    #[cfg(unix)]
    ancestors: Vec<(u64, u64)>,
}

#[cfg(unix)]
fn identity(metadata: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(target_os = "linux")]
fn directory_mount_id(path: &Path) -> io::Result<u64> {
    use std::os::fd::AsRawFd;
    let guard = open_checked(path, true)?;
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", guard.as_raw_fd()))?;
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("디렉터리의 커널 마운트 ID를 확인하지 못했습니다."))
}

struct Walker<'a, F, C> {
    limits: &'a DiscoveryLimits,
    visit: F,
    cancelled: C,
    progress: &'a mut dyn FnMut(usize, &Path),
    stats: DiscoveryStats,
    seen_candidates: Option<HashSet<PathBuf>>,
    volumes: Option<VolumeBoundaries>,
    stopped: bool,
}

impl<F: FnMut(&Path), C: FnMut() -> bool> Walker<'_, F, C> {
    fn stop(&mut self, message: &str) {
        self.stopped = true;
        self.stats.complete = false;
        self.stats.note(message.to_string());
    }

    fn entry(&mut self) -> bool {
        if (self.cancelled)() {
            self.stop("사용자가 탐색을 중지했습니다.");
        } else if self.stats.entries >= self.limits.max_entries {
            self.stop("파일·폴더 개수 한도에 도달했습니다. 더 작은 폴더를 선택하세요.");
        } else {
            self.stats.entries += 1;
        }
        !self.stopped
    }

    fn inspect(&mut self, path: &Path, depth: usize, explicit: bool) -> io::Result<()> {
        let whole = self.volumes.is_some();
        if whole && (depth == 0 || self.stats.entries % 1024 == 0) {
            (self.progress)(self.stats.entries, path);
        }
        if depth > 0
            && self
                .volumes
                .as_ref()
                .is_some_and(|v| v.paths.contains(path))
        {
            self.stats.skipped_mounts += 1;
            return Ok(());
        }
        let meta = fs::symlink_metadata(path)?;
        #[cfg(unix)]
        if let Some(volumes) = &mut self.volumes {
            let id = identity(&meta);
            if depth == 0 {
                volumes.current_device = Some(id.0);
                #[cfg(target_os = "linux")]
                {
                    volumes.current_mount = if meta.is_dir() {
                        Some(directory_mount_id(path)?)
                    } else {
                        None
                    };
                }
            } else if volumes.roots.contains(&id) {
                self.stats.skipped_mounts += 1;
                return Ok(());
            } else if volumes.current_device != Some(id.0) {
                // Nested Btrfs subvolumes may change st_dev without crossing a
                // mount boundary. A metadata-only fdinfo check distinguishes
                // them from new mounts absent from the initial mount snapshot.
                #[cfg(target_os = "linux")]
                let same_mount =
                    meta.is_dir() && Some(directory_mount_id(path)?) == volumes.current_mount;
                #[cfg(not(target_os = "linux"))]
                let same_mount = false;
                if !same_mount {
                    self.stats.skipped_mounts += 1;
                    if !volumes.devices.contains(&id.0) {
                        self.stats.error(
                            path,
                            "검색 시작 시 확인한 로컬 볼륨 범위를 벗어난 파일 시스템입니다.",
                        );
                    }
                    return Ok(());
                }
            }
            if depth > 0 && meta.is_dir() && volumes.ancestors.contains(&id) {
                self.stats
                    .error(path, "이미 탐색 중인 폴더로 이어지는 순환 경로입니다.");
                return Ok(());
            }
        }
        if is_offline(&meta) {
            self.stats.skipped_offline += 1;
            if explicit && !whole {
                self.stats
                    .error(path, "파일 내용이 기기에 저장되어 있지 않습니다.");
            }
        } else if is_link(&meta) {
            self.stats.skipped_links += 1;
            if explicit {
                self.stats.complete = false;
                self.stats.note(format!(
                    "{} — 링크입니다. 실제 저장 위치를 선택하세요.",
                    display_path(path)
                ));
            }
        } else if meta.is_dir() {
            if depth >= self.limits.max_depth {
                self.stats.error(path, "폴더 깊이 한도에 도달했습니다.");
            } else {
                #[cfg(unix)]
                let parent_device = self.volumes.as_mut().and_then(|volumes| {
                    let id = identity(&meta);
                    volumes.ancestors.push(id);
                    volumes.current_device.replace(id.0)
                });
                let result = self.directory(path, depth);
                #[cfg(unix)]
                if let Some(volumes) = &mut self.volumes {
                    volumes.ancestors.pop();
                    volumes.current_device = parent_device;
                }
                result?;
            }
        } else if meta.is_file() {
            if is_candidate(path, explicit && !whole, meta.len())?
                && self
                    .seen_candidates
                    .as_mut()
                    .is_none_or(|seen| seen.insert(path.to_path_buf()))
            {
                if self.stats.candidates >= self.limits.max_candidates {
                    self.stop("GGUF 후보 개수 한도에 도달했습니다. 더 작은 폴더를 선택하세요.");
                } else {
                    self.stats.candidates += 1;
                    (self.visit)(path);
                }
            }
        } else {
            self.stats.skipped_special += 1;
            if explicit {
                self.stats
                    .error(path, "탐색 가능한 일반 파일 또는 폴더가 아닙니다.");
            }
        }
        Ok(())
    }

    fn directory(&mut self, path: &Path, depth: usize) -> io::Result<()> {
        let dir = open_directory(path)?;
        for item in dir.entries {
            if !self.entry() {
                break;
            }
            match item {
                Ok(entry) => {
                    let child = path.join(entry.file_name());
                    #[cfg(windows)]
                    if !self
                        .volumes
                        .as_ref()
                        .is_some_and(|v| v.paths.contains(&child))
                    {
                        // Windows supplies DirEntry metadata in FindFirstFileW /
                        // FindNextFileW. Check the enumeration-only recall flag
                        // before opening the child by name for any metadata.
                        use std::os::windows::fs::MetadataExt;
                        const RECALL_ON_OPEN: u32 = 0x0004_0000;
                        match entry.metadata() {
                            Ok(m)
                                if m.file_attributes() & RECALL_ON_OPEN != 0 || is_offline(&m) =>
                            {
                                self.stats.skipped_offline += 1;
                                continue;
                            }
                            Err(e) => {
                                self.stats.error(&child, e);
                                continue;
                            }
                            _ => (),
                        }
                    }
                    if let Err(error) = self.inspect(&child, depth + 1, false) {
                        self.stats.error(&child, error);
                    }
                }
                Err(error) => self.stats.error(path, error),
            }
            if self.stopped {
                break;
            }
        }
        Ok(())
    }
}

pub fn discover<F: FnMut(&Path)>(roots: &[PathBuf], visit: F) -> DiscoveryStats {
    discover_with_options(roots, &DiscoveryLimits::default(), || false, visit)
}

pub fn discover_with_options<F: FnMut(&Path), C: FnMut() -> bool>(
    roots: &[PathBuf],
    limits: &DiscoveryLimits,
    cancelled: C,
    visit: F,
) -> DiscoveryStats {
    let mut walker = Walker {
        limits,
        visit,
        cancelled,
        stats: DiscoveryStats::default(),
        seen_candidates: Some(HashSet::new()),
        volumes: None,
        progress: &mut |_, _| {},
        stopped: false,
    };
    for root in roots {
        if !walker.entry() {
            break;
        }
        // Resolve explicitly selected parent directories once (e.g. /var on
        // macOS); keep the final component so a selected link still gets reported.
        let location = match (root.parent(), root.file_name()) {
            (Some(parent), Some(name)) => {
                let parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                fs::canonicalize(parent).map(|p| p.join(name))
            }
            _ => fs::canonicalize(root),
        };
        match location {
            Ok(path) => {
                if let Err(e) = walker.inspect(&path, 0, true) {
                    walker.stats.error(root, e);
                }
            }
            Err(e) => walker.stats.error(root, e),
        }
        if walker.stopped {
            break;
        }
    }
    walker.stats
}

/// Visit all local volume roots from a single volume snapshot. Path boundaries
/// are compared before metadata access. A local volume nested below an excluded
/// mount can still be entered by its own explicitly scheduled root.
pub fn discover_volumes<F: FnMut(&Path), P: FnMut(usize, &Path)>(
    roots: &[PathBuf],
    excluded: &[PathBuf],
    visit: F,
    mut progress: P,
) -> DiscoveryStats {
    let limits = DiscoveryLimits {
        max_entries: usize::MAX,
        max_candidates: usize::MAX,
        max_depth: 128,
    };
    let mut pending = Vec::new();
    let mut paths: HashSet<PathBuf> = excluded.iter().cloned().collect();
    #[cfg(unix)]
    let mut identities = HashSet::new();
    for root in roots {
        if !paths.insert(root.clone()) {
            continue;
        }
        #[cfg(unix)]
        if let Ok(meta) = fs::symlink_metadata(root) {
            if !identities.insert(identity(&meta)) {
                continue;
            }
        }
        pending.push(root);
    }
    let mut walker = Walker {
        limits: &limits,
        visit,
        cancelled: || false,
        progress: &mut progress,
        stats: DiscoveryStats::default(),
        seen_candidates: None,
        stopped: false,
        volumes: Some(VolumeBoundaries {
            paths,
            #[cfg(unix)]
            devices: identities.iter().map(|id| id.0).collect(),
            #[cfg(unix)]
            roots: identities,
            #[cfg(unix)]
            current_device: None,
            #[cfg(target_os = "linux")]
            current_mount: None,
            #[cfg(unix)]
            ancestors: Vec::new(),
        }),
    };
    for root in pending {
        if !walker.entry() {
            break;
        }
        if let Err(error) = walker.inspect(root, 0, true) {
            walker.stats.error(root, error);
        }
        if walker.stopped {
            break;
        }
    }
    walker.stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            loop {
                let dir = env::temp_dir().join(format!(
                    "gguf_discovery_{}_{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&dir) {
                    Ok(()) => return Self(fs::canonicalize(dir).unwrap()),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("temporary directory: {e}"),
                }
            }
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recognizes_localized_downloads_without_expanding_disabled_directory() {
        let home = Path::new("/home/user");
        assert_eq!(
            xdg_download_path(home, r#"XDG_DOWNLOAD_DIR="$HOME/다운로드""#),
            Some(home.join("다운로드"))
        );
        assert!(xdg_download_path(home, r#"XDG_DOWNLOAD_DIR="$HOME/""#).is_none());
        assert!(xdg_download_path(home, r#"XDG_DOWNLOAD_DIR="$HOME/../""#).is_none());
    }

    #[test]
    fn named_and_renamed_candidates_are_found_once() {
        let tmp = TempRoot::new();
        let blob = tmp.0.join("sha256-123");
        fs::write(&blob, b"GGUF").unwrap();
        fs::write(tmp.0.join("v3.be"), b"FUGG").unwrap();
        fs::write(tmp.0.join("case.GgUf"), b"").unwrap();
        fs::write(tmp.0.join("readme"), b"ordinary text mentioning GGUF").unwrap();
        let mut hits = Vec::new();
        let s = discover(&[tmp.0.clone(), blob], |p| hits.push(p.to_path_buf()));
        assert_eq!(hits.len(), 3);
        assert_eq!(s.candidates, 3);
        assert_eq!(s.errors, 0);
        assert!(s.complete);
    }

    #[cfg(unix)]
    #[test]
    fn skips_snapshot_links_and_external_directory_links() {
        use std::os::unix::fs::symlink;
        let tmp = TempRoot::new();
        let outside = TempRoot::new();
        fs::write(outside.0.join("external.gguf"), b"").unwrap();
        let blob = tmp.0.join("blob");
        fs::write(&blob, b"GGUF").unwrap();
        let snapshot = tmp.0.join("snapshot.gguf");
        symlink(&blob, &snapshot).unwrap();
        symlink(&outside.0, tmp.0.join("other")).unwrap();
        let mut hits = Vec::new();
        let s = discover(std::slice::from_ref(&tmp.0), |p| hits.push(p.to_path_buf()));
        assert_eq!(hits, [blob]);
        assert_eq!(s.skipped_links, 2);
        assert!(safe_open_regular(&snapshot).is_err());
        let explicit = discover(&[snapshot], |_| panic!("selected link must be skipped"));
        assert!(!explicit.complete);
        assert_eq!(explicit.skipped_links, 1);
    }

    #[test]
    fn volume_walk_uses_independent_nested_roots_and_excludes_boundaries() {
        let tmp = TempRoot::new();
        let volume = tmp.0.join("volume");
        let network = tmp.0.join("network");
        let inner = network.join("other-local-volume");
        fs::create_dir(&volume).unwrap();
        fs::create_dir_all(&inner).unwrap();
        let wanted = [
            tmp.0.join("one.gguf"),
            volume.join("renamed"),
            inner.join("three.GGUF"),
        ];
        for path in &wanted {
            fs::write(path, b"GGUF").unwrap();
        }
        fs::write(network.join("outside.gguf"), b"GGUF").unwrap();
        let mut seen = Vec::new();
        let mut ticks = Vec::new();
        let roots = [tmp.0.clone(), volume.clone(), inner.clone(), volume.clone()];
        let s = discover_volumes(
            &roots,
            &[network],
            |p| seen.push(p.to_path_buf()),
            |_, p| ticks.push(p.to_path_buf()),
        );
        assert_eq!(seen.len(), 3);
        assert!(wanted.iter().all(|p| seen.contains(p)));
        assert!(s.complete);
        assert_eq!(s.skipped_mounts, 2);
        assert_eq!(ticks, [tmp.0.clone(), volume, inner]);
    }

    #[test]
    fn mounted_files_need_a_matching_name_or_prefix() {
        let tmp = TempRoot::new();
        let text = tmp.0.join("ordinary");
        let blob = tmp.0.join("blob");
        fs::write(&text, b"ordinary").unwrap();
        fs::write(&blob, b"GGUF").unwrap();
        let mut seen = Vec::new();
        let s = discover_volumes(
            &[text, blob.clone()],
            &[],
            |p| seen.push(p.to_path_buf()),
            |_, _| {},
        );
        assert_eq!(s.candidates, 1);
        assert!(s.complete);
        assert_eq!(seen, [blob]);
    }

    #[cfg(unix)]
    #[test]
    fn whole_volume_walk_counts_fifo_links_and_missing_roots() {
        use std::os::unix::fs::symlink;
        let tmp = TempRoot::new();
        let outside = TempRoot::new();
        fs::write(outside.0.join("do-not-read.gguf"), b"GGUF").unwrap();
        symlink(&outside.0, tmp.0.join("alias")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(tmp.0.join("fifo.gguf"))
            .status()
            .unwrap();
        assert!(status.success());
        let roots = [tmp.0.clone(), tmp.0.join("missing")];
        let s = discover_volumes(&roots, &[], |_| panic!("no ordinary model"), |_, _| {});
        assert_eq!(s.skipped_links, 1);
        assert_eq!(s.skipped_special, 1);
        assert_eq!(s.errors, 1);
        assert!(!s.complete);
    }

    #[test]
    fn limits_cancellation_and_missing_roots_are_reported() {
        let tmp = TempRoot::new();
        for n in 0..3 {
            fs::write(tmp.0.join(format!("{n}.gguf")), b"GGUF").unwrap();
        }
        let roots = [tmp.0.clone()];
        let limits = DiscoveryLimits {
            max_candidates: 1,
            ..Default::default()
        };
        let s = discover_with_options(&roots, &limits, || false, |_| {});
        assert_eq!(s.candidates, 1);
        assert!(!s.complete);
        let s = discover_with_options(&roots, &DiscoveryLimits::default(), || true, |_| {});
        assert_eq!(s.entries, 0);
        assert!(!s.complete);
        let s = discover(&[tmp.0.join("missing")], |_| panic!("absent file"));
        assert_eq!(s.errors, 1);
        assert!(!s.complete);
    }
}
