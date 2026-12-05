//! Operating-system mount inventory for a local-volume scan. Unrecognized
//! filesystems are reported as excluded. This module never opens model files.
use std::path::PathBuf;

#[derive(Default, Debug)]
pub struct VolumePlan {
    pub roots: Vec<PathBuf>,
    pub excluded: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

pub fn local_volumes() -> VolumePlan {
    let mut plan = platform::inventory().unwrap_or_else(|e| VolumePlan {
        warnings: vec![format!("로컬 볼륨 목록 조회 실패. {e}")],
        ..VolumePlan::default()
    });
    plan.roots.sort();
    plan.roots.dedup();
    plan.excluded.sort();
    plan.excluded.dedup();
    if plan.roots.is_empty() && plan.warnings.is_empty() {
        plan.warnings
            .push("검사할 수 있는 마운트된 로컬 볼륨을 찾지 못했습니다.".into());
    }
    plan
}

#[cfg(target_os = "linux")]
mod platform {
    use super::VolumePlan;
    use std::collections::{BTreeMap, HashMap};
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    // mountinfo escapes ASCII space, TAB, newline and literal backslash. Preserve
    // all other bytes, including non-UTF-8 filenames, without shell evaluation.
    fn mount_path(raw: &[u8]) -> io::Result<PathBuf> {
        let mut decoded = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'\\' {
                let b = match raw.get(i + 1..i + 4) {
                    Some(b"040") => b' ',
                    Some(b"011") => b'\t',
                    Some(b"012") => b'\n',
                    Some(b"134") => b'\\',
                    _ => return Err(invalid()),
                };
                decoded.push(b);
                i += 4;
            } else {
                decoded.push(raw[i]);
                i += 1;
            }
        }
        let path = PathBuf::from(OsString::from_vec(decoded));
        if path.is_absolute() {
            Ok(path)
        } else {
            Err(invalid())
        }
    }
    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "마운트 테이블을 해석할 수 없습니다.",
        )
    }
    fn id(x: &[u8]) -> io::Result<u64> {
        std::str::from_utf8(x)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)
    }
    fn local_filesystem(kind: &[u8], source: &[u8], point: &Path) -> bool {
        match kind {
            b"ext2" | b"ext3" | b"ext4" | b"btrfs" | b"xfs" | b"f2fs" | b"vfat" | b"msdos"
            | b"exfat" | b"ntfs" | b"ntfs3" | b"hfs" | b"hfsplus" | b"apfs" | b"ufs" | b"jfs"
            | b"reiserfs" | b"nilfs2" | b"bcachefs" | b"jffs2" | b"ubifs" | b"logfs" | b"zfs"
            | b"iso9660" | b"udf" | b"squashfs" | b"erofs" | b"overlay" | b"aufs" | b"ecryptfs" => {
                true
            }
            b"fuseblk" | b"fuse.ntfs-3g" | b"fuse.exfat" => source.starts_with(b"/dev/"),
            // A live system or container can use an in-memory root filesystem.
            b"tmpfs" | b"ramfs" | b"rootfs" => point == Path::new("/"),
            _ => false,
        }
    }

    struct Mount {
        id: u64,
        parent: u64,
        local: bool,
    }
    fn parse(data: &[u8]) -> io::Result<VolumePlan> {
        let mut groups: BTreeMap<PathBuf, Vec<Mount>> = BTreeMap::new();
        for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut fields = line.split(|&b| b == b' ');
            let mut next = || fields.next().ok_or_else(invalid);
            let id_ = id(next()?)?;
            let parent = id(next()?)?;
            let _device = next()?;
            let _root = next()?;
            let path = mount_path(next()?)?;
            if !fields.any(|f| f == b"-") {
                return Err(invalid());
            }
            let kind = fields.next().ok_or_else(invalid)?;
            let source = fields.next().ok_or_else(invalid)?;
            let local = local_filesystem(kind, source, &path);
            groups.entry(path).or_default().push(Mount {
                id: id_,
                parent,
                local,
            });
        }
        if !groups.contains_key(Path::new("/")) {
            return Err(invalid());
        }
        // Mounts can cover older mounts attached at the same or a deeper path.
        // Only select the layer that is actually reachable through its parent.
        let mut visible: HashMap<PathBuf, u64> = HashMap::new();
        let mut plan = VolumePlan::default();
        for (point, layers) in groups {
            let ancestor = point
                .ancestors()
                .skip(1)
                .find_map(|parent| visible.get(parent))
                .copied();
            let first = if let Some(parent) = ancestor {
                layers.iter().find(|m| m.parent == parent)
            } else {
                layers
                    .iter()
                    .find(|m| m.parent == m.id || !layers.iter().any(|n| n.id == m.parent))
            };
            let Some(mut top) = first else { continue };
            for _ in 0..layers.len() {
                match layers.iter().find(|m| m.parent == top.id && m.id != top.id) {
                    Some(next) => top = next,
                    None => break,
                }
            }
            visible.insert(point.clone(), top.id);
            if top.local {
                plan.roots.push(point);
            } else {
                plan.excluded.push(point);
            }
        }
        Ok(plan)
    }

    pub(super) fn inventory() -> io::Result<VolumePlan> {
        const CAP: u64 = 32 * 1024 * 1024;
        let mut input = Vec::new();
        File::open("/proc/self/mountinfo")?
            .take(CAP + 1)
            .read_to_end(&mut input)?;
        if input.len() as u64 > CAP {
            return Err(io::Error::other("마운트 테이블이 32 MiB를 초과했습니다."));
        }
        parse(&input)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::ffi::OsStrExt;
        #[test]
        fn mounts_and_nested_local_island_are_separate() {
            let plan=parse(b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:2 / /proc rw - proc proc rw\n3 1 0:9 / /net rw - nfs host:/public rw\n4 3 8:2 / /net/USB\\040Disk rw - exfat /dev/sdb1 rw\n5 1 0:4 / /remote rw - fuse.sshfs user@host: rw\n").unwrap();
            assert_eq!(plan.roots, [Path::new("/"), Path::new("/net/USB Disk")]);
            assert!(plan.excluded.contains(&PathBuf::from("/net")));
            assert!(plan.excluded.contains(&PathBuf::from("/proc")));
            assert!(plan.excluded.contains(&PathBuf::from("/remote")));
        }
        #[test]
        fn hidden_local_mount_does_not_trigger_remote_descent() {
            let plan=parse(b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / /covered rw - xfs /dev/sdb1 rw\n3 2 8:3 / /covered/old rw - ext4 /dev/sdc1 rw\n4 2 0:9 / /covered rw - cifs //server/public rw\n5 1 8:4 / /covered/older rw - xfs /dev/sdd1 rw\n").unwrap();
            assert_eq!(plan.roots, [Path::new("/")]);
            assert_eq!(plan.excluded, [Path::new("/covered")]);
        }
        #[test]
        fn preserves_non_utf8_and_rejects_partial_or_bad_records() {
            assert_eq!(
                mount_path(b"/mnt/\xff\\134a")
                    .unwrap()
                    .as_os_str()
                    .as_bytes(),
                b"/mnt/\xff\\a"
            );
            assert!(parse(b"1 0 8:1 / / rw - ext4 /dev/sda rw\nbroken row\n").is_err());
            assert!(mount_path(b"/bad\\0").is_err());
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::VolumePlan;
    use std::ffi::OsStr;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    // Darwin sys/mount.h __DARWIN_STRUCT_STATFS64. x86-64 selects the INODE64
    // symbol explicitly; on arm64 the unsuffixed symbol has this ABI.
    #[repr(C)]
    #[derive(Clone)]
    struct StatFs {
        bsize: u32,
        iosize: i32,
        counters: [u64; 5],
        fsid: [i32; 2],
        owner: u32,
        kind: u32,
        flags: u32,
        subtype: u32,
        typename: [u8; 16],
        mounted_on: [u8; 1024],
        mounted_from: [u8; 1024],
        flags_ext: u32,
        reserved: [u32; 7],
    }
    const _: [(); 2168] = [(); std::mem::size_of::<StatFs>()];
    extern "C" {
        #[cfg_attr(not(target_arch = "aarch64"), link_name = "getfsstat$INODE64")]
        fn getfsstat(buf: *mut StatFs, bytes: i32, flags: i32) -> i32;
    }
    fn nul(bytes: &[u8]) -> io::Result<&[u8]> {
        bytes
            .iter()
            .position(|&b| b == 0)
            .map(|n| &bytes[..n])
            .ok_or_else(|| io::Error::other("마운트 경로가 잘렸습니다."))
    }
    pub(super) fn inventory() -> io::Result<VolumePlan> {
        const MNT_NOWAIT: i32 = 2;
        const MNT_LOCAL: u32 = 0x1000;
        for _ in 0..3 {
            // SAFETY: a null buffer requests the number of entries, without I/O to remote disks.
            let n = unsafe { getfsstat(std::ptr::null_mut(), 0, MNT_NOWAIT) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let slots = n as usize + 8;
            if slots > 65536 {
                return Err(io::Error::other("마운트 항목 수 한도를 초과했습니다."));
            }
            // SAFETY: StatFs contains only integer and byte-array fields, for which zero is valid.
            let zero: StatFs = unsafe { std::mem::zeroed() };
            let mut rows = vec![zero; slots];
            let bytes = (slots * std::mem::size_of::<StatFs>()) as i32;
            // SAFETY: rows owns slots initialized records and bytes is exactly its storage length.
            let copied = unsafe { getfsstat(rows.as_mut_ptr(), bytes, MNT_NOWAIT) };
            if copied < 0 {
                return Err(io::Error::last_os_error());
            }
            if copied as usize >= slots {
                continue;
            }
            let mut plan = VolumePlan::default();
            for row in &rows[..copied as usize] {
                let path = PathBuf::from(OsStr::from_bytes(nul(&row.mounted_on)?));
                if !path.is_absolute() {
                    return Err(io::Error::other("마운트 경로가 절대 경로가 아닙니다."));
                }
                let kind = nul(&row.typename)?;
                let virtual_fs = matches!(
                    kind,
                    b"devfs"
                        | b"fdesc"
                        | b"volfs"
                        | b"autofs"
                        | b"procfs"
                        | b"nullfs"
                        | b"synthetic"
                );
                let backups = path.starts_with("/Volumes/.timemachine");
                if row.flags & MNT_LOCAL != 0 && !virtual_fs && !backups {
                    // Keep APFS Data even when "/" is also listed; firmlinks do not
                    // expose every path on Data. Directory identity handles aliases.
                    plan.roots.push(path);
                } else {
                    plan.excluded.push(path);
                }
            }
            return Ok(plan);
        }
        Err(io::Error::other(
            "디스크 마운트 목록이 변경되었습니다. 다시 시도하세요.",
        ))
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::VolumePlan;
    use std::ffi::{c_void, OsString};
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;

    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn FindFirstVolumeW(name: *mut u16, len: u32) -> Handle;
        fn FindNextVolumeW(handle: Handle, name: *mut u16, len: u32) -> i32;
        fn FindVolumeClose(handle: Handle) -> i32;
        fn GetVolumePathNamesForVolumeNameW(
            name: *const u16,
            out: *mut u16,
            len: u32,
            needed: *mut u32,
        ) -> i32;
    }
    struct Volumes(Handle);
    impl Drop for Volumes {
        fn drop(&mut self) {
            // SAFETY: owns a successful FindFirstVolumeW search handle.
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
    fn letter(path: &[u16]) -> bool {
        path.len() == 3
            && ((65..=90).contains(&path[0]) || (97..=122).contains(&path[0]))
            && path[1] == 58
            && path[2] == 92
    }
    fn local(name: &[u16]) -> bool {
        // SAFETY: callers provide a NUL-terminated drive root or OS volume GUID.
        matches!(unsafe { GetDriveTypeW(name.as_ptr()) }, 2 | 3 | 5 | 6)
    }
    fn drive_letters(plan: &mut VolumePlan) -> io::Result<()> {
        // SAFETY: no arguments, returns a drive-letter bitmask.
        let drives = unsafe { GetLogicalDrives() };
        if drives == 0 {
            return Err(io::Error::last_os_error());
        }
        for i in 0..26 {
            if drives & (1u32 << i) == 0 {
                continue;
            }
            let root = [65 + i as u16, 58, 92, 0];
            let path = PathBuf::from(OsString::from_wide(&root[..3]));
            if local(&root) {
                plan.roots.push(path);
            } else {
                plan.excluded.push(path);
            }
        }
        Ok(())
    }
    fn mounted_names(name: &[u16]) -> io::Result<Vec<u16>> {
        let mut path_names = vec![0; 512];
        for _ in 0..3 {
            let mut needed = 0u32;
            // SAFETY: name is an OS-returned terminated GUID path. Output capacity
            // equals the advertised size in WCHARs, needed spans one DWORD.
            let ok = unsafe {
                GetVolumePathNamesForVolumeNameW(
                    name.as_ptr(),
                    path_names.as_mut_ptr(),
                    path_names.len() as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                if needed as usize > path_names.len() {
                    break;
                }
                path_names.truncate(needed as usize);
                return Ok(path_names);
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(234)
                || needed as usize <= path_names.len()
                || needed > 1024 * 1024
            {
                return Err(e);
            }
            path_names.resize(needed as usize, 0);
        }
        Err(io::Error::other(
            "볼륨 마운트 경로 목록을 끝까지 읽지 못했습니다.",
        ))
    }
    fn directory_volumes(plan: &mut VolumePlan) -> io::Result<()> {
        let mut name = [0u16; 128];
        // SAFETY: the GUID output buffer and its provided element count match.
        let handle = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
        if handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let handle = Volumes(handle);
        loop {
            let end = name
                .iter()
                .position(|&x| x == 0)
                .ok_or_else(|| io::Error::other("볼륨 GUID가 잘렸습니다."))?;
            if local(&name) {
                let guid = PathBuf::from(OsString::from_wide(&name[..end]));
                match mounted_names(&name) {
                    Ok(names) => {
                        let mounted: Vec<_> =
                            names.split(|&c| c == 0).filter(|p| !p.is_empty()).collect();
                        if !mounted.is_empty() && !mounted.iter().any(|p| letter(p)) {
                            // A valid directory mount is itself a reparse point. Use
                            // the OS-issued volume root instead of following junctions.
                            plan.roots.push(guid);
                        }
                    }
                    Err(e) => plan.warnings.push(format!(
                        "볼륨 마운트 경로 조회 실패. {} ({e})",
                        guid.display()
                    )),
                }
            }
            // SAFETY: handle lives until this function exits and name is valid for writing.
            let more = unsafe { FindNextVolumeW(handle.0, name.as_mut_ptr(), name.len() as u32) };
            if more == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(18) {
                    return Ok(());
                }
                return Err(e);
            }
        }
    }
    pub(super) fn inventory() -> io::Result<VolumePlan> {
        let mut plan = VolumePlan::default();
        drive_letters(&mut plan)?;
        if let Err(e) = directory_volumes(&mut plan) {
            plan.warnings
                .push(format!("드라이브 문자 없는 볼륨 열거 실패. {e}"));
        }
        Ok(plan)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod platform {
    pub(super) fn inventory() -> std::io::Result<super::VolumePlan> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "이 운영체제의 자동 디스크 탐색은 지원하지 않습니다.",
        ))
    }
}
