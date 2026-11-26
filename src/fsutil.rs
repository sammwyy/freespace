use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub allocated: u64,
    pub apparent: u64,
    pub files: u64,
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.allocated += other.allocated;
        self.apparent += other.apparent;
        self.files += other.files;
    }
}

#[derive(Default)]
pub struct Meter {
    seen: HashSet<(u64, u64)>,
}

impl Meter {
    pub fn new() -> Meter {
        Meter::default()
    }

    pub fn measure(&mut self, path: &Path) -> Usage {
        let mut usage = Usage::default();
        for entry in WalkDir::new(path).follow_links(false).same_file_system(true).into_iter().flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if let Some(key) = hardlink_key(&meta) {
                if !self.seen.insert(key) {
                    continue;
                }
            }
            usage.apparent += if meta.is_dir() { 0 } else { meta.len() };
            usage.allocated += allocated(entry.path(), &meta);
            if meta.is_file() {
                usage.files += 1;
            }
        }
        usage
    }

    pub fn measure_all(&mut self, paths: &[PathBuf]) -> Usage {
        let mut total = Usage::default();
        for p in paths {
            total.add(self.measure(p));
        }
        total
    }
}

pub fn measure(paths: &[PathBuf]) -> Usage {
    Meter::new().measure_all(paths)
}

#[cfg(unix)]
fn hardlink_key(meta: &Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    (meta.nlink() > 1 && !meta.is_dir()).then(|| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn hardlink_key(_meta: &Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn allocated(_path: &Path, meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks() * 512
}

#[cfg(windows)]
fn allocated(path: &Path, meta: &Metadata) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    if meta.is_dir() {
        return 0;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut high = 0u32;
    let low = unsafe { windows_sys::Win32::Storage::FileSystem::GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == u32::MAX {
        return meta.len();
    }
    ((high as u64) << 32) | low as u64
}

#[cfg(not(any(unix, windows)))]
fn allocated(_path: &Path, meta: &Metadata) -> u64 {
    meta.len()
}

pub fn file_allocated(path: &Path) -> u64 {
    fs::symlink_metadata(path).map(|m| allocated(path, &m)).unwrap_or(0)
}

pub fn mtime(path: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(path).and_then(|m| m.modified()).ok()
}

pub fn newest_mtime(path: &Path, max_entries: usize, skip_dirs: &[&str]) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;
    let walker = WalkDir::new(path)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && skip_dirs.iter().any(|s| e.file_name() == *s)));
    for entry in walker.flatten().take(max_entries) {
        if let Some(t) = entry.metadata().ok().and_then(|m| m.modified().ok()) {
            newest = Some(newest.map_or(t, |n| n.max(t)));
        }
    }
    newest
}

pub fn children(path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(path).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    out.sort();
    out
}

pub fn child_dirs(path: &Path) -> Vec<PathBuf> {
    children(path).into_iter().filter(|p| fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false)).collect()
}

pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

pub fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string())
}

#[derive(Debug, Default)]
pub struct Removal {
    pub removed: u64,
    pub errors: Vec<String>,
}

pub fn remove(path: &Path, contents_only: bool) -> Removal {
    let mut result = Removal::default();
    let Ok(meta) = fs::symlink_metadata(path) else { return result };
    if !meta.is_dir() {
        match remove_file(path) {
            Ok(()) => result.removed += 1,
            Err(e) => result.errors.push(format!("{}: {e}", path.display())),
        }
        return result;
    }
    let walker = WalkDir::new(path).follow_links(false).same_file_system(true).contents_first(true).min_depth(1);
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                result.errors.push(e.to_string());
                continue;
            }
        };
        let p = entry.path();
        let outcome = retry_writable_parent(p, || if entry.file_type().is_dir() { fs::remove_dir(p) } else { remove_file(p) });
        match outcome {
            Ok(()) => result.removed += 1,
            Err(e) if entry.file_type().is_dir() && is_not_empty(&e) => {}
            Err(e) => result.errors.push(format!("{}: {e}", p.display())),
        }
    }
    if !contents_only {
        if let Err(e) = fs::remove_dir(path) {
            if !is_not_empty(&e) || result.errors.is_empty() {
                result.errors.push(format!("{}: {e}", path.display()));
            }
        }
    }
    result
}

#[cfg(unix)]
fn retry_writable_parent(p: &Path, op: impl Fn() -> std::io::Result<()>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match op() {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let parent = p.parent().ok_or(e)?;
            let mode = fs::symlink_metadata(parent)?.permissions().mode();
            fs::set_permissions(parent, fs::Permissions::from_mode(mode | 0o700))?;
            op()
        }
        other => other,
    }
}

#[cfg(not(unix))]
fn retry_writable_parent(_p: &Path, op: impl Fn() -> std::io::Result<()>) -> std::io::Result<()> {
    op()
}

fn is_not_empty(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::DirectoryNotEmpty || e.raw_os_error() == Some(39) || e.raw_os_error() == Some(145)
}

fn remove_file(p: &Path) -> std::io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied => {
            let mut perms = fs::symlink_metadata(p)?.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(p, perms)?;
            fs::remove_file(p)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_and_removes() {
        let dir = std::env::temp_dir().join(format!("freespace-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/f"), vec![1u8; 10_000]).unwrap();
        fs::write(dir.join("a/g"), vec![1u8; 5_000]).unwrap();
        let u = measure(std::slice::from_ref(&dir));
        assert_eq!(u.apparent, 15_000);
        assert_eq!(u.files, 2);
        let r = remove(&dir.join("a"), true);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(dir.join("a").is_dir());
        assert!(!dir.join("a/b").exists());
        fs::create_dir_all(dir.join("ro/sub")).unwrap();
        fs::write(dir.join("ro/sub/f"), b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.join("ro/sub"), fs::Permissions::from_mode(0o555)).unwrap();
        }
        let r = remove(&dir, false);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(!dir.exists());
    }
}
