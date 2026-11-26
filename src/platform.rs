use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
    Other,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "linux") {
            Os::Linux
        } else {
            Os::Other
        }
    }
}

pub struct Ctx {
    pub os: Os,
    pub home: PathBuf,
    pub is_admin: bool,
    pub now: SystemTime,
    pub project_roots: Vec<PathBuf>,
    pub inactive_days: u64,
    tools: Mutex<HashMap<String, Option<PathBuf>>>,
}

impl Ctx {
    pub fn detect() -> Ctx {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mut ctx = Ctx {
            os: Os::current(),
            is_admin: is_admin(),
            now: SystemTime::now(),
            project_roots: Vec::new(),
            inactive_days: 30,
            tools: Mutex::new(HashMap::new()),
            home,
        };
        ctx.project_roots = ctx.default_project_roots();
        ctx
    }

    pub fn default_project_roots(&self) -> Vec<PathBuf> {
        let names = [
            "workspaces",
            "workspace",
            "dev",
            "Dev",
            "projects",
            "Projects",
            "src",
            "code",
            "Code",
            "repos",
            "git",
            "Developer",
            "Documents/GitHub",
            "Documents/Projects",
            "source/repos",
        ];
        names.iter().map(|n| self.home.join(n)).filter(|p| p.is_dir()).collect()
    }

    pub fn tool(&self, name: &str) -> Option<PathBuf> {
        let mut cache = self.tools.lock().unwrap();
        cache.entry(name.to_string()).or_insert_with(|| find_in_path(name)).clone()
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.tool(name).is_some()
    }

    pub fn expand(&self, pattern: &str) -> Option<String> {
        self.expand_with(pattern, true)
    }

    pub fn expand_raw(&self, pattern: &str) -> Option<String> {
        self.expand_with(pattern, false)
    }

    fn expand_with(&self, pattern: &str, glob_escape: bool) -> Option<String> {
        let esc = |s: &str| if glob_escape { escape(s) } else { s.to_string() };
        let mut out = String::new();
        let mut rest = pattern;
        if let Some(r) = rest.strip_prefix("~/").or_else(|| (rest == "~").then_some("")) {
            out.push_str(&esc(&self.home.to_string_lossy()));
            out.push('/');
            rest = r;
        }
        while let Some(start) = rest.find(['{', '%']) {
            out.push_str(&rest[..start]);
            let open = rest.as_bytes()[start] as char;
            let close = if open == '{' { '}' } else { '%' };
            let after = &rest[start + 1..];
            let end = after.find(close)?;
            let name = &after[..end];
            let value = self.var(name)?;
            out.push_str(&esc(&value.to_string_lossy()));
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        if self.os == Os::Windows {
            out = out.replace('/', "\\");
        }
        Some(out)
    }

    fn var(&self, name: &str) -> Option<PathBuf> {
        let windows = self.os == Os::Windows;
        match name {
            "cache" => {
                if windows {
                    dirs::data_local_dir()
                } else {
                    dirs::cache_dir()
                }
            }
            "config" => dirs::config_dir(),
            "data" => dirs::data_dir(),
            "local" => dirs::data_local_dir(),
            "home" => Some(self.home.clone()),
            other => env::var_os(other).map(PathBuf::from),
        }
    }

    pub fn resolve(&self, pattern: &str) -> Vec<PathBuf> {
        let Some(expanded) = self.expand(pattern) else { return Vec::new() };
        if !expanded.contains(['*', '?', '[']) {
            let p = PathBuf::from(unescape(&expanded));
            return if p.symlink_metadata().is_ok() { vec![p] } else { Vec::new() };
        }
        let opts = glob::MatchOptions {
            case_sensitive: self.os != Os::Windows,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };
        match glob::glob_with(&expanded, opts) {
            Ok(paths) => paths.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn glob_base(&self, pattern: &str) -> Option<PathBuf> {
        let expanded = self.expand(pattern)?;
        let cut = expanded.find(['*', '?']).unwrap_or(expanded.len());
        let prefix = &expanded[..cut];
        let sep = if self.os == Os::Windows { '\\' } else { '/' };
        let base = if cut == expanded.len() { prefix } else { &prefix[..prefix.rfind(sep).unwrap_or(0)] };
        Some(PathBuf::from(unescape(base)))
    }

    pub fn age_days(&self, t: SystemTime) -> u64 {
        self.now.duration_since(t).map(|d| d.as_secs() / 86_400).unwrap_or(0)
    }

    pub fn user_dir(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
}

fn escape(s: &str) -> String {
    glob::Pattern::escape(s)
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '[' {
            let mut buf = String::new();
            let mut closed = false;
            for n in chars.by_ref() {
                if n == ']' && !buf.is_empty() {
                    closed = true;
                    break;
                }
                buf.push(n);
            }
            if closed && buf.chars().count() == 1 {
                out.push_str(&buf);
            } else {
                out.push('[');
                out.push_str(&buf);
                if closed {
                    out.push(']');
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into()).split(';').map(|s| s.to_ascii_lowercase()).collect()
    } else {
        vec![String::new()]
    };
    for dir in env::split_paths(&path) {
        for ext in &exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

#[cfg(unix)]
pub fn is_admin() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(any(unix, windows)))]
pub fn is_admin() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn running_processes() -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return set };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            set.insert(comm.trim().to_ascii_lowercase());
        }
        if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
            if let Some(argv0) = cmdline.split(|b| *b == 0).next() {
                let argv0 = String::from_utf8_lossy(argv0);
                if let Some(base) = Path::new(argv0.as_ref()).file_name() {
                    set.insert(base.to_string_lossy().to_ascii_lowercase());
                }
            }
        }
    }
    set
}

#[cfg(windows)]
pub fn running_processes() -> HashSet<String> {
    let mut set = HashSet::new();
    let out = crate::exec::run("tasklist", &["/FO", "CSV", "/NH"], std::time::Duration::from_secs(15));
    if let Ok(out) = out {
        for line in out.stdout.lines() {
            if let Some(first) = line.split("\",\"").next() {
                let name = first.trim_matches('"').to_ascii_lowercase();
                set.insert(name.trim_end_matches(".exe").to_string());
            }
        }
    }
    set
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn running_processes() -> HashSet<String> {
    HashSet::new()
}

#[cfg(unix)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail = 0u64;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut())
    };
    (ok != 0).then_some(avail)
}

#[cfg(not(any(unix, windows)))]
pub fn free_space(_path: &Path) -> Option<u64> {
    None
}

pub fn state_dir() -> PathBuf {
    if cfg!(windows) {
        dirs::data_local_dir().unwrap_or_else(env::temp_dir).join("freespace")
    } else {
        dirs::state_dir().or_else(|| dirs::home_dir().map(|h| h.join(".local/state"))).unwrap_or_else(env::temp_dir).join("freespace")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescape_roundtrip() {
        let raw = "/home/a [b]/c*?";
        assert_eq!(unescape(&escape(raw)), raw);
    }
}
