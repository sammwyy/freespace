use std::fs;
use std::path::{Component, Path, PathBuf};

const FORBIDDEN_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".git",
    "keyrings",
    ".password-store",
    ".pki",
    "wallets",
    ".electrum",
    ".bitcoin",
    ".ethereum",
    "Keychains",
    "Microsoft\\Protect",
    "Credentials",
];

pub struct Guard {
    home: PathBuf,
    protected: Vec<PathBuf>,
}

impl Guard {
    pub fn new(home: &Path) -> Guard {
        let mut raw: Vec<PathBuf> = Vec::new();
        if cfg!(windows) {
            let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
            let root = PathBuf::from(format!("{drive}\\"));
            for p in [
                "",
                "Windows",
                "Windows\\System32",
                "Windows\\SysWOW64",
                "Windows\\WinSxS",
                "Windows\\Installer",
                "Program Files",
                "Program Files (x86)",
                "ProgramData",
                "Users",
            ] {
                raw.push(root.join(p));
            }
            for var in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "TEMP"]
            {
                if let Some(v) = std::env::var_os(var) {
                    raw.push(PathBuf::from(v));
                }
            }
            for rel in [
                "AppData",
                "AppData\\Local",
                "AppData\\Roaming",
                "AppData\\LocalLow",
                "AppData\\Local\\Packages",
                "AppData\\Local\\Microsoft",
                "AppData\\Roaming\\Microsoft",
            ] {
                raw.push(home.join(rel));
            }
        } else {
            for p in [
                "/",
                "/bin",
                "/boot",
                "/dev",
                "/etc",
                "/home",
                "/lib",
                "/lib32",
                "/lib64",
                "/libx32",
                "/media",
                "/mnt",
                "/opt",
                "/proc",
                "/root",
                "/run",
                "/sbin",
                "/srv",
                "/sys",
                "/tmp",
                "/usr",
                "/usr/local",
                "/var",
                "/var/lib",
                "/var/cache",
                "/var/log",
                "/var/tmp",
                "/var/lib/docker",
                "/var/lib/containers",
                "/var/lib/flatpak",
                "/nix",
                "/snap",
            ] {
                raw.push(PathBuf::from(p));
            }
            for rel in [
                ".config",
                ".local",
                ".local/share",
                ".local/state",
                ".local/bin",
                ".cache",
                ".var",
                ".var/app",
                ".mozilla",
                ".steam",
                ".local/share/Steam",
                "Desktop",
                "Documents",
                "Downloads",
                "Music",
                "Pictures",
                "Public",
                "Templates",
                "Videos",
                ".cargo",
                ".rustup",
                ".npm",
                ".gradle",
                ".m2",
                ".android",
                ".ollama",
            ] {
                raw.push(home.join(rel));
            }
        }
        raw.push(home.to_path_buf());
        let mut protected: Vec<PathBuf> = raw.iter().map(|p| canonical(p)).collect();
        protected.extend(raw);
        protected.sort();
        protected.dedup();
        Guard { home: canonical(home), protected }
    }

    pub fn vet(&self, path: &Path, within: &Path, contents_only: bool) -> Result<PathBuf, String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{} is a symlink, refusing to follow it", path.display()));
        }
        let target = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let root = canonical(within);
        let inside = if contents_only { target.starts_with(&root) } else { target.starts_with(&root) && target != root };
        if !inside {
            return Err(format!("{} resolves outside of the allowed root {}", target.display(), root.display()));
        }
        if self.home.starts_with(&target) {
            return Err(format!("{} contains the home directory", target.display()));
        }
        if self.protected.contains(&target) {
            return Err(format!("{} is a protected location", target.display()));
        }
        let text = target.to_string_lossy();
        for c in target.components() {
            if let Component::Normal(name) = c {
                let name = name.to_string_lossy();
                if FORBIDDEN_COMPONENTS.iter().any(|f| name.eq_ignore_ascii_case(f)) {
                    return Err(format!("{} is inside a sensitive directory ({name})", target.display()));
                }
            }
        }
        if FORBIDDEN_COMPONENTS.iter().filter(|f| f.contains('\\')).any(|f| text.contains(f)) {
            return Err(format!("{} is inside a sensitive directory", target.display()));
        }
        let depth = target.components().filter(|c| matches!(c, Component::Normal(_))).count();
        if depth < 2 {
            return Err(format!("{} is too close to the filesystem root", target.display()));
        }
        Ok(target)
    }
}

fn canonical(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn refuses_dangerous_targets() {
        let home = dirs::home_dir().unwrap();
        let g = Guard::new(&home);
        assert!(g.vet(&home, home.parent().unwrap(), false).is_err());
        assert!(g.vet(Path::new("/usr"), Path::new("/"), false).is_err());
        assert!(g.vet(&home.join(".config"), &home, false).is_err());
        let tmp = std::env::temp_dir().join(format!("freespace-guard-{}", std::process::id()));
        fs::create_dir_all(tmp.join("cache/.git")).unwrap();
        fs::create_dir_all(tmp.join("cache/x")).unwrap();
        std::os::unix::fs::symlink(&home, tmp.join("cache/link")).unwrap();
        assert!(g.vet(&tmp.join("cache/x"), &tmp.join("cache"), false).is_ok());
        assert!(g.vet(&tmp.join("cache/.git"), &tmp.join("cache"), false).is_err());
        assert!(g.vet(&tmp.join("cache/link"), &tmp.join("cache"), false).is_err());
        assert!(g.vet(&tmp.join("cache"), &tmp.join("cache"), false).is_err());
        assert!(g.vet(&tmp.join("cache"), &tmp.join("cache"), true).is_ok());
        assert!(g.vet(&tmp.join("cache/x/../../cache/x"), &tmp.join("cache/x"), false).is_err());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
