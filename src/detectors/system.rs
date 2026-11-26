use super::{measured, simple, Detector};
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::{Ctx, Os};
use crate::units::parse_size_binary;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn detectors() -> Vec<Box<dyn Detector>> {
    vec![
        simple("sys.journal", "systemd journal", Category::System, journal),
        simple("sys.logs.rotated", "Rotated logs", Category::System, rotated_logs),
        simple("sys.tmp", "Old temporary files", Category::System, temp_files),
        simple("sys.kernels", "Old kernels", Category::System, old_kernels),
        simple("sys.flatpak.unused", "Unused Flatpak runtimes", Category::System, flatpak_unused),
        simple("sys.win.recyclebin", "Recycle Bin", Category::System, recycle_bin),
        simple("sys.win.components", "Windows component store", Category::System, component_store),
        simple("sys.win.hibernation", "Hibernation file", Category::System, hibernation),
    ]
}

const JOURNAL_KEEP: u64 = 200 * 1024 * 1024;

fn journal(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux || !ctx.has_tool("journalctl") {
        return Vec::new();
    }
    let Some(out) = exec::stdout("journalctl", &["--disk-usage"]) else { return Vec::new() };
    let usage = out.split("take up ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(parse_size_binary);
    let Some(usage) = usage.filter(|u| *u > JOURNAL_KEEP) else { return Vec::new() };
    vec![Finding::new("sys.journal", Category::System, "Logs", "systemd journal (keep last 200 MiB)")
        .reason(format!("Journal uses {}", crate::units::human(usage)))
        .bytes(Some(usage - JOURNAL_KEEP))
        .step(Step::run_admin("journalctl", &["--vacuum-size=200M"]))]
}

fn is_rotated(name: &str) -> bool {
    let rotated_ext = [".gz", ".xz", ".bz2", ".zst", ".old"];
    if rotated_ext.iter().any(|e| name.ends_with(e)) {
        return true;
    }
    let last = name.rsplit(['.', '-']).next().unwrap_or("");
    name.contains(['.', '-'])
        && !last.is_empty()
        && last.len() <= 8
        && last.bytes().all(|b| b.is_ascii_digit())
        && !name.ends_with(".journal")
}

fn rotated_logs(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux {
        return Vec::new();
    }
    let root = PathBuf::from("/var/log");
    let files: Vec<PathBuf> = WalkDir::new(&root)
        .max_depth(3)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|e| e.file_name() != "journal")
        .flatten()
        .filter(|e| e.file_type().is_file() && is_rotated(&e.file_name().to_string_lossy()))
        .map(|e| e.into_path())
        .collect();
    let f = Finding::new("sys.logs.rotated", Category::System, "Logs", "Rotated and compressed logs in /var/log")
        .paths(files.clone())
        .step(Step::Delete { paths: files, within: root, contents_only: false, admin: true });
    measured(f).into_iter().collect()
}

const TMP_KEEP: &[&str] = &[
    "systemd-private",
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
    "tmux-",
    "ssh-",
    "krb5",
    "pulse-",
    "dbus-",
    "user",
    "snap-private-tmp",
    ".X",
    "lock",
    ".lock",
];

#[cfg(unix)]
fn owned_by_me(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn owned_by_me(_meta: &std::fs::Metadata) -> bool {
    true
}

fn old_entries(ctx: &Ctx, dir: &Path, days: u64, check_owner: bool) -> Vec<PathBuf> {
    fsutil::children(dir)
        .into_iter()
        .filter(|p| {
            let name = fsutil::file_name(p);
            if TMP_KEEP.iter().any(|k| name.starts_with(k)) {
                return false;
            }
            let Ok(meta) = std::fs::symlink_metadata(p) else { return false };
            if !(meta.is_file() || meta.is_dir()) || (check_owner && !owned_by_me(&meta)) {
                return false;
            }
            let newest = if meta.is_dir() { fsutil::newest_mtime(p, 2000, &[]) } else { meta.modified().ok() };
            newest.map(|t| ctx.age_days(t) >= days).unwrap_or(false)
        })
        .collect()
}

fn temp_files(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    let specs: Vec<(&str, PathBuf, u64, bool, &str)> = match ctx.os {
        Os::Linux => vec![
            ("tmp", PathBuf::from("/tmp"), 10, false, "Your files in /tmp older than 10 days"),
            ("var-tmp", PathBuf::from("/var/tmp"), 30, false, "Your files in /var/tmp older than 30 days"),
        ],
        Os::Windows => {
            let mut v = vec![("user", std::env::temp_dir(), 2, false, "User temp files older than 2 days")];
            if let Some(root) = std::env::var_os("SystemRoot") {
                v.push(("system", PathBuf::from(root).join("Temp"), 2, true, "Windows temp files older than 2 days"));
            }
            v
        }
        Os::Other => Vec::new(),
    };
    for (key, dir, days, admin, title) in specs {
        let entries = old_entries(ctx, &dir, days, ctx.os == Os::Linux);
        let f = Finding::new("sys.tmp", Category::System, "Temporary files", title)
            .suffix(key)
            .reason(format!("Not modified for {days}+ days"))
            .paths(entries.clone())
            .step(Step::Delete { paths: entries, within: dir, contents_only: false, admin });
        out.extend(measured(f));
    }
    out
}

fn old_kernels(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux || !ctx.has_tool("rpm") || !ctx.has_tool("dnf") {
        return Vec::new();
    }
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let Some(list) = exec::stdout("rpm", &["-q", "kernel-core", "--qf", "%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n"]) else {
        return Vec::new();
    };
    let mut installed: Vec<(u64, String)> = list
        .lines()
        .filter_map(|l| {
            let (t, v) = l.split_once(' ')?;
            Some((t.parse().ok()?, v.to_string()))
        })
        .collect();
    installed.sort_by(|a, b| b.cmp(a));
    let candidates: Vec<String> = installed.into_iter().skip(2).map(|(_, v)| v).filter(|v| *v != running).collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    let Some(all) = exec::stdout("rpm", &["-qa", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{SIZE}\n"]) else { return Vec::new() };
    let mut out = Vec::new();
    for ver in candidates {
        let pkgs: Vec<(String, u64)> = all
            .lines()
            .filter_map(|l| {
                let (nevra, size) = l.split_once(' ')?;
                (nevra.starts_with("kernel") && nevra.ends_with(&format!("-{ver}"))).then(|| (nevra.to_string(), size.parse().unwrap_or(0)))
            })
            .collect();
        if pkgs.is_empty() {
            continue;
        }
        let size = pkgs.iter().map(|(_, s)| s).sum();
        let mut args = vec!["remove"];
        args.extend(pkgs.iter().map(|(n, _)| n.as_str()));
        out.push(
            Finding::new("sys.kernels", Category::System, "Kernels", format!("Old kernel {ver}"))
                .suffix(&ver)
                .risk(Risk::Moderate)
                .confidence(Confidence::High)
                .reason(format!("Two newer kernels are installed; running kernel is {running}"))
                .notes("dnf shows the full transaction and asks for confirmation before removing anything.")
                .bytes(Some(size))
                .step(Step::run_admin("dnf", &args)),
        );
    }
    out
}

fn flatpak_unused(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux || !ctx.has_tool("flatpak") {
        return Vec::new();
    }
    vec![Finding::new("sys.flatpak.unused", Category::System, "Flatpak", "Unused Flatpak runtimes")
        .confidence(Confidence::Medium)
        .regen(Regen::Download)
        .reason("Runtimes and extensions no installed app depends on")
        .notes("Size is unknown until flatpak computes it; it lists what it removes and asks for confirmation.")
        .step(Step::run("flatpak", &["uninstall", "--unused"]))]
}

fn powershell(script: &str) -> Option<String> {
    exec::stdout("powershell", &["-NoProfile", "-NonInteractive", "-Command", script])
}

fn recycle_bin(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Windows {
        return Vec::new();
    }
    let script = "$s=0; (New-Object -ComObject Shell.Application).NameSpace(10).Items() | ForEach-Object { $s += [int64]$_.ExtendedProperty('Size') }; $s";
    let size = powershell(script).and_then(|o| o.trim().parse::<u64>().ok()).filter(|s| *s > 0);
    let Some(size) = size else { return Vec::new() };
    vec![Finding::new("sys.win.recyclebin", Category::System, "Trash", "Recycle Bin")
        .risk(Risk::Moderate)
        .bytes(Some(size))
        .notes("Files in the Recycle Bin are deleted permanently.")
        .step(Step::run("powershell", &["-NoProfile", "-Command", "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"]))]
}

fn component_store(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Windows {
        return Vec::new();
    }
    vec![Finding::new("sys.win.components", Category::System, "Windows Update", "Component store cleanup (WinSxS)")
        .confidence(Confidence::Medium)
        .reason("Superseded components left by Windows updates")
        .notes("Size is reported by DISM itself; Explorer over-reports WinSxS because of hardlinks.")
        .step(Step::run_admin("Dism.exe", &["/Online", "/Cleanup-Image", "/StartComponentCleanup"]))]
}

fn hibernation(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Windows {
        return Vec::new();
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let file = PathBuf::from(format!("{drive}\\hiberfil.sys"));
    let Ok(meta) = std::fs::metadata(&file) else { return Vec::new() };
    vec![Finding::new("sys.win.hibernation", Category::System, "Hibernation", "Hibernation file (hiberfil.sys)")
        .risk(Risk::Moderate)
        .confidence(Confidence::Low)
        .reason("Disabling hibernation also disables Fast Startup")
        .bytes(Some(meta.len()))
        .step(Step::run_admin("powercfg", &["/h", "off"]))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_names() {
        assert!(is_rotated("messages-20240101"));
        assert!(is_rotated("syslog.1"));
        assert!(is_rotated("Xorg.0.log.old"));
        assert!(is_rotated("dnf.log.1"));
        assert!(!is_rotated("dnf.log"));
        assert!(!is_rotated("lastlog"));
    }
}
