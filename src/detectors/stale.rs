use super::{delete_in, measured, simple, Detector};
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk};
use crate::platform::{Ctx, Os};
use std::collections::HashSet;
use std::path::PathBuf;

const STALE_DAYS: u64 = 30;
const NEVER: &[&str] = &["huggingface", "torch", "whisper", "lm-studio", "keepassxc", "ollama", "kwallet", "gnome-keyring", "flatpak"];

pub fn detectors() -> Vec<Box<dyn Detector>> {
    vec![
        simple("sys.cache.stale", "Stale user caches", Category::System, stale_cache),
        simple("sys.flatpak.orphans", "Data of uninstalled Flatpaks", Category::System, flatpak_orphans),
    ]
}

fn stale_cache(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux {
        return Vec::new();
    }
    let root = dirs::cache_dir().unwrap_or_else(|| ctx.home.join(".cache"));
    let mut out = Vec::new();
    for p in fsutil::children(&root) {
        let name = fsutil::file_name(&p);
        if NEVER.iter().any(|n| name.eq_ignore_ascii_case(n)) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        let newest = if meta.is_dir() { fsutil::newest_mtime(&p, 5000, &[]) } else { meta.modified().ok() };
        let Some(age) = newest.map(|t| ctx.age_days(t)) else { continue };
        if age < STALE_DAYS {
            continue;
        }
        let f = Finding::new("sys.cache.stale", Category::System, "Stale caches", format!("~/.cache/{name}"))
            .suffix(&name)
            .confidence(Confidence::Medium)
            .regen(Regen::Rebuild)
            .reason(format!("Not used for {age} days"))
            .processes(&[&name.to_ascii_lowercase()])
            .paths(vec![p.clone()])
            .step(delete_in(vec![p], root.clone()))
            .generic();
        out.extend(measured(f));
    }
    out
}

fn flatpak_orphans(ctx: &Ctx) -> Vec<Finding> {
    if ctx.os != Os::Linux || !ctx.has_tool("flatpak") {
        return Vec::new();
    }
    let Some(list) = exec::stdout("flatpak", &["list", "--app", "--columns=application"]) else { return Vec::new() };
    let installed: HashSet<String> = list.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if installed.is_empty() {
        return Vec::new();
    }
    let root = ctx.home.join(".var/app");
    let orphans: Vec<PathBuf> = fsutil::child_dirs(&root).into_iter().filter(|d| !installed.contains(&fsutil::file_name(d))).collect();
    let mut out = Vec::new();
    for d in orphans {
        let id = fsutil::file_name(&d);
        let f = Finding::new("sys.flatpak.orphans", Category::System, "Flatpak", format!("Data of uninstalled {id}"))
            .suffix(&id)
            .risk(Risk::Risky)
            .confidence(Confidence::High)
            .reason("The Flatpak app is no longer installed")
            .notes("Contains that app's settings and saved data. It is moved to the trash when possible.")
            .token(id.clone())
            .paths(vec![d.clone()])
            .step(delete_in(vec![d], root.clone()));
        out.extend(measured(f));
    }
    out
}
