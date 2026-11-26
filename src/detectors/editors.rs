use super::{delete_in, measured, simple, Detector};
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk};
use crate::platform::Ctx;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

type Versions = Vec<(Vec<u64>, PathBuf)>;

const EDITORS: &[(&str, &str, &[&str], &str)] = &[
    ("Code", "VS Code", &["code"], ".vscode"),
    ("Code - OSS", "Code OSS", &["code-oss"], ".vscode-oss"),
    ("Code - Insiders", "VS Code Insiders", &["code-insiders"], ".vscode-insiders"),
    ("VSCodium", "VSCodium", &["codium", "vscodium"], ".vscode-oss"),
    ("Cursor", "Cursor", &["cursor"], ".cursor"),
    ("Windsurf", "Windsurf", &["windsurf"], ".windsurf"),
    ("Antigravity", "Antigravity", &["antigravity"], ".antigravity"),
];

const CACHE_DIRS: &[&str] = &[
    "Cache",
    "CachedData",
    "CachedExtensionVSIXs",
    "CachedProfilesData",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Service Worker/CacheStorage",
    "logs",
    "Crashpad/completed",
];

pub fn rules() -> Vec<Box<dyn Detector>> {
    vec![
        simple("dev.editor.cache", "Editor caches", Category::Development, |ctx| {
            EDITORS.iter().filter_map(|e| editor_cache(ctx, e)).collect()
        }),
        simple("dev.editor.workspaces", "Editor workspace storage", Category::Development, |ctx| {
            EDITORS.iter().filter_map(|e| orphan_workspaces(ctx, e)).collect()
        }),
        simple("dev.editor.extensions", "Duplicate editor extensions", Category::Development, |ctx| {
            EDITORS.iter().filter_map(|e| old_extensions(ctx, e)).collect()
        }),
        simple("dev.editor.server", "Remote editor servers", Category::Development, remote_servers),
        simple("dev.jetbrains.old", "Old JetBrains versions", Category::Development, jetbrains_old),
    ]
}

fn config_root(ctx: &Ctx, app: &str) -> Option<PathBuf> {
    let p = dirs::config_dir()?.join(app);
    if p.is_dir() {
        return Some(p);
    }
    let flatpak = match app {
        "Code" => "com.visualstudio.code",
        "VSCodium" => "com.vscodium.codium",
        _ => return None,
    };
    let p = ctx.home.join(".var/app").join(flatpak).join("config").join(app);
    p.is_dir().then_some(p)
}

fn editor_cache(ctx: &Ctx, (app, name, procs, _): &(&str, &str, &[&str], &str)) -> Option<Finding> {
    let root = config_root(ctx, app)?;
    let paths: Vec<PathBuf> = CACHE_DIRS.iter().map(|d| root.join(d)).filter(|p| fsutil::is_real_dir(p)).collect();
    let f = Finding::new("dev.editor.cache", Category::Development, "IDEs & editors", format!("{name} caches and logs"))
        .suffix(&app.to_ascii_lowercase().replace(' ', "-"))
        .regen(Regen::Rebuild)
        .processes(procs)
        .paths(paths.clone())
        .step(delete_in(paths, root))
        .notes("Close the editor before cleaning.");
    measured(f)
}

fn workspace_target(ws: &Path) -> Option<String> {
    let text = std::fs::read_to_string(ws.join("workspace.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("folder").or_else(|| v.get("workspace")).and_then(|f| f.as_str()).map(String::from)
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let mut bytes = Vec::new();
    let raw = rest.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let Ok(b) = u8::from_str_radix(std::str::from_utf8(&raw[i + 1..i + 3]).ok()?, 16) {
                bytes.push(b);
                i += 3;
                continue;
            }
        }
        bytes.push(raw[i]);
        i += 1;
    }
    let s = String::from_utf8(bytes).ok()?;
    if cfg!(windows) {
        Some(PathBuf::from(s.trim_start_matches('/').replace('/', "\\")))
    } else {
        Some(PathBuf::from(s))
    }
}

fn orphan_workspaces(ctx: &Ctx, (app, name, procs, _): &(&str, &str, &[&str], &str)) -> Option<Finding> {
    let root = config_root(ctx, app)?.join("User/workspaceStorage");
    let orphans: Vec<PathBuf> = fsutil::child_dirs(&root)
        .into_iter()
        .filter(|ws| match workspace_target(ws) {
            Some(uri) => uri_to_path(&uri).map(|p| !p.exists()).unwrap_or(false),
            None => false,
        })
        .collect();
    let f = Finding::new("dev.editor.workspaces", Category::Development, "IDEs & editors", format!("{name} storage of deleted workspaces"))
        .suffix(&app.to_ascii_lowercase().replace(' ', "-"))
        .reason(format!("{} workspaces point to folders that no longer exist", orphans.len()))
        .processes(procs)
        .paths(orphans.clone())
        .step(delete_in(orphans, root));
    measured(f)
}

fn split_version(dir: &str) -> Option<(String, Vec<u64>)> {
    let idx = dir.rfind('-').filter(|&i| dir[i + 1..].starts_with(|c: char| c.is_ascii_digit()))?;
    let (id, ver) = (&dir[..idx], &dir[idx + 1..]);
    let ver = ver.split(['-', '+']).next()?;
    let parts: Vec<u64> = ver.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    Some((id.to_ascii_lowercase(), parts))
}

fn old_extensions(ctx: &Ctx, (app, name, procs, ext_dir): &(&str, &str, &[&str], &str)) -> Option<Finding> {
    let root = ctx.home.join(ext_dir).join("extensions");
    let mut by_id: BTreeMap<String, Vec<(Vec<u64>, PathBuf)>> = BTreeMap::new();
    for d in fsutil::child_dirs(&root) {
        let n = fsutil::file_name(&d);
        let base = n.split("-linux-").next().unwrap_or(&n).split("-win32-").next().unwrap_or(&n).to_string();
        if let Some((id, ver)) = split_version(&base) {
            by_id.entry(id).or_default().push((ver, d));
        }
    }
    let mut old = Vec::new();
    for (_, mut versions) in by_id {
        versions.sort();
        versions.pop();
        old.extend(versions.into_iter().map(|(_, p)| p));
    }
    let f = Finding::new("dev.editor.extensions", Category::Development, "IDEs & editors", format!("{name} outdated extension versions"))
        .suffix(&app.to_ascii_lowercase().replace(' ', "-"))
        .reason(format!("{} older versions; the newest version of each extension is kept", old.len()))
        .regen(Regen::Download)
        .confidence(Confidence::Medium)
        .processes(procs)
        .paths(old.clone())
        .step(delete_in(old, root));
    measured(f)
}

fn remote_servers(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    for dir in [".vscode-server", ".cursor-server", ".windsurf-server", ".vscodium-server", ".antigravity-server"] {
        for sub in ["bin", "cli/servers"] {
            let root = ctx.home.join(dir).join(sub);
            let mut builds: Vec<(std::time::SystemTime, PathBuf)> =
                fsutil::child_dirs(&root).into_iter().filter_map(|p| fsutil::mtime(&p).map(|t| (t, p))).collect();
            if builds.len() < 2 {
                continue;
            }
            builds.sort();
            builds.pop();
            let old: Vec<PathBuf> = builds.into_iter().map(|(_, p)| p).collect();
            let f = Finding::new("dev.editor.server", Category::Development, "IDEs & editors", format!("{dir} old server builds"))
                .suffix(&format!("{}-{}", dir.trim_start_matches('.'), sub.replace('/', "-")))
                .reason("Only the most recent server build is kept")
                .regen(Regen::Download)
                .paths(old.clone())
                .step(delete_in(old, root));
            out.extend(measured(f));
        }
    }
    out
}

fn jetbrains_old(ctx: &Ctx) -> Vec<Finding> {
    let roots: Vec<PathBuf> = if cfg!(windows) {
        [dirs::config_dir(), dirs::data_local_dir()].into_iter().flatten().flat_map(|d| [d.join("JetBrains"), d.join("Google")]).collect()
    } else {
        vec![
            ctx.home.join(".local/share/JetBrains"),
            ctx.home.join(".config/JetBrains"),
            ctx.home.join(".local/share/Google"),
            ctx.home.join(".config/Google"),
        ]
    };
    let mut groups: BTreeMap<(PathBuf, String), Versions> = BTreeMap::new();
    for root in &roots {
        for d in fsutil::child_dirs(root) {
            let n = fsutil::file_name(&d);
            let split = n.find(|c: char| c.is_ascii_digit());
            let Some(i) = split else { continue };
            let (product, ver) = n.split_at(i);
            if product.is_empty() || !product.chars().all(char::is_alphabetic) {
                continue;
            }
            let Some(parts) = ver.split('.').map(|p| p.parse().ok()).collect::<Option<Vec<u64>>>() else { continue };
            groups.entry((root.clone(), product.to_string())).or_default().push((parts, d));
        }
    }
    let mut out = Vec::new();
    for ((root, product), mut versions) in groups {
        if versions.len() < 2 {
            continue;
        }
        versions.sort();
        let (newest, _) = versions.pop().unwrap();
        let old: Vec<PathBuf> = versions.into_iter().map(|(_, p)| p).collect();
        let newest = newest.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
        let f = Finding::new(
            "dev.jetbrains.old",
            Category::Development,
            "IDEs & editors",
            format!("{product} old version data ({})", fsutil::file_name(&root)),
        )
        .suffix(&format!("{}-{}", product.to_ascii_lowercase(), fsutil::file_name(&root).to_ascii_lowercase()))
        .risk(Risk::Moderate)
        .confidence(Confidence::Medium)
        .reason(format!("Newer version {newest} is present; settings were migrated to it"))
        .paths(old.clone())
        .step(delete_in(old, root));
        out.extend(measured(f));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_versions() {
        assert_eq!(split_version("rust-lang.rust-analyzer-0.3.2000"), Some(("rust-lang.rust-analyzer".into(), vec![0, 3, 2000])));
        assert_eq!(split_version("ms-python.python-2024.2.1"), Some(("ms-python.python".into(), vec![2024, 2, 1])));
        assert_eq!(split_version("foo"), None);
    }
}
