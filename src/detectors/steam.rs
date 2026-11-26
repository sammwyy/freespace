use super::{delete_in, measured, Detector};
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::{Ctx, Os};
use crate::vdf::{self, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

pub struct Steam;

const PROCS: &[&str] = &["steam", "steamwebhelper"];
const TOOLS: &[&str] = &["Proton", "Steam Linux Runtime", "Steamworks Common Redistributables", "SteamVR"];

impl Detector for Steam {
    fn id(&self) -> &str {
        "game.steam"
    }
    fn label(&self) -> &str {
        "Steam"
    }
    fn category(&self) -> Category {
        Category::Gaming
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for root in roots(ctx) {
            let canon = std::fs::canonicalize(&root).unwrap_or(root.clone());
            if root.join("steamapps").is_dir() && seen.insert(canon) {
                out.extend(scan_root(ctx, &root));
            }
        }
        out
    }
}

fn roots(ctx: &Ctx) -> Vec<PathBuf> {
    match ctx.os {
        Os::Windows => {
            let mut v: Vec<PathBuf> =
                ["ProgramFiles(x86)", "ProgramFiles"].iter().filter_map(std::env::var_os).map(|p| PathBuf::from(p).join("Steam")).collect();
            v.push(PathBuf::from("C:\\Program Files (x86)\\Steam"));
            v
        }
        _ => vec![
            ctx.home.join(".local/share/Steam"),
            ctx.home.join(".steam/steam"),
            ctx.home.join(".steam/debian-installation"),
            ctx.home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
            ctx.home.join(".var/app/com.valvesoftware.Steam/data/Steam"),
        ],
    }
}

fn read_vdf(p: &Path) -> Option<Value> {
    std::fs::read_to_string(p).ok().map(|s| vdf::parse(&s))
}

fn libraries(root: &Path) -> Vec<PathBuf> {
    let mut libs = vec![root.to_path_buf()];
    if let Some(v) = read_vdf(&root.join("steamapps/libraryfolders.vdf")) {
        if let Some(folders) = v.get("libraryfolders") {
            for (_, entry) in folders.entries() {
                if let Some(p) = entry.get("path").and_then(Value::str) {
                    let p = PathBuf::from(p);
                    if p.join("steamapps").is_dir() && !libs.iter().any(|l| same(l, &p)) {
                        libs.push(p);
                    }
                }
            }
        }
    }
    libs
}

fn same(a: &Path, b: &Path) -> bool {
    std::fs::canonicalize(a).ok() == std::fs::canonicalize(b).ok()
}

fn last_played(root: &Path) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for user in fsutil::child_dirs(&root.join("userdata")) {
        let Some(v) = read_vdf(&user.join("config/localconfig.vdf")) else { continue };
        let Some(apps) = v.path(&["UserLocalConfigStore", "Software", "Valve", "Steam", "apps"]) else { continue };
        for (id, app) in apps.entries() {
            if let Some(t) = app.get("LastPlayed").and_then(Value::str).and_then(|s| s.parse::<u64>().ok()) {
                let e = map.entry(id.clone()).or_insert(0);
                *e = (*e).max(t);
            }
        }
    }
    map
}

fn compat_tools_in_use(root: &Path) -> HashSet<String> {
    read_vdf(&root.join("config/config.vdf"))
        .and_then(|v| v.path(&["InstallConfigStore", "Software", "Valve", "Steam", "CompatToolMapping"]).cloned())
        .map(|m| m.entries().iter().filter_map(|(_, e)| e.get("name").and_then(Value::str).map(String::from)).collect())
        .unwrap_or_default()
}

struct Manifest {
    appid: String,
    name: String,
    installdir: String,
    size: Option<u64>,
    updated: Option<u64>,
}

fn manifests(lib: &Path) -> Vec<Manifest> {
    fsutil::children(&lib.join("steamapps"))
        .into_iter()
        .filter(|p| fsutil::file_name(p).starts_with("appmanifest_"))
        .filter_map(|p| {
            let v = read_vdf(&p)?;
            let st = v.get("AppState")?;
            let s = |k: &str| st.get(k).and_then(Value::str).map(String::from);
            Some(Manifest {
                appid: s("appid")?,
                name: s("name").unwrap_or_default(),
                installdir: s("installdir").unwrap_or_default(),
                size: s("SizeOnDisk").and_then(|x| x.parse().ok()),
                updated: s("LastUpdated").and_then(|x| x.parse().ok()),
            })
        })
        .collect()
}

fn steam_finding(id: &str, key: &str, title: String) -> Finding {
    Finding::new(id, Category::Gaming, "Steam", title).suffix(key).processes(PROCS)
}

fn scan_root(ctx: &Ctx, root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let played = last_played(root);
    let key = |p: &Path| p.display().to_string();
    for lib in libraries(root) {
        let apps = lib.join("steamapps");
        let ms = manifests(&lib);
        let ids: HashSet<&str> = ms.iter().map(|m| m.appid.as_str()).collect();
        let lib_label = if same(&lib, root) { String::new() } else { format!(" ({})", lib.display()) };

        let shaders = fsutil::child_dirs(&apps.join("shadercache"));
        out.extend(measured(
            steam_finding("game.steam.shadercache", &key(&lib), format!("Shader cache{lib_label}"))
                .regen(Regen::Download)
                .reason(format!("{} games; Steam re-downloads or recompiles them", shaders.len()))
                .paths(shaders.clone())
                .step(delete_in(shaders, apps.join("shadercache"))),
        ));

        let partial: Vec<PathBuf> = ["downloading", "temp"].iter().flat_map(|d| fsutil::children(&apps.join(d))).collect();
        let f = steam_finding("game.steam.partial", &key(&lib), format!("Unfinished downloads{lib_label}"))
            .regen(Regen::Download)
            .confidence(Confidence::Medium)
            .paths(partial.clone())
            .step(delete_in(partial, apps.clone()));
        out.extend(measured(f));

        let orphans: Vec<PathBuf> = fsutil::child_dirs(&apps.join("compatdata"))
            .into_iter()
            .filter(|d| {
                let n = fsutil::file_name(d);
                n != "0" && n.bytes().all(|b| b.is_ascii_digit()) && !ids.contains(n.as_str())
            })
            .collect();
        let f = steam_finding("game.steam.compatdata", &key(&lib), format!("Proton prefixes of uninstalled games{lib_label}"))
            .risk(Risk::Risky)
            .confidence(Confidence::Medium)
            .reason(format!("{} prefixes without an installed game; they may hold local saves", orphans.len()))
            .token("compatdata")
            .paths(orphans.clone())
            .step(delete_in(orphans, apps.join("compatdata")));
        out.extend(measured(f));

        for m in &ms {
            if TOOLS.iter().any(|t| m.name.starts_with(t)) || m.installdir.is_empty() {
                continue;
            }
            let dir = apps.join("common").join(&m.installdir);
            if !dir.is_dir() {
                continue;
            }
            let last = played.get(&m.appid).copied().filter(|t| *t > 0).or(m.updated);
            let days = last.map(|t| ctx.age_days(UNIX_EPOCH + Duration::from_secs(t)));
            let never = !played.contains_key(&m.appid);
            let reason = match (days, never) {
                (Some(d), false) => format!("Last played {d} days ago"),
                (Some(d), true) => format!("Never played; updated {d} days ago"),
                _ => "No play time recorded".into(),
            };
            out.push(
                steam_finding("game.steam.game", &m.appid, m.name.clone())
                    .risk(Risk::Moderate)
                    .confidence(if days.map(|d| d > 90).unwrap_or(false) { Confidence::High } else { Confidence::Low })
                    .regen(Regen::Download)
                    .reason(reason)
                    .notes("Uninstalled through Steam. Cloud saves survive; local-only saves may not.")
                    .paths(vec![dir])
                    .bytes(m.size)
                    .token(m.name.clone())
                    .step(Step::Open { target: format!("steam://uninstall/{}", m.appid) }),
            );
        }
    }

    let used = compat_tools_in_use(root);
    let tools_dir = root.join("compatibilitytools.d");
    let mut tools: Vec<(std::time::SystemTime, PathBuf)> =
        fsutil::child_dirs(&tools_dir).into_iter().filter_map(|p| fsutil::mtime(&p).map(|t| (t, p))).collect();
    tools.sort();
    tools.pop();
    for (_, t) in tools {
        let name = fsutil::file_name(&t);
        if used.contains(&name) {
            continue;
        }
        let f = steam_finding("game.steam.compattool", &name, format!("Compatibility tool {name}"))
            .risk(Risk::Moderate)
            .regen(Regen::Download)
            .reason("No game is configured to use it and a newer tool is installed")
            .paths(vec![t.clone()])
            .step(delete_in(vec![t], tools_dir.clone()));
        out.extend(measured(f));
    }

    let junk: Vec<PathBuf> =
        ["logs", "dumps", "appcache/httpcache"].iter().map(|d| root.join(d)).filter(|p| fsutil::is_real_dir(p)).collect();
    let f = steam_finding("game.steam.logs", &key(root), "Logs, dumps and web cache".into()).paths(junk.clone()).step(Step::Delete {
        paths: junk,
        within: root.to_path_buf(),
        contents_only: true,
        admin: false,
    });
    out.extend(measured(f));
    out
}
