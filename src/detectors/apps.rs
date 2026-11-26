use super::{delete_steps, measured, simple, Detector};
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen};
use crate::platform::{Ctx, Os};
use std::path::{Path, PathBuf};

struct Browser {
    key: &'static str,
    name: &'static str,
    linux: &'static [&'static str],
    windows: &'static [&'static str],
    procs: &'static [&'static str],
}

const CHROMIUM: &[Browser] = &[
    Browser {
        key: "chrome",
        name: "Google Chrome",
        linux: &["google-chrome", "google-chrome-beta", "google-chrome-unstable"],
        windows: &["Google/Chrome"],
        procs: &["chrome", "google-chrome"],
    },
    Browser { key: "chromium", name: "Chromium", linux: &["chromium"], windows: &["Chromium"], procs: &["chromium", "chromium-browser"] },
    Browser {
        key: "brave",
        name: "Brave",
        linux: &["BraveSoftware/Brave-Browser"],
        windows: &["BraveSoftware/Brave-Browser"],
        procs: &["brave", "brave-browser"],
    },
    Browser {
        key: "edge",
        name: "Microsoft Edge",
        linux: &["microsoft-edge"],
        windows: &["Microsoft/Edge"],
        procs: &["msedge", "microsoft-edge"],
    },
    Browser { key: "vivaldi", name: "Vivaldi", linux: &["vivaldi"], windows: &["Vivaldi"], procs: &["vivaldi", "vivaldi-bin"] },
    Browser { key: "opera", name: "Opera", linux: &["opera"], windows: &[], procs: &["opera"] },
    Browser { key: "helium", name: "Helium", linux: &["net.imput.helium"], windows: &["imput/Helium"], procs: &["helium"] },
];

const FLATPAK_CHROMIUM: &[(&str, &str, &str, &str)] = &[
    ("com.google.Chrome", "google-chrome", "Google Chrome (Flatpak)", "chrome"),
    ("com.google.ChromeDev", "google-chrome-unstable", "Google Chrome Dev (Flatpak)", "chrome"),
    ("org.chromium.Chromium", "chromium", "Chromium (Flatpak)", "chromium"),
    ("io.github.ungoogled_software.ungoogled_chromium", "chromium", "Ungoogled Chromium (Flatpak)", "chromium"),
    ("com.brave.Browser", "BraveSoftware/Brave-Browser", "Brave (Flatpak)", "brave"),
    ("com.microsoft.Edge", "microsoft-edge", "Microsoft Edge (Flatpak)", "msedge"),
];

const PROFILE_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Service Worker/CacheStorage",
    "Service Worker/ScriptCache",
];
const ROOT_CACHES: &[&str] = &["ShaderCache", "GrShaderCache", "GraphiteDawnCache", "component_crx_cache", "extensions_crx_cache"];

const ELECTRON: &[(&str, &str, &[&str])] = &[
    ("discord", "Discord", &["discord", "Discord"]),
    ("discordcanary", "Discord Canary", &["discordcanary"]),
    ("Slack", "Slack", &["slack"]),
    ("obsidian", "Obsidian", &["obsidian"]),
    ("Notion", "Notion", &["notion"]),
    ("Signal", "Signal", &["signal-desktop", "signal"]),
    ("Element", "Element", &["element-desktop", "element"]),
    ("Insomnia", "Insomnia", &["insomnia"]),
    ("Postman", "Postman", &["postman"]),
    ("Microsoft Teams - Preview", "Teams (classic)", &["teams"]),
    ("Bitwarden", "Bitwarden", &["bitwarden"]),
];

const FLATPAK_ELECTRON: &[(&str, &str, &str, &str)] = &[
    ("com.discordapp.Discord", "config/discord", "Discord (Flatpak)", "discord"),
    ("md.obsidian.Obsidian", "config/obsidian", "Obsidian (Flatpak)", "obsidian"),
    ("rest.insomnia.Insomnia", "config/Insomnia", "Insomnia (Flatpak)", "insomnia"),
    ("com.slack.Slack", "config/Slack", "Slack (Flatpak)", "slack"),
    ("org.signal.Signal", "config/Signal", "Signal (Flatpak)", "signal-desktop"),
];

pub fn rules() -> Vec<Box<dyn Detector>> {
    vec![
        simple("apps.browser", "Browser caches", Category::Applications, browsers),
        simple("apps.electron", "Electron app caches", Category::Applications, electron),
        simple("apps.electron.generic", "Other Electron app caches", Category::Applications, electron_generic),
    ]
}

fn chromium_caches(user_data: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for profile in fsutil::child_dirs(user_data) {
        if !profile.join("Preferences").is_file() {
            continue;
        }
        paths.extend(PROFILE_CACHES.iter().map(|c| profile.join(c)).filter(|p| fsutil::is_real_dir(p)));
    }
    paths.extend(ROOT_CACHES.iter().map(|c| user_data.join(c)).filter(|p| fsutil::is_real_dir(p)));
    paths
}

fn browser_finding(key: &str, name: &str, procs: &[&str], items: Vec<(PathBuf, PathBuf)>) -> Option<Finding> {
    if items.is_empty() {
        return None;
    }
    let f = Finding::new("apps.browser", Category::Applications, "Browsers", format!("{name} cache"))
        .suffix(key)
        .regen(Regen::Download)
        .processes(procs)
        .paths(items.iter().map(|(p, _)| p.clone()).collect())
        .notes("Only caches are removed. Profiles, cookies, history, passwords and offline site storage are never touched.");
    let f = delete_steps(items, false, false).into_iter().fold(f, |f, s| f.step(s));
    measured(f)
}

fn browsers(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    for b in CHROMIUM {
        let mut items = Vec::new();
        let dirs: &[&str] = if ctx.os == Os::Windows { b.windows } else { b.linux };
        for d in dirs {
            let (user_data, cache_root) = match ctx.os {
                Os::Windows => (dirs::data_local_dir().map(|l| l.join(d).join("User Data")), None),
                _ => (dirs::config_dir().map(|c| c.join(d)), dirs::cache_dir().map(|c| c.join(d))),
            };
            if let Some(ud) = user_data {
                items.extend(chromium_caches(&ud).into_iter().map(|p| (p, ud.clone())));
            }
            if let Some(cr) = cache_root {
                for profile in fsutil::child_dirs(&cr) {
                    for c in ["Cache", "Code Cache"] {
                        let p = profile.join(c);
                        if fsutil::is_real_dir(&p) {
                            items.push((p, cr.clone()));
                        }
                    }
                }
            }
        }
        out.extend(browser_finding(b.key, b.name, b.procs, items));
    }
    if ctx.os == Os::Linux {
        for (app, dir, name, proc_name) in FLATPAK_CHROMIUM {
            let base = ctx.home.join(".var/app").join(app);
            let ud = base.join("config").join(dir);
            let mut items: Vec<(PathBuf, PathBuf)> = chromium_caches(&ud).into_iter().map(|p| (p, ud.clone())).collect();
            let cr = base.join("cache").join(dir);
            for profile in fsutil::child_dirs(&cr) {
                for c in ["Cache", "Code Cache"] {
                    let p = profile.join(c);
                    if fsutil::is_real_dir(&p) {
                        items.push((p, cr.clone()));
                    }
                }
            }
            out.extend(browser_finding(&format!("flatpak-{app}"), name, &[proc_name], items));
        }
    }
    let firefox: Vec<(String, &str, Vec<PathBuf>)> = match ctx.os {
        Os::Windows => vec![(
            "firefox".into(),
            "Firefox",
            dirs::data_local_dir().map(|l| vec![l.join("Mozilla/Firefox/Profiles")]).unwrap_or_default(),
        )],
        _ => vec![
            ("firefox".into(), "Firefox", vec![ctx.home.join(".cache/mozilla/firefox")]),
            ("librewolf".into(), "LibreWolf", vec![ctx.home.join(".cache/librewolf")]),
            ("flatpak-firefox".into(), "Firefox (Flatpak)", vec![ctx.home.join(".var/app/org.mozilla.firefox/cache/mozilla/firefox")]),
            (
                "flatpak-librewolf".into(),
                "LibreWolf (Flatpak)",
                vec![ctx.home.join(".var/app/io.gitlab.librewolf-community/cache/librewolf")],
            ),
            ("flatpak-waterfox".into(), "Waterfox (Flatpak)", vec![ctx.home.join(".var/app/net.waterfox.waterfox/cache/waterfox")]),
        ],
    };
    for (key, name, roots) in firefox {
        let mut items = Vec::new();
        for root in roots {
            for profile in fsutil::child_dirs(&root) {
                for c in ["cache2", "startupCache", "thumbnails"] {
                    let p = profile.join(c);
                    if fsutil::is_real_dir(&p) {
                        items.push((p, root.clone()));
                    }
                }
            }
        }
        let procs: &[&str] = match name {
            "LibreWolf" | "LibreWolf (Flatpak)" => &["librewolf"],
            "Waterfox (Flatpak)" => &["waterfox"],
            _ => &["firefox", "firefox-bin"],
        };
        out.extend(browser_finding(&key, name, procs, items));
    }
    out
}

fn electron_caches(root: &Path) -> Vec<(PathBuf, PathBuf)> {
    PROFILE_CACHES
        .iter()
        .chain(ROOT_CACHES)
        .map(|c| root.join(c))
        .filter(|p| fsutil::is_real_dir(p))
        .map(|p| (p, root.to_path_buf()))
        .collect()
}

fn electron_finding(id: &str, key: &str, name: &str, procs: &[&str], items: Vec<(PathBuf, PathBuf)>, generic: bool) -> Option<Finding> {
    if items.is_empty() {
        return None;
    }
    let mut f = Finding::new(id, Category::Applications, "Chat & media", format!("{name} cache"))
        .suffix(key)
        .regen(Regen::Download)
        .processes(procs)
        .paths(items.iter().map(|(p, _)| p.clone()).collect());
    if generic {
        f = f.generic().confidence(Confidence::Medium);
    }
    let f = delete_steps(items, false, false).into_iter().fold(f, |f, s| f.step(s));
    measured(f)
}

fn electron(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(cfg) = dirs::config_dir() {
        for (dir, name, procs) in ELECTRON {
            let root = cfg.join(dir);
            let mut items = electron_caches(&root);
            if *dir == "discord" || *dir == "discordcanary" {
                items.extend(old_discord_builds(ctx, &root));
            }
            out.extend(electron_finding("apps.electron", &dir.to_ascii_lowercase().replace(' ', "-"), name, procs, items, false));
        }
    }
    if ctx.os == Os::Linux {
        for (app, sub, name, p) in FLATPAK_ELECTRON {
            let root = ctx.home.join(".var/app").join(app).join(sub);
            out.extend(electron_finding("apps.electron", &format!("flatpak-{app}"), name, &[p], electron_caches(&root), false));
        }
    }
    out
}

fn old_discord_builds(ctx: &Ctx, linux_root: &Path) -> Vec<(PathBuf, PathBuf)> {
    let root = if ctx.os == Os::Windows {
        match dirs::data_local_dir() {
            Some(l) => l.join("Discord"),
            None => return Vec::new(),
        }
    } else {
        linux_root.to_path_buf()
    };
    let mut builds: Vec<(Vec<u64>, PathBuf)> = fsutil::child_dirs(&root)
        .into_iter()
        .filter_map(|p| {
            let n = fsutil::file_name(&p);
            let ver = n
                .strip_prefix("app-")
                .or_else(|| (n.starts_with(|c: char| c.is_ascii_digit()) && ctx.os == Os::Linux).then_some(n.as_str()))?;
            let parts = ver.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u64>>>()?;
            Some((parts, p))
        })
        .collect();
    builds.sort();
    builds.pop();
    builds.into_iter().map(|(_, p)| (p, root.clone())).collect()
}

fn electron_generic(_ctx: &Ctx) -> Vec<Finding> {
    let Some(cfg) = dirs::config_dir() else { return Vec::new() };
    let mut out = Vec::new();
    for dir in fsutil::child_dirs(&cfg) {
        let items = electron_caches(&dir);
        if items.len() < 2 {
            continue;
        }
        let name = fsutil::file_name(&dir);
        let proc_name = name.to_ascii_lowercase();
        out.extend(electron_finding("apps.electron.generic", &proc_name.replace(' ', "-"), &name, &[proc_name.as_str()], items, true));
    }
    out
}
