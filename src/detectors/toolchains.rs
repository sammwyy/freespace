use super::{delete_in, measured, Detector};
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::Ctx;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct Toolchains;

#[derive(Default)]
struct Wanted {
    rust: HashSet<String>,
    node: HashSet<String>,
    python: HashSet<String>,
}

impl Detector for Toolchains {
    fn id(&self) -> &str {
        "dev.toolchain"
    }
    fn label(&self) -> &str {
        "Unused toolchains"
    }
    fn category(&self) -> Category {
        Category::Development
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        let wanted = wanted_versions(ctx);
        let mut out = Vec::new();
        out.extend(rustup(ctx, &wanted));
        out.extend(nvm(ctx, &wanted));
        out.extend(pyenv(ctx, &wanted));
        out
    }
}

fn first_line(p: &Path) -> Option<String> {
    let text = std::fs::read_to_string(p).ok()?;
    text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string)
}

fn wanted_versions(ctx: &Ctx) -> Wanted {
    let mut w = Wanted::default();
    let mut roots = ctx.default_project_roots();
    roots.extend(ctx.project_roots.iter().filter(|r| !roots.contains(r)).cloned().collect::<Vec<_>>());
    for root in &roots {
        let walker = WalkDir::new(root).max_depth(5).follow_links(false).into_iter().filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && e.depth() > 0 && (n.starts_with('.') || n == "node_modules" || n == "target" || n == "venv"))
        });
        for e in walker.flatten() {
            let name = e.file_name().to_string_lossy();
            let p = e.path();
            match name.as_ref() {
                "rust-toolchain" => w.rust.extend(first_line(p)),
                "rust-toolchain.toml" => {
                    if let Ok(t) = std::fs::read_to_string(p) {
                        for l in t.lines() {
                            if let Some(v) = l.trim().strip_prefix("channel") {
                                w.rust.insert(v.trim_start_matches([' ', '=']).trim().trim_matches('"').to_string());
                            }
                        }
                    }
                }
                ".nvmrc" | ".node-version" => w.node.extend(first_line(p).map(|v| v.trim_start_matches('v').to_string())),
                ".python-version" => w.python.extend(first_line(p)),
                ".tool-versions" => {
                    if let Ok(t) = std::fs::read_to_string(p) {
                        for l in t.lines() {
                            let mut it = l.split_whitespace();
                            match (it.next(), it.next()) {
                                (Some("nodejs"), Some(v)) => drop(w.node.insert(v.to_string())),
                                (Some("python"), Some(v)) => drop(w.python.insert(v.to_string())),
                                (Some("rust"), Some(v)) => drop(w.rust.insert(v.to_string())),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    w
}

fn satisfies(installed: &str, wanted: &HashSet<String>) -> bool {
    wanted.iter().any(|w| installed == w || installed.starts_with(&format!("{w}-")) || installed.starts_with(&format!("{w}.")))
}

fn rustup(ctx: &Ctx, wanted: &Wanted) -> Vec<Finding> {
    if !ctx.has_tool("rustup") {
        return Vec::new();
    }
    let Some(list) = exec::stdout("rustup", &["toolchain", "list"]) else { return Vec::new() };
    let home = std::env::var_os("RUSTUP_HOME").map(PathBuf::from).unwrap_or_else(|| ctx.home.join(".rustup"));
    let mut out = Vec::new();
    for line in list.lines() {
        let name = line.split_whitespace().next().unwrap_or("");
        if name.is_empty() || line.contains("default") || line.contains("active") || line.contains("override") {
            continue;
        }
        let channel = name.split('-').next().unwrap_or(name);
        if satisfies(name, &wanted.rust) || wanted.rust.contains(channel) || channel == "stable" {
            continue;
        }
        let dir = home.join("toolchains").join(name);
        let f = Finding::new("dev.toolchain.rust", Category::Development, "Toolchains", format!("Rust toolchain {name}"))
            .suffix(name)
            .risk(Risk::Moderate)
            .confidence(Confidence::Medium)
            .regen(Regen::Download)
            .reason("Not the default and no rust-toolchain file in your projects requests it")
            .paths(vec![dir])
            .token(name)
            .step(Step::run("rustup", &["toolchain", "uninstall", name]));
        out.extend(measured(f));
    }
    out
}

fn nvm(ctx: &Ctx, wanted: &Wanted) -> Vec<Finding> {
    let root = std::env::var_os("NVM_DIR").map(PathBuf::from).unwrap_or_else(|| ctx.home.join(".nvm"));
    let versions = root.join("versions/node");
    let default = first_line(&root.join("alias/default")).map(|v| v.trim_start_matches('v').to_string());
    let current = exec::stdout("node", &["--version"]).map(|v| v.trim().trim_start_matches('v').to_string());
    let mut out = Vec::new();
    for dir in fsutil::child_dirs(&versions) {
        let ver = fsutil::file_name(&dir).trim_start_matches('v').to_string();
        let keep =
            [&default, &current].iter().any(|d| d.as_deref().map(|d| ver == d || ver.starts_with(&format!("{d}."))).unwrap_or(false));
        if keep || satisfies(&ver, &wanted.node) {
            continue;
        }
        let f = Finding::new("dev.toolchain.node", Category::Development, "Toolchains", format!("Node.js {ver} (nvm)"))
            .suffix(&ver)
            .risk(Risk::Moderate)
            .confidence(Confidence::Medium)
            .regen(Regen::Download)
            .reason("Not the default and no .nvmrc/.node-version in your projects requests it")
            .notes("Globally installed npm packages for this version are removed too.")
            .paths(vec![dir.clone()])
            .step(delete_in(vec![dir], versions.clone()));
        out.extend(measured(f));
    }
    out
}

fn pyenv(ctx: &Ctx, wanted: &Wanted) -> Vec<Finding> {
    let root = std::env::var_os("PYENV_ROOT").map(PathBuf::from).unwrap_or_else(|| ctx.home.join(".pyenv"));
    let versions = root.join("versions");
    let global: HashSet<String> =
        std::fs::read_to_string(root.join("version")).map(|t| t.lines().map(|l| l.trim().to_string()).collect()).unwrap_or_default();
    let mut out = Vec::new();
    for dir in fsutil::child_dirs(&versions) {
        let ver = fsutil::file_name(&dir);
        if global.contains(&ver) || satisfies(&ver, &wanted.python) {
            continue;
        }
        let step = if ctx.has_tool("pyenv") {
            Step::run("pyenv", &["uninstall", "-f", &ver])
        } else {
            delete_in(vec![dir.clone()], versions.clone())
        };
        let f = Finding::new("dev.toolchain.python", Category::Development, "Toolchains", format!("Python {ver} (pyenv)"))
            .suffix(&ver)
            .risk(Risk::Moderate)
            .confidence(Confidence::Medium)
            .regen(Regen::Rebuild)
            .reason("Not the global version and no .python-version in your projects requests it")
            .notes("Virtualenvs created from this interpreter stop working.")
            .paths(vec![dir])
            .step(step);
        out.extend(measured(f));
    }
    out
}
