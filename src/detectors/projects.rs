use super::Detector;
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::Ctx;
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Eco {
    name: &'static str,
    markers: &'static [&'static str],
    dirs: &'static [&'static str],
    download: &'static [&'static str],
}

const ECOSYSTEMS: &[Eco] = &[
    Eco {
        name: "Node",
        markers: &["package.json"],
        dirs: &[
            "node_modules",
            ".next",
            ".nuxt",
            ".svelte-kit",
            ".turbo",
            ".parcel-cache",
            ".vite",
            ".angular",
            ".expo",
            ".output",
            "dist",
            "build",
            "out",
            "coverage",
        ],
        download: &["node_modules"],
    },
    Eco { name: "Rust", markers: &["Cargo.toml"], dirs: &["target"], download: &[] },
    Eco {
        name: "Gradle",
        markers: &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"],
        dirs: &["build", ".gradle", ".kotlin"],
        download: &[],
    },
    Eco { name: "Maven", markers: &["pom.xml"], dirs: &["target"], download: &[] },
    Eco {
        name: "Python",
        markers: &["pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"],
        dirs: &[
            ".venv",
            "venv",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
            ".nox",
            "*.egg-info",
            "build",
            "dist",
        ],
        download: &[".venv", "venv", ".tox", ".nox"],
    },
    Eco { name: ".NET", markers: &["*.csproj", "*.fsproj", "*.vbproj", "*.sln"], dirs: &["bin", "obj", ".vs"], download: &[] },
    Eco {
        name: "C/C++",
        markers: &["CMakeLists.txt", "meson.build"],
        dirs: &["build", "cmake-build-*", "out", "builddir", ".cache"],
        download: &[],
    },
    Eco { name: "Zig", markers: &["build.zig"], dirs: &["zig-cache", ".zig-cache", "zig-out"], download: &[] },
    Eco { name: "Flutter/Dart", markers: &["pubspec.yaml"], dirs: &["build", ".dart_tool"], download: &[".dart_tool"] },
    Eco { name: "iOS", markers: &["Podfile"], dirs: &["Pods"], download: &["Pods"] },
    Eco { name: "Elixir", markers: &["mix.exs"], dirs: &["_build", "deps"], download: &["deps"] },
    Eco { name: "Haskell", markers: &["stack.yaml", "*.cabal", "cabal.project"], dirs: &[".stack-work", "dist-newstyle"], download: &[] },
    Eco { name: "Terraform", markers: &["*.tf"], dirs: &[".terraform"], download: &[".terraform"] },
    Eco { name: "Unity", markers: &["ProjectSettings"], dirs: &["Library", "Temp", "Obj", "Logs"], download: &[] },
    Eco { name: "Unreal", markers: &["*.uproject"], dirs: &["Intermediate", "DerivedDataCache", "Saved", "Binaries"], download: &[] },
    Eco { name: "Godot", markers: &["project.godot"], dirs: &[".godot"], download: &[] },
];

const AMBIGUOUS: &[&str] =
    &["build", "dist", "out", "bin", "obj", "Logs", "Temp", "Obj", "deps", "Binaries", "Saved", ".cache", "coverage"];
const MODERATE: &[&str] = &[".venv", "venv", "Saved", ".tox", ".nox"];
const NEVER_DESCEND: &[&str] =
    &[".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".cache", "site-packages", ".idea", ".vscode"];

fn matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        name.ends_with(suffix) && name.len() > suffix.len()
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        name.starts_with(prefix) && name.len() > prefix.len()
    } else {
        pattern == name
    }
}

pub struct ProjectArtifacts;

struct Project {
    dir: PathBuf,
    eco: &'static Eco,
    artifacts: Vec<PathBuf>,
}

impl Detector for ProjectArtifacts {
    fn id(&self) -> &str {
        "dev.project"
    }
    fn label(&self) -> &str {
        "Project build artifacts"
    }
    fn category(&self) -> Category {
        Category::Development
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        let mut projects = Vec::new();
        let mut seen = HashSet::new();
        for root in &ctx.project_roots {
            walk(root, 0, &mut projects, &mut seen);
        }
        projects.par_iter().filter_map(|p| evaluate(ctx, p)).collect()
    }
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<Project>, seen: &mut HashSet<PathBuf>) {
    if depth > 7 || !seen.insert(dir.to_path_buf()) {
        return;
    }
    let entries: Vec<(String, bool)> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                Some((e.file_name().to_string_lossy().into_owned(), ft.is_dir()))
            })
            .collect(),
        Err(_) => return,
    };
    let mut skip: HashSet<String> = HashSet::new();
    for eco in ECOSYSTEMS {
        if !eco.markers.iter().any(|m| entries.iter().any(|(n, _)| matches(m, n))) {
            continue;
        }
        let artifacts: Vec<PathBuf> =
            entries.iter().filter(|(n, is_dir)| *is_dir && eco.dirs.iter().any(|d| matches(d, n))).map(|(n, _)| dir.join(n)).collect();
        for a in &artifacts {
            skip.insert(fsutil::file_name(a));
        }
        if !artifacts.is_empty() {
            out.push(Project { dir: dir.to_path_buf(), eco, artifacts });
        }
    }
    for (name, is_dir) in entries {
        if !is_dir || skip.contains(&name) || NEVER_DESCEND.contains(&name.as_str()) || (name.starts_with('.') && depth > 0) {
            continue;
        }
        walk(&dir.join(&name), depth + 1, out, seen);
    }
}

fn git_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().find(|a| a.join(".git").exists()).map(Path::to_path_buf)
}

fn ignored(repo: &Path, path: &Path) -> bool {
    exec::run("git", &["-C", &repo.to_string_lossy(), "check-ignore", "-q", &path.to_string_lossy()], Duration::from_secs(10))
        .map(|o| o.ok())
        .unwrap_or(false)
}

fn last_activity(dir: &Path, repo: Option<&Path>, skip: &[String]) -> Option<SystemTime> {
    let skip_refs: Vec<&str> = skip.iter().map(String::as_str).chain(NEVER_DESCEND.iter().copied()).collect();
    let fs_time = fsutil::newest_mtime(dir, 5000, &skip_refs);
    let git_time = repo
        .and_then(|r| exec::stdout("git", &["-C", &r.to_string_lossy(), "log", "-1", "--format=%ct"]))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs));
    fs_time.into_iter().chain(git_time).max()
}

fn evaluate(ctx: &Ctx, p: &Project) -> Option<Finding> {
    let repo = git_root(&p.dir);
    let mut risk = Risk::Safe;
    let mut keep = Vec::new();
    for a in &p.artifacts {
        let name = fsutil::file_name(a);
        let ambiguous = AMBIGUOUS.contains(&name.as_str());
        if ambiguous {
            match &repo {
                Some(r) if !ignored(r, a) => continue,
                Some(_) => {}
                None => risk = risk.max(Risk::Moderate),
            }
        }
        if MODERATE.contains(&name.as_str()) {
            risk = risk.max(Risk::Moderate);
        }
        keep.push(a.clone());
    }
    if keep.is_empty() {
        return None;
    }
    let names: Vec<String> = keep.iter().map(|a| fsutil::file_name(a)).collect();
    let last = last_activity(&p.dir, repo.as_deref(), &names);
    let days = last.map(|t| ctx.age_days(t));
    let inactive = days.map(|d| d >= ctx.inactive_days).unwrap_or(false);
    let download = names.iter().any(|n| p.eco.download.contains(&n.as_str()));
    let rel = p.dir.strip_prefix(&ctx.home).map(|r| r.display().to_string()).unwrap_or_else(|_| p.dir.display().to_string());
    let reason = match days {
        Some(d) => format!("{} project inactive for {d} days", p.eco.name),
        None => format!("{} project", p.eco.name),
    };
    let f =
        Finding::new("dev.project", Category::Development, &format!("{} projects", p.eco.name), format!("{rel} ({})", names.join(", ")))
            .suffix(&format!("{}:{}", p.eco.name.to_ascii_lowercase(), p.dir.display()))
            .risk(risk)
            .confidence(if inactive { Confidence::High } else { Confidence::Low })
            .regen(if download { Regen::Download } else { Regen::Rebuild })
            .reason(reason)
            .token(fsutil::file_name(&p.dir))
            .paths(keep.clone())
            .step(Step::delete(keep, p.dir.clone()));
    super::measured(f).filter(|f| f.size_or_zero() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_matching() {
        assert!(matches("*.egg-info", "foo.egg-info"));
        assert!(matches("cmake-build-*", "cmake-build-debug"));
        assert!(!matches("*.tf", ".tf"));
        assert!(matches("target", "target"));
    }
}
