use super::{simple, Detector};
use crate::exec::{self, run};
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::Ctx;
use crate::units::parse_size;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn detectors() -> Vec<Box<dyn Detector>> {
    vec![
        simple("dev.docker", "Docker", Category::Development, |ctx| engine_scan(ctx, "docker")),
        simple("dev.podman", "Podman", Category::Development, |ctx| engine_scan(ctx, "podman")),
    ]
}

fn group(engine: &str) -> &'static str {
    if engine == "docker" {
        "Docker"
    } else {
        "Podman"
    }
}

fn alive(engine: &str) -> bool {
    run(engine, &["info", "--format", "{{json .ID}}"], Duration::from_secs(8)).map(|o| o.ok()).unwrap_or(false)
}

fn json_lines(engine: &str, args: &[&str]) -> Vec<Value> {
    let Some(out) = exec::stdout(engine, args) else { return Vec::new() };
    let trimmed = out.trim();
    if trimmed.starts_with('[') {
        return serde_json::from_str::<Vec<Value>>(trimmed).unwrap_or_default();
    }
    trimmed.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn bytes_of(v: &Value, raw: &str, text: &str) -> Option<u64> {
    v.get(raw).and_then(Value::as_u64).or_else(|| v.get(text).and_then(Value::as_str).and_then(parse_size))
}

fn engine_scan(ctx: &Ctx, engine: &str) -> Vec<Finding> {
    if !ctx.has_tool(engine) || !alive(engine) {
        return Vec::new();
    }
    let g = group(engine);
    let id = |s: &str| format!("dev.{engine}.{s}");
    let mut out = Vec::new();
    let df: HashMap<String, Value> = json_lines(engine, &["system", "df", "--format", "{{json .}}"])
        .into_iter()
        .chain(if engine == "podman" { json_lines(engine, &["system", "df", "--format", "json"]) } else { Vec::new() })
        .map(|v| (s(&v, "Type").to_string(), v))
        .collect();
    let reclaim = |t: &str| df.get(t).and_then(|v| bytes_of(v, "RawReclaimable", "Reclaimable"));

    let dangling: u64 = json_lines(engine, &["images", "-f", "dangling=true", "--format", "{{json .}}"])
        .iter()
        .filter_map(|v| bytes_of(v, "RawSize", "Size").or_else(|| v.get("Size").and_then(Value::as_u64)))
        .sum();
    if dangling > 0 {
        out.push(
            Finding::new(&id("images.dangling"), Category::Development, g, "Dangling images")
                .reason("Untagged layers left behind by rebuilds")
                .bytes(Some(dangling))
                .step(Step::run(engine, &["image", "prune", "-f"])),
        );
    }
    if let Some(unused) = reclaim("Images").map(|r| r.saturating_sub(dangling)).filter(|r| *r > 0) {
        out.push(
            Finding::new(&id("images.unused"), Category::Development, g, "Images not used by any container")
                .risk(Risk::Moderate)
                .regen(Regen::Download)
                .reason("Pulled images are downloaded again; locally built ones must be rebuilt")
                .bytes(Some(unused))
                .step(Step::run(engine, &["image", "prune", "-a", "-f"])),
        );
    }
    if let Some(r) = reclaim("Containers").filter(|r| *r > 0) {
        out.push(
            Finding::new(&id("containers.stopped"), Category::Development, g, "Stopped containers")
                .risk(Risk::Moderate)
                .reason("Their writable layer may contain data written inside the container")
                .bytes(Some(r))
                .step(Step::run(engine, &["container", "prune", "-f"])),
        );
    }
    if engine == "docker" {
        if let Some(r) = reclaim("Build Cache").filter(|r| *r > 0) {
            out.push(
                Finding::new(&id("buildcache"), Category::Development, g, "Build cache (BuildKit)")
                    .regen(Regen::Rebuild)
                    .bytes(Some(r))
                    .step(Step::run(engine, &["builder", "prune", "-a", "-f"])),
            );
        }
    }
    out.extend(volumes(engine));
    out
}

fn looks_anonymous(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sniff(mountpoint: &Path) -> Option<&'static str> {
    let markers = [
        ("PG_VERSION", "PostgreSQL"),
        ("ibdata1", "MySQL/MariaDB"),
        ("mysql", "MySQL/MariaDB"),
        ("mongod.lock", "MongoDB"),
        ("WiredTiger", "MongoDB"),
        ("dump.rdb", "Redis"),
        ("appendonly.aof", "Redis"),
        ("nodes", "Elasticsearch"),
    ];
    let entries: HashSet<String> = fsutil::children(mountpoint).iter().map(|p| fsutil::file_name(p)).collect();
    markers.iter().find(|(m, _)| entries.contains(*m)).map(|(_, k)| *k)
}

fn volumes(engine: &str) -> Vec<Finding> {
    let g = group(engine);
    let names: Vec<String> = exec::stdout(engine, &["volume", "ls", "-q"])
        .map(|o| o.lines().map(str::to_string).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    if names.is_empty() {
        return Vec::new();
    }
    let ids: Vec<String> =
        exec::stdout(engine, &["ps", "-aq"]).map(|o| o.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
    let mut used = HashSet::new();
    if !ids.is_empty() {
        let mut args = vec!["inspect"];
        args.extend(ids.iter().map(String::as_str));
        for c in json_lines(engine, &args) {
            for m in c.get("Mounts").and_then(Value::as_array).into_iter().flatten() {
                if s(m, "Type") == "volume" {
                    used.insert(s(m, "Name").to_string());
                }
            }
        }
    }
    let sizes: HashMap<String, u64> = if engine == "docker" {
        run(engine, &["system", "df", "-v", "--format", "{{json .}}"], Duration::from_secs(60))
            .ok()
            .and_then(|o| serde_json::from_str::<Value>(o.stdout.trim()).ok())
            .and_then(|v| v.get("Volumes").and_then(Value::as_array).cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|v| Some((s(v, "Name").to_string(), parse_size(s(v, "Size"))?)))
            .collect()
    } else {
        HashMap::new()
    };
    let mut args = vec!["volume", "inspect"];
    args.extend(names.iter().map(String::as_str));
    let mut out = Vec::new();
    for v in json_lines(engine, &args) {
        let name = s(&v, "Name").to_string();
        if name.is_empty() || used.contains(&name) {
            continue;
        }
        let mountpoint = PathBuf::from(s(&v, "Mountpoint"));
        let size = sizes.get(&name).copied().or_else(|| {
            let u = fsutil::measure(std::slice::from_ref(&mountpoint));
            (u.allocated > 0).then_some(u.allocated)
        });
        let labels = v.get("Labels").cloned().unwrap_or(Value::Null);
        let project = labels.get("com.docker.compose.project").and_then(Value::as_str).unwrap_or("");
        let workdir = labels.get("com.docker.compose.project.working_dir").and_then(Value::as_str).unwrap_or("");
        let (risk, confidence, reason) = if !workdir.is_empty() && !Path::new(workdir).exists() {
            (Risk::Moderate, Confidence::High, format!("Compose project '{project}' no longer exists on disk ({workdir})"))
        } else if looks_anonymous(&name) {
            (Risk::Moderate, Confidence::Medium, "Anonymous volume not used by any container".to_string())
        } else {
            let hint = sniff(&mountpoint).map(|k| format!(" with {k} data")).unwrap_or_default();
            (Risk::Risky, Confidence::Low, format!("Named volume{hint}, not used by any container"))
        };
        let short = if looks_anonymous(&name) { format!("{}…", &name[..12]) } else { name.clone() };
        out.push(
            Finding::new(&format!("dev.{engine}.volume"), Category::Development, g, format!("Volume {short}"))
                .suffix(&name)
                .risk(risk)
                .confidence(confidence)
                .reason(reason)
                .bytes(size)
                .token(name.clone())
                .step(Step::run(engine, &["volume", "rm", &name])),
        );
    }
    out
}
