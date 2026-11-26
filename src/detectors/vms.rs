use super::{delete_in, Detector};
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk};
use crate::platform::{Ctx, Os};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct VmDisks;

const EXTS: &[&str] = &["qcow2", "img", "raw", "vdi", "vmdk", "vhd", "vhdx"];
const MIN_SIZE: u64 = 1 << 30;

impl Detector for VmDisks {
    fn id(&self) -> &str {
        "vm.disk"
    }
    fn label(&self) -> &str {
        "Virtual machine disks"
    }
    fn category(&self) -> Category {
        Category::Virtualization
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        let referenced = referenced_disks(ctx);
        let mut roots: Vec<(PathBuf, usize)> = vec![(ctx.home.clone(), 3)];
        for rel in [
            ".local/share/libvirt/images",
            ".local/share/gnome-boxes/images",
            "VirtualBox VMs",
            "vmware",
            "Documents/Virtual Machines",
            ".local/share/containers/storage/volumes",
        ] {
            roots.push((ctx.home.join(rel), 4));
        }
        if ctx.os == Os::Linux {
            roots.push((PathBuf::from("/var/lib/libvirt/images"), 2));
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (root, depth) in roots {
            let walker = WalkDir::new(&root).max_depth(depth).follow_links(false).same_file_system(true).into_iter().filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                e.depth() == 0
                    || !(e.file_type().is_dir()
                        && (n == "node_modules" || n == "target" || n == ".cache" || n == ".git" || n == ".cargo" || n == ".rustup"))
            });
            for e in walker.flatten() {
                if !e.file_type().is_file() {
                    continue;
                }
                let p = e.path();
                let ext = p.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                if !EXTS.contains(&ext.as_str()) || !seen.insert(p.to_path_buf()) {
                    continue;
                }
                let Ok(meta) = e.metadata() else { continue };
                if meta.len() < MIN_SIZE {
                    continue;
                }
                out.push(finding(ctx, p, meta.len(), &referenced));
            }
        }
        out
    }
}

fn kind(p: &Path) -> &'static str {
    let dir = p.parent().unwrap_or(p);
    if dir.join("windows.base").exists() || dir.join("windows.ver").exists() {
        "dockur/windows disk"
    } else if dir.join("macos.base").exists() || dir.join("macos.ver").exists() {
        "dockur/macos disk"
    } else if p.to_string_lossy().contains("waydroid")
        || matches!(p.file_name().and_then(|n| n.to_str()), Some("system.img" | "vendor.img" | "userdata.img" | "userdata-qemu.img"))
    {
        "Android image"
    } else {
        match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
            "qcow2" => "QEMU disk",
            "vdi" => "VirtualBox disk",
            "vmdk" => "VMware disk",
            "vhd" | "vhdx" => "Hyper-V/WSL disk",
            _ => "Raw disk image",
        }
    }
}

fn finding(ctx: &Ctx, p: &Path, apparent: u64, referenced: &HashSet<PathBuf>) -> Finding {
    let allocated = fsutil::file_allocated(p);
    let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
    let canon = std::fs::canonicalize(p).unwrap_or(p.to_path_buf());
    let used = referenced.iter().any(|r| *r == canon || canon.starts_with(r) || *r == dir);
    let age = fsutil::mtime(p).map(|t| ctx.age_days(t)).unwrap_or(0);
    let mut reason = format!(
        "{}: {} real / {} apparent, {}, last modified {age} days ago",
        kind(p),
        crate::units::human(allocated),
        crate::units::human(apparent),
        if used { "referenced by a VM or container" } else { "no VM or container references it" }
    );
    if allocated < apparent / 2 {
        reason.push_str(". Sparse file: it doesn't really take its apparent size");
    }
    let name = fsutil::file_name(p);
    Finding::new("vm.disk", Category::Virtualization, "Disk images", name.clone())
        .suffix(&p.display().to_string())
        .risk(Risk::Risky)
        .confidence(if used { Confidence::Low } else { Confidence::Medium })
        .regen(Regen::None)
        .reason(reason)
        .notes("Compacting the image (qemu-img convert, Optimize-VHD) is a safe alternative to deleting it.")
        .paths(vec![p.to_path_buf()])
        .size(allocated, apparent)
        .token(name)
        .step(delete_in(vec![p.to_path_buf()], dir))
}

fn referenced_disks(ctx: &Ctx) -> HashSet<PathBuf> {
    let mut refs = HashSet::new();
    if ctx.has_tool("virsh") {
        for uri in ["qemu:///session", "qemu:///system"] {
            let Some(names) = exec::stdout("virsh", &["-c", uri, "list", "--all", "--name"]) else { continue };
            for name in names.lines().map(str::trim).filter(|n| !n.is_empty()) {
                if let Some(blk) = exec::stdout("virsh", &["-c", uri, "domblklist", name, "--details"]) {
                    refs.extend(blk.lines().filter_map(|l| l.split_whitespace().nth(3)).filter(|s| s.starts_with('/')).map(PathBuf::from));
                }
            }
        }
    }
    if ctx.has_tool("VBoxManage") {
        if let Some(hdds) = exec::stdout("VBoxManage", &["list", "hdds"]) {
            refs.extend(hdds.lines().filter_map(|l| l.strip_prefix("Location:")).map(|l| PathBuf::from(l.trim())));
        }
    }
    for engine in ["docker", "podman"] {
        if !ctx.has_tool(engine) {
            continue;
        }
        let Some(ids) = exec::run(engine, &["ps", "-aq"], std::time::Duration::from_secs(8)).ok().filter(|o| o.ok()).map(|o| o.stdout)
        else {
            continue;
        };
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if ids.is_empty() {
            continue;
        }
        let mut args = vec!["inspect"];
        args.extend(ids);
        if let Some(Ok(Value::Array(cs))) = exec::stdout(engine, &args).map(|o| serde_json::from_str::<Value>(&o)) {
            for c in cs {
                for m in c.get("Mounts").and_then(Value::as_array).into_iter().flatten() {
                    if let Some(src) = m.get("Source").and_then(Value::as_str) {
                        refs.insert(PathBuf::from(src));
                    }
                }
            }
        }
    }
    refs.into_iter().map(|p| std::fs::canonicalize(&p).unwrap_or(p)).collect()
}
