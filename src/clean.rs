use crate::exec::{self, ExecError};
use crate::fsutil;
use crate::history::{self, Record};
use crate::model::{Finding, Risk, Step};
use crate::platform::{self, Ctx, Os};
use crate::safety::Guard;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const STEP_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct CleanOptions {
    pub trash_risky: bool,
    pub skip_in_use: bool,
}

impl Default for CleanOptions {
    fn default() -> Self {
        CleanOptions { trash_risky: true, skip_in_use: true }
    }
}

#[derive(Debug, Clone)]
pub enum Event<'a> {
    Item { finding: &'a Finding, index: usize, total: usize },
    Step { description: String },
    Warning { message: String },
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: String,
    pub title: String,
    pub estimated: Option<u64>,
    pub freed: Option<u64>,
    pub ok: bool,
    pub skipped: Option<String>,
    pub errors: Vec<String>,
    pub trashed: bool,
}

pub struct Summary {
    pub outcomes: Vec<Outcome>,
    pub free_before: Option<u64>,
    pub free_after: Option<u64>,
}

impl Summary {
    pub fn freed_estimate(&self) -> u64 {
        self.outcomes.iter().filter(|o| o.ok && o.skipped.is_none() && !o.trashed).map(|o| o.freed.or(o.estimated).unwrap_or(0)).sum()
    }
}

pub fn needs_admin(findings: &[&Finding]) -> bool {
    findings.iter().any(|f| f.steps.iter().any(Step::needs_admin))
}

pub fn acquire_admin(ctx: &Ctx) -> bool {
    if ctx.is_admin {
        return true;
    }
    match ctx.os {
        Os::Windows => false,
        _ => {
            ctx.has_tool("sudo")
                && exec::run_interactive("sudo", &["-v".to_string()], Duration::from_secs(120)).map(|s| s.success()).unwrap_or(false)
        }
    }
}

pub fn execute(ctx: &Ctx, findings: &[&Finding], opts: &CleanOptions, admin_ok: bool, on_event: &mut dyn FnMut(Event)) -> Summary {
    let guard = Guard::new(&ctx.home);
    let probes = volume_probes(ctx, findings);
    let free_before = total_free(&probes);
    let running = platform::running_processes();
    let total = findings.len();
    let mut outcomes = Vec::new();
    for (index, f) in findings.iter().enumerate() {
        on_event(Event::Item { finding: f, index, total });
        let mut outcome = Outcome {
            id: f.id.clone(),
            title: f.title.clone(),
            estimated: f.bytes,
            freed: None,
            ok: true,
            skipped: None,
            errors: Vec::new(),
            trashed: false,
        };
        let busy: Vec<&String> = f.processes.iter().filter(|p| running.contains(&p.to_ascii_lowercase())).collect();
        if opts.skip_in_use && !busy.is_empty() {
            outcome.skipped = Some(format!("in use by {}", busy.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        } else if f.requires_admin && !admin_ok {
            outcome.skipped = Some("needs administrator rights".into());
        } else {
            let use_trash = opts.trash_risky && f.risk == Risk::Risky;
            for step in &f.steps {
                on_event(Event::Step { description: step.describe() });
                match run_step(ctx, &guard, step, use_trash, on_event) {
                    Ok(trashed) => outcome.trashed |= trashed,
                    Err(errs) => {
                        outcome.ok = false;
                        outcome.errors.extend(errs);
                    }
                }
            }
            if !f.paths.is_empty() && f.steps.iter().all(|s| !matches!(s, Step::Open { .. })) {
                let remaining = fsutil::measure(&f.paths.iter().filter(|p| p.symlink_metadata().is_ok()).cloned().collect::<Vec<_>>());
                outcome.freed = f.bytes.map(|b| b.saturating_sub(remaining.allocated));
            }
        }
        let _ = history::append(&Record::from_outcome(f, &outcome));
        outcomes.push(outcome);
    }
    Summary { outcomes, free_before, free_after: total_free(&probes) }
}

#[cfg(unix)]
fn volume_key(p: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| m.dev().to_string())
}

#[cfg(not(unix))]
fn volume_key(p: &Path) -> Option<String> {
    p.components().next().map(|c| c.as_os_str().to_string_lossy().to_ascii_uppercase())
}

fn volume_probes(ctx: &Ctx, findings: &[&Finding]) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let candidates = std::iter::once(ctx.home.clone())
        .chain(findings.iter().filter_map(|f| f.paths.first().and_then(|p| p.parent()).map(Path::to_path_buf)));
    candidates.filter(|p| volume_key(p).map(|k| seen.insert(k)).unwrap_or(false)).collect()
}

fn total_free(probes: &[PathBuf]) -> Option<u64> {
    probes.iter().map(|p| platform::free_space(p)).sum()
}

fn resolve_program(program: &str) -> String {
    if program.contains(['/', '\\']) {
        return program.to_string();
    }
    platform::find_in_path(program).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| program.to_string())
}

fn run_command(ctx: &Ctx, program: &str, args: &[String], admin: bool) -> Result<(), String> {
    let program = resolve_program(program);
    let result = if admin && !ctx.is_admin && ctx.os != Os::Windows {
        let mut full = vec![program.clone()];
        full.extend(args.iter().cloned());
        exec::run_interactive("sudo", &full, STEP_TIMEOUT)
    } else {
        exec::run_interactive(&program, args, STEP_TIMEOUT)
    };
    match result {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{program} exited with {s}")),
        Err(ExecError::Timeout) => Err(format!("{program} timed out")),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

fn run_step(ctx: &Ctx, guard: &Guard, step: &Step, use_trash: bool, on_event: &mut dyn FnMut(Event)) -> Result<bool, Vec<String>> {
    match step {
        Step::Run { program, args, admin } => run_command(ctx, program, args, *admin).map(|_| false).map_err(|e| vec![e]),
        Step::Open { target } => {
            let r = match ctx.os {
                Os::Windows => run_command(ctx, "cmd", &["/C".into(), "start".into(), String::new(), target.clone()], false),
                _ => run_command(ctx, "xdg-open", std::slice::from_ref(target), false),
            };
            r.map(|_| false).map_err(|e| vec![e])
        }
        Step::Delete { paths, within, contents_only, admin } => {
            let mut errors = Vec::new();
            let mut vetted = Vec::new();
            for p in paths {
                if p.symlink_metadata().is_err() {
                    continue;
                }
                match guard.vet(p, within, *contents_only) {
                    Ok(t) => vetted.push(t),
                    Err(e) => {
                        on_event(Event::Warning { message: format!("skipped: {e}") });
                        errors.push(e);
                    }
                }
            }
            let mut trashed = false;
            if *admin && !ctx.is_admin && ctx.os != Os::Windows {
                let targets: Vec<String> = if *contents_only {
                    vetted.iter().flat_map(|v| fsutil::children(v)).map(|p| p.to_string_lossy().into_owned()).collect()
                } else {
                    vetted.iter().map(|p| p.to_string_lossy().into_owned()).collect()
                };
                for chunk in targets.chunks(200) {
                    let mut args = vec!["-rf".to_string(), "--one-file-system".to_string(), "--".to_string()];
                    args.extend(chunk.iter().cloned());
                    if let Err(e) = run_command(ctx, "rm", &args, true) {
                        errors.push(e);
                    }
                }
            } else {
                for t in &vetted {
                    if use_trash && !*contents_only {
                        match trash(ctx, t) {
                            Ok(()) => trashed = true,
                            Err(e) => errors.push(format!("{}: could not move to trash ({e}); left untouched", t.display())),
                        }
                    } else {
                        let r = fsutil::remove(t, *contents_only);
                        if r.errors.len() > 5 {
                            errors.extend(r.errors.iter().take(5).cloned());
                            errors.push(format!("... and {} more errors", r.errors.len() - 5));
                        } else {
                            errors.extend(r.errors);
                        }
                    }
                }
            }
            if errors.is_empty() {
                Ok(trashed)
            } else {
                Err(errors)
            }
        }
    }
}

fn trash(ctx: &Ctx, path: &Path) -> Result<(), String> {
    match ctx.os {
        Os::Windows => {
            let script = "Add-Type -AssemblyName Microsoft.VisualBasic; $p=$env:FREESPACE_TARGET; if (Test-Path -LiteralPath $p -PathType Container) { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p,'OnlyErrorDialogs','SendToRecycleBin') } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p,'OnlyErrorDialogs','SendToRecycleBin') }";
            let status = Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("FREESPACE_TARGET", path)
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("powershell exited with {status}"))
            }
        }
        _ => {
            if ctx.has_tool("gio") {
                let out =
                    exec::run("gio", &["trash", "--", &path.to_string_lossy()], Duration::from_secs(600)).map_err(|e| e.to_string())?;
                if out.ok() {
                    return Ok(());
                }
            }
            freedesktop_trash(ctx, path)
        }
    }
}

fn freedesktop_trash(ctx: &Ctx, path: &Path) -> Result<(), String> {
    let trash = dirs::data_dir().unwrap_or_else(|| ctx.home.join(".local/share")).join("Trash");
    let files = trash.join("files");
    let info = trash.join("info");
    std::fs::create_dir_all(&files).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&info).map_err(|e| e.to_string())?;
    let base = fsutil::file_name(path);
    let mut name = base.clone();
    let mut n = 1;
    while files.join(&name).symlink_metadata().is_ok() || info.join(format!("{name}.trashinfo")).exists() {
        n += 1;
        name = format!("{base}.{n}");
    }
    let stamp = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S");
    let encoded: String = path
        .to_string_lossy()
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect();
    let info_file: PathBuf = info.join(format!("{name}.trashinfo"));
    std::fs::write(&info_file, format!("[Trash Info]\nPath={encoded}\nDeletionDate={stamp}\n")).map_err(|e| e.to_string())?;
    std::fs::rename(path, files.join(&name)).map_err(|e| {
        let _ = std::fs::remove_file(&info_file);
        e.to_string()
    })
}
