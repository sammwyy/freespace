use super::{delete_in, measured, simple, Detector};
use crate::exec;
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::Ctx;
use crate::units::parse_size;
use std::path::PathBuf;
use walkdir::WalkDir;

pub fn detectors() -> Vec<Box<dyn Detector>> {
    vec![
        simple("dev.ai.ollama", "Ollama models", Category::Development, ollama),
        simple("dev.ai.hf", "Hugging Face models", Category::Development, huggingface),
        simple("dev.ai.sessions", "AI agent sessions", Category::Development, agent_sessions),
    ]
}

fn ollama(ctx: &Ctx) -> Vec<Finding> {
    if !ctx.has_tool("ollama") {
        return Vec::new();
    }
    let Some(list) = exec::stdout("ollama", &["list"]) else { return Vec::new() };
    let mut out = Vec::new();
    for line in list.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let name = cols[0];
        let size = parse_size(&format!("{}{}", cols[2], cols[3]));
        let modified = cols[4..].join(" ");
        out.push(
            Finding::new("dev.ai.ollama", Category::Development, "AI models", format!("Ollama model {name}"))
                .suffix(name)
                .risk(Risk::Moderate)
                .confidence(Confidence::Low)
                .regen(Regen::Download)
                .reason(format!("Modified {modified}"))
                .notes("Large download to get it back. Layers shared with other models are kept.")
                .bytes(size)
                .token(name)
                .step(Step::run("ollama", &["rm", name])),
        );
    }
    out
}

fn huggingface(ctx: &Ctx) -> Vec<Finding> {
    let hub = std::env::var_os("HF_HUB_CACHE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HF_HOME").map(|h| PathBuf::from(h).join("hub")))
        .unwrap_or_else(|| ctx.home.join(".cache/huggingface/hub"));
    let mut out = Vec::new();
    for d in fsutil::child_dirs(&hub) {
        let n = fsutil::file_name(&d);
        let Some((kind, rest)) = n.split_once("--") else { continue };
        let repo = rest.replace("--", "/");
        let age = fsutil::newest_mtime(&d, 2000, &[]).map(|t| ctx.age_days(t));
        let f =
            Finding::new("dev.ai.hf", Category::Development, "AI models", format!("Hugging Face {} {repo}", kind.trim_end_matches('s')))
                .suffix(&n)
                .risk(Risk::Moderate)
                .confidence(if age.map(|a| a > 90).unwrap_or(false) { Confidence::Medium } else { Confidence::Low })
                .regen(Regen::Download)
                .reason(age.map(|a| format!("Last touched {a} days ago")).unwrap_or_default())
                .token(repo)
                .paths(vec![d.clone()])
                .step(delete_in(vec![d], hub.clone()));
        out.extend(measured(f));
    }
    out
}

const SESSION_DAYS: u64 = 60;

fn agent_sessions(ctx: &Ctx) -> Vec<Finding> {
    let roots: &[(&str, &str, &str)] = &[
        ("codex", "Codex sessions", ".codex/sessions"),
        ("claude", "Claude Code transcripts", ".claude/projects"),
        ("opencode-log", "opencode logs", ".local/share/opencode/log"),
        ("opencode-output", "opencode tool output", ".local/share/opencode/tool-output"),
        ("gemini", "Gemini CLI temp", ".gemini/tmp"),
        ("cline", "Cline tasks", ".cline/data/tasks"),
    ];
    let mut out = Vec::new();
    for (key, title, rel) in roots {
        let root = ctx.home.join(rel);
        if !root.is_dir() {
            continue;
        }
        let old: Vec<PathBuf> = WalkDir::new(&root)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.metadata().ok().and_then(|m| m.modified().ok()).map(|t| ctx.age_days(t) >= SESSION_DAYS).unwrap_or(false))
            .map(|e| e.into_path())
            .collect();
        let f =
            Finding::new("dev.ai.sessions", Category::Development, "AI agent sessions", format!("{title} older than {SESSION_DAYS} days"))
                .suffix(key)
                .risk(Risk::Moderate)
                .reason(format!("{} files not modified in {SESSION_DAYS}+ days", old.len()))
                .notes("Conversation history for those sessions is lost.")
                .paths(old.clone())
                .step(delete_in(old, root));
        out.extend(measured(f));
    }
    out
}
