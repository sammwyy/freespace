use super::{context, options};
use crate::ScanArgs;
use freespace::clean::{self, CleanOptions, Event, Summary};
use freespace::model::{Confidence, Finding, Risk};
use freespace::units::{human, human_opt};
use freespace::{history, scan as run_scan, Ctx, Preset, ScanProgress, Tree};
use owo_colors::{OwoColorize, Style};
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct CleanFlags {
    pub apply: bool,
    pub yes: bool,
    pub no_trash: bool,
    pub include_in_use: bool,
}

fn risk_style(r: Risk) -> Style {
    match r {
        Risk::Safe => Style::new().green(),
        Risk::Moderate => Style::new().yellow(),
        Risk::Risky => Style::new().red().bold(),
    }
}

fn pad(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len > width {
        let mut t: String = s.chars().take(width.saturating_sub(1)).collect();
        t.push('…');
        t
    } else {
        format!("{s}{}", " ".repeat(width - len))
    }
}

fn scan_with_progress(ctx: &Ctx, args: &ScanArgs, only: Vec<String>) -> Vec<Finding> {
    let tty = io::stderr().is_terminal();
    let total = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let progress = |p: ScanProgress| {
        if !tty {
            return;
        }
        match p {
            ScanProgress::Started { total: t } => total.store(t, Ordering::SeqCst),
            ScanProgress::Finished { label, .. } => {
                let d = done.fetch_add(1, Ordering::SeqCst) + 1;
                eprint!("\r\x1b[2K{} {d}/{} {}", "Scanning".cyan().bold(), total.load(Ordering::SeqCst), label.dimmed());
            }
        }
    };
    let findings = run_scan(ctx, &options(args, only), &progress);
    if tty {
        eprint!("\r\x1b[2K");
    }
    findings
}

fn print_finding(f: &Finding, details: bool, mark: Option<bool>) {
    let check = match mark {
        Some(true) => "[x] ".green().to_string(),
        Some(false) => "[ ] ".dimmed().to_string(),
        None => String::new(),
    };
    let risk = format!("{:<8}", f.risk.label()).style(risk_style(f.risk)).to_string();
    let conf = match f.confidence {
        Confidence::High => "high  ".green().to_string(),
        Confidence::Medium => "medium".yellow().to_string(),
        Confidence::Low => "low   ".red().to_string(),
    };
    let mut tags = Vec::new();
    if f.in_use {
        tags.push(format!("in use: {}", f.in_use_by.join(",")).magenta().to_string());
    }
    if f.requires_admin {
        tags.push("admin".blue().to_string());
    }
    if f.regen == freespace::Regen::Download {
        tags.push("re-download".cyan().to_string());
    }
    println!("    {check}{} {:>10}  {risk} {conf}  {}", pad(&f.title, 52), human_opt(f.bytes).bold(), tags.join(" "));
    if details {
        println!("        {} {}", "id:".dimmed(), f.id.dimmed());
        if !f.reason.is_empty() {
            println!("        {} {}", "why:".dimmed(), f.reason);
        }
        for p in f.paths.iter().take(5) {
            println!("        {} {}", "path:".dimmed(), p.display());
        }
        if f.paths.len() > 5 {
            println!("        {}", format!("... {} more paths", f.paths.len() - 5).dimmed());
        }
        for s in &f.steps {
            println!("        {} {}", "step:".dimmed(), s.describe());
        }
    }
}

fn print_tree(tree: &Tree, details: bool, marks: bool) {
    for cat in &tree.categories {
        println!();
        println!("{} {}", pad(&cat.category.label().to_uppercase(), 66).bold().underline(), human(cat.bytes).bold());
        for g in &cat.groups {
            println!("  {} {:>10}", pad(&g.name, 64).cyan().bold(), human(g.bytes).cyan());
            for i in &g.items {
                print_finding(&tree.findings[*i], details, marks.then(|| tree.selected[*i]));
            }
        }
    }
}

pub fn scan(args: &ScanArgs, json: bool, details: bool) -> anyhow::Result<()> {
    let ctx = context(args);
    let findings = scan_with_progress(&ctx, args, Vec::new());
    if json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
        return Ok(());
    }
    let tree = Tree::new(findings);
    print_tree(&tree, details, false);
    println!();
    println!(
        "{} {} in {} findings. Nothing was modified.",
        "Reclaimable:".bold(),
        human(tree.total_bytes()).green().bold(),
        tree.findings.len()
    );
    println!(
        "{}",
        "Run `freespace` for the interactive UI, `freespace clean --preset quick` for a plan, or `freespace explain <id>`.".dimmed()
    );
    Ok(())
}

fn ask(prompt: &str) -> Option<String> {
    print!("{prompt}");
    io::stdout().flush().ok()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).ok()?;
    Some(line.trim().to_string())
}

pub fn confirm_risky(items: &[&Finding]) -> Vec<String> {
    let mut approved = Vec::new();
    if items.is_empty() {
        return approved;
    }
    if !io::stdin().is_terminal() {
        println!("{}", "Risky items need typed confirmation in an interactive terminal; skipping them.".red());
        return approved;
    }
    println!();
    println!("{}", "Risky items may contain data that cannot be recovered.".red().bold());
    for f in items {
        println!("  {} {} ({})", "!".red().bold(), f.title.bold(), human_opt(f.bytes));
        if !f.reason.is_empty() {
            println!("    {}", f.reason.dimmed());
        }
        let answer = ask(&format!("    Type {} to confirm, or press Enter to skip: ", f.confirm_token.yellow().bold())).unwrap_or_default();
        if answer == f.confirm_token {
            approved.push(f.id.clone());
        } else {
            println!("    {}", "skipped".dimmed());
        }
    }
    approved
}

pub fn execute_and_report(ctx: &Ctx, findings: &[&Finding], opts: &CleanOptions) -> Summary {
    let admin_ok = if clean::needs_admin(findings) {
        if ctx.is_admin {
            true
        } else {
            println!("{}", "Some steps need administrator rights.".blue());
            let ok = clean::acquire_admin(ctx);
            if !ok {
                println!("{}", "Administrator rights not available: those items will be skipped.".yellow());
            }
            ok
        }
    } else {
        false
    };
    println!();
    let mut on_event = |e: Event| match e {
        Event::Item { finding, index, total } => {
            println!("{} {} {}", format!("[{}/{}]", index + 1, total).dimmed(), finding.title.bold(), human_opt(finding.bytes).dimmed())
        }
        Event::Step { description } => println!("      {} {}", "→".cyan(), description.dimmed()),
        Event::Warning { message } => println!("      {} {}", "!".yellow(), message.yellow()),
    };
    let summary = clean::execute(ctx, findings, opts, admin_ok, &mut on_event);
    print_summary(&summary);
    summary
}

fn print_summary(summary: &Summary) {
    println!();
    println!("{}", "Summary".bold().underline());
    for o in &summary.outcomes {
        let (icon, note) = match (&o.skipped, o.ok) {
            (Some(why), _) => ("-".yellow().to_string(), format!("skipped: {why}").yellow().to_string()),
            (None, true) if o.trashed => (
                "✓".green().to_string(),
                format!("{} moved to the trash (empty it to free the space)", human_opt(o.estimated)).cyan().to_string(),
            ),
            (None, true) => ("✓".green().to_string(), human_opt(o.freed.or(o.estimated)).green().to_string()),
            (None, false) => ("✗".red().to_string(), "finished with errors".red().to_string()),
        };
        println!("  {icon} {} {note}", pad(&o.title, 56));
        for e in o.errors.iter().take(4) {
            println!("      {}", e.red());
        }
    }
    if let (Some(b), Some(a)) = (summary.free_before, summary.free_after) {
        let gained = a.saturating_sub(b);
        println!();
        println!("{} {} → {} ({} freed)", "Free space:".bold(), human(b), human(a).green().bold(), human(gained).green());
    }
    println!("{}", format!("Logged to {}", history::path().display()).dimmed());
}

pub fn clean(args: &ScanArgs, preset: Option<Preset>, ids: Vec<String>, flags: CleanFlags) -> anyhow::Result<()> {
    if preset.is_none() && ids.is_empty() {
        anyhow::bail!("choose what to clean with --preset <quick|developer|gamer|deep|nuke-docker> and/or --id <id>");
    }
    let ctx = context(args);
    let only = if preset.is_some() { Vec::new() } else { ids.clone() };
    let findings = scan_with_progress(&ctx, args, only);
    let mut tree = Tree::new(findings);
    if let Some(p) = preset {
        tree.apply_preset(p);
    }
    for (i, f) in tree.findings.iter().enumerate() {
        if ids.iter().any(|id| freespace::engine::matches_id(f, id)) {
            tree.selected[i] = true;
        }
    }
    let selected = tree.selected_findings();
    if selected.is_empty() {
        println!("Nothing matched. Run `freespace scan --details` to see ids.");
        return Ok(());
    }
    println!("{}", "Cleanup plan".bold().underline());
    for f in &selected {
        print_finding(f, true, None);
    }
    println!();
    println!("{} {} in {} items", "Estimated:".bold(), human(tree.selected_bytes()).green().bold(), selected.len());
    if !flags.apply {
        println!("{}", "Dry run: nothing was changed. Add --apply to execute this plan.".yellow());
        return Ok(());
    }
    let risky: Vec<&Finding> = selected.iter().copied().filter(|f| f.risk == Risk::Risky).collect();
    let approved = confirm_risky(&risky);
    let plan: Vec<&Finding> = selected.into_iter().filter(|f| f.risk != Risk::Risky || approved.contains(&f.id)).collect();
    if plan.is_empty() {
        println!("Nothing left to do.");
        return Ok(());
    }
    if !flags.yes {
        if !io::stdin().is_terminal() {
            anyhow::bail!("refusing to clean without confirmation in a non-interactive shell; pass --yes");
        }
        let answer = ask(&format!("Proceed with {} items? [y/N] ", plan.len())).unwrap_or_default();
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            println!("Cancelled.");
            return Ok(());
        }
    }
    let opts = CleanOptions { trash_risky: !flags.no_trash, skip_in_use: !flags.include_in_use };
    execute_and_report(&ctx, &plan, &opts);
    Ok(())
}

pub fn explain(args: &ScanArgs, id: &str) -> anyhow::Result<()> {
    let ctx = context(args);
    let findings = scan_with_progress(&ctx, args, vec![id.to_string()]);
    if findings.is_empty() {
        println!("No current finding matches '{id}'. It may already be clean, or the id is wrong (see `freespace scan --details`).");
        return Ok(());
    }
    for f in findings {
        println!();
        for (i, line) in f.explain().lines().enumerate() {
            if i == 0 {
                println!("{}", line.bold());
            } else {
                println!("  {line}");
            }
        }
        println!("  Size: {} allocated{}", human_opt(f.bytes), f.apparent.map(|a| format!(", {} apparent", human(a))).unwrap_or_default());
        println!("  Would run:");
        for s in &f.steps {
            println!("    {} {}", "→".cyan(), s.describe());
        }
        for p in f.paths.iter().take(20) {
            println!("    {} {}", "·".dimmed(), p.display());
        }
        if f.paths.len() > 20 {
            println!("    {}", format!("... {} more", f.paths.len() - 20).dimmed());
        }
    }
    Ok(())
}

pub fn history(json: bool) -> anyhow::Result<()> {
    let records = history::read();
    if json {
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    if records.is_empty() {
        println!("No cleanups recorded yet ({}).", history::path().display());
        return Ok(());
    }
    for r in records {
        let status = match (&r.skipped, r.ok) {
            (Some(_), _) => "skipped".yellow().to_string(),
            (None, true) => "ok".green().to_string(),
            (None, false) => "errors".red().to_string(),
        };
        println!(
            "{}  {:<8} {:>10}  {}  {}",
            r.time.format("%Y-%m-%d %H:%M").to_string().dimmed(),
            status,
            human_opt(r.freed.or(r.estimated)),
            r.title,
            r.id.dimmed()
        );
    }
    Ok(())
}

pub fn rules() -> anyhow::Result<()> {
    for d in freespace::detectors::all() {
        println!("{:<28} {:<14} {}", d.id().cyan(), d.category().label(), d.label());
    }
    Ok(())
}
