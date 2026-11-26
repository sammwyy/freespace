mod ui;

use clap::{Args, Parser, Subcommand, ValueEnum};
use freespace::{Category, Preset};
use std::io::IsTerminal;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "freespace", version, about = "Find and safely reclaim disk space on Linux and Windows", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Interactive terminal UI (default when running in a terminal)")]
    Tui,
    #[command(about = "Scan and print a report (read-only)")]
    Scan {
        #[arg(long, help = "Print findings as JSON")]
        json: bool,
        #[arg(long, help = "Show paths and steps for every finding")]
        details: bool,
    },
    #[command(about = "Build a cleanup plan from a preset or ids; dry-run unless --apply")]
    Clean {
        #[arg(long, value_enum, help = "Selection preset")]
        preset: Option<PresetArg>,
        #[arg(long = "id", help = "Finding or rule id to include (repeatable)")]
        ids: Vec<String>,
        #[arg(long, help = "Actually perform the cleanup")]
        apply: bool,
        #[arg(short, long, help = "Don't ask for the simple confirmation (risky items still need typed confirmation)")]
        yes: bool,
        #[arg(long, help = "Delete risky items permanently instead of moving them to the trash")]
        no_trash: bool,
        #[arg(long, help = "Do not skip items whose application is running")]
        include_in_use: bool,
    },
    #[command(about = "Explain a finding: why it has its risk level and what would be removed")]
    Explain { id: String },
    #[command(about = "Show the log of past cleanups")]
    History {
        #[arg(long)]
        json: bool,
    },
    #[command(about = "List every detector")]
    Rules,
}

#[derive(Args, Clone)]
pub struct ScanArgs {
    #[arg(long, global = true, value_delimiter = ',', value_parser = parse_category, help = "Only these categories: dev,system,apps,gaming,vm,user")]
    pub category: Vec<Category>,
    #[arg(
        long,
        global = true,
        value_delimiter = ',',
        help = "Project roots to search for build artifacts (default: ~/workspaces, ~/dev, ~/projects, ...)"
    )]
    pub roots: Vec<PathBuf>,
    #[arg(long, global = true, default_value = "1MB", value_parser = parse_min, help = "Hide findings smaller than this")]
    pub min: u64,
    #[arg(long, global = true, default_value_t = 30, help = "Days without activity before a project counts as inactive")]
    pub inactive_days: u64,
}

#[derive(Clone, Copy, ValueEnum)]
enum PresetArg {
    Quick,
    Developer,
    Gamer,
    Deep,
    NukeDocker,
}

impl From<PresetArg> for Preset {
    fn from(p: PresetArg) -> Preset {
        match p {
            PresetArg::Quick => Preset::Quick,
            PresetArg::Developer => Preset::Developer,
            PresetArg::Gamer => Preset::Gamer,
            PresetArg::Deep => Preset::Deep,
            PresetArg::NukeDocker => Preset::NukeDocker,
        }
    }
}

fn parse_category(s: &str) -> Result<Category, String> {
    Category::from_key(s.trim()).ok_or_else(|| format!("unknown category '{s}' (use dev, system, apps, gaming, vm, user)"))
}

fn parse_min(s: &str) -> Result<u64, String> {
    freespace::units::parse_size(s).ok_or_else(|| format!("invalid size '{s}'"))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let scan = cli.scan;
    match cli.command {
        None if std::io::stdout().is_terminal() => ui::tui::run(&scan),
        None => ui::cli::scan(&scan, false, false),
        Some(Command::Tui) => ui::tui::run(&scan),
        Some(Command::Scan { json, details }) => ui::cli::scan(&scan, json, details),
        Some(Command::Clean { preset, ids, apply, yes, no_trash, include_in_use }) => {
            ui::cli::clean(&scan, preset.map(Into::into), ids, ui::cli::CleanFlags { apply, yes, no_trash, include_in_use })
        }
        Some(Command::Explain { id }) => ui::cli::explain(&scan, &id),
        Some(Command::History { json }) => ui::cli::history(json),
        Some(Command::Rules) => ui::cli::rules(),
    }
}
