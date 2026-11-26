use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Safe,
    Moderate,
    Risky,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Safe => "Safe",
            Risk::Moderate => "Moderate",
            Risk::Risky => "Risky",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Risk::Safe => "Caches and artifacts that regenerate on their own. No user data is lost.",
            Risk::Moderate => "Regenerates, but costs time or bandwidth, or may lose minor state (history, sessions).",
            Risk::Risky => "May contain user data that cannot be recovered. Requires typed confirmation.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Regen {
    None,
    Rebuild,
    Download,
}

impl Regen {
    pub fn label(self) -> &'static str {
        match self {
            Regen::None => "nothing to regenerate",
            Regen::Rebuild => "rebuilt locally on demand (CPU time)",
            Regen::Download => "downloaded again on demand (bandwidth)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Development,
    System,
    Applications,
    Gaming,
    Virtualization,
    User,
}

impl Category {
    pub const ALL: [Category; 6] =
        [Category::Development, Category::System, Category::Applications, Category::Gaming, Category::Virtualization, Category::User];

    pub fn label(self) -> &'static str {
        match self {
            Category::Development => "Development",
            Category::System => "System",
            Category::Applications => "Applications",
            Category::Gaming => "Gaming",
            Category::Virtualization => "Virtualization",
            Category::User => "User files",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Category::Development => "dev",
            Category::System => "system",
            Category::Applications => "apps",
            Category::Gaming => "gaming",
            Category::Virtualization => "vm",
            Category::User => "user",
        }
    }

    pub fn from_key(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.key().eq_ignore_ascii_case(s) || c.label().eq_ignore_ascii_case(s))
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    Run { program: String, args: Vec<String>, admin: bool },
    Delete { paths: Vec<PathBuf>, within: PathBuf, contents_only: bool, admin: bool },
    Open { target: String },
}

impl Step {
    pub fn run(program: &str, args: &[&str]) -> Step {
        Step::Run { program: program.into(), args: args.iter().map(|s| s.to_string()).collect(), admin: false }
    }

    pub fn run_admin(program: &str, args: &[&str]) -> Step {
        Step::Run { program: program.into(), args: args.iter().map(|s| s.to_string()).collect(), admin: true }
    }

    pub fn delete(paths: Vec<PathBuf>, within: PathBuf) -> Step {
        Step::Delete { paths, within, contents_only: false, admin: false }
    }

    pub fn needs_admin(&self) -> bool {
        matches!(self, Step::Run { admin: true, .. } | Step::Delete { admin: true, .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Step::Run { program, args, admin } => {
                let cmd = std::iter::once(program.as_str()).chain(args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
                if *admin {
                    format!("[admin] {cmd}")
                } else {
                    cmd
                }
            }
            Step::Delete { paths, contents_only, admin, .. } => {
                let what = if *contents_only { "empty" } else { "delete" };
                let prefix = if *admin { "[admin] " } else { "" };
                match paths.as_slice() {
                    [one] => format!("{prefix}{what} {}", one.display()),
                    many => format!("{prefix}{what} {} paths", many.len()),
                }
            }
            Step::Open { target } => format!("open {target}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub category: Category,
    pub group: String,
    pub paths: Vec<PathBuf>,
    pub bytes: Option<u64>,
    pub apparent: Option<u64>,
    pub risk: Risk,
    pub confidence: Confidence,
    pub regen: Regen,
    pub reason: String,
    pub in_use: bool,
    pub in_use_by: Vec<String>,
    pub requires_admin: bool,
    pub steps: Vec<Step>,
    pub notes: String,
    pub confirm_token: String,
    #[serde(skip)]
    pub processes: Vec<String>,
    #[serde(skip)]
    pub generic: bool,
}

impl Finding {
    pub fn new(rule_id: &str, category: Category, group: &str, title: impl Into<String>) -> Finding {
        let title = title.into();
        Finding {
            id: rule_id.to_string(),
            rule_id: rule_id.to_string(),
            confirm_token: title.clone(),
            title,
            category,
            group: group.to_string(),
            paths: Vec::new(),
            bytes: None,
            apparent: None,
            risk: Risk::Safe,
            confidence: Confidence::High,
            regen: Regen::None,
            reason: String::new(),
            in_use: false,
            in_use_by: Vec::new(),
            requires_admin: false,
            steps: Vec::new(),
            notes: String::new(),
            processes: Vec::new(),
            generic: false,
        }
    }

    pub fn suffix(mut self, s: &str) -> Self {
        self.id = format!("{}:{}", self.rule_id, s);
        self
    }

    pub fn risk(mut self, r: Risk) -> Self {
        self.risk = r;
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn regen(mut self, r: Regen) -> Self {
        self.regen = r;
        self
    }

    pub fn reason(mut self, r: impl Into<String>) -> Self {
        self.reason = r.into();
        self
    }

    pub fn notes(mut self, n: impl Into<String>) -> Self {
        self.notes = n.into();
        self
    }

    pub fn paths(mut self, p: Vec<PathBuf>) -> Self {
        self.paths = p;
        self
    }

    pub fn size(mut self, allocated: u64, apparent: u64) -> Self {
        self.bytes = Some(allocated);
        self.apparent = Some(apparent);
        self
    }

    pub fn bytes(mut self, b: Option<u64>) -> Self {
        self.bytes = b;
        self
    }

    pub fn step(mut self, s: Step) -> Self {
        if s.needs_admin() {
            self.requires_admin = true;
        }
        self.steps.push(s);
        self
    }

    pub fn processes(mut self, p: &[&str]) -> Self {
        self.processes = p.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn token(mut self, t: impl Into<String>) -> Self {
        self.confirm_token = t.into();
        self
    }

    pub fn generic(mut self) -> Self {
        self.generic = true;
        self
    }

    pub fn size_or_zero(&self) -> u64 {
        self.bytes.unwrap_or(0)
    }

    pub fn reversible(&self) -> bool {
        self.risk == Risk::Risky && self.steps.iter().all(|s| matches!(s, Step::Delete { admin: false, .. }))
    }

    pub fn explain(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("{} [{}]\n", self.title, self.id));
        out.push_str(&format!("Category: {} > {}\n", self.category, self.group));
        out.push_str(&format!("Risk: {} - {}\n", self.risk.label(), self.risk.describe()));
        out.push_str(&format!("Confidence that it is unused: {}\n", self.confidence.label()));
        out.push_str(&format!("Regeneration: {}\n", self.regen.label()));
        if !self.reason.is_empty() {
            out.push_str(&format!("Reason: {}\n", self.reason));
        }
        if self.in_use {
            out.push_str(&format!("In use by running process: {}\n", self.in_use_by.join(", ")));
        }
        if !self.notes.is_empty() {
            out.push_str(&format!("Notes: {}\n", self.notes));
        }
        out
    }
}
