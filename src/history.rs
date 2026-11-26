use crate::clean::Outcome;
use crate::model::{Finding, Risk};
use crate::platform::state_dir;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub time: chrono::DateTime<chrono::Local>,
    pub id: String,
    pub title: String,
    pub risk: Risk,
    pub estimated: Option<u64>,
    pub freed: Option<u64>,
    pub ok: bool,
    pub skipped: Option<String>,
    pub trashed: bool,
    pub steps: Vec<String>,
    pub paths: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl Record {
    pub fn from_outcome(f: &Finding, o: &Outcome) -> Record {
        Record {
            time: chrono::Local::now(),
            id: f.id.clone(),
            title: f.title.clone(),
            risk: f.risk,
            estimated: f.bytes,
            freed: o.freed,
            ok: o.ok,
            skipped: o.skipped.clone(),
            trashed: o.trashed,
            steps: f.steps.iter().map(|s| s.describe()).collect(),
            paths: f.paths.iter().take(50).cloned().collect(),
            errors: o.errors.clone(),
        }
    }
}

pub fn path() -> PathBuf {
    state_dir().join("history.jsonl")
}

pub fn append(r: &Record) -> std::io::Result<()> {
    let p = path();
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
    writeln!(file, "{}", serde_json::to_string(r).map_err(std::io::Error::other)?)
}

pub fn read() -> Vec<Record> {
    let Ok(file) = std::fs::File::open(path()) else { return Vec::new() };
    std::io::BufReader::new(file).lines().map_while(Result::ok).filter_map(|l| serde_json::from_str(&l).ok()).collect()
}
