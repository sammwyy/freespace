use crate::detectors::{self, Detector};
use crate::model::{Category, Finding};
use crate::platform::Ctx;
use rayon::prelude::*;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub categories: Vec<Category>,
    pub only: Vec<String>,
    pub min_bytes: u64,
}

#[derive(Debug, Clone)]
pub enum ScanProgress {
    Started { total: usize },
    Finished { label: String, found: usize },
}

fn related(a: &str, b: &str) -> bool {
    let boundary =
        |long: &str, short: &str| long.len() == short.len() || matches!(long.as_bytes().get(short.len()), Some(b'.') | Some(b':'));
    (a.starts_with(b) && boundary(a, b)) || (b.starts_with(a) && boundary(b, a))
}

pub fn matches_id(finding: &Finding, wanted: &str) -> bool {
    finding.id == wanted || related(&finding.id, wanted) && finding.id.starts_with(wanted) || finding.rule_id == wanted
}

fn selected(d: &dyn Detector, opts: &ScanOptions) -> bool {
    opts.categories.is_empty() || opts.categories.contains(&d.category())
}

pub fn scan(ctx: &Ctx, opts: &ScanOptions, progress: &(dyn Fn(ScanProgress) + Sync)) -> Vec<Finding> {
    let all = detectors::all();
    let chosen: Vec<&Box<dyn Detector>> = all.iter().filter(|d| selected(d.as_ref(), opts)).collect();
    progress(ScanProgress::Started { total: chosen.len() });
    let mut findings: Vec<Finding> = chosen
        .par_iter()
        .flat_map(|d| {
            let found = catch_unwind(AssertUnwindSafe(|| d.scan(ctx))).unwrap_or_default();
            progress(ScanProgress::Finished { label: d.label().to_string(), found: found.len() });
            found
        })
        .collect();
    if !opts.categories.is_empty() {
        findings.retain(|f| opts.categories.contains(&f.category));
    }
    findings.retain(|f| f.bytes.map(|b| b >= opts.min_bytes.max(1)).unwrap_or(true));
    let mut findings = dedupe(findings);
    if !opts.only.is_empty() {
        findings.retain(|f| opts.only.iter().any(|w| matches_id(f, w)));
    }
    let running = crate::platform::running_processes();
    for f in &mut findings {
        f.in_use_by = f.processes.iter().filter(|p| running.contains(&p.to_ascii_lowercase())).cloned().collect();
        f.in_use = !f.in_use_by.is_empty();
    }
    findings.sort_by(|a, b| (a.category, &a.group).cmp(&(b.category, &b.group)).then(b.size_or_zero().cmp(&a.size_or_zero())));
    findings
}

fn overlaps(a: &PathBuf, b: &PathBuf) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut ids = HashSet::new();
    let mut path_sets = HashSet::new();
    let (specific, generic): (Vec<Finding>, Vec<Finding>) = findings.into_iter().partition(|f| !f.generic);
    let mut out: Vec<Finding> = Vec::new();
    for f in specific {
        let mut key: Vec<PathBuf> = f.paths.clone();
        key.sort();
        if !ids.insert(f.id.clone()) || (!key.is_empty() && !path_sets.insert(key)) {
            continue;
        }
        out.push(f);
    }
    let claimed: Vec<PathBuf> = out.iter().flat_map(|f| f.paths.iter().cloned()).collect();
    for f in generic {
        if ids.insert(f.id.clone()) && !f.paths.iter().any(|p| claimed.iter().any(|c| overlaps(p, c))) {
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_matching() {
        assert!(related("dev.docker", "dev.docker.volume:abc"));
        assert!(related("dev.docker.volume:abc", "dev.docker"));
        assert!(!related("dev.dockerx", "dev.docker"));
        assert!(related("sys.trash", "sys.trash"));
    }

    #[test]
    fn generic_loses_to_specific() {
        let a = Finding::new("a", Category::System, "g", "a").paths(vec![PathBuf::from("/x/cache/pip")]);
        let b = Finding::new("b", Category::System, "g", "b").paths(vec![PathBuf::from("/x/cache")]).generic();
        let c = Finding::new("c", Category::System, "g", "c").paths(vec![PathBuf::from("/x/other")]).generic();
        let out = dedupe(vec![b, a, c]);
        let ids: Vec<&str> = out.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "c"]);
    }
}
