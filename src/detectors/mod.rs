mod ai;
mod apps;
mod catalog;
mod containers;
mod editors;
mod projects;
mod stale;
mod steam;
mod system;
mod toolchains;
mod user;
mod vms;

use crate::fsutil;
use crate::model::{Category, Finding, Step};
use crate::platform::Ctx;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub trait Detector: Send + Sync {
    fn id(&self) -> &str;
    fn label(&self) -> &str;
    fn category(&self) -> Category;
    fn scan(&self, ctx: &Ctx) -> Vec<Finding>;
}

pub fn all() -> Vec<Box<dyn Detector>> {
    let mut out: Vec<Box<dyn Detector>> = Vec::new();
    out.extend(catalog::rules());
    out.extend(editors::rules());
    out.extend(apps::rules());
    out.extend(containers::detectors());
    out.push(Box::new(projects::ProjectArtifacts));
    out.push(Box::new(toolchains::Toolchains));
    out.extend(system::detectors());
    out.push(Box::new(steam::Steam));
    out.extend(ai::detectors());
    out.extend(stale::detectors());
    out.push(Box::new(user::Downloads));
    out.push(Box::new(vms::VmDisks));
    out
}

pub struct Simple<F: Fn(&Ctx) -> Vec<Finding> + Send + Sync> {
    pub id: &'static str,
    pub label: &'static str,
    pub category: Category,
    pub scan: F,
}

impl<F: Fn(&Ctx) -> Vec<Finding> + Send + Sync> Detector for Simple<F> {
    fn id(&self) -> &str {
        self.id
    }
    fn label(&self) -> &str {
        self.label
    }
    fn category(&self) -> Category {
        self.category
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        (self.scan)(ctx)
    }
}

pub fn simple<F: Fn(&Ctx) -> Vec<Finding> + Send + Sync + 'static>(
    id: &'static str,
    label: &'static str,
    category: Category,
    scan: F,
) -> Box<dyn Detector> {
    Box::new(Simple { id, label, category, scan })
}

pub fn measured(mut f: Finding) -> Option<Finding> {
    if f.paths.is_empty() {
        return None;
    }
    let u = fsutil::measure(&f.paths);
    if u.allocated == 0 && u.apparent == 0 {
        return None;
    }
    f.bytes = Some(u.allocated);
    f.apparent = Some(u.apparent);
    Some(f)
}

pub fn delete_steps(items: Vec<(PathBuf, PathBuf)>, contents_only: bool, admin: bool) -> Vec<Step> {
    let mut by_root: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for (path, within) in items {
        by_root.entry(within).or_default().push(path);
    }
    by_root.into_iter().map(|(within, paths)| Step::Delete { paths, within, contents_only, admin }).collect()
}

pub fn delete_in(paths: Vec<PathBuf>, within: PathBuf) -> Step {
    Step::Delete { paths, within, contents_only: false, admin: false }
}

pub fn parent_of(p: &std::path::Path) -> PathBuf {
    p.parent().map(PathBuf::from).unwrap_or_else(|| p.to_path_buf())
}
