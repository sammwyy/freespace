use crate::model::{Category, Finding, Regen, Risk};
use crate::preset::Preset;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    None,
    Partial,
    All,
}

#[derive(Debug, Clone)]
pub struct GroupNode {
    pub name: String,
    pub items: Vec<usize>,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct CategoryNode {
    pub category: Category,
    pub groups: Vec<GroupNode>,
    pub bytes: u64,
}

impl CategoryNode {
    pub fn items(&self) -> Vec<usize> {
        self.groups.iter().flat_map(|g| g.items.iter().copied()).collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tree {
    pub findings: Vec<Finding>,
    pub selected: Vec<bool>,
    pub categories: Vec<CategoryNode>,
}

impl Tree {
    pub fn new(findings: Vec<Finding>) -> Tree {
        let mut map: BTreeMap<Category, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
        for (i, f) in findings.iter().enumerate() {
            map.entry(f.category).or_default().entry(f.group.clone()).or_default().push(i);
        }
        let mut categories: Vec<CategoryNode> = map
            .into_iter()
            .map(|(category, groups)| {
                let mut groups: Vec<GroupNode> = groups
                    .into_iter()
                    .map(|(name, mut items)| {
                        items.sort_by_key(|i| std::cmp::Reverse(findings[*i].size_or_zero()));
                        let bytes = items.iter().map(|i| findings[*i].size_or_zero()).sum();
                        GroupNode { name, items, bytes }
                    })
                    .collect();
                groups.sort_by_key(|g| std::cmp::Reverse(g.bytes));
                let bytes = groups.iter().map(|g| g.bytes).sum();
                CategoryNode { category, groups, bytes }
            })
            .collect();
        categories.sort_by_key(|c| c.category);
        let selected = vec![false; findings.len()];
        Tree { findings, selected, categories }
    }

    pub fn total_bytes(&self) -> u64 {
        self.categories.iter().map(|c| c.bytes).sum()
    }

    pub fn apply_preset(&mut self, preset: Preset) {
        for (i, f) in self.findings.iter().enumerate() {
            self.selected[i] = preset.selects(f);
        }
    }

    pub fn check(&self, items: &[usize]) -> Check {
        let n = items.iter().filter(|i| self.selected[**i]).count();
        match n {
            0 => Check::None,
            n if n == items.len() => Check::All,
            _ => Check::Partial,
        }
    }

    pub fn toggle(&mut self, items: &[usize]) {
        let value = self.check(items) != Check::All;
        for i in items {
            self.selected[*i] = value;
        }
    }

    pub fn set_all(&mut self, value: bool) {
        self.selected.iter_mut().for_each(|s| *s = value);
    }

    pub fn deselect_where(&mut self, pred: impl Fn(&Finding) -> bool) -> usize {
        let mut n = 0;
        for (i, f) in self.findings.iter().enumerate() {
            if self.selected[i] && pred(f) {
                self.selected[i] = false;
                n += 1;
            }
        }
        n
    }

    pub fn deselect_downloads(&mut self) -> usize {
        self.deselect_where(|f| f.regen == Regen::Download)
    }

    pub fn selected_findings(&self) -> Vec<&Finding> {
        self.findings.iter().zip(&self.selected).filter(|(_, s)| **s).map(|(f, _)| f).collect()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.selected_findings().iter().map(|f| f.size_or_zero()).sum()
    }

    pub fn selected_bytes_in(&self, items: &[usize]) -> u64 {
        items.iter().filter(|i| self.selected[**i]).map(|i| self.findings[*i].size_or_zero()).sum()
    }

    pub fn selected_risky(&self) -> Vec<&Finding> {
        self.selected_findings().into_iter().filter(|f| f.risk == Risk::Risky).collect()
    }
}
