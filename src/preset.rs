use crate::model::{Category, Confidence, Finding, Regen, Risk};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    Quick,
    Developer,
    Gamer,
    Deep,
    NukeDocker,
}

impl Preset {
    pub const ALL: [Preset; 5] = [Preset::Quick, Preset::Developer, Preset::Gamer, Preset::Deep, Preset::NukeDocker];

    pub fn label(self) -> &'static str {
        match self {
            Preset::Quick => "Quick",
            Preset::Developer => "Developer",
            Preset::Gamer => "Gamer",
            Preset::Deep => "Deep (manual)",
            Preset::NukeDocker => "Nuke Docker",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Preset::Quick => "Safe, high-confidence items that need no re-download",
            Preset::Developer => {
                "Quick + package caches, inactive project artifacts, Docker/Podman (no named volumes) and unused toolchains"
            }
            Preset::Gamer => "Quick + game shader caches, launcher junk and unused compatibility tools",
            Preset::Deep => "Nothing preselected: review and pick every item yourself",
            Preset::NukeDocker => "Every Docker item, including unused volumes",
        }
    }

    pub fn selects(self, f: &Finding) -> bool {
        if f.in_use {
            return false;
        }
        let safe = f.risk == Risk::Safe && f.confidence == Confidence::High;
        let quick = safe && f.regen != Regen::Download && f.rule_id != "dev.project";
        match self {
            Preset::Quick => quick,
            Preset::Developer => {
                quick
                    || (safe && f.category == Category::Development)
                    || ((f.rule_id.starts_with("dev.docker") || f.rule_id.starts_with("dev.podman")) && f.risk != Risk::Risky)
                    || f.rule_id.starts_with("dev.toolchain")
            }
            Preset::Gamer => quick || (f.category == Category::Gaming && f.risk == Risk::Safe) || f.rule_id == "game.steam.compattool",
            Preset::Deep => false,
            Preset::NukeDocker => f.rule_id.starts_with("dev.docker"),
        }
    }
}
