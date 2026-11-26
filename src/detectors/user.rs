use super::{delete_in, measured, Detector};
use crate::fsutil;
use crate::model::{Category, Confidence, Finding, Risk};
use crate::platform::Ctx;
use std::path::PathBuf;

pub struct Downloads;

const PARTIAL: &[&str] = &[".part", ".crdownload", ".download", ".partial", ".opdownload"];
const INSTALLERS: &[&str] = &[".deb", ".rpm", ".exe", ".msi", ".msix", ".dmg", ".pkg", ".appimage", ".iso", ".flatpakref", ".run"];

impl Detector for Downloads {
    fn id(&self) -> &str {
        "user.downloads"
    }
    fn label(&self) -> &str {
        "Downloads folder"
    }
    fn category(&self) -> Category {
        Category::User
    }
    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        let Some(dl) = dirs::download_dir().or_else(|| Some(ctx.home.join("Downloads"))) else { return Vec::new() };
        let files: Vec<(PathBuf, String, u64)> = fsutil::children(&dl)
            .into_iter()
            .filter_map(|p| {
                let meta = std::fs::symlink_metadata(&p).ok()?;
                if !meta.is_file() {
                    return None;
                }
                let age = ctx.age_days(meta.modified().ok()?);
                Some((p.clone(), fsutil::file_name(&p).to_ascii_lowercase(), age))
            })
            .collect();
        let pick = |exts: &[&str], days: u64| -> Vec<PathBuf> {
            files.iter().filter(|(_, n, age)| *age >= days && exts.iter().any(|e| n.ends_with(e))).map(|(p, _, _)| p.clone()).collect()
        };
        let partial = pick(PARTIAL, 7);
        let installers = pick(INSTALLERS, 30);
        let mut out = Vec::new();
        out.extend(measured(
            Finding::new("user.downloads.partial", Category::User, "Downloads", "Unfinished downloads older than 7 days")
                .reason(format!("{} incomplete files", partial.len()))
                .paths(partial.clone())
                .step(delete_in(partial, dl.clone())),
        ));
        out.extend(measured(
            Finding::new("user.downloads.installers", Category::User, "Downloads", "Installers and ISOs older than 30 days")
                .risk(Risk::Moderate)
                .confidence(Confidence::Medium)
                .reason(format!("{} packages, installers or disk images", installers.len()))
                .notes("Check that you don't keep any of these as your only copy.")
                .paths(installers.clone())
                .step(delete_in(installers, dl)),
        ));
        out
    }
}
