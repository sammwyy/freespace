pub mod cli;
pub mod tui;

use crate::ScanArgs;
use freespace::{Ctx, ScanOptions};

pub fn context(args: &ScanArgs) -> Ctx {
    let mut ctx = Ctx::detect();
    if !args.roots.is_empty() {
        ctx.project_roots = args.roots.iter().filter(|p| p.is_dir()).cloned().collect();
    }
    ctx.inactive_days = args.inactive_days;
    ctx
}

pub fn options(args: &ScanArgs, only: Vec<String>) -> ScanOptions {
    ScanOptions { categories: args.category.clone(), only, min_bytes: args.min }
}
