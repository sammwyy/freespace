use freespace::units::human;
use freespace::{scan, Ctx, Preset, ScanOptions, Tree};

fn main() {
    let ctx = Ctx::detect();
    let findings = scan(&ctx, &ScanOptions { min_bytes: 1 << 20, ..Default::default() }, &|_| {});
    let mut tree = Tree::new(findings);
    tree.apply_preset(Preset::Quick);
    for category in &tree.categories {
        println!("{} ({})", category.category, human(category.bytes));
        for group in &category.groups {
            println!("  {} ({})", group.name, human(group.bytes));
        }
    }
    println!("Quick preset would free {}", human(tree.selected_bytes()));
}
