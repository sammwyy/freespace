# freespace

Find and **safely** reclaim disk space on Linux and Windows.

`freespace` scans caches, build artifacts, containers, toolchains, games and system junk, explains why each
item is (or isn't) safe to remove, and only deletes what you explicitly confirm. It prefers each tool's own
cleanup command (`docker image prune`, `dnf clean all`, `go clean -modcache`, ...) over `rm`.

```
 freespace   free: 141 GiB  ·  found 81.3 GiB in 164 items (4.0s)  ·  preset: Quick
╭ Results ───────────────────────────────────────────────────╮╭ Details ─────────────────────────╮
│▾ [-] Development                      2.6 GiB / 33.6 GiB   ││pnpm store                        │
│    [ ] AI models · Ollama model qwen3  6.1 GiB Moderate  ⇣ ││dev.pnpm.store                    │
│  ▸ [-] IDEs & editors (7)              1.9 GiB / 2.8 GiB   ││                                  │
│  ▸ [ ] Rust projects (2)                         2.0 GiB   ││Size        2.4 GiB               │
│    [x] Java (SDKMAN) · SDKMAN archives  605 MiB Safe       ││Risk        Safe                  │
│▾ [-] System                           1.1 GiB / 3.6 GiB    ││Unused      high confidence       │
│    [x] Logs · Rotated logs in /var/log  627 MiB Safe     # ││Regenerate  downloaded again ...  │
╰────────────────────────────────────────────────────────────╯╰──────────────────────────────────╯
 8 selected · 2.6 GiB
 ↑↓ move  ←→ fold  SPACE mark  p preset  a/n all/none  d no re-downloads  c clean  ? help  q quit
```

## Features

- **Interactive TUI**: scan, browse `Category > Group > Item`, mark whole categories or groups with `SPACE`, review the plan and clean.
- **Scriptable CLI**: colored reports, JSON output, presets, dry-run by default.
- **Explains every finding**: risk level, confidence that it's unused, regeneration cost, reason, exact steps and paths.
- **Bandwidth aware**: items that must be downloaded again are flagged (`⇣`) and kept out of the default preset.
- **Real sizes**: allocated blocks rather than apparent size; hardlinks are counted once and sparse files are detected.
- **Library first**: the engine lives in the `freespace` crate so a GUI can reuse it.

## What it finds

| Category | Examples |
|---|---|
| Development | npm/pnpm/Yarn/Bun/Deno, pip/uv/Poetry/Conda, Cargo, Go, Gradle/Maven/SDKMAN, NuGet, Composer, ccache, Bazel, Docker/Podman (images, build cache, stopped containers, unused volumes), project artifacts (`node_modules`, `target`, `.venv`, `build`, `.next`, ...) in inactive projects, unused rustup/nvm/pyenv toolchains, VS Code/Cursor/JetBrains caches, outdated extensions, orphaned workspace storage, Ollama and Hugging Face models, old AI agent sessions |
| System | DNF/APT/pacman/zypper caches, old kernels, systemd journal, rotated logs, coredumps, temp files, trash, thumbnails, Flatpak leftovers and orphans, stale `~/.cache` entries; Windows Update, WER, crash dumps, Delivery Optimization, Recycle Bin, WinSxS, Windows.old, hibernation |
| Applications | Chromium-family and Firefox caches (never profiles, cookies or history), Discord, Slack, Spotify, Telegram, Teams, OBS, Office, generic Electron apps, native and Flatpak |
| Gaming | Steam shader cache, unfinished downloads, logs, orphaned Proton prefixes, unused compatibility tools, games not played in a while; GPU driver and emulator shader caches; launcher junk |
| Virtualization | Large VM disk images (`qcow2`, `vdi`, `vmdk`, `vhdx`, ...) cross-checked against libvirt, VirtualBox and container mounts; Vagrant boxes |
| User files | Unfinished downloads, old installers and ISOs in Downloads |

Run `freespace rules` for the full list of detectors.

## Install

### From crates.io (Linux and Windows)

Requires a [Rust toolchain](https://rustup.rs).

```sh
cargo install freespace
```

### From GitHub releases (prebuilt binaries)

**Linux** (static x86_64 binary, works on any distro):

```sh
curl -fLo freespace https://github.com/sammwyy/freespace/releases/latest/download/freespace-linux-x86_64
chmod +x freespace
sudo mv freespace /usr/local/bin/
```

Without root, use `~/.local/bin` instead of `/usr/local/bin`.

**Windows** (PowerShell):

```powershell
$dir = "$env:LOCALAPPDATA\Programs\freespace"
New-Item -ItemType Directory -Force $dir | Out-Null
Invoke-WebRequest https://github.com/sammwyy/freespace/releases/latest/download/freespace-windows-x86_64.exe -OutFile "$dir\freespace.exe"
[Environment]::SetEnvironmentVariable("Path", "$([Environment]::GetEnvironmentVariable('Path', 'User'));$dir", "User")
```

Open a new terminal and run `freespace`. Some Windows cleanups (Windows Update, system temp, WinSxS) need an
elevated terminal ("Run as administrator").

Every release includes a `SHA256SUMS` file to verify downloads. You can also download the binaries by hand from
the [releases page](https://github.com/sammwyy/freespace/releases).

### From source

```sh
git clone https://github.com/sammwyy/freespace
cd freespace
cargo install --path .
```

This installs the binary into `~/.cargo/bin` (`%USERPROFILE%\.cargo\bin` on Windows). To build without
installing, run `cargo build --release`; the binary ends up in `target/release/freespace`
(`freespace.exe` on Windows).

You can also install the latest development version straight from git:

```sh
cargo install --git https://github.com/sammwyy/freespace
```

### Uninstall

`cargo uninstall freespace`, or delete the binary. The cleanup history lives in `~/.local/state/freespace`
(`%LOCALAPPDATA%\freespace` on Windows).

## Usage

```sh
freespace                               # interactive TUI
freespace scan                          # read-only report
freespace scan --details --min 100MB    # with ids, paths and steps
freespace scan --json                   # machine readable
freespace clean --preset quick          # show the plan (dry-run)
freespace clean --preset quick --apply  # execute it
freespace clean --id dev.docker --apply # clean by finding or rule id
freespace explain dev.pnpm.store        # why, what and how
freespace history                       # past cleanups
```

Global options: `--category dev,system,apps,gaming,vm,user`, `--roots ~/code,~/work` (where to look for projects),
`--min 50MB`, `--inactive-days 30`.

### TUI keys

| Key | Action |
|---|---|
| `↑ ↓` / `j k` | Move |
| `→ ←` / `l h`, `Enter`, `e` | Expand / collapse (`e` toggles every group) |
| `SPACE` | Mark or unmark an item, a group or a whole category |
| `a` / `n` | Mark everything / nothing |
| `p` | Cycle presets |
| `d` | Unmark everything that would need to be downloaded again |
| `t` | Risky items: trash (default) or permanent delete |
| `c` / `Del` | Review the plan and clean |
| `r` | Rescan |
| `?` | Help |

### Presets

| Preset | Selects |
|---|---|
| `quick` | Safe, high-confidence items that need no re-download |
| `developer` | Quick + package caches, inactive project artifacts, Docker/Podman (no named volumes), unused toolchains |
| `gamer` | Quick + game shader caches, launcher junk, unused compatibility tools |
| `deep` | Nothing: review and pick everything yourself |
| `nuke-docker` | Every Docker item, including unused volumes |

## Safety model

Every finding has a **risk** and a **confidence**:

| Risk | Meaning | Behaviour |
|---|---|---|
| **Safe** | Regenerates on its own, no user data | Can be preselected |
| **Moderate** | Costs time or bandwidth, or loses minor state (history, sessions) | Never preselected by `quick` |
| **Risky** | May hold data that can't be recovered (VMs, volumes, saves, app data) | Never preselected; you must type its name; moved to the trash by default |

Confidence (`high` / `medium` / `low`) says how sure the detector is that the item is unused. An inactive
project gets `high`; a project you touched yesterday gets `low`.

Guarantees:

- **Scanning never modifies anything.** Cleaning requires `--apply` or confirmation in the TUI.
- **Native commands first**: Docker, package managers, `go clean`, `pip cache purge` and so on. `/var/lib/docker` and `C:\Windows\Installer` are never touched by hand.
- **Every deletion is vetted**: the path is canonicalized and must stay inside the rule's root; symlinks are never followed; walks never cross into other filesystems.
- **Hard denylist**: `/`, `/usr`, `/etc`, `/var/lib`, your home and its top-level folders, `~/.config`, `~/.cache` itself, `C:\Windows`, `Program Files`, `AppData` roots, and anything inside `.ssh`, `.gnupg`, `.git`, keyrings or wallets.
- **Versioned outputs are kept**: ambiguous folders such as `build/`, `dist/`, `out/` or `bin/` are only offered when git ignores them.
- **In-use detection**: items owned by a running app (browser, Discord, Steam, IDE, ...) are skipped until you close it.
- **Separate elevation**: scanning runs as your user; only steps that need it go through `sudo` (or require an elevated prompt on Windows).
- **Timeouts** on every external command; a dead Docker daemon just means no Docker findings.
- **Audit log**: every action is appended to `~/.local/state/freespace/history.jsonl` (`%LOCALAPPDATA%\freespace` on Windows).

## Using it as a library

```rust
use freespace::units::human;
use freespace::{scan, Ctx, Preset, ScanOptions, Tree};

let ctx = Ctx::detect();
let findings = scan(&ctx, &ScanOptions::default(), &|_progress| {});
let mut tree = Tree::new(findings);
tree.apply_preset(Preset::Quick);
println!("{}", human(tree.selected_bytes()));
```

See [`examples/scan.rs`](examples/scan.rs). Cleaning goes through `freespace::clean::execute`, which applies the same
safety checks as the CLI.

## Project layout

```
src/
  main.rs          clap entrypoint
  ui/              CLI report and ratatui TUI
  lib.rs           public API
  engine.rs        parallel scan, dedupe, in-use marking
  detectors/       one detector per family; catalog.rs holds the declarative path rules
  clean.rs         plan execution, trash, admin steps
  safety.rs        path vetting and denylist
  tree.rs          category > group > item selection model
  fsutil.rs        allocated-size measurement and safe removal
```

## Platform support

| Platform | Status |
|---|---|
| Linux | Supported and tested (Fedora) |
| Windows | Supported; built, linted and tested in CI |
| macOS | Not yet |

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- scan --details
```

Test cleanup against throwaway fixtures (`--roots /tmp/fixture`), never real data.

## License

[MIT](LICENSE)
