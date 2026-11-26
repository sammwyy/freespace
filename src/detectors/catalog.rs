use super::{delete_steps, measured, parent_of, Detector};
use crate::exec;
use crate::model::{Category, Confidence, Finding, Regen, Risk, Step};
use crate::platform::{Ctx, Os};
use std::path::PathBuf;

#[derive(Clone)]
pub struct PathRule {
    pub id: &'static str,
    pub category: Category,
    pub group: &'static str,
    pub title: &'static str,
    pub risk: Risk,
    pub confidence: Confidence,
    pub regen: Regen,
    pub linux: &'static [&'static str],
    pub windows: &'static [&'static str],
    pub contents: bool,
    pub tool: &'static str,
    pub resolve: &'static [&'static str],
    pub native: &'static [&'static str],
    pub pre: &'static [&'static [&'static str]],
    pub post: &'static [&'static [&'static str]],
    pub admin: bool,
    pub native_only: bool,
    pub procs: &'static [&'static str],
    pub generic: bool,
    pub notes: &'static str,
}

pub const R: PathRule = PathRule {
    id: "",
    category: Category::Development,
    group: "",
    title: "",
    risk: Risk::Safe,
    confidence: Confidence::High,
    regen: Regen::None,
    linux: &[],
    windows: &[],
    contents: false,
    tool: "",
    resolve: &[],
    native: &[],
    pre: &[],
    post: &[],
    admin: false,
    native_only: false,
    procs: &[],
    generic: false,
    notes: "",
};

impl PathRule {
    fn patterns(&self, os: Os) -> &'static [&'static str] {
        match os {
            Os::Linux => self.linux,
            Os::Windows => self.windows,
            Os::Other => &[],
        }
    }

    fn resolved(&self, ctx: &Ctx) -> Vec<(PathBuf, PathBuf)> {
        if let [program, args @ ..] = self.resolve {
            if ctx.has_tool(program) {
                if let Some(out) = exec::stdout(program, args) {
                    let p = PathBuf::from(out.lines().next().unwrap_or("").trim());
                    if p.is_absolute() && crate::fsutil::is_real_dir(&p) {
                        let within = if self.contents { p.clone() } else { parent_of(&p) };
                        return vec![(p, within)];
                    }
                }
            }
        }
        let mut out = Vec::new();
        for pattern in self.patterns(ctx.os) {
            let globbed = pattern.contains('*');
            let base = ctx.glob_base(pattern);
            for p in ctx.resolve(pattern) {
                let Ok(meta) = p.symlink_metadata() else { continue };
                if meta.file_type().is_symlink() || (self.contents && !meta.is_dir()) {
                    continue;
                }
                let within = if self.contents {
                    p.clone()
                } else if globbed {
                    base.clone().unwrap_or_else(|| parent_of(&p))
                } else {
                    parent_of(&p)
                };
                if !out.iter().any(|(q, _): &(PathBuf, PathBuf)| *q == p) {
                    out.push((p, within));
                }
            }
        }
        out
    }
}

impl Detector for PathRule {
    fn id(&self) -> &str {
        self.id
    }

    fn label(&self) -> &str {
        self.title
    }

    fn category(&self) -> Category {
        self.category
    }

    fn scan(&self, ctx: &Ctx) -> Vec<Finding> {
        if self.patterns(ctx.os).is_empty() {
            return Vec::new();
        }
        let items = self.resolved(ctx);
        if items.is_empty() {
            return Vec::new();
        }
        let mut f = Finding::new(self.id, self.category, self.group, self.title)
            .risk(self.risk)
            .confidence(self.confidence)
            .regen(self.regen)
            .notes(self.notes)
            .processes(self.procs)
            .paths(items.iter().map(|(p, _)| p.clone()).collect());
        f.generic = self.generic;
        let tool_ok = |argv: &[&str]| argv.first().map(|t| ctx.has_tool(t)).unwrap_or(false);
        let native_tool = if self.tool.is_empty() { self.native.first().copied().unwrap_or("") } else { self.tool };
        for pre in self.pre {
            if tool_ok(pre) {
                f = f.step(command(ctx, pre, self.admin));
            }
        }
        if !self.native.is_empty() && ctx.has_tool(native_tool) {
            f = f.step(command(ctx, self.native, self.admin));
        } else if !self.native_only {
            for s in delete_steps(items, self.contents, self.admin) {
                f = f.step(s);
            }
        }
        for post in self.post {
            if tool_ok(post) {
                f = f.step(command(ctx, post, self.admin));
            }
        }
        if self.admin {
            f.requires_admin = true;
        }
        measured(f).into_iter().collect()
    }
}

fn command(ctx: &Ctx, argv: &[&str], admin: bool) -> Step {
    let (program, args) = argv.split_first().expect("non-empty command");
    let args: Vec<String> =
        args.iter().map(|a| if a.contains('%') { ctx.expand_raw(a).unwrap_or_else(|| a.to_string()) } else { a.to_string() }).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if admin {
        Step::run_admin(program, &args)
    } else {
        Step::run(program, &args)
    }
}

pub fn rules() -> Vec<Box<dyn Detector>> {
    use Category::*;
    use Confidence::*;
    use Regen::*;
    use Risk::*;
    let table: Vec<PathRule> = vec![
        PathRule { id: "dev.npm.cache", group: "Node (npm)", title: "npm cache", regen: Download,
            linux: &["~/.npm/_cacache"], windows: &["{local}/npm-cache/_cacache"],
            native: &["npm", "cache", "clean", "--force"], procs: &["npm"], ..R },
        PathRule { id: "dev.pnpm.store", group: "Node (pnpm)", title: "pnpm store", regen: Download,
            linux: &["~/.local/share/pnpm/store"], windows: &["{local}/pnpm/store"],
            native: &["pnpm", "store", "prune"], procs: &["pnpm"],
            notes: "pnpm store prune only removes packages no project references, so the real gain can be smaller than the size shown.", ..R },
        PathRule { id: "dev.yarn.cache", group: "Node (Yarn)", title: "Yarn cache", regen: Download,
            linux: &["~/.cache/yarn"], windows: &["{local}/Yarn/Cache"], native: &["yarn", "cache", "clean"], procs: &["yarn"], ..R },
        PathRule { id: "dev.yarn.berry", group: "Node (Yarn)", title: "Yarn Berry global cache", regen: Download,
            linux: &["~/.yarn/berry/cache"], windows: &["~/.yarn/berry/cache"], contents: true, procs: &["yarn"], ..R },
        PathRule { id: "dev.bun.cache", group: "Node (Bun)", title: "Bun install cache", regen: Download,
            linux: &["~/.bun/install/cache"], windows: &["~/.bun/install/cache"], native: &["bun", "pm", "cache", "rm"], procs: &["bun"], ..R },
        PathRule { id: "dev.deno.cache", group: "Deno", title: "Deno cache", regen: Download,
            linux: &["~/.cache/deno"], windows: &["{local}/deno"], native: &["deno", "clean"], procs: &["deno"], ..R },
        PathRule { id: "dev.node.gyp", group: "Node tooling", title: "node-gyp headers", regen: Download,
            linux: &["~/.cache/node-gyp"], windows: &["{local}/node-gyp"], ..R },
        PathRule { id: "dev.node.electron", group: "Node tooling", title: "Electron download cache", regen: Download,
            linux: &["~/.cache/electron", "~/.cache/electron-builder"], windows: &["{local}/electron/Cache", "{local}/electron-builder/Cache"], ..R },
        PathRule { id: "dev.node.browsers", group: "Node tooling", title: "Playwright / Puppeteer browsers", regen: Download,
            linux: &["~/.cache/ms-playwright", "~/.cache/ms-playwright-*", "~/.cache/puppeteer"], windows: &["{local}/ms-playwright", "~/.cache/puppeteer"],
            notes: "Test browsers are downloaded again the next time Playwright/Puppeteer needs them.", ..R },
        PathRule { id: "dev.pip.cache", group: "Python (pip)", title: "pip cache", regen: Download,
            linux: &["~/.cache/pip"], windows: &["{local}/pip/Cache"], tool: "pip", resolve: &["pip", "cache", "dir"],
            native: &["pip", "cache", "purge"], procs: &["pip", "pip3"], ..R },
        PathRule { id: "dev.uv.cache", group: "Python (uv)", title: "uv cache", regen: Download,
            linux: &["~/.cache/uv"], windows: &["{local}/uv/cache"], resolve: &["uv", "cache", "dir"], native: &["uv", "cache", "clean"], procs: &["uv"], ..R },
        PathRule { id: "dev.poetry.cache", group: "Python (Poetry)", title: "Poetry cache", regen: Download,
            linux: &["~/.cache/pypoetry/cache", "~/.cache/pypoetry/artifacts"], windows: &["{local}/pypoetry/Cache/cache", "{local}/pypoetry/Cache/artifacts"], ..R },
        PathRule { id: "dev.poetry.venvs", group: "Python (Poetry)", title: "Poetry virtualenvs", risk: Moderate, confidence: Low, regen: Download,
            linux: &["~/.cache/pypoetry/virtualenvs/*"], windows: &["{local}/pypoetry/Cache/virtualenvs/*"],
            notes: "Recreated with `poetry install`, but packages are downloaded again.", ..R },
        PathRule { id: "dev.conda.pkgs", group: "Python (Conda)", title: "Conda package cache", regen: Download,
            linux: &["~/miniconda3/pkgs", "~/anaconda3/pkgs", "~/miniforge3/pkgs", "~/.conda/pkgs"],
            windows: &["~/miniconda3/pkgs", "~/anaconda3/pkgs", "~/miniforge3/pkgs"], contents: true, native: &["conda", "clean", "-a", "-y"], ..R },
        PathRule { id: "dev.cargo.registry", group: "Rust (Cargo)", title: "Cargo registry & git caches", regen: Download,
            linux: &["~/.cargo/registry/cache", "~/.cargo/registry/src", "~/.cargo/git/checkouts"],
            windows: &["~/.cargo/registry/cache", "~/.cargo/registry/src", "~/.cargo/git/checkouts"],
            procs: &["cargo", "rustc"], notes: "Crates are downloaded again on the next build that needs them.", ..R },
        PathRule { id: "dev.go.build", group: "Go", title: "Go build cache", regen: Rebuild,
            linux: &["~/.cache/go-build"], windows: &["{local}/go-build"], resolve: &["go", "env", "GOCACHE"],
            native: &["go", "clean", "-cache", "-testcache"], procs: &["go"], ..R },
        PathRule { id: "dev.go.mod", group: "Go", title: "Go module cache", risk: Moderate, regen: Download,
            linux: &["~/go/pkg/mod"], windows: &["~/go/pkg/mod"], resolve: &["go", "env", "GOMODCACHE"],
            native: &["go", "clean", "-modcache"], procs: &["go", "gopls"], ..R },
        PathRule { id: "dev.gradle.caches", group: "Java (Gradle)", title: "Gradle caches", risk: Moderate, regen: Download,
            linux: &["~/.gradle/caches"], windows: &["~/.gradle/caches"], pre: &[&["gradle", "--stop"]], procs: &["gradle"], ..R },
        PathRule { id: "dev.gradle.wrapper", group: "Java (Gradle)", title: "Gradle wrapper distributions", risk: Moderate, regen: Download,
            linux: &["~/.gradle/wrapper/dists"], windows: &["~/.gradle/wrapper/dists"], contents: true, ..R },
        PathRule { id: "dev.gradle.daemon", group: "Java (Gradle)", title: "Gradle daemon logs", linux: &["~/.gradle/daemon"], windows: &["~/.gradle/daemon"],
            contents: true, procs: &["gradle"], ..R },
        PathRule { id: "dev.maven.repo", group: "Java (Maven)", title: "Maven local repository", risk: Moderate, regen: Download,
            linux: &["~/.m2/repository"], windows: &["~/.m2/repository"], contents: true, procs: &["mvn"],
            notes: "Locally installed artifacts (mvn install) are lost too.", ..R },
        PathRule { id: "dev.sdkman.tmp", group: "Java (SDKMAN)", title: "SDKMAN archives and temp", linux: &["~/.sdkman/archives", "~/.sdkman/tmp"],
            contents: true, ..R },
        PathRule { id: "dev.nuget.packages", group: ".NET (NuGet)", title: "NuGet packages", risk: Moderate, regen: Download,
            linux: &["~/.nuget/packages"], windows: &["~/.nuget/packages"], native: &["dotnet", "nuget", "locals", "all", "--clear"], procs: &["dotnet"], ..R },
        PathRule { id: "dev.composer.cache", group: "PHP (Composer)", title: "Composer cache", regen: Download,
            linux: &["~/.cache/composer"], windows: &["{local}/Composer"], native: &["composer", "clear-cache"], ..R },
        PathRule { id: "dev.ccache", group: "C/C++ (ccache)", title: "ccache", regen: Rebuild, linux: &["~/.cache/ccache"], windows: &["{local}/ccache"],
            native: &["ccache", "-C"], ..R },
        PathRule { id: "dev.sccache", group: "C/C++ (ccache)", title: "sccache", regen: Rebuild, linux: &["~/.cache/sccache"],
            windows: &["{local}/Mozilla/sccache"], pre: &[&["sccache", "--stop-server"]], procs: &["sccache"], ..R },
        PathRule { id: "dev.bazel.cache", group: "Bazel", title: "Bazel output base", risk: Moderate, regen: Rebuild,
            linux: &["~/.cache/bazel"], windows: &["~/_bazel_*"], procs: &["bazel"], ..R },
        PathRule { id: "dev.pub.cache", group: "Dart/Flutter", title: "Pub cache", risk: Moderate, regen: Download,
            linux: &["~/.pub-cache"], windows: &["{local}/Pub/Cache"], native: &["dart", "pub", "cache", "clean", "--force"], ..R },
        PathRule { id: "dev.android.cache", group: "Android", title: "Android build caches", regen: Rebuild,
            linux: &["~/.android/cache", "~/.android/build-cache"], windows: &["~/.android/cache", "~/.android/build-cache"], ..R },
        PathRule { id: "dev.brew.cache", group: "Homebrew", title: "Homebrew download cache", regen: Download,
            linux: &["~/.cache/Homebrew"], native: &["brew", "cleanup", "--prune=all"], ..R },
        PathRule { id: "dev.jetbrains.cache", group: "IDEs & editors", title: "JetBrains IDE caches", regen: Rebuild,
            linux: &["~/.cache/JetBrains/*"], windows: &["{local}/JetBrains/*"],
            procs: &["idea", "pycharm", "clion", "rustrover", "webstorm", "goland", "rider", "phpstorm", "datagrip", "studio"],
            notes: "The IDE re-indexes projects on next start.", ..R },
        PathRule { id: "dev.ai.torch", group: "AI / ML", title: "PyTorch hub cache", regen: Download, confidence: Medium,
            linux: &["~/.cache/torch"], windows: &["~/.cache/torch"], ..R },
        PathRule { id: "dev.ai.whisper", group: "AI / ML", title: "Whisper models", risk: Moderate, regen: Download,
            linux: &["~/.cache/whisper"], windows: &["~/.cache/whisper"], ..R },
        PathRule { id: "dev.ai.lmstudio", group: "AI / ML", title: "LM Studio cache", risk: Moderate, regen: Download,
            linux: &["~/.cache/lm-studio"], windows: &["~/.cache/lm-studio"], procs: &["lm-studio", "lm studio"], ..R },
        PathRule { id: "sys.dnf.cache", category: System, group: "Package manager (DNF)", title: "DNF package cache", regen: Download,
            linux: &["/var/cache/libdnf5", "/var/cache/dnf"], contents: true, native: &["dnf", "clean", "all"], admin: true, procs: &["dnf", "dnf5", "packagekitd"], ..R },
        PathRule { id: "sys.apt.cache", category: System, group: "Package manager (APT)", title: "APT package cache", regen: Download,
            linux: &["/var/cache/apt/archives"], contents: true, native: &["apt-get", "clean"], admin: true, procs: &["apt", "apt-get", "dpkg"], ..R },
        PathRule { id: "sys.pacman.cache", category: System, group: "Package manager (pacman)", title: "pacman package cache (keeps 2 versions)", regen: Download,
            linux: &["/var/cache/pacman/pkg"], contents: true, native: &["paccache", "-rk2"], admin: true, procs: &["pacman"],
            notes: "Without paccache the whole cache is emptied, which prevents offline downgrades.", ..R },
        PathRule { id: "sys.zypper.cache", category: System, group: "Package manager (zypper)", title: "zypper package cache", regen: Download,
            linux: &["/var/cache/zypp/packages"], contents: true, native: &["zypper", "clean", "-a"], admin: true, procs: &["zypper"], ..R },
        PathRule { id: "sys.aur.cache", category: System, group: "Package manager (AUR)", title: "AUR helper build cache", regen: Download,
            linux: &["~/.cache/yay", "~/.cache/paru"], contents: true, procs: &["yay", "paru", "makepkg"], ..R },
        PathRule { id: "sys.snap.cache", category: System, group: "Snap", title: "Snap download cache", regen: Download,
            linux: &["/var/lib/snapd/cache"], contents: true, admin: true, ..R },
        PathRule { id: "sys.coredumps", category: System, group: "Crash reports", title: "systemd coredumps",
            linux: &["/var/lib/systemd/coredump"], contents: true, admin: true, ..R },
        PathRule { id: "sys.abrt", category: System, group: "Crash reports", title: "ABRT crash reports",
            linux: &["/var/spool/abrt", "/var/tmp/abrt"], contents: true, admin: true, ..R },
        PathRule { id: "sys.abrt.user", category: System, group: "Crash reports", title: "ABRT user cache", linux: &["~/.cache/abrt"], contents: true, ..R },
        PathRule { id: "sys.kcrash", category: System, group: "Crash reports", title: "KDE crash handler data",
            linux: &["~/.cache/drkonqi", "~/.cache/kcrash-metadata"], contents: true, ..R },
        PathRule { id: "sys.thumbnails", category: System, group: "Thumbnails", title: "Thumbnail cache", regen: Rebuild,
            linux: &["~/.cache/thumbnails"], windows: &["{local}/Microsoft/Windows/Explorer/thumbcache_*.db"], contents: false, procs: &["explorer"], ..R },
        PathRule { id: "sys.trash", category: System, group: "Trash", title: "Trash", risk: Moderate,
            linux: &["~/.local/share/Trash/files", "~/.local/share/Trash/info", "~/.local/share/Trash/expunged"], contents: true,
            native: &["gio", "trash", "--empty"], notes: "Files in the trash are deleted permanently.", ..R },
        PathRule { id: "sys.flatpak.removed", category: System, group: "Flatpak", title: "Flatpak leftovers (.removed)",
            linux: &["~/.local/share/flatpak/.removed"], contents: true, ..R },
        PathRule { id: "sys.flatpak.removed.system", category: System, group: "Flatpak", title: "Flatpak system leftovers (.removed)",
            linux: &["/var/lib/flatpak/.removed"], contents: true, admin: true, ..R },
        PathRule { id: "sys.flatpak.appcache", category: System, group: "Flatpak", title: "Flatpak app caches", regen: Rebuild, confidence: Medium,
            linux: &["~/.var/app/*/cache"], contents: true,
            notes: "Each sandboxed app recreates its cache. Close the apps first for best results.", ..R },
        PathRule { id: "sys.win.update", category: System, group: "Windows Update", title: "Windows Update downloads", regen: Download,
            windows: &["%SystemRoot%/SoftwareDistribution/Download"], contents: true, admin: true,
            pre: &[&["net", "stop", "wuauserv"]], post: &[&["net", "start", "wuauserv"]], ..R },
        PathRule { id: "sys.win.deliveryopt", category: System, group: "Windows Update", title: "Delivery Optimization cache", regen: Download,
            windows: &["%SystemRoot%/ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache"], contents: true,
            admin: true, tool: "powershell", native: &["powershell", "-NoProfile", "-Command", "Delete-DeliveryOptimizationCache -Force"], ..R },
        PathRule { id: "sys.win.wer", category: System, group: "Crash reports", title: "Windows Error Reporting (user)",
            windows: &["{local}/Microsoft/Windows/WER/ReportArchive", "{local}/Microsoft/Windows/WER/ReportQueue"], contents: true, ..R },
        PathRule { id: "sys.win.wer.system", category: System, group: "Crash reports", title: "Windows Error Reporting (system)",
            windows: &["%ProgramData%/Microsoft/Windows/WER/ReportArchive", "%ProgramData%/Microsoft/Windows/WER/ReportQueue"], contents: true, admin: true, ..R },
        PathRule { id: "sys.win.dumps", category: System, group: "Crash reports", title: "Application crash dumps", windows: &["{local}/CrashDumps"], contents: true, ..R },
        PathRule { id: "sys.win.dumps.system", category: System, group: "Crash reports", title: "System memory dumps",
            windows: &["%SystemRoot%/Minidump/*", "%SystemRoot%/MEMORY.DMP", "%SystemRoot%/LiveKernelReports/*.dmp"], admin: true, ..R },
        PathRule { id: "sys.win.iconcache", category: System, group: "Thumbnails", title: "Icon cache", regen: Rebuild,
            windows: &["{local}/Microsoft/Windows/Explorer/iconcache_*.db"], procs: &["explorer"], ..R },
        PathRule { id: "sys.win.winget", category: System, group: "Package manager (winget/Scoop/Choco)", title: "winget temp", windows: &["%TEMP%/WinGet"], contents: true, ..R },
        PathRule { id: "sys.win.scoop", category: System, group: "Package manager (winget/Scoop/Choco)", title: "Scoop download cache", regen: Download,
            windows: &["~/scoop/cache"], contents: true, native: &["scoop", "cache", "rm", "*"], ..R },
        PathRule { id: "sys.win.choco", category: System, group: "Package manager (winget/Scoop/Choco)", title: "Chocolatey temp and failed installs",
            windows: &["%TEMP%/chocolatey", "%ProgramData%/chocolatey/lib-bad"], contents: true, admin: true, ..R },
        PathRule { id: "sys.win.inetcache", category: System, group: "Store apps", title: "Store apps web caches", regen: Rebuild,
            windows: &["{local}/Packages/*/AC/INetCache"], contents: true, ..R },
        PathRule { id: "sys.win.localcache", category: System, group: "Store apps", title: "Store apps LocalCache", risk: Moderate, confidence: Medium,
            windows: &["{local}/Packages/*/LocalCache"], contents: true, notes: "Some apps keep offline data here; they may need to sync again.", ..R },
        PathRule { id: "sys.win.windowsold", category: System, group: "Windows upgrades", title: "Previous Windows installation (Windows.old)", risk: Moderate,
            windows: &["%SystemDrive%/Windows.old", "%SystemDrive%/$WINDOWS.~BT", "%SystemDrive%/$WINDOWS.~WS", "%SystemDrive%/ESD"], admin: true,
            native: &["cleanmgr", "/d", "%SystemDrive%"], native_only: true, notes: "Opens Disk Cleanup: choose 'Clean up system files' and tick 'Previous Windows installation(s)'. You lose the ability to roll back.", ..R },
        PathRule { id: "apps.office.cache", category: Applications, group: "Microsoft Office", title: "Office document cache", risk: Moderate, confidence: Medium,
            windows: &["{local}/Microsoft/Office/16.0/OfficeFileCache"], procs: &["winword", "excel", "powerpnt", "outlook", "onedrive"],
            notes: "Make sure OneDrive/SharePoint finished syncing before cleaning.", ..R },
        PathRule { id: "apps.onedrive.logs", category: Applications, group: "Microsoft Office", title: "OneDrive logs", windows: &["{local}/Microsoft/OneDrive/logs"], contents: true, ..R },
        PathRule { id: "apps.teams.cache", category: Applications, group: "Chat & media", title: "Teams web cache", regen: Download,
            windows: &["{local}/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/*/Cache"], procs: &["ms-teams"], ..R },
        PathRule { id: "apps.spotify.cache", category: Applications, group: "Chat & media", title: "Spotify streaming cache", regen: Download,
            linux: &["~/.cache/spotify", "~/.var/app/com.spotify.Client/cache/spotify"], windows: &["{local}/Spotify/Storage", "{local}/Spotify/Data"],
            contents: true, procs: &["spotify"], ..R },
        PathRule { id: "apps.telegram.media", category: Applications, group: "Chat & media", title: "Telegram cached media", risk: Moderate, regen: Download,
            linux: &["~/.local/share/TelegramDesktop/tdata/user_data", "~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/user_data"],
            windows: &["{config}/Telegram Desktop/tdata/user_data"], contents: true, procs: &["telegram-desktop", "telegram"],
            notes: "Media is downloaded again from Telegram when you open the chat.", ..R },
        PathRule { id: "apps.zoom.logs", category: Applications, group: "Chat & media", title: "Zoom logs", linux: &["~/.zoom/logs"], windows: &["{config}/Zoom/logs"],
            contents: true, procs: &["zoom"], ..R },
        PathRule { id: "apps.obs.logs", category: Applications, group: "Chat & media", title: "OBS logs and crash reports",
            linux: &["{config}/obs-studio/logs", "{config}/obs-studio/crashes", "~/.var/app/com.obsproject.Studio/config/obs-studio/logs", "~/.var/app/com.obsproject.Studio/config/obs-studio/crashes"],
            windows: &["{config}/obs-studio/logs", "{config}/obs-studio/crashes"], contents: true, ..R },
        PathRule { id: "game.gpu.shaders", category: Gaming, group: "GPU shader cache", title: "GPU driver shader caches", regen: Rebuild,
            linux: &["~/.cache/mesa_shader_cache", "~/.cache/mesa_shader_cache_db", "~/.cache/nvidia/GLCache", "~/.cache/radv_builtin_shaders*", "~/.cache/nv"],
            windows: &["{local}/NVIDIA/DXCache", "{local}/NVIDIA/GLCache", "{local}/D3DSCache", "{local}/AMD/DxCache", "{local}/AMD/DxcCache", "{local}/AMD/GLCache", "{local}/Intel/ShaderCache"],
            contents: true, notes: "Games may stutter briefly while shaders are compiled again.", ..R },
        PathRule { id: "game.emu.shaders", category: Gaming, group: "Emulators", title: "Emulator shader caches", regen: Rebuild,
            linux: &["{config}/Ryujinx/games/*/cache", "~/.cache/rpcs3", "~/.cache/dolphin-emu", "{config}/PCSX2/cache", "~/.var/app/net.pcsx2.PCSX2/config/PCSX2/cache", "~/.var/app/org.libretro.RetroArch/config/retroarch/shaders/cache"],
            windows: &["{config}/Ryujinx/games/*/cache", "~/Documents/PCSX2/cache"], ..R },
        PathRule { id: "game.lutris.cache", category: Gaming, group: "Launchers", title: "Lutris cache", regen: Download, linux: &["~/.cache/lutris"], contents: true, procs: &["lutris"], ..R },
        PathRule { id: "game.bottles.temp", category: Gaming, group: "Launchers", title: "Bottles temp",
            linux: &["~/.local/share/bottles/temp", "~/.var/app/com.usebottles.bottles/data/bottles/temp"], contents: true, procs: &["bottles"], ..R },
        PathRule { id: "game.minecraft.logs", category: Gaming, group: "Launchers", title: "Minecraft launcher logs & caches",
            linux: &["~/.minecraft/logs", "~/.local/share/PrismLauncher/logs", "~/.local/share/PrismLauncher/cache", "~/.var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/logs", "~/.var/app/org.polymc.PolyMC/data/PolyMC/logs", "~/.var/app/org.polymc.PolyMC/data/PolyMC/cache"],
            windows: &["{config}/.minecraft/logs", "{config}/PrismLauncher/logs", "{config}/PrismLauncher/cache"], contents: true, procs: &["java", "prismlauncher", "polymc"], ..R },
        PathRule { id: "game.epic.webcache", category: Gaming, group: "Launchers", title: "Epic Games launcher web cache",
            windows: &["{local}/EpicGamesLauncher/Saved/webcache*"], procs: &["epicgameslauncher"], ..R },
        PathRule { id: "game.heroic.logs", category: Gaming, group: "Launchers", title: "Heroic launcher logs",
            linux: &["{config}/heroic/logs", "~/.var/app/com.heroicgameslauncher.hgl/config/heroic/logs"], windows: &["{config}/heroic/logs"], contents: true, ..R },
        PathRule { id: "vm.vagrant.boxes", category: Virtualization, group: "Vagrant", title: "Vagrant boxes (old versions)", risk: Moderate, regen: Download,
            linux: &["~/.vagrant.d/boxes"], windows: &["~/.vagrant.d/boxes"], native: &["vagrant", "box", "prune", "--force"], native_only: true,
            notes: "Only old versions of boxes are pruned when vagrant is available.", ..R },
    ];
    table.into_iter().map(|r| Box::new(r) as Box<dyn Detector>).collect()
}
