//! CI-host-agnostic Rust build, test, and release orchestrator (`cargo xtask <cmd>`).
//! Works identically locally and on GitHub Actions, GitLab CI, Forgejo, Woodpecker, Jenkins, etc.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "Procella CI/CD & release orchestrator")]
struct Cli {
    #[command(subcommand)]
    cmd: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Run formatting check + clippy across the workspace
    Check,
    /// Run full release test suite across the workspace
    Test,
    /// Full CI gate: check + test
    Ci,
    /// Build Windows binary (and optionally Inno Setup installer)
    BuildWindows {
        /// Enable WinFsp + native tray support (requires LLVM/libclang)
        #[arg(long, default_value_t = true)]
        winfsp: bool,
        /// Also package Inno Setup installer into dist/
        #[arg(long, default_value_t = false)]
        installer: bool,
    },
    /// Build Linux binary into dist/
    BuildLinux {
        /// Enable FUSE3 + ksni tray support (Linux host only)
        #[arg(long, default_value_t = false)]
        fuse: bool,
    },
    /// Build Android Rust .so libraries via cargo-ndk (and optionally Gradle APK)
    BuildAndroid {
        /// Also build Android debug APK via Gradle
        #[arg(long, default_value_t = false)]
        apk: bool,
    },
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives under workspace root")
        .to_path_buf()
}

fn run(mut cmd: Command) -> Result<(), String> {
    eprintln!("==> {:?}", cmd);
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn {:?}: {e}", cmd.get_program()))?;
    if !status.success() {
        return Err(format!(
            "command {:?} exited with status {}",
            cmd.get_program(),
            status
        ));
    }
    Ok(())
}

fn cargo_in(root: &Path) -> Command {
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root);
    c
}

fn do_check(root: &Path) -> Result<(), String> {
    let mut clippy = cargo_in(root);
    clippy.args([
        "clippy",
        "--workspace",
        "--exclude",
        "xtask",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ]);
    run(clippy)
}

fn do_test(root: &Path) -> Result<(), String> {
    let mut test = cargo_in(root);
    test.args(["test", "--workspace", "--exclude", "xtask", "--release"]);
    run(test)
}

fn do_build_windows(root: &Path, winfsp: bool, installer: bool) -> Result<(), String> {
    let mut build = cargo_in(root);
    build.args(["build", "-p", "procella-windows", "--release"]);
    if winfsp {
        build.args(["--features", "winfsp-mount"]);
        if env::var_os("LIBCLANG_PATH").is_none()
            && Path::new(r"C:\Program Files\LLVM\bin").is_dir()
        {
            build.env("LIBCLANG_PATH", r"C:\Program Files\LLVM\bin");
        }
    }
    run(build)?;

    let dist = root.join("dist");
    fs::create_dir_all(&dist).map_err(|e| e.to_string())?;
    let bin = root.join("target/release/procella-windows.exe");
    if bin.is_file() {
        fs::copy(&bin, dist.join("procella-windows-x86_64.exe")).map_err(|e| e.to_string())?;
    }

    if installer {
        let mut iscc = Command::new("iscc");
        iscc.current_dir(root).arg("windows/installer/procella.iss");
        run(iscc)?;
    }
    Ok(())
}

fn do_build_linux(root: &Path, fuse: bool) -> Result<(), String> {
    let mut build = cargo_in(root);
    build.args(["build", "-p", "procella-linux", "--release"]);
    if fuse {
        build.args(["--features", "fuse-mount"]);
    }
    run(build)?;

    let dist = root.join("dist");
    fs::create_dir_all(&dist).map_err(|e| e.to_string())?;
    let bin = root.join("target/release/procella-linux");
    if bin.is_file() {
        fs::copy(&bin, dist.join("procella-linux-x86_64")).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn do_build_android(root: &Path, apk: bool) -> Result<(), String> {
    let mut ndk = cargo_in(root);
    ndk.args([
        "ndk",
        "-t",
        "arm64-v8a",
        "-t",
        "x86_64",
        "-o",
        "android/app/src/main/jniLibs",
        "build",
        "-p",
        "android-ffi",
        "--release",
    ]);
    run(ndk)?;

    if apk {
        let android_dir = root.join("android");
        let gradlew = if cfg!(windows) {
            android_dir.join("gradlew.bat")
        } else {
            android_dir.join("gradlew")
        };
        let mut gradle = Command::new(gradlew);
        gradle
            .current_dir(&android_dir)
            .args([":app:assembleDebug", "--no-daemon"]);
        run(gradle)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let root = repo_root();

    let res = match cli.cmd {
        Task::Check => do_check(&root),
        Task::Test => do_test(&root),
        Task::Ci => do_check(&root).and_then(|()| do_test(&root)),
        Task::BuildWindows { winfsp, installer } => do_build_windows(&root, winfsp, installer),
        Task::BuildLinux { fuse } => do_build_linux(&root, fuse),
        Task::BuildAndroid { apk } => do_build_android(&root, apk),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::FAILURE
        }
    }
}
