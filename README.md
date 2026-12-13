# Procella - fork of [Aer]

> [!NOTE]  
> - This fork unifies Android, Windows, and Linux over a shared pure-Rust CryFS-compatible encrypted virtual filesystem core  
> - Integrates natively with each OS file manager (Android DocumentsUI + Quick Settings tile, Windows Explorer via WinFsp + Tray, Linux via FUSE3 + Tray)  
> - [Anemo], [Aer], and Procella can be used side by side  

[Aer]: https://github.com/nain-F49FF806/anemo-aer
[Anemo]: https://github.com/2bllw8/anemo

Procella is a stealthy, OS-native, cross-platform encrypted virtual filesystem utility.
Instead of shipping a stand-alone file manager UI, it hooks directly into each operating system's native file manager:
- **Android (`android/`, `dev.procella`):** System Files (`DocumentsUI`) via `DocumentsProvider` + `StorageManager.openProxyFileDescriptor` + Quick Settings lock tile + auto-lock + external/SD-card private storage.
- **Windows (`windows/`):** Native Explorer mount via WinFsp + detached CLI + Win32 System Tray + Inno Setup installer.
- **Linux (`linux/`):** Native file manager mount via FUSE3 + detached CLI + D-Bus System Tray (`ksni`).
- **Shared Core (`crates/`):** Pure-Rust CryFS-compatible engine (`vault-core`, `fs-bridge`, `android-ffi`) with host-agnostic `cargo xtask` CI/CD.

## Project Layout

```text
Procella/
├── assets/               # Single-stroke cyclone SVG icons
├── crates/
│   ├── vault-core/       # CryFS config & block crypto (scrypt, AES-256-GCM, XChaCha20-Poly1305)
│   ├── fs-bridge/        # CryFS blockstore, blobstore, VaultSession, shared CLI
│   └── android-ffi/      # JNI bridge for Android
├── android/              # Native Android app (Kotlin/Gradle, package: dev.procella)
├── windows/              # Native Windows shell (WinFsp + Tray + Inno Setup)
├── linux/                # Native Linux shell (FUSE3 + ksni Tray)
└── xtask/                # Host-agnostic Rust CI/CD orchestrator (`cargo xtask`)
```

## Build & Test

```bash
# Lint + release tests across all Rust crates
cargo xtask ci

# Windows (WinFsp + Tray + Inno Setup installer)
cargo xtask build-windows --installer

# Linux (FUSE3 + Tray)
cargo xtask build-linux --fuse

# Android (arm64-v8a + x86_64 .so + APK)
cargo xtask build-android --apk
```

## License

Procella is licensed under the [GNU General Public License v3 (GPL-3.0-only)](COPYING).
