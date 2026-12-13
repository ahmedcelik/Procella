# Host-Agnostic Rust CI/CD (`cargo xtask`)

All CI/CD logic lives in pure Rust under [`xtask/`](../xtask/src/main.rs). Every CI provider only needs to invoke `cargo xtask <command>` — zero bash/PowerShell duplication.

## Commands

```bash
cargo xtask check                       # Clippy lint gate (-D warnings)
cargo xtask test                        # Full workspace release tests
cargo xtask ci                          # Full PR gate (check + test)
cargo xtask build-windows --installer   # Windows binary (WinFsp + Tray) + Inno Setup .exe
cargo xtask build-linux --fuse          # Linux binary (FUSE3 + ksni Tray)
cargo xtask build-android --apk         # Android .so (arm64-v8a + x86_64) + Gradle APK
```

## Portability Examples

### GitLab CI (`.gitlab-ci.yml`)
```yaml
ci:
  image: rust:latest
  script:
    - cargo xtask ci
    - cargo xtask build-linux --fuse
```

### Forgejo / Gitea / Woodpecker CI
```yaml
steps:
  - name: ci
    image: rust:latest
    commands:
      - cargo xtask ci
      - cargo xtask build-linux --fuse
```
