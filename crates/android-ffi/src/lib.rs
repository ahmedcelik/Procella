//! JNI bridge exposing `fs_bridge::VaultSession` (`CryFsVirtualFs`) directly to Android Kotlin
//! (`dev.procella.nativecore.ProcellaCore`).

use std::{
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration, UNIX_EPOCH},
};

use fs_bridge::{NodeKind, VaultSession, VirtualFs};
use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JString},
    sys::{jboolean, jint, jlong, jstring},
};
use serde::Serialize;
use vault_core::{
    VaultError,
    cryfs::{CryFsCipherKind, ScryptParams},
};

static SESSION: OnceLock<Arc<VaultSession>> = OnceLock::new();

fn session() -> &'static Arc<VaultSession> {
    SESSION.get_or_init(|| Arc::new(VaultSession::new_locked(Some(Duration::from_secs(15 * 60)))))
}

pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn jstr(env: &mut JNIEnv, s: JString) -> Result<String, String> {
    env.get_string(&s)
        .map(|js| js.into())
        .map_err(|e| format!("invalid JNI string: {e}"))
}

fn throw_io(env: &mut JNIEnv, err: impl core::fmt::Display) {
    let _ = env.throw_new("java/io/IOException", err.to_string());
}

fn throw_vault_err(env: &mut JNIEnv, err: VaultError) {
    let cls = match err {
        VaultError::NotFound(_) => "java/io/FileNotFoundException",
        VaultError::InvalidCredentials | VaultError::Locked => "java/lang/SecurityException",
        _ => "java/io/IOException",
    };
    let _ = env.throw_new(cls, err.to_string());
}

#[derive(Serialize)]
struct WireStat {
    is_dir: bool,
    size: u64,
    modified_ms: u64,
}

#[derive(Serialize)]
struct WireDirEntry {
    name: String,
    is_dir: bool,
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeVaultExists(
    mut env: JNIEnv,
    _class: JClass,
    base_dir: JString,
) -> jboolean {
    let Ok(dir) = jstr(&mut env, base_dir) else {
        return 0;
    };
    let d = Path::new(&dir);
    if d.join("cryfs.config").is_file() || d.join("procella.vault").is_file() {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeInitVault(
    mut env: JNIEnv,
    _class: JClass,
    base_dir: JString,
    password: JString,
) -> jboolean {
    let (Ok(dir), Ok(pwd)) = (jstr(&mut env, base_dir), jstr(&mut env, password)) else {
        return 0;
    };
    let kdf = ScryptParams::default_production();
    match session().create_and_unlock(
        Path::new(&dir),
        &pwd,
        CryFsCipherKind::Aes256Gcm,
        4 * 1024 * 1024,
        &kdf,
    ) {
        Ok(()) => 1,
        Err(e) => {
            throw_vault_err(&mut env, e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeUnlockVault(
    mut env: JNIEnv,
    _class: JClass,
    base_dir: JString,
    password: JString,
) -> jboolean {
    let (Ok(dir), Ok(pwd)) = (jstr(&mut env, base_dir), jstr(&mut env, password)) else {
        return 0;
    };
    match session().unlock(Path::new(&dir), &pwd) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeLockVault(
    _env: JNIEnv,
    _class: JClass,
) {
    session().lock();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeIsLocked(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if session().is_locked() { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeSetAutoLockMinutes(
    _env: JNIEnv,
    _class: JClass,
    minutes: jlong,
) {
    if minutes <= 0 {
        session().set_auto_lock_after(None);
    } else {
        session().set_auto_lock_after(Some(Duration::from_secs(minutes as u64 * 60)));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeChangePassword(
    mut env: JNIEnv,
    _class: JClass,
    base_dir: JString,
    old_password: JString,
    new_password: JString,
) -> jboolean {
    let (Ok(dir), Ok(old_pw), Ok(new_pw)) = (
        jstr(&mut env, base_dir),
        jstr(&mut env, old_password),
        jstr(&mut env, new_password),
    ) else {
        return 0;
    };
    match fs_bridge::CryFsVirtualFs::change_password(Path::new(&dir), &old_pw, &new_pw) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeStatJson(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    let Ok(p) = jstr(&mut env, path) else {
        return core::ptr::null_mut();
    };
    match session().stat(&p) {
        Ok(attr) => {
            let modified_ms = attr
                .modified
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let wire = WireStat {
                is_dir: attr.kind == NodeKind::Directory,
                size: attr.size,
                modified_ms,
            };
            let json = serde_json::to_string(&wire).unwrap_or_default();
            env.new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(core::ptr::null_mut())
        }
        Err(e) => {
            throw_vault_err(&mut env, e);
            core::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeReadDirJson(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    let Ok(p) = jstr(&mut env, path) else {
        return core::ptr::null_mut();
    };
    match session().readdir(&p) {
        Ok(entries) => {
            let wire: Vec<WireDirEntry> = entries
                .into_iter()
                .map(|e| WireDirEntry {
                    name: e.name,
                    is_dir: e.kind == NodeKind::Directory,
                })
                .collect();
            let json = serde_json::to_string(&wire).unwrap_or_else(|_| "[]".into());
            env.new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(core::ptr::null_mut())
        }
        Err(e) => {
            throw_vault_err(&mut env, e);
            core::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeMkdir(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    let Ok(p) = jstr(&mut env, path) else { return };
    if let Err(e) = session().mkdir(&p, 0o755) {
        throw_vault_err(&mut env, e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeCreateFile(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    let Ok(p) = jstr(&mut env, path) else { return };
    if let Err(e) = session().create_file(&p, 0o644) {
        throw_vault_err(&mut env, e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeReadAt(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    offset: jlong,
    out_buf: JByteArray,
    size: jint,
) -> jint {
    let Ok(p) = jstr(&mut env, path) else { return -1 };
    if offset < 0 || size <= 0 {
        return 0;
    }
    let mut buf = vec![0u8; size as usize];
    match session().read_at(&p, offset as u64, &mut buf) {
        Ok(n) => {
            let signed: Vec<i8> = buf[..n].iter().map(|&b| b as i8).collect();
            if let Err(e) = env.set_byte_array_region(&out_buf, 0, &signed) {
                throw_io(&mut env, e);
                return -1;
            }
            n as jint
        }
        Err(e) => {
            throw_vault_err(&mut env, e);
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeWriteAt(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    offset: jlong,
    data: JByteArray,
    size: jint,
) -> jint {
    let Ok(p) = jstr(&mut env, path) else { return -1 };
    if offset < 0 || size <= 0 {
        return 0;
    }
    let bytes = match env.convert_byte_array(&data) {
        Ok(b) => b,
        Err(e) => {
            throw_io(&mut env, e);
            return -1;
        }
    };
    let len = (size as usize).min(bytes.len());
    match session().write_at(&p, offset as u64, &bytes[..len]) {
        Ok(n) => n as jint,
        Err(e) => {
            throw_vault_err(&mut env, e);
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeTruncate(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    new_size: jlong,
) {
    let Ok(p) = jstr(&mut env, path) else { return };
    if new_size < 0 {
        return;
    }
    if let Err(e) = session().truncate(&p, new_size as u64) {
        throw_vault_err(&mut env, e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeRename(
    mut env: JNIEnv,
    _class: JClass,
    from: JString,
    to: JString,
) {
    let (Ok(f), Ok(t)) = (jstr(&mut env, from), jstr(&mut env, to)) else {
        return;
    };
    if let Err(e) = session().rename(&f, &t) {
        throw_vault_err(&mut env, e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_procella_nativecore_ProcellaCore_nativeDelete(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    let Ok(p) = jstr(&mut env, path) else { return };
    match session().stat(&p) {
        Ok(attr) if attr.kind == NodeKind::Directory => {
            if let Err(e) = delete_recursive(&p) {
                throw_vault_err(&mut env, e);
            }
        }
        Ok(_) => {
            if let Err(e) = session().unlink(&p) {
                throw_vault_err(&mut env, e);
            }
        }
        Err(e) => throw_vault_err(&mut env, e),
    }
}

fn delete_recursive(path: &str) -> vault_core::VaultResult<()> {
    for entry in session().readdir(path)? {
        let child = if path == "/" {
            format!("/{}", entry.name)
        } else {
            format!("{}/{}", path, entry.name)
        };
        if entry.kind == NodeKind::Directory {
            delete_recursive(&child)?;
        } else {
            session().unlink(&child)?;
        }
    }
    session().rmdir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_version() {
        assert!(!core_version().is_empty());
    }
}
