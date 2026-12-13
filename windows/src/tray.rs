//! Lightweight native Win32 system tray icon for Procella (no heavy GUI framework).

use std::{
    path::Path,
    process::Command,
    sync::Arc,
    time::Duration,
};

use fs_bridge::VaultSession;
use tray_icon::{
    Icon, TrayIconBuilder,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};

#[repr(C)]
struct Msg {
    hwnd: *mut core::ffi::c_void,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
    lprivate: u32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn PeekMessageW(
        lp_msg: *mut Msg,
        hwnd: *mut core::ffi::c_void,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
}

const PM_REMOVE: u32 = 0x0001;
const WM_QUIT: u32 = 0x0012;

fn build_shield_icon() -> Icon {
    // Crisp procedural 16x16 RGBA shield/lock icon (zero external asset files needed)
    let size = 16usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let in_body = (2..=13).contains(&x) && (6..=14).contains(&y);
            let in_shackle =
                (y >= 2 && y <= 6) && ((x == 5 || x == 10) || (y == 2 && (5..=10).contains(&x)));
            let in_keyhole = (7..=8).contains(&x) && (9..=11).contains(&y);

            if in_keyhole {
                rgba[idx..idx + 4].copy_from_slice(&[15, 23, 42, 255]); // dark slate keyhole
            } else if in_body {
                rgba[idx..idx + 4].copy_from_slice(&[56, 189, 248, 255]); // sky-400 lock body
            } else if in_shackle {
                rgba[idx..idx + 4].copy_from_slice(&[226, 232, 240, 255]); // light steel shackle
            }
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32).expect("valid 16x16 RGBA icon")
}

/// Runs the native Win32 tray event loop until the user clicks "Lock & Unmount"
/// or the idle auto-lock timeout expires.
pub fn run_tray_until_locked(session: Arc<VaultSession>, mountpoint: &Path) {
    let mp_str = mountpoint.display().to_string();
    let header = MenuItem::new(format!("Procella — {mp_str} (Unlocked)"), false, None);
    let open_item = MenuItem::new("Open in Explorer", true, None);

    let current_mins = session.auto_lock_after().map(|d| d.as_secs() / 60).unwrap_or(0);
    let lock_5 = CheckMenuItem::new("5 minutes", true, current_mins == 5, None);
    let lock_15 = CheckMenuItem::new("15 minutes", true, current_mins == 15, None);
    let lock_30 = CheckMenuItem::new("30 minutes", true, current_mins == 30, None);
    let lock_60 = CheckMenuItem::new("1 hour", true, current_mins == 60, None);
    let lock_never = CheckMenuItem::new("Never", true, current_mins == 0, None);

    let auto_lock_submenu = Submenu::new("Auto-lock Idle Timeout", true);
    let _ = auto_lock_submenu.append_items(&[&lock_5, &lock_15, &lock_30, &lock_60, &lock_never]);

    let passwd_item = MenuItem::new("Change Password...", true, None);
    let lock_item = MenuItem::new("Lock & Unmount", true, None);

    let menu = Menu::new();
    let _ = menu.append_items(&[
        &header,
        &PredefinedMenuItem::separator(),
        &open_item,
        &auto_lock_submenu,
        &passwd_item,
        &PredefinedMenuItem::separator(),
        &lock_item,
    ]);

    let _tray = match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(format!("Procella ({mp_str}) — Unlocked"))
        .with_icon(build_shield_icon())
        .build()
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Tray icon unavailable ({e}); running without tray.");
            while !session.is_locked() {
                std::thread::sleep(Duration::from_secs(1));
            }
            return;
        }
    };

    let set_checks = |mins: u64| {
        lock_5.set_checked(mins == 5);
        lock_15.set_checked(mins == 15);
        lock_30.set_checked(mins == 30);
        lock_60.set_checked(mins == 60);
        lock_never.set_checked(mins == 0);
    };

    let rx = MenuEvent::receiver();
    let mut msg = Msg {
        hwnd: core::ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
        lprivate: 0,
    };

    while !session.is_locked() {
        // Pump Win32 window messages for the tray icon & popup menu
        unsafe {
            while PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    session.lock();
                    return;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        while let Ok(ev) = rx.try_recv() {
            if ev.id == lock_item.id() {
                session.lock();
                return;
            } else if ev.id == open_item.id() {
                let _ = Command::new("explorer.exe").arg(mountpoint).spawn();
            } else if ev.id == passwd_item.id() {
                if let (Ok(exe), Some(vault_dir)) = (std::env::current_exe(), session.base_dir()) {
                    // Open a clean console prompt for changing the vault password
                    let _ = Command::new("cmd.exe")
                        .args(["/C", "start", "Procella Password", "cmd.exe", "/K"])
                        .arg(exe)
                        .arg("passwd")
                        .arg(vault_dir)
                        .spawn();
                }
            } else if ev.id == lock_5.id() {
                session.set_auto_lock_after(Some(Duration::from_secs(5 * 60)));
                set_checks(5);
            } else if ev.id == lock_15.id() {
                session.set_auto_lock_after(Some(Duration::from_secs(15 * 60)));
                set_checks(15);
            } else if ev.id == lock_30.id() {
                session.set_auto_lock_after(Some(Duration::from_secs(30 * 60)));
                set_checks(30);
            } else if ev.id == lock_60.id() {
                session.set_auto_lock_after(Some(Duration::from_secs(60 * 60)));
                set_checks(60);
            } else if ev.id == lock_never.id() {
                session.set_auto_lock_after(None);
                set_checks(0);
            }
        }

        std::thread::sleep(Duration::from_millis(50));
    }
}
