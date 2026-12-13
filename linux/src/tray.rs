//! Native Linux StatusNotifierItem system tray via `ksni` (D-Bus, zero GTK/X11 dependencies).

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};

use fs_bridge::VaultSession;
use ksni::{MenuItem, Tray, TrayService, menu::StandardItem};

struct ProcellaLinuxTray {
    session: Arc<VaultSession>,
    mountpoint: PathBuf,
}

impl ProcellaLinuxTray {
    fn unmount_mountpoint(&self) {
        self.session.lock();
        let _ = Command::new("fusermount3")
            .args(["-u"])
            .arg(&self.mountpoint)
            .status()
            .or_else(|_| {
                Command::new("fusermount")
                    .args(["-u"])
                    .arg(&self.mountpoint)
                    .status()
            });
    }
}

impl Tray for ProcellaLinuxTray {
    fn id(&self) -> String {
        format!("dev.procella.{}", self.mountpoint.display())
    }

    fn title(&self) -> String {
        format!("Procella ({})", self.mountpoint.display())
    }

    fn icon_name(&self) -> String {
        "changes-prevent".to_string()
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let current_mins = self
            .session
            .auto_lock_after()
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0);
        let label_for = |mins: u64, text: &str| {
            if current_mins == mins {
                format!("● {text}")
            } else {
                format!("  {text}")
            }
        };

        vec![
            MenuItem::Standard(StandardItem {
                label: format!("Procella — {}", self.mountpoint.display()),
                enabled: false,
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: label_for(5, "Auto-lock: 5 min"),
                activate: Box::new(|this: &mut Self| {
                    this.session.set_auto_lock_after(Some(Duration::from_secs(5 * 60)));
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: label_for(15, "Auto-lock: 15 min"),
                activate: Box::new(|this: &mut Self| {
                    this.session.set_auto_lock_after(Some(Duration::from_secs(15 * 60)));
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: label_for(30, "Auto-lock: 30 min"),
                activate: Box::new(|this: &mut Self| {
                    this.session.set_auto_lock_after(Some(Duration::from_secs(30 * 60)));
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: label_for(60, "Auto-lock: 1 hour"),
                activate: Box::new(|this: &mut Self| {
                    this.session.set_auto_lock_after(Some(Duration::from_secs(60 * 60)));
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: label_for(0, "Auto-lock: Never"),
                activate: Box::new(|this: &mut Self| {
                    this.session.set_auto_lock_after(None);
                }),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Lock & Unmount".to_string(),
                activate: Box::new(|this: &mut Self| {
                    this.unmount_mountpoint();
                }),
                ..Default::default()
            }),
        ]
    }
}

pub fn spawn_tray_and_autolock(session: Arc<VaultSession>, mountpoint: &Path) {
    let mp = mountpoint.to_path_buf();
    let service = TrayService::new(ProcellaLinuxTray {
        session: Arc::clone(&session),
        mountpoint: mp.clone(),
    });
    let _handle = service.spawn();

    // Background idle auto-lock watcher that unmounts FUSE cleanly when timeout expires
    std::thread::spawn(move || {
        while !session.is_locked() {
            std::thread::sleep(Duration::from_secs(1));
        }
        let _ = Command::new("fusermount3")
            .args(["-u"])
            .arg(&mp)
            .status()
            .or_else(|_| Command::new("fusermount").args(["-u"]).arg(&mp).status());
    });
}
