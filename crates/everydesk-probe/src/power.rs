use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerReport {
    pub idle_action: Option<String>,
    pub lid_switch: Option<String>,
    pub lid_switch_external_power: Option<String>,
    pub sleep_masked: bool,
    pub will_suspend: bool,
}

const SUSPENDING: &[&str] = &[
    "suspend",
    "hibernate",
    "hybrid-sleep",
    "suspend-then-hibernate",
];

/// Valores efetivos de `logind.conf` e drop-ins (o último arquivo em ordem lexical vence, como no systemd).
pub fn logind_conf_value(root: &Path, key: &str) -> Option<String> {
    let mut files = vec![root.join("etc/systemd/logind.conf")];
    for dir in ["usr/lib/systemd/logind.conf.d", "etc/systemd/logind.conf.d"] {
        if let Ok(entries) = fs::read_dir(root.join(dir)) {
            let mut extra: Vec<_> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "conf"))
                .collect();
            extra.sort();
            files.extend(extra);
        }
    }
    let mut value = None;
    for file in files {
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == key
            {
                value = Some(v.trim().to_owned());
            }
        }
    }
    value
}

pub fn sleep_masked(root: &Path) -> bool {
    fs::read_link(root.join("etc/systemd/system/sleep.target"))
        .is_ok_and(|t| t == Path::new("/dev/null"))
}

pub fn report(root: &Path, idle_action: Option<String>) -> PowerReport {
    let lid_switch = logind_conf_value(root, "HandleLidSwitch");
    let lid_switch_external_power = logind_conf_value(root, "HandleLidSwitchExternalPower");
    let masked = sleep_masked(root);
    let idle_suspends = idle_action
        .as_deref()
        .is_some_and(|a| SUSPENDING.contains(&a));
    PowerReport {
        will_suspend: !masked && idle_suspends,
        idle_action,
        lid_switch,
        lid_switch_external_power,
        sleep_masked: masked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_ins_override_main_file() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc/systemd");
        fs::create_dir_all(etc.join("logind.conf.d")).unwrap();
        fs::write(
            etc.join("logind.conf"),
            "[Login]\n#HandleLidSwitch=suspend\nHandleLidSwitch=suspend\n",
        )
        .unwrap();
        fs::write(
            etc.join("logind.conf.d/10-ed.conf"),
            "[Login]\nHandleLidSwitch=ignore\n",
        )
        .unwrap();
        assert_eq!(
            logind_conf_value(dir.path(), "HandleLidSwitch").as_deref(),
            Some("ignore")
        );
    }

    #[test]
    fn idle_suspend_without_mask_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        assert!(report(dir.path(), Some("suspend".into())).will_suspend);
        assert!(!report(dir.path(), Some("ignore".into())).will_suspend);
    }
}
