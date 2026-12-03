//! Checks that the audit subcategories the enabled optional alerts depend on
//! are turned on, so a silently missing event source shows up in the status.

use rdpmon_core::config::Config;
use windows_sys::core::GUID;
use windows_sys::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION, POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_SUCCESS,
};

const LOGON: GUID = GUID::from_u128(0x0cce9215_69ae_11d9_bed3_505054503030);
const FILE_SHARE: GUID = GUID::from_u128(0x0cce9224_69ae_11d9_bed3_505054503030);
const DETAILED_FILE_SHARE: GUID = GUID::from_u128(0x0cce9244_69ae_11d9_bed3_505054503030);

/// (success, failure) auditing of a subcategory; None if it cannot be read.
fn query(guid: &GUID) -> Option<(bool, bool)> {
    let mut p: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    // SAFETY: one GUID in, one structure out, freed with AuditFree.
    unsafe {
        if AuditQuerySystemPolicy(guid, 1, &mut p) == 0 || p.is_null() {
            return None;
        }
        let info = (*p).AuditingInformation;
        AuditFree(p as *const _);
        Some((info & POLICY_AUDIT_EVENT_SUCCESS as u32 != 0, info & POLICY_AUDIT_EVENT_FAILURE as u32 != 0))
    }
}

/// One audit subcategory an enabled alert depends on.
pub struct Requirement {
    pub name: &'static str,
    pub guid: GUID,
    pub success: bool,
    pub failure: bool,
    /// The alert that gets no events while this auditing is off.
    pub alert: &'static str,
}

/// Audit subcategories the current settings depend on.
pub fn required(cfg: &Config) -> Vec<Requirement> {
    let mut v = Vec::new();
    if cfg.failed_logons_active() {
        v.push(Requirement {
            name: "Logon",
            guid: LOGON,
            success: false,
            failure: true,
            alert: "failed logon emails (Security 4625)",
        });
    }
    if cfg.smb.enabled {
        if cfg.smb.notify_success {
            v.push(Requirement {
                name: "File Share",
                guid: FILE_SHARE,
                success: true,
                failure: false,
                alert: "shared folder access emails (Security 5140)",
            });
        }
        if cfg.smb.notify_failed {
            v.push(Requirement {
                name: "Detailed File Share",
                guid: DETAILED_FILE_SHARE,
                success: false,
                failure: true,
                alert: "denied shared folder access emails (Security 5145)",
            });
        }
    }
    v
}

/// One warning per required subcategory whose auditing is off: which alert
/// cannot fire, why, and the command that fixes it. Empty when everything
/// needed is on, or the policy cannot be read.
pub fn warnings(cfg: &Config) -> Vec<String> {
    let mut out = Vec::new();
    for r in required(cfg) {
        let Some((s, f)) = query(&r.guid) else { continue };
        let mut missing = Vec::new();
        if r.success && !s {
            missing.push("success");
        }
        if r.failure && !f {
            missing.push("failure");
        }
        if !missing.is_empty() {
            out.push(warning_text(&r, &missing));
        }
    }
    out
}

fn warning_text(r: &Requirement, missing: &[&str]) -> String {
    let flags = missing.iter().map(|m| format!("/{m}:enable")).collect::<Vec<_>>().join(" ");
    format!(
        "No {} will be sent: Windows audit policy '{}' ({}) is off, so Windows never writes these events. \
         Fix in an elevated prompt: auditpol /set /subcategory:\"{}\" {flags} \
         (or in the domain GPO under Advanced Audit Policy > Object Access / Logon/Logoff, which overrides local settings).",
        r.alert,
        r.name,
        missing.join(" and "),
        r.name,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_required_by_default() {
        assert!(required(&Config::default()).is_empty());
        assert!(warnings(&Config::default()).is_empty());
    }

    #[test]
    fn requirements_follow_settings() {
        let mut c = Config::default();
        c.smb.enabled = true;
        let names: Vec<&str> = required(&c).iter().map(|r| r.name).collect();
        assert_eq!(names, vec!["Logon", "File Share", "Detailed File Share"]);
        c.smb.notify_failed = false;
        let names: Vec<&str> = required(&c).iter().map(|r| r.name).collect();
        assert_eq!(names, vec!["File Share"]);
        c.smb.notify_success = false;
        assert!(required(&c).is_empty(), "monitoring without share emails needs no share auditing");
        // Reading the policy must not fail or panic (it may be unreadable
        // without elevation, which yields no warning).
        let _ = warnings(&c);
    }

    #[test]
    fn warning_names_alert_and_fix() {
        let mut c = Config::default();
        c.smb.enabled = true;
        let r = required(&c).into_iter().find(|r| r.name == "File Share").unwrap();
        let w = warning_text(&r, &["success"]);
        assert!(w.starts_with("No shared folder access emails (Security 5140) will be sent"), "{w}");
        assert!(w.contains(r#"auditpol /set /subcategory:"File Share" /success:enable"#), "{w}");
    }
}
