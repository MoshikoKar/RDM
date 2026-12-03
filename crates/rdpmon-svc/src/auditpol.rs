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

/// Enables SeSecurityPrivilege (held but disabled by LocalSystem), which
/// AuditSetSystemPolicy requires. False without the privilege.
fn enable_security_privilege() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let name: Vec<u16> = "SeSecurityPrivilege".encode_utf16().chain(Some(0)).collect();
    // SAFETY: plain Win32 calls on our own process token, closed below.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: std::mem::zeroed(), Attributes: SE_PRIVILEGE_ENABLED }],
        };
        let ok = LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut tp.Privileges[0].Luid) != 0
            && AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) != 0
            // AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED when the privilege is not held.
            && GetLastError() == ERROR_SUCCESS;
        CloseHandle(token);
        ok
    }
}

/// Adds the audit flags of one subcategory on top of what is already set.
fn enable(guid: &GUID, success: bool, failure: bool, current: (bool, bool)) -> bool {
    use windows_sys::Win32::Security::Authentication::Identity::AuditSetSystemPolicy;
    let mut info = 0u32;
    if success || current.0 {
        info |= POLICY_AUDIT_EVENT_SUCCESS as u32;
    }
    if failure || current.1 {
        info |= POLICY_AUDIT_EVENT_FAILURE as u32;
    }
    let p = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: *guid,
        AuditingInformation: info,
        AuditCategoryGuid: GUID::from_u128(0),
    };
    // SAFETY: one valid structure in.
    unsafe { AuditSetSystemPolicy(&p, 1) != 0 }
}

/// Turns on the auditing the enabled alerts need (it only ever adds flags,
/// never removes any). Returns one line per change made, for the log. What
/// cannot be changed (no privilege, or a domain GPO resets it) stays off and
/// shows up in `warnings`.
pub fn ensure(cfg: &Config) -> Vec<String> {
    let mut done = Vec::new();
    let mut privileged = None;
    for r in required(cfg) {
        let Some(cur) = query(&r.guid) else { continue };
        let missing_s = r.success && !cur.0;
        let missing_f = r.failure && !cur.1;
        if !missing_s && !missing_f {
            continue;
        }
        if !*privileged.get_or_insert_with(enable_security_privilege) {
            break;
        }
        let what = [(missing_s, "success"), (missing_f, "failure")]
            .iter()
            .filter(|x| x.0)
            .map(|x| x.1)
            .collect::<Vec<_>>()
            .join(" and ");
        let fixed = enable(&r.guid, missing_s, missing_f, cur)
            && query(&r.guid).is_some_and(|(s, f)| (s || !missing_s) && (f || !missing_f));
        if fixed {
            done.push(format!("turned on '{}' {what} auditing, needed for {}", r.name, r.alert));
        }
    }
    done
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
         The agent could not turn it on, or a domain GPO turns it off again. \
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
