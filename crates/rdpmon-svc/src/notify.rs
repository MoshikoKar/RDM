//! Notification policy and alert / weekly-report message rendering.

use crate::correlate::Connection;
use crate::db::{ConnRow, Message, ShareRow};
use crate::events::Signal;
use chrono::{DateTime, Datelike, Duration, Local, LocalResult, NaiveDate, TimeZone, Timelike, Utc};
use rdpmon_core::config::{Config, ReportConfig};
use rdpmon_core::ipc::ChannelStatus;
use std::collections::BTreeMap;

pub const ST_QUEUED: &str = "queued";
pub const ST_COOLDOWN: &str = "suppressed: cooldown";
pub const ST_DISABLED: &str = "suppressed: notification type disabled";
pub const ST_NO_SMTP: &str = "not sent: email not configured";
pub const ST_NA: &str = "history only";
pub const ST_BELOW: &str = "history only: below alert threshold";
pub const ST_EXCLUDED: &str = "history only: share excluded";

/// Decides whether a finalized connection triggers a notification. History
/// is always recorded regardless of the outcome.
pub fn decide(c: &Connection, cfg: &Config, last_notified: Option<DateTime<Utc>>) -> &'static str {
    let n = &cfg.notifications;
    let enabled = match c.kind {
        Signal::NewLogon => n.notify_new_logons,
        Signal::Reconnect => n.notify_reconnects,
        // Opt-in; when off these stay "history only" as before.
        Signal::Disconnect if n.notify_disconnects => true,
        Signal::Logoff if n.notify_logoffs => true,
        _ => return ST_NA,
    };
    if !enabled {
        return ST_DISABLED;
    }
    if !cfg.smtp.is_configured() {
        return ST_NO_SMTP;
    }
    if n.cooldown_minutes > 0 {
        if let Some(last) = last_notified {
            if (c.time - last).abs() < Duration::minutes(n.cooldown_minutes as i64) {
                return ST_COOLDOWN;
            }
        }
    }
    ST_QUEUED
}

/// Failed logons: one email per source IP per cooldown, and never more often
/// than once per counting window (also when the cooldown is 0).
pub fn failed_cooldown_minutes(cfg: &Config) -> u32 {
    cfg.notifications.cooldown_minutes.max(cfg.failed_logons.window_minutes)
}

/// Like `decide`, for a failed-logon burst that reached the threshold.
pub fn decide_failed(cfg: &Config, time: DateTime<Utc>, last_notified: Option<DateTime<Utc>>) -> &'static str {
    if !cfg.failed_logons_active() {
        return ST_DISABLED;
    }
    if !cfg.smtp.is_configured() {
        return ST_NO_SMTP;
    }
    if let Some(last) = last_notified {
        if (time - last).abs() < Duration::minutes(failed_cooldown_minutes(cfg) as i64) {
            return ST_COOLDOWN;
        }
    }
    ST_QUEUED
}

/// Share name without the `\\*\` prefix the events use.
pub fn share_name(share: &str) -> &str {
    share.rsplit('\\').find(|s| !s.is_empty()).unwrap_or(share)
}

/// True when a share event is never emailed (still recorded).
pub fn share_excluded(cfg: &Config, share: &str) -> bool {
    let name = share_name(share);
    cfg.smb.exclude_shares.iter().any(|x| x.trim().eq_ignore_ascii_case(name)) || (cfg.smb.admin_shares_only && !name.ends_with('$'))
}

/// Like `decide`, for share access / denied events.
pub fn decide_share(c: &Connection, cfg: &Config, last_notified: Option<DateTime<Utc>>) -> &'static str {
    let s = &cfg.smb;
    let enabled = s.enabled
        && match c.kind {
            Signal::ShareAccess => s.notify_success,
            Signal::ShareDenied => s.notify_failed,
            _ => false,
        };
    if !enabled {
        return ST_DISABLED;
    }
    if share_excluded(cfg, &c.share) {
        return ST_EXCLUDED;
    }
    if !cfg.smtp.is_configured() {
        return ST_NO_SMTP;
    }
    let n = &cfg.notifications;
    if let (true, Some(last)) = (n.cooldown_minutes > 0, last_notified) {
        if (c.time - last).abs() < Duration::minutes(n.cooldown_minutes as i64) {
            return ST_COOLDOWN;
        }
    }
    ST_QUEUED
}

/// "Internal", "External", "Loopback" or "Unknown" (not an address).
pub fn network_class(ip: &str, internal_networks: &[String]) -> &'static str {
    use std::net::IpAddr::{V4, V6};
    let Ok(a) = ip.trim().parse::<std::net::IpAddr>() else { return "Unknown" };
    let a = match a {
        V6(v6) => v6.to_ipv4_mapped().map(V4).unwrap_or(V6(v6)),
        v4 => v4,
    };
    if a.is_loopback() {
        return "Loopback";
    }
    let configured = internal_networks.iter().filter_map(|c| rdpmon_core::config::parse_cidr(c)).any(|n| rdpmon_core::config::cidr_contains(n, a));
    let builtin = match a {
        // RFC 1918, link-local, CGNAT 100.64.0.0/10
        V4(v) => v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64),
        // ULA fc00::/7, link-local fe80::/10
        V6(v) => v.segments()[0] & 0xfe00 == 0xfc00 || v.segments()[0] & 0xffc0 == 0xfe80,
    };
    if configured || builtin { "Internal" } else { "External" }
}

/// None when business hours are not configured.
pub fn outside_business_hours(cfg: &Config, t: DateTime<Utc>) -> Option<bool> {
    let n = &cfg.notifications;
    let ((sh, sm), (eh, em)) = rdpmon_core::config::parse_hours_range(&n.business_hours)?;
    let l = t.with_timezone(&Local);
    let business_day = n.business_days.iter().filter_map(|d| rdpmon_core::config::parse_weekday(d)).any(|d| d == l.weekday());
    let m = l.hour() * 60 + l.minute();
    Some(!(business_day && m >= sh * 60 + sm && m < eh * 60 + em))
}

pub fn first_seen_text(f: &crate::db::FirstSeen) -> String {
    use crate::db::FirstSeen::*;
    match f {
        NewUser => "First connection by this user".into(),
        NewIp => "First connection from this IP".into(),
        NewPair => "First time this user connects from this IP".into(),
        Seen(t) => format!("Seen before (last: {})", local(*t)),
    }
}

/// Facts about an RDP connection that need a lookup (network, database).
#[derive(Debug, Default)]
pub struct AlertContext {
    pub source_host: Option<String>,
    pub first_seen: Option<String>,
    /// Disconnect / logoff: when the session (or its last reconnection) began.
    pub session_start: Option<DateTime<Utc>>,
}

/// Disconnections and logoffs end a session.
pub fn is_session_end(k: Signal) -> bool {
    matches!(k, Signal::Disconnect | Signal::Logoff)
}

/// "1 h 12 min", "3 d 2 h 0 min", "less than 1 min".
pub fn duration_text(d: Duration) -> String {
    let m = d.num_minutes();
    if m < 1 {
        return "less than 1 min".into();
    }
    let (days, h, min) = (m / 1440, m % 1440 / 60, m % 60);
    match (days, h) {
        (0, 0) => format!("{min} min"),
        (0, _) => format!("{h} h {min} min"),
        _ => format!("{days} d {h} h {min} min"),
    }
}

pub fn local(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S (UTC%:z)").to_string()
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn one_line(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

pub fn type_label(k: Signal) -> &'static str {
    match k {
        Signal::NewLogon => "New login",
        Signal::Reconnect => "Reconnection",
        Signal::Disconnect => "Disconnection",
        Signal::Logoff => "Logoff",
        Signal::Auth => "Authentication",
        Signal::Failed => "Failed logon",
        Signal::ShareAccess => "Share access",
        Signal::ShareDenied => "Share access denied",
    }
}

const STYLE: &str = "body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1f2328;margin:0;padding:16px}\
h2{font-size:17px;margin:0 0 12px}table{border-collapse:collapse}\
th,td{border:1px solid #d0d7de;padding:5px 9px;text-align:left;vertical-align:top}\
th{background:#f3f4f6;font-weight:600}.muted{color:#656d76;font-size:12px}";

/// `source_host` is the reverse-resolved name of the source IP, if any.
pub fn alert_message(c: &Connection, host: &str, ctx: &AlertContext, cfg: &Config, recovered: bool) -> Message {
    let user_full = if c.domain.is_empty() { c.user.clone() } else { format!("{}\\{}", c.domain, c.user) };
    let when = local(c.time);
    let kind = type_label(c.kind);
    let subject = one_line(
        &cfg.notifications
            .subject_format
            .replace("{user}", &c.user)
            .replace("{domain}", &c.domain)
            .replace("{ip}", &c.ip)
            .replace("{host}", host)
            .replace("{type}", kind)
            .replace("{time}", &when),
        200,
    );
    let session = c.session_id.map(|s| s.to_string()).unwrap_or_else(|| "not available".into());
    let ids = c.event_ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    let note = if recovered {
        "This connection was recovered from the Windows event log after the monitoring service was restarted."
    } else {
        ""
    };
    let end = is_session_end(c.kind);
    let cooldown = match (cfg.notifications.cooldown_minutes, end) {
        (0, _) => "Every distinct connection is reported.".to_string(),
        (m, false) => format!("Further connections by this user from this IP are not reported for {m} minutes."),
        (m, true) => format!("Further disconnections and logoffs by this user from this IP are not reported for {m} minutes."),
    };
    let title = if end { "Remote Desktop session ended" } else { "Remote Desktop connection detected" };
    let subject = if end { one_line(&format!("RDP {kind}: {} from {} on {host}", c.user, if c.ip.is_empty() { "unknown address" } else { &c.ip }), 200) } else { subject };
    let mut rows = vec![
        ("Computer", host.to_string()),
        ("User", user_full),
        ("Source IP", if c.ip.is_empty() { "not available".to_string() } else { c.ip.clone() }),
        ("Source hostname", ctx.source_host.clone().unwrap_or_else(|| "could not be resolved".into())),
        (
            "Client workstation (reported)",
            if c.client_name.is_empty() { "not reported".to_string() } else { one_line(&c.client_name, 64) },
        ),
    ];
    if !c.other_ips.is_empty() {
        rows.push(("Other addresses seen", c.other_ips.join(", ")));
    }
    rows.push(("Connection type", kind.to_string()));
    rows.push(("Source network", network_class(&c.ip, &cfg.notifications.internal_networks).to_string()));
    if let Some(f) = &ctx.first_seen {
        rows.push(("First seen", f.clone()));
    }
    if let Some(off) = outside_business_hours(cfg, c.time) {
        rows.push(("Outside business hours", if off { "Yes (outside business hours)" } else { "No" }.to_string()));
    }
    if end {
        let start = ctx.session_start;
        rows.push(("Session start", start.map(local).unwrap_or_else(|| "unknown".into())));
        rows.push(("Session end", when.clone()));
        rows.push(("Duration", start.map(|s| duration_text(c.time - s)).unwrap_or_else(|| "unknown".into())));
    }
    rows.extend([
        ("Date and time", when),
        ("Session ID", session),
        ("Windows event IDs", ids),
    ]);
    let mut text = format!("{title}\r\n----------------------------------------\r\n");
    for (k, v) in &rows {
        text.push_str(&format!("{:<18} {}\r\n", format!("{k}:"), v));
    }
    text.push_str("----------------------------------------\r\n");
    if recovered {
        text.push_str(note);
        text.push_str("\r\n");
    }
    text.push_str(&cooldown);
    text.push_str("\r\n");

    let mut html = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>{STYLE}</style></head><body><h2>{title}</h2><table>");
    for (k, v) in &rows {
        html.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", k, html_escape(v)));
    }
    html.push_str("</table>");
    if recovered {
        html.push_str(&format!("<p>{}</p>", html_escape(note)));
    }
    html.push_str(&format!("<p class=\"muted\">{} Sent by RDP Monitor {}.</p></body></html>", html_escape(&cooldown), rdpmon_core::VERSION));
    Message { subject, text, html }
}

fn render(title: &str, rows: &[(&str, String)], notes: &[String], footer: &str) -> (String, String) {
    let mut text = format!("{title}\r\n----------------------------------------\r\n");
    for (k, v) in rows {
        // Continuation lines of a multi-line value line up under the first.
        text.push_str(&format!("{:<18} {}\r\n", format!("{k}:"), v.replace('\n', &format!("\r\n{:<19}", ""))));
    }
    text.push_str("----------------------------------------\r\n");
    let mut html = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>{STYLE}</style></head><body><h2>{}</h2><table>", html_escape(title));
    for (k, v) in rows {
        html.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", html_escape(k), html_escape(v).replace('\n', "<br>")));
    }
    html.push_str("</table>");
    for n in notes {
        text.push_str(n);
        text.push_str("\r\n");
        html.push_str(&format!("<p>{}</p>", html_escape(n)));
    }
    text.push_str(footer);
    text.push_str("\r\n");
    html.push_str(&format!("<p class=\"muted\">{} Sent by RDP Monitor {}.</p></body></html>", html_escape(footer), rdpmon_core::VERSION));
    (text, html)
}

/// Counts distinct values, most frequent first: "a (3), b (1)" capped at `max`.
fn tally<'a>(values: impl Iterator<Item = &'a str>, max: usize, label: impl Fn(&str) -> String) -> String {
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for v in values {
        *counts.entry(v).or_default() += 1;
    }
    let mut v: Vec<(&str, u32)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let more = v.len().saturating_sub(max);
    let mut s = v.iter().take(max).map(|(k, n)| format!("{} ({n})", label(k))).collect::<Vec<_>>().join(", ");
    if more > 0 {
        s.push_str(&format!(" and {more} more"));
    }
    s
}

/// Alert for a burst of failed logons from one source IP.
pub fn failed_message(b: &crate::failed::Burst, host: &str, source_host: Option<&str>, cfg: &Config, recovered: bool) -> Message {
    let n = b.attempts.len();
    let first = b.attempts.iter().map(|a| a.time).min().unwrap_or_default();
    let last = b.attempts.iter().map(|a| a.time).max().unwrap_or_default();
    let subject = one_line(&format!("FAILED LOGONS: {n} attempts from {} to {host}", b.ip), 200);
    let rows = vec![
        ("Computer", host.to_string()),
        ("Source IP", b.ip.clone()),
        ("Source hostname", source_host.unwrap_or("could not be resolved").to_string()),
        ("Connection type", type_label(Signal::Failed).to_string()),
        ("Failed attempts", format!("{n} within {} minutes", b.window_minutes)),
        ("Accounts tried", tally(b.attempts.iter().map(|a| a.user.as_str()), 10, |u| if u.is_empty() { "(none)".into() } else { u.to_string() })),
        ("Reasons", tally(b.attempts.iter().map(|a| a.status.as_str()), 10, crate::failed::reason)),
        ("Logon types", tally(b.attempts.iter().map(|a| a.logon_type.as_str()), 5, crate::failed::logon_type_label)),
        ("First attempt", local(first)),
        ("Last attempt", local(last)),
        ("Windows event IDs", "4625".into()),
    ];
    let mut notes = Vec::new();
    if recovered {
        notes.push("These attempts were recovered from the Windows event log after the monitoring service was restarted.".to_string());
    }
    let footer = format!(
        "Further failed logons from this IP are recorded in history but not emailed for {} minutes.",
        failed_cooldown_minutes(cfg)
    );
    let (text, html) = render("Repeated failed logons detected", &rows, &notes, &footer);
    Message { subject, text, html }
}

/// Alert for access (or denied access) to a shared folder.
pub fn share_message(c: &Connection, host: &str, source_host: Option<&str>, cfg: &Config, recovered: bool) -> Message {
    let user_full = if c.domain.is_empty() { c.user.clone() } else { format!("{}\\{}", c.domain, c.user) };
    let kind = type_label(c.kind);
    let subject = if c.kind == Signal::ShareDenied {
        format!("SHARE DENIED: {user_full} from {} to {} on {host}", c.ip, share_name(&c.share))
    } else {
        format!("SHARE ALERT: {user_full} from {} accessed {} on {host}", c.ip, share_name(&c.share))
    };
    let subject = one_line(&subject, 200);
    let mut rows = vec![
        ("Computer", host.to_string()),
        ("User", user_full),
        ("Source IP", c.ip.clone()),
        ("Source hostname", source_host.unwrap_or("could not be resolved").to_string()),
        ("Connection type", kind.to_string()),
        ("Share", c.share.clone()),
    ];
    if !c.path.is_empty() {
        rows.push(("Path", c.path.clone()));
    }
    rows.push(("Date and time", local(c.time)));
    rows.push(("Windows event IDs", c.event_ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")));
    let mut notes = Vec::new();
    if recovered {
        notes.push("This access was recovered from the Windows event log after the monitoring service was restarted.".to_string());
    }
    let footer = match cfg.notifications.cooldown_minutes {
        0 => "Every share access event is reported.".to_string(),
        m => format!("Further access to this share by this user from this IP is not reported for {m} minutes."),
    };
    let title = if c.kind == Signal::ShareDenied { "Shared folder access denied" } else { "Shared folder accessed" };
    let (text, html) = render(title, &rows, &notes, &footer);
    Message { subject, text, html }
}

// ---------------- weekly report ----------------

/// Local h:m on day `d`; skipped (DST) times move one hour later and
/// repeated ones take the first occurrence.
fn slot_on(d: NaiveDate, h: u32, m: u32) -> Option<DateTime<Local>> {
    Some(match Local.from_local_datetime(&d.and_hms_opt(h, m, 0)?) {
        LocalResult::Single(t) => t,
        LocalResult::Ambiguous(t, _) => t,
        LocalResult::None => Local.from_local_datetime(&d.and_hms_opt(h, m, 0)?.checked_add_signed(Duration::hours(1))?).earliest()?,
    })
}

/// The most recent scheduled report time at or before `now`.
pub fn last_report_slot(r: &ReportConfig, now: DateTime<Local>) -> Option<DateTime<Local>> {
    let wd = rdpmon_core::config::parse_weekday(&r.day)?;
    let (h, m) = rdpmon_core::config::parse_hhmm(&r.time)?;
    let today = now.date_naive();
    let back = (7 + today.weekday().num_days_from_monday() as i64 - wd.num_days_from_monday() as i64) % 7;
    for extra in [0i64, 7] {
        let slot = slot_on(today - Duration::days(back + extra), h, m)?;
        if slot <= now {
            return Some(slot);
        }
    }
    None
}

/// The most recent daily slot (`HH:MM` local) at or before `now`.
pub fn last_daily_slot(time: &str, now: DateTime<Local>) -> Option<DateTime<Local>> {
    let (h, m) = rdpmon_core::config::parse_hhmm(time)?;
    let today = now.date_naive();
    for back in [0i64, 1, 2] {
        let slot = slot_on(today - Duration::days(back), h, m)?;
        if slot <= now {
            return Some(slot);
        }
    }
    None
}

pub fn next_daily_slot(time: &str, now: DateTime<Local>) -> Option<DateTime<Local>> {
    let last = last_daily_slot(time, now)?;
    last_daily_slot(time, last + Duration::days(1) + Duration::hours(2)).filter(|t| *t > now)
}

/// Inputs of the daily heartbeat.
pub struct HeartbeatInfo {
    pub host: String,
    pub uptime: Duration,
    pub channels: Vec<ChannelStatus>,
    pub connections_24h: usize,
    pub pending: u64,
    pub oldest_pending: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub now: DateTime<Utc>,
}

pub fn heartbeat_message(i: &HeartbeatInfo) -> Message {
    use rdpmon_core::ipc::channel_label;
    let mut problems = Vec::new();
    if i.channels.is_empty() {
        problems.push("No event log is being monitored, so no alert can be sent.".to_string());
    }
    for c in &i.channels {
        let label = channel_label(&c.name);
        if c.state != "active" {
            problems.push(format!("{label} is not being read ({}): {}. Alerts from this log are missed until it recovers.", c.state, c.detail));
        }
        for w in &c.warnings {
            problems.push(format!("{label}: {w}"));
        }
    }
    if let Some(t) = i.oldest_pending {
        if i.now - t > Duration::hours(1) {
            problems.push(format!("Emails have been waiting in the queue since {}.", local(t)));
        }
    }
    let state = if problems.is_empty() { "OK" } else { "WARNING" };
    let subject = one_line(&format!("RDP Monitor heartbeat: {} {state}", i.host), 200);
    let status = match problems.len() {
        0 => "OK".to_string(),
        1 => "WARNING - 1 problem, see below".to_string(),
        n => format!("WARNING - {n} problems, see below"),
    };
    let mut rows = vec![
        ("Computer", i.host.clone()),
        ("Status", status),
        ("Agent version", rdpmon_core::VERSION.to_string()),
        ("Running for", duration_text(i.uptime)),
    ];
    let channels: Vec<String> = i
        .channels
        .iter()
        .map(|c| {
            let state = if c.state == "active" { "reading" } else { c.state.as_str() };
            let flag = match c.warnings.len() {
                0 => String::new(),
                1 => " [1 problem]".to_string(),
                n => format!(" [{n} problems]"),
            };
            format!("{}: {state}{flag} - {}", channel_label(&c.name), c.detail)
        })
        .collect();
    rows.push(("Event logs", if channels.is_empty() { "none".into() } else { channels.join("\n") }));
    rows.push(("RDP connections (24 h)", i.connections_24h.to_string()));
    rows.push(("Emails waiting", i.pending.to_string()));
    rows.push(("Last delivery error", i.last_error.clone().unwrap_or_else(|| "none".into())));
    let notes: Vec<String> = problems.iter().enumerate().map(|(n, p)| format!("Problem {}: {p}", n + 1)).collect();
    let (text, html) = render(&format!("RDP Monitor heartbeat - {state}"), &rows, &notes, &format!("Sent daily at {}.", local(i.now)));
    Message { subject, text, html }
}

/// One summary after email delivery recovers from an outage.
pub fn recovery_message(host: &str, since: DateTime<Utc>, until: DateTime<Utc>, delayed: usize, dropped: u64, failed: u64) -> Message {
    let subject = one_line(&format!("RDP Monitor: email delivery restored on {host}"), 200);
    let rows = vec![
        ("Computer", host.to_string()),
        ("Delivery failing since", local(since)),
        ("Delivery restored", local(until)),
        ("Outage", duration_text(until - since)),
        ("Delayed notifications", delayed.to_string()),
        ("Dropped (queue full)", dropped.to_string()),
        ("Given up (retry period over)", failed.to_string()),
    ];
    let mut notes = vec![format!("{delayed} notification(s) were delayed and are being delivered now.")];
    if dropped + failed > 0 {
        notes.push("Some notifications were lost; check the history in the configuration utility for the connections in this period.".into());
    }
    let (text, html) = render("Email delivery restored", &rows, &notes, "");
    Message { subject, text, html }
}

pub fn next_report_slot(r: &ReportConfig, now: DateTime<Local>) -> Option<DateTime<Local>> {
    let last = last_report_slot(r, now)?;
    last_report_slot(r, last + Duration::days(7) + Duration::hours(2)).filter(|t| *t > now)
}

/// Report content beyond the RDP connection rows.
#[derive(Debug, Default)]
pub struct ReportExtra {
    /// (failed logon attempts, distinct source IPs)
    pub failed: (u64, u64),
    pub shares: Vec<ShareRow>,
}

pub fn report_message(rows: &[ConnRow], extra: &ReportExtra, host: &str, start: DateTime<Utc>, end: DateTime<Utc>) -> Message {
    struct Agg {
        user: String,
        ip: String,
        logons: u32,
        reconnects: u32,
        first: DateTime<Utc>,
        last: DateTime<Utc>,
    }
    let mut groups: BTreeMap<(String, String), Agg> = BTreeMap::new();
    let (mut logons, mut reconnects) = (0u32, 0u32);
    let mut users = std::collections::BTreeSet::new();
    let mut ips = std::collections::BTreeSet::new();
    for r in rows {
        let full = if r.domain.is_empty() { r.user.clone() } else { format!("{}\\{}", r.domain, r.user) };
        users.insert(full.to_lowercase());
        ips.insert(r.ip.clone());
        let g = groups.entry((r.user.to_lowercase(), r.ip.clone())).or_insert(Agg {
            user: full,
            ip: r.ip.clone(),
            logons: 0,
            reconnects: 0,
            first: r.time,
            last: r.time,
        });
        if r.kind == "reconnect" {
            g.reconnects += 1;
            reconnects += 1;
        } else {
            g.logons += 1;
            logons += 1;
        }
        g.first = g.first.min(r.time);
        g.last = g.last.max(r.time);
    }
    let mut groups: Vec<Agg> = groups.into_values().collect();
    groups.sort_by(|a, b| (b.logons + b.reconnects).cmp(&(a.logons + a.reconnects)).then(a.user.cmp(&b.user)));

    let period = format!("{} - {}", local(start), local(end));
    let subject = one_line(&format!("Weekly RDP Connection Report - {host}"), 200);
    let total = rows.len();

    let mut text = format!(
        "Weekly RDP Connection Report - {host}\r\nPeriod: {period}\r\n\r\nTotal connections: {total}\r\nNew logins: {logons}\r\nReconnections: {reconnects}\r\nDistinct users: {}\r\nDistinct source IPs: {}\r\n\r\n",
        users.len(),
        ips.len()
    );
    let mut html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>{STYLE}</style></head><body>\
         <h2>Weekly RDP Connection Report - {}</h2><p>Period: {}</p>\
         <table><tr><th>Total connections</th><td>{total}</td></tr><tr><th>New logins</th><td>{logons}</td></tr>\
         <tr><th>Reconnections</th><td>{reconnects}</td></tr><tr><th>Distinct users</th><td>{}</td></tr>\
         <tr><th>Distinct source IPs</th><td>{}</td></tr></table>",
        html_escape(host),
        html_escape(&period),
        users.len(),
        ips.len()
    );
    if extra.failed.0 > 0 {
        let f = format!("Failed logons: {} from {} source IP(s)", extra.failed.0, extra.failed.1);
        text.push_str(&format!("{f}\r\n\r\n"));
        html.push_str(&format!("<p>{}</p>", html_escape(&f)));
    }
    if total == 0 {
        text.push_str("No RDP connections were recorded in this period.\r\n");
        html.push_str("<p>No RDP connections were recorded in this period.</p>");
    } else {
        html.push_str("<h2 style=\"margin-top:18px\">By user and source IP</h2><table><tr><th>User</th><th>Source IP</th><th>Logins</th><th>Reconnections</th><th>First seen</th><th>Last seen</th></tr>");
        text.push_str("By user and source IP:\r\n");
        for g in &groups {
            text.push_str(&format!(
                "  {} from {}: {} login(s), {} reconnection(s), first {}, last {}\r\n",
                g.user, g.ip, g.logons, g.reconnects, local(g.first), local(g.last)
            ));
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&g.user), html_escape(&g.ip), g.logons, g.reconnects, html_escape(&local(g.first)), html_escape(&local(g.last))
            ));
        }
        html.push_str("</table>");
        const MAX_ROWS: usize = 500;
        html.push_str("<h2 style=\"margin-top:18px\">All connections</h2><table><tr><th>Time</th><th>Type</th><th>User</th><th>Source IP</th></tr>");
        text.push_str("\r\nAll connections:\r\n");
        for r in rows.iter().rev().take(MAX_ROWS) {
            let kind = if r.kind == "reconnect" { "Reconnection" } else { "New login" };
            let user = if r.domain.is_empty() { r.user.clone() } else { format!("{}\\{}", r.domain, r.user) };
            text.push_str(&format!("  {}  {:<12}  {}  {}\r\n", local(r.time), kind, user, r.ip));
            html.push_str(&format!(
                "<tr><td>{}</td><td>{kind}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&local(r.time)), html_escape(&user), html_escape(&r.ip)
            ));
        }
        html.push_str("</table>");
        if rows.len() > MAX_ROWS {
            let more = format!("{} older connections are not listed individually.", rows.len() - MAX_ROWS);
            text.push_str(&format!("  ... {more}\r\n"));
            html.push_str(&format!("<p class=\"muted\">{more}</p>"));
        }
    }
    if !extra.shares.is_empty() {
        html.push_str("<h2 style=\"margin-top:18px\">File share access</h2><table><tr><th>Type</th><th>User</th><th>Source IP</th><th>Share</th><th>Count</th></tr>");
        text.push_str("\r\nFile share access:\r\n");
        for s in &extra.shares {
            let kind = if s.kind == "share_denied" { "Denied" } else { "Access" };
            let user = if s.domain.is_empty() { s.user.clone() } else { format!("{}\\{}", s.domain, s.user) };
            text.push_str(&format!("  {kind:<7} {user} from {} to {}: {}\r\n", s.ip, s.share, s.count));
            html.push_str(&format!(
                "<tr><td>{kind}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&user), html_escape(&s.ip), html_escape(&s.share), s.count
            ));
        }
        html.push_str("</table>");
    }
    html.push_str(&format!("<p class=\"muted\">Generated by RDP Monitor {}.</p></body></html>", rdpmon_core::VERSION));
    Message { subject, text, html }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::EventRef;

    fn cfg() -> Config {
        let mut c = Config::default();
        c.smtp.host = "mail.example.com".into();
        c.smtp.from = "a@example.com".into();
        c.smtp.to = vec!["b@example.com".into()];
        c
    }

    fn conn(kind: Signal, t: DateTime<Utc>) -> Connection {
        Connection {
            kind,
            time: t,
            user: "jdoe".into(),
            domain: "CORP".into(),
            ip: "203.0.113.10".into(),
            session_id: None,
            event_ids: vec![4624],
            refs: vec![EventRef { channel: "Security".into(), record_id: 1, time: t }],
            ..Default::default()
        }
    }

    #[test]
    fn cooldown_policy() {
        let c = cfg();
        let t = Utc::now();
        assert_eq!(decide(&conn(Signal::NewLogon, t), &c, None), ST_QUEUED);
        assert_eq!(decide(&conn(Signal::NewLogon, t), &c, Some(t - Duration::minutes(5))), ST_COOLDOWN);
        assert_eq!(decide(&conn(Signal::NewLogon, t), &c, Some(t - Duration::minutes(16))), ST_QUEUED);
        let mut every = c.clone();
        every.notifications.cooldown_minutes = 0;
        assert_eq!(decide(&conn(Signal::NewLogon, t), &every, Some(t)), ST_QUEUED);
    }

    #[test]
    fn notification_types_and_smtp() {
        let mut c = cfg();
        c.notifications.notify_reconnects = false;
        let t = Utc::now();
        assert_eq!(decide(&conn(Signal::Reconnect, t), &c, None), ST_DISABLED);
        assert_eq!(decide(&conn(Signal::Disconnect, t), &c, None), ST_NA);
        assert_eq!(decide(&conn(Signal::NewLogon, t), &Config::default(), None), ST_NO_SMTP);
    }

    #[test]
    fn alert_rendering_escapes_and_sanitizes() {
        let mut c = cfg();
        c.notifications.subject_format = "{type}: {user} from {ip} on {host}".into();
        let mut x = conn(Signal::Reconnect, Utc::now());
        x.user = "<script>\r\nBcc: evil".into();
        let m = alert_message(&x, "PC01", &AlertContext { source_host: Some("ITMOSHE.corp.example".into()), ..Default::default() }, &c, true);
        assert!(!m.subject.contains('\n') && !m.subject.contains('\r'));
        assert!(m.subject.starts_with("Reconnection: "));
        assert!(m.html.contains("&lt;script&gt;") && !m.html.contains("<script>"));
        assert!(m.text.contains("Source IP:") && m.text.contains("recovered"));
        assert!(m.text.contains("Source hostname:   ITMOSHE.corp.example"));
        let unresolved = alert_message(&x, "PC01", &AlertContext::default(), &c, false);
        assert!(unresolved.html.contains("<th>Source hostname</th><td>could not be resolved</td>"));
        assert!(!unresolved.text.contains("Other addresses seen"));
        assert!(unresolved.text.contains("Client workstation (reported): not reported"));
        x.client_name = "<b>x</b>".into();
        let named = alert_message(&x, "PC01", &AlertContext::default(), &c, false);
        assert!(named.html.contains("<th>Client workstation (reported)</th><td>&lt;b&gt;x&lt;/b&gt;</td>"));
        assert!(named.text.contains("Client workstation (reported): <b>x</b>"));
        let order = |m: &str| ["Source IP", "Source hostname", "Client workstation (reported)"].map(|k| m.find(k).unwrap());
        let o = order(&named.text);
        assert!(o[0] < o[1] && o[1] < o[2], "row order");
        x.other_ips = vec!["10.0.0.1".into()];
        assert!(alert_message(&x, "PC01", &AlertContext::default(), &c, false).html.contains("<th>Other addresses seen</th><td>10.0.0.1</td>"));
    }

    #[test]
    fn failed_logon_policy_and_rendering() {
        use crate::failed::{Attempt, Burst};
        let mut c = cfg();
        let t = Utc::now();
        assert_eq!(decide_failed(&c, t, None), ST_DISABLED, "opt-in");
        c.failed_logons.enabled = true;
        assert_eq!(decide_failed(&c, t, None), ST_QUEUED);
        assert_eq!(decide_failed(&c, t, Some(t - Duration::minutes(10))), ST_COOLDOWN);
        c.notifications.cooldown_minutes = 0;
        assert_eq!(decide_failed(&c, t, Some(t - Duration::minutes(2))), ST_COOLDOWN, "never more than once per window");
        let at = |u: &str, s: &str| Attempt { time: t, user: u.into(), logon_type: "3".into(), status: s.into() };
        let b = Burst {
            ip: "198.51.100.7".into(),
            window_minutes: 5,
            attempts: vec![at(r"CORP\<script>", "0xc000006a"), at(r"CORP\<script>", "0xc000006a"), at("root", "0xc0000064"), at("", "0xc0000064"), at("admin", "0xc000006a")],
        };
        let m = failed_message(&b, "PC01", Some("kali.example"), &c, false);
        assert!(m.subject.contains("5 attempts from 198.51.100.7"));
        assert!(m.text.contains("5 within 5 minutes"));
        assert!(m.text.contains("wrong password (3)") && m.text.contains("unknown user name (2)"));
        assert!(m.text.contains(r"CORP\<script> (2)") && m.text.contains("(none) (1)"));
        assert!(m.html.contains("&lt;script&gt;") && !m.html.contains("<script>"));
        assert!(m.text.contains("kali.example"));
    }

    #[test]
    fn share_policy_filters_and_rendering() {
        let mut c = cfg();
        let t = Utc::now();
        let mut x = conn(Signal::ShareAccess, t);
        x.share = r"\\*\C$".into();
        x.event_ids = vec![5140];
        assert_eq!(decide_share(&x, &c, None), ST_DISABLED, "opt-in");
        c.smb.enabled = true;
        assert_eq!(decide_share(&x, &c, None), ST_QUEUED);
        assert_eq!(decide_share(&x, &c, Some(t - Duration::minutes(5))), ST_COOLDOWN);
        c.smb.exclude_shares = vec!["c$".into()];
        assert_eq!(decide_share(&x, &c, None), ST_EXCLUDED, "exclude list is case-insensitive");
        c.smb.exclude_shares.clear();
        c.smb.admin_shares_only = true;
        let mut regular = x.clone();
        regular.share = r"\\*\Finance".into();
        assert_eq!(decide_share(&regular, &c, None), ST_EXCLUDED);
        assert_eq!(decide_share(&x, &c, None), ST_QUEUED);
        c.smb.notify_success = false;
        assert_eq!(decide_share(&x, &c, None), ST_DISABLED);
        let mut d = regular.clone();
        d.kind = Signal::ShareDenied;
        d.path = "<b>salaries</b>.xlsx".into();
        d.event_ids = vec![5145];
        c.smb.admin_shares_only = false;
        assert_eq!(decide_share(&d, &c, None), ST_QUEUED);
        let m = share_message(&d, "PC01", Some("itmoshe.corp.local"), &c, false);
        assert!(m.subject.starts_with("SHARE DENIED: ") && m.subject.contains(" to Finance on PC01"), "{}", m.subject);
        assert!(m.html.contains(r"<th>Share</th><td>\\*\Finance</td>"));
        assert!(m.html.contains("<th>Path</th><td>&lt;b&gt;salaries&lt;/b&gt;.xlsx</td>"));
        assert!(m.text.contains("Share access denied") && m.text.contains("itmoshe.corp.local"));
        assert!(!share_message(&x, "PC01", None, &c, false).text.contains("Path:"));
        assert_eq!(share_name(r"\\*\ADMIN$"), "ADMIN$");
    }

    #[test]
    fn network_classification() {
        let none: Vec<String> = Vec::new();
        assert_eq!(network_class("10.10.1.111", &none), "Internal");
        assert_eq!(network_class("172.16.5.1", &none), "Internal");
        assert_eq!(network_class("192.168.1.1", &none), "Internal");
        assert_eq!(network_class("100.64.0.1", &none), "Internal");
        assert_eq!(network_class("169.254.1.1", &none), "Internal");
        assert_eq!(network_class("fd12:3456::1", &none), "Internal");
        assert_eq!(network_class("fe80::1", &none), "Internal");
        assert_eq!(network_class("8.8.8.8", &none), "External");
        assert_eq!(network_class("100.128.0.1", &none), "External");
        assert_eq!(network_class("2001:4860::8888", &none), "External");
        assert_eq!(network_class("::ffff:10.0.0.1", &none), "Internal");
        assert_eq!(network_class("127.0.0.1", &none), "Loopback");
        assert_eq!(network_class("::1", &none), "Loopback");
        assert_eq!(network_class("weird-addr", &none), "Unknown");
        assert_eq!(network_class("203.0.113.10", &["203.0.113.0/24".to_string()]), "Internal");
    }

    #[test]
    fn business_hours_boundaries() {
        let mut c = cfg();
        let at = |d: u32, h: u32, m: u32| Local.with_ymd_and_hms(2026, 11, d, h, m, 0).unwrap().with_timezone(&Utc);
        assert_eq!(outside_business_hours(&c, at(25, 3, 0)), None, "not configured");
        c.notifications.business_hours = "08:00-19:00".into();
        // Wednesday 2026-11-25 (default days: Sunday-Thursday)
        assert_eq!(outside_business_hours(&c, at(25, 7, 59)), Some(true));
        assert_eq!(outside_business_hours(&c, at(25, 8, 0)), Some(false));
        assert_eq!(outside_business_hours(&c, at(25, 18, 59)), Some(false));
        assert_eq!(outside_business_hours(&c, at(25, 19, 0)), Some(true));
        // Friday 2026-11-27 and Sunday 2026-11-22
        assert_eq!(outside_business_hours(&c, at(27, 10, 0)), Some(true));
        assert_eq!(outside_business_hours(&c, at(22, 10, 0)), Some(false));
    }

    #[test]
    fn context_rows_in_alert() {
        let mut c = cfg();
        let mut x = conn(Signal::NewLogon, Local.with_ymd_and_hms(2026, 11, 27, 23, 0, 0).unwrap().with_timezone(&Utc));
        x.ip = "8.8.8.8".into();
        let ctx = AlertContext { first_seen: Some("First connection from <this> IP".into()), ..Default::default() };
        let plain = alert_message(&x, "PC01", &AlertContext::default(), &c, false);
        assert!(plain.text.contains("Source network:    External"));
        assert!(!plain.text.contains("First seen") && !plain.text.contains("business hours"));
        c.notifications.business_hours = "08:00-19:00".into();
        let m = alert_message(&x, "PC01", &ctx, &c, false);
        assert!(m.html.contains("<th>First seen</th><td>First connection from &lt;this&gt; IP</td>"));
        assert!(m.text.contains("Outside business hours: Yes (outside business hours)"));
        let order = ["Connection type", "Source network", "First seen", "Outside business hours", "Date and time"].map(|k| m.text.find(k).unwrap());
        assert!(order.windows(2).all(|w| w[0] < w[1]), "rows follow Connection type");
        assert_eq!(decide(&x, &c, None), ST_QUEUED, "decision unchanged");
        assert_eq!(first_seen_text(&crate::db::FirstSeen::NewUser), "First connection by this user");
    }

    #[test]
    fn disconnect_and_logoff_notifications() {
        let mut c = cfg();
        let t = Utc::now();
        assert_eq!(decide(&conn(Signal::Disconnect, t), &c, None), ST_NA, "off by default, history only as before");
        assert_eq!(decide(&conn(Signal::Logoff, t), &c, None), ST_NA);
        c.notifications.notify_disconnects = true;
        c.notifications.notify_logoffs = true;
        assert_eq!(decide(&conn(Signal::Disconnect, t), &c, None), ST_QUEUED);
        assert_eq!(decide(&conn(Signal::Logoff, t), &c, Some(t - Duration::minutes(3))), ST_COOLDOWN);
        assert_eq!(decide(&conn(Signal::NewLogon, t), &c, None), ST_QUEUED, "logon alerts unchanged");
        let mut d = conn(Signal::Disconnect, t);
        d.session_id = Some(2);
        let ctx = AlertContext { session_start: Some(t - Duration::minutes(72)), ..Default::default() };
        let m = alert_message(&d, "PC01", &ctx, &c, false);
        assert!(m.text.starts_with("Remote Desktop session ended"));
        assert!(m.subject.starts_with("RDP Disconnection: jdoe from 203.0.113.10"));
        assert!(m.text.contains("Duration:          1 h 12 min"), "{}", m.text);
        assert!(m.text.contains("Session start:") && m.text.contains("Session end:"));
        let mut l = conn(Signal::Logoff, t);
        l.ip.clear();
        let m = alert_message(&l, "PC01", &AlertContext::default(), &c, false);
        assert!(m.text.contains("Duration:          unknown") && m.text.contains("Source IP:         not available"));
        assert!(!alert_message(&conn(Signal::NewLogon, t), "PC01", &AlertContext::default(), &c, false).text.contains("Duration"));
        assert_eq!(duration_text(Duration::seconds(30)), "less than 1 min");
        assert_eq!(duration_text(Duration::minutes(45)), "45 min");
        assert_eq!(duration_text(Duration::minutes(60 * 26 + 5)), "1 d 2 h 5 min");
    }

    fn hb(channels: Vec<ChannelStatus>, oldest: Option<DateTime<Utc>>) -> HeartbeatInfo {
        let now = Utc::now();
        HeartbeatInfo {
            host: "PC01".into(),
            uptime: Duration::minutes(75),
            channels,
            connections_24h: 3,
            pending: oldest.map_or(0, |_| 2),
            oldest_pending: oldest,
            last_error: None,
            now,
        }
    }

    #[test]
    fn heartbeat_ok_and_warning() {
        let ok = |n: &str| ChannelStatus { name: n.into(), state: "active".into(), detail: "continuing".into(), warnings: vec![] };
        let m = heartbeat_message(&hb(vec![ok("Security"), ok("LSM")], None));
        assert_eq!(m.subject, "RDP Monitor heartbeat: PC01 OK");
        assert!(m.text.contains("Running for:") && m.text.contains("1 h 15 min"));
        assert!(m.text.contains("RDP connections (24 h): 3"));
        let err = ChannelStatus { name: "Security".into(), state: "error".into(), detail: "access <denied>".into(), warnings: vec![] };
        let w = heartbeat_message(&hb(vec![err, ok("LSM")], None));
        assert!(w.subject.ends_with("WARNING"));
        assert!(w.text.contains("Problem 1: Security log is not being read (error)"));
        assert!(w.html.contains("access &lt;denied&gt;"));
        let queued = heartbeat_message(&hb(vec![ok("Security")], Some(Utc::now() - Duration::hours(2))));
        assert!(queued.subject.ends_with("WARNING") && queued.text.contains("waiting in the queue"));
        assert!(heartbeat_message(&hb(vec![ok("Security")], Some(Utc::now() - Duration::minutes(5)))).subject.ends_with("OK"));
        let audit = ChannelStatus {
            name: "Security".into(),
            state: "active".into(),
            detail: "continuing".into(),
            warnings: vec!["No shared folder access emails will be sent".into()],
        };
        let a = heartbeat_message(&hb(vec![audit, ok("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")], None));
        assert!(a.subject.ends_with("WARNING"));
        assert!(a.text.contains("WARNING - 1 problem, see below"));
        assert!(a.text.contains("Security log: reading [1 problem] - continuing"));
        assert!(a.html.contains("<br>Session Manager log: reading - continuing"), "one line per log");
        assert!(a.text.contains("Problem 1: Security log: No shared folder access emails will be sent"));
        assert!(heartbeat_message(&hb(vec![], None)).subject.ends_with("WARNING"));
    }

    #[test]
    fn recovery_summary_rendering() {
        let t = Utc::now();
        let m = recovery_message("PC01", t - Duration::minutes(90), t, 4, 1, 0);
        assert!(m.subject.contains("delivery restored on PC01"));
        assert!(m.text.contains("Delayed notifications: 4") && m.text.contains("Dropped (queue full): 1"));
        assert!(m.text.contains("1 h 30 min") && m.text.contains("were lost"));
    }

    #[test]
    fn daily_schedule_across_the_year() {
        // Every day of the year, including both DST changes of the local
        // time zone: exactly one slot per day, at the configured time.
        let mut day = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        while day.year() == 2026 {
            let noon = slot_on(day, 12, 0).unwrap();
            let last = last_daily_slot("08:00", noon).unwrap();
            assert_eq!(last.date_naive(), day);
            assert_eq!((last.hour(), last.minute()), (8, 0));
            let next = next_daily_slot("08:00", noon).unwrap();
            assert_eq!(next.date_naive(), day.succ_opt().unwrap(), "next slot is tomorrow");
            let early = slot_on(day, 7, 0).unwrap();
            assert_eq!(next_daily_slot("08:00", early).unwrap(), last, "before 08:00 the next slot is today");
            assert_eq!(last_daily_slot("08:00", early).unwrap().date_naive(), day.pred_opt().unwrap());
            day = day.succ_opt().unwrap();
        }
        assert_eq!(last_daily_slot("8am", Local::now()), None);
    }

    #[test]
    fn report_aggregates() {
        let t = Utc::now();
        let row = |u: &str, ip: &str, k: &str, mins: i64| ConnRow { time: t - Duration::minutes(mins), kind: k.into(), user: u.into(), domain: "CORP".into(), ip: ip.into() };
        let rows = vec![row("jdoe", "1.1.1.1", "logon", 50), row("jdoe", "1.1.1.1", "reconnect", 40), row("asmith", "2.2.2.2", "logon", 30)];
        let m = report_message(&rows, &ReportExtra::default(), "PC01", t - Duration::days(7), t);
        assert!(m.text.contains("Total connections: 3"));
        assert!(m.text.contains("New logins: 2") && m.text.contains("Reconnections: 1"));
        assert!(m.text.contains("Distinct users: 2"));
        assert!(m.html.contains("CORP\\jdoe"));
        let empty = report_message(&[], &ReportExtra::default(), "PC01", t - Duration::days(7), t);
        assert!(empty.text.contains("No RDP connections"));
        assert!(!empty.text.contains("Failed logons"));
        let failed = report_message(&[], &ReportExtra { failed: (12, 2), ..Default::default() }, "PC01", t - Duration::days(7), t);
        assert!(failed.text.contains("Failed logons: 12 from 2 source IP(s)"));
        assert!(!failed.text.contains("File share access"));
        let share = ShareRow { kind: "share".into(), user: "<b>x</b>".into(), domain: "CORP".into(), ip: "10.0.0.5".into(), share: r"\\*\C$".into(), count: 3 };
        let shares = report_message(&[], &ReportExtra { shares: vec![share], ..Default::default() }, "PC01", t - Duration::days(7), t);
        assert!(shares.text.contains(r"Access  CORP\<b>x</b> from 10.0.0.5 to \\*\C$: 3"));
        assert!(shares.html.contains("&lt;b&gt;x&lt;/b&gt;"));
    }

    #[test]
    fn report_schedule() {
        let r = ReportConfig { day: "monday".into(), time: "08:00".into(), ..Default::default() };
        // Wednesday 2026-11-25 10:00 local -> last slot Monday 2026-11-23 08:00
        let now = Local.with_ymd_and_hms(2026, 11, 25, 10, 0, 0).unwrap();
        let last = last_report_slot(&r, now).unwrap();
        assert_eq!(last.format("%Y-%m-%d %H:%M").to_string(), "2026-11-23 08:00");
        let next = next_report_slot(&r, now).unwrap();
        assert_eq!(next.format("%Y-%m-%d %H:%M").to_string(), "2026-11-30 08:00");
        // Monday 07:00 -> previous Monday
        let mon_early = Local.with_ymd_and_hms(2026, 11, 23, 7, 0, 0).unwrap();
        assert_eq!(last_report_slot(&r, mon_early).unwrap().format("%Y-%m-%d").to_string(), "2026-11-16");
        assert_eq!(next_report_slot(&r, mon_early).unwrap().format("%Y-%m-%d %H:%M").to_string(), "2026-11-23 08:00");
    }
}
