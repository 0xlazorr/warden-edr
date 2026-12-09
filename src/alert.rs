use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sanitize::sanitize_untrusted_text;

const MAX_RULE_ID_LEN: usize = 64;
const MAX_TITLE_LEN: usize = 256;
const MAX_PROCESS_NAME_LEN: usize = 256;
const MAX_DETAILS_LEN: usize = 2048;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdrAlert {
    pub timestamp: u64,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub details: String,
}

impl EdrAlert {
    pub fn new(
        rule_id: &str,
        title: &str,
        severity: Severity,
        pid: Option<u32>,
        process_name: Option<String>,
        details: &str,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            timestamp: ts,
            rule_id: sanitize_untrusted_text(rule_id, MAX_RULE_ID_LEN),
            title: sanitize_untrusted_text(title, MAX_TITLE_LEN),
            severity,
            pid,
            process_name: process_name
                .map(|name| sanitize_untrusted_text(&name, MAX_PROCESS_NAME_LEN)),
            details: sanitize_untrusted_text(details, MAX_DETAILS_LEN),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alert_sanitizes_control_sequences() {
        let alert = EdrAlert::new(
            "EDR-MEM-001",
            "Suspicious\x1b[31mTitle",
            Severity::Critical,
            Some(42),
            Some("evil\nproc".to_string()),
            "line1\r\nline2\x1b]52;c;abc\x07",
        );

        assert!(!alert.title.contains('\x1b'));
        assert!(!alert.details.contains('\r'));
        assert!(!alert.details.contains('\n'));
        assert!(!alert.details.contains('\x1b'));
        assert_eq!(alert.process_name.as_deref(), Some("evil\\nproc"));
        assert!(Severity::Critical > Severity::High);
    }
}
