use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::alert::{EdrAlert, Severity};
use crate::fim::{FileBaseline, FimEngine, FimStateError, FimVerificationState};
use crate::process::{ProcessScanSummary, ProcessScanner};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineAuditState {
    Idle,
    AuditingProcesses,
    AuditingFim,
    CompletedClean,
    CompletedWithAlerts,
    Failed,
}

impl Default for EngineAuditState {
    fn default() -> Self {
        EngineAuditState::Idle
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineStateError {
    #[error("invalid engine audit state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: EngineAuditState,
        to: EngineAuditState,
    },
}

impl EngineAuditState {
    /// Exhaustive transition table for core EDR audit sessions.
    pub fn can_transition_to(self, next: EngineAuditState) -> bool {
        matches!(
            (self, next),
            (EngineAuditState::Idle, EngineAuditState::AuditingProcesses)
                | (EngineAuditState::Idle, EngineAuditState::AuditingFim)
                | (
                    EngineAuditState::AuditingProcesses,
                    EngineAuditState::CompletedClean
                )
                | (
                    EngineAuditState::AuditingProcesses,
                    EngineAuditState::CompletedWithAlerts
                )
                | (EngineAuditState::AuditingProcesses, EngineAuditState::Failed)
                | (
                    EngineAuditState::AuditingFim,
                    EngineAuditState::CompletedClean
                )
                | (
                    EngineAuditState::AuditingFim,
                    EngineAuditState::CompletedWithAlerts
                )
                | (EngineAuditState::AuditingFim, EngineAuditState::Failed)
                | (EngineAuditState::CompletedClean, EngineAuditState::Idle)
                | (
                    EngineAuditState::CompletedWithAlerts,
                    EngineAuditState::Idle
                )
                | (EngineAuditState::Failed, EngineAuditState::Idle)
        )
    }

    pub fn transition(self, next: EngineAuditState) -> Result<EngineAuditState, EngineStateError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(EngineStateError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAuditReport {
    pub state: EngineAuditState,
    pub alerts: Vec<EdrAlert>,
    pub scan_summary: ProcessScanSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FimAuditReport {
    pub state: EngineAuditState,
    pub fim_state: FimVerificationState,
    pub alerts: Vec<EdrAlert>,
}

pub struct WardenEngine;

impl WardenEngine {
    pub fn audit_system_processes() -> Vec<EdrAlert> {
        Self::audit_system_processes_with_report().alerts
    }

    pub fn audit_system_processes_with_report() -> ProcessAuditReport {
        let mut engine_state = EngineAuditState::Idle;
        engine_state = engine_state
            .transition(EngineAuditState::AuditingProcesses)
            .unwrap_or(EngineAuditState::Failed);

        let scan_summary = ProcessScanner::scan_all_processes_with_summary();
        let mut alerts = Vec::with_capacity(scan_summary.anomalies.len());

        for proc in &scan_summary.anomalies {
            alerts.push(EdrAlert::new(
                "EDR-MEM-001",
                "Unbacked RWX Memory Mapping (Possible Shellcode/Injection)",
                Severity::Critical,
                Some(proc.pid),
                Some(proc.name.clone()),
                &format!(
                    "Process '{}' (PID {}) contains {} unbacked RWX memory page(s). Command line: {}",
                    proc.name,
                    proc.pid,
                    proc.suspicious_mappings.len(),
                    proc.cmdline
                ),
            ));
        }

        let next_state = if alerts.is_empty() {
            EngineAuditState::CompletedClean
        } else {
            EngineAuditState::CompletedWithAlerts
        };
        engine_state = engine_state
            .transition(next_state)
            .unwrap_or(EngineAuditState::Failed);

        ProcessAuditReport {
            state: engine_state,
            alerts,
            scan_summary,
        }
    }

    pub fn audit_fim_integrity(baseline: &FileBaseline) -> Vec<EdrAlert> {
        let mut engine_state = EngineAuditState::Idle;
        engine_state = engine_state
            .transition(EngineAuditState::AuditingFim)
            .unwrap_or(EngineAuditState::Failed);

        let diffs = FimEngine::verify_baseline(baseline);
        let alerts = Self::diffs_to_alerts(diffs);

        let next_state = if alerts.is_empty() {
            EngineAuditState::CompletedClean
        } else {
            EngineAuditState::CompletedWithAlerts
        };
        let _ = engine_state.transition(next_state);

        alerts
    }

    pub fn audit_fim_integrity_mut(
        baseline: &mut FileBaseline,
    ) -> Result<FimAuditReport, FimStateError> {
        let mut engine_state = EngineAuditState::Idle;
        engine_state = engine_state
            .transition(EngineAuditState::AuditingFim)
            .unwrap_or(EngineAuditState::Failed);

        let diffs = match FimEngine::verify_baseline_mut(baseline) {
            Ok(d) => d,
            Err(err) => {
                let _ = engine_state.transition(EngineAuditState::Failed);
                return Err(err);
            }
        };

        let alerts = Self::diffs_to_alerts(diffs);
        let next_state = if alerts.is_empty() {
            EngineAuditState::CompletedClean
        } else {
            EngineAuditState::CompletedWithAlerts
        };
        engine_state = engine_state
            .transition(next_state)
            .unwrap_or(EngineAuditState::Failed);

        Ok(FimAuditReport {
            state: engine_state,
            fim_state: baseline.state,
            alerts,
        })
    }

    fn diffs_to_alerts(diffs: Vec<(String, String)>) -> Vec<EdrAlert> {
        let mut alerts = Vec::with_capacity(diffs.len());
        for (path, reason) in diffs {
            alerts.push(EdrAlert::new(
                "EDR-FIM-002",
                "System File Integrity Violation",
                Severity::Critical,
                None,
                None,
                &format!("File '{}' failed baseline verification: {}", path, reason),
            ));
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_engine_audit_fsm_transitions() {
        assert_eq!(
            EngineAuditState::Idle.transition(EngineAuditState::AuditingProcesses),
            Ok(EngineAuditState::AuditingProcesses)
        );
        assert_eq!(
            EngineAuditState::AuditingProcesses.transition(EngineAuditState::CompletedClean),
            Ok(EngineAuditState::CompletedClean)
        );
        assert_eq!(
            EngineAuditState::CompletedClean.transition(EngineAuditState::Idle),
            Ok(EngineAuditState::Idle)
        );
        assert!(EngineAuditState::Idle
            .transition(EngineAuditState::CompletedClean)
            .is_err());
        assert!(EngineAuditState::AuditingProcesses
            .transition(EngineAuditState::AuditingFim)
            .is_err());
    }

    #[test]
    fn test_engine_fim_audit_mut_transitions_both_fsms() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "warden_engine_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        let target = dir.join("config.toml");
        fs::write(&target, b"mode = \"strict\"\n").expect("write target");

        let mut baseline = FimEngine::create_baseline(&[target.clone()]);
        let report = WardenEngine::audit_fim_integrity_mut(&mut baseline).expect("audit intact");
        assert_eq!(report.state, EngineAuditState::CompletedClean);
        assert_eq!(report.fim_state, FimVerificationState::VerifiedIntact);
        assert!(report.alerts.is_empty());

        fs::write(&target, b"mode = \"compromised\"\n").expect("tamper target");
        let report = WardenEngine::audit_fim_integrity_mut(&mut baseline).expect("audit tampered");
        assert_eq!(report.state, EngineAuditState::CompletedWithAlerts);
        assert_eq!(report.fim_state, FimVerificationState::Tampered);
        assert_eq!(report.alerts.len(), 1);
        assert_eq!(report.alerts[0].rule_id, "EDR-FIM-002");

        // Invalid stuck baseline state propagates error
        let mut invalid = FileBaseline {
            files: HashMap::new(),
            state: FimVerificationState::Validating,
        };
        assert!(WardenEngine::audit_fim_integrity_mut(&mut invalid).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
