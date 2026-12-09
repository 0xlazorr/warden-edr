use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read};
use std::path::Path;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sanitize::{sanitize_and_redact_cmdline, sanitize_untrusted_text, ZeroizingVec};

pub const MAX_SCANNED_PIDS: usize = 131_072;
pub const MAX_PROCESS_RESULTS: usize = 4_096;
pub const MAX_MAPS_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MAPS_LINES: usize = 131_072;
pub const MAX_MAP_LINE_BYTES: usize = 16_384;
pub const MAX_SUSPICIOUS_MAPPINGS_PER_PID: usize = 256;
pub const MAX_COMM_BYTES: u64 = 256;
pub const MAX_CMDLINE_BYTES: u64 = 4_096;

const MAX_COMM_LEN: usize = 256;
const MAX_CMDLINE_LEN: usize = 1_024;
const MAX_PATHNAME_LEN: usize = 512;
const MAX_EINTR_RETRIES: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessAuditState {
    Uninspected,
    InspectingMappings,
    Clean,
    Suspicious,
}

impl Default for ProcessAuditState {
    fn default() -> Self {
        ProcessAuditState::Uninspected
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProcessStateError {
    #[error("invalid process audit state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: ProcessAuditState,
        to: ProcessAuditState,
    },
}

impl ProcessAuditState {
    /// Exhaustive transition table for process memory auditing.
    pub fn can_transition_to(self, next: ProcessAuditState) -> bool {
        matches!(
            (self, next),
            (
                ProcessAuditState::Uninspected,
                ProcessAuditState::InspectingMappings
            ) | (
                ProcessAuditState::InspectingMappings,
                ProcessAuditState::Clean
            ) | (
                ProcessAuditState::InspectingMappings,
                ProcessAuditState::Suspicious
            ) | (
                ProcessAuditState::Clean,
                ProcessAuditState::InspectingMappings
            ) | (
                ProcessAuditState::Suspicious,
                ProcessAuditState::InspectingMappings
            )
        )
    }

    /// Transitions to `next` if permitted by the finite state machine.
    pub fn transition(
        self,
        next: ProcessAuditState,
    ) -> Result<ProcessAuditState, ProcessStateError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(ProcessStateError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub start_addr: u64,
    pub end_addr: u64,
    pub permissions: String,
    pub pathname: Option<String>,
    pub is_rwx: bool,
    pub is_anonymous: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub suspicious_mappings: Vec<MemoryRegion>,
    pub audit_state: ProcessAuditState,
}

impl ProcessInfo {
    pub fn transition_state(
        &mut self,
        next: ProcessAuditState,
    ) -> Result<ProcessAuditState, ProcessStateError> {
        let updated = self.audit_state.transition(next)?;
        self.audit_state = updated;
        Ok(updated)
    }

    pub fn is_suspicious(&self) -> bool {
        self.audit_state == ProcessAuditState::Suspicious
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessScanSummary {
    pub scanned_pids: usize,
    pub skipped_permission_denied: usize,
    pub skipped_unavailable: usize,
    pub truncated: bool,
    pub anomalies: Vec<ProcessInfo>,
}

enum ProcessInspectOutcome {
    Inspected(ProcessInfo),
    PermissionDenied,
    Unavailable,
}

pub struct ProcessScanner;

impl ProcessScanner {
    pub fn scan_all_processes() -> Vec<ProcessInfo> {
        Self::scan_all_processes_with_summary().anomalies
    }

    pub fn scan_all_processes_with_summary() -> ProcessScanSummary {
        Self::scan_proc_root_with_summary(Path::new("/proc"))
    }

    pub fn scan_proc_root_with_summary(proc_root: &Path) -> ProcessScanSummary {
        let mut summary = ProcessScanSummary {
            scanned_pids: 0,
            skipped_permission_denied: 0,
            skipped_unavailable: 0,
            truncated: false,
            anomalies: Vec::new(),
        };

        let entries = match fs::read_dir(proc_root) {
            Ok(e) => e,
            Err(e) => {
                if e.kind() == ErrorKind::PermissionDenied {
                    summary.skipped_permission_denied = 1;
                } else {
                    summary.skipped_unavailable = 1;
                }
                return summary;
            }
        };

        let mut seen_pids: usize = 0;

        for entry in entries.flatten() {
            let file_name = match entry.file_name().into_string() {
                Ok(name) => name,
                Err(_) => continue,
            };

            if !is_strict_pid_name(&file_name) {
                continue;
            }

            let pid = match file_name.parse::<u32>() {
                Ok(p) if p > 0 => p,
                _ => continue,
            };

            let is_dir = match entry.file_type() {
                Ok(ft) => ft.is_dir(),
                Err(_) => false,
            };
            if !is_dir {
                continue;
            }

            if seen_pids >= MAX_SCANNED_PIDS {
                summary.truncated = true;
                break;
            }
            seen_pids = seen_pids.saturating_add(1);

            match Self::inspect_pid_in_root_detailed(proc_root, pid) {
                ProcessInspectOutcome::Inspected(info) => {
                    summary.scanned_pids = summary.scanned_pids.saturating_add(1);
                    if info.is_suspicious() {
                        if summary.anomalies.len() >= MAX_PROCESS_RESULTS {
                            summary.truncated = true;
                            break;
                        }
                        summary.anomalies.push(info);
                    }
                }
                ProcessInspectOutcome::PermissionDenied => {
                    summary.skipped_permission_denied =
                        summary.skipped_permission_denied.saturating_add(1);
                }
                ProcessInspectOutcome::Unavailable => {
                    summary.skipped_unavailable = summary.skipped_unavailable.saturating_add(1);
                }
            }
        }

        summary
    }

    pub fn inspect_pid(pid: u32) -> Option<ProcessInfo> {
        if pid == 0 {
            return None;
        }
        match Self::inspect_pid_in_root_detailed(Path::new("/proc"), pid) {
            ProcessInspectOutcome::Inspected(info) => Some(info),
            ProcessInspectOutcome::PermissionDenied | ProcessInspectOutcome::Unavailable => None,
        }
    }

    fn inspect_pid_in_root_detailed(proc_root: &Path, pid: u32) -> ProcessInspectOutcome {
        let mut state = ProcessAuditState::Uninspected;
        state = match state.transition(ProcessAuditState::InspectingMappings) {
            Ok(s) => s,
            Err(_) => return ProcessInspectOutcome::Unavailable,
        };

        let pid_dir = proc_root.join(pid.to_string());
        let maps_path = pid_dir.join("maps");

        let maps_file = match open_proc_regular_file(&maps_path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return ProcessInspectOutcome::PermissionDenied;
            }
            Err(_) => return ProcessInspectOutcome::Unavailable,
        };

        let mut reader = BufReader::new(maps_file.take(MAX_MAPS_BYTES));
        let mut line_buf: Vec<u8> = Vec::new();
        let mut suspicious: Vec<MemoryRegion> = Vec::new();
        let mut lines_read: usize = 0;

        loop {
            if lines_read >= MAX_MAPS_LINES {
                break;
            }

            match read_bounded_line(&mut reader, &mut line_buf, MAX_MAP_LINE_BYTES) {
                Ok(Some(_line_truncated)) => {
                    lines_read = lines_read.saturating_add(1);
                    let line_lossy = String::from_utf8_lossy(&line_buf);
                    if let Some(region) = Self::parse_maps_line(line_lossy.as_ref()) {
                        // Threat pattern: writable+executable mapping without a backing disk file
                        if region.is_rwx && region.is_anonymous {
                            if suspicious.len() < MAX_SUSPICIOUS_MAPPINGS_PER_PID {
                                suspicious.push(region);
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    return ProcessInspectOutcome::PermissionDenied;
                }
                Err(_) => return ProcessInspectOutcome::Unavailable,
            }
        }

        let next_state = if suspicious.is_empty() {
            ProcessAuditState::Clean
        } else {
            ProcessAuditState::Suspicious
        };

        state = match state.transition(next_state) {
            Ok(s) => s,
            Err(_) => return ProcessInspectOutcome::Unavailable,
        };

        let comm_path = pid_dir.join("comm");
        let cmdline_path = pid_dir.join("cmdline");

        let name = read_proc_comm(&comm_path);
        let cmdline = read_proc_cmdline(&cmdline_path);

        ProcessInspectOutcome::Inspected(ProcessInfo {
            pid,
            name,
            cmdline,
            suspicious_mappings: suspicious,
            audit_state: state,
        })
    }

    /// Parses a single `/proc/[pid]/maps` line into a structured `MemoryRegion`.
    /// Rejects malformed lines, detects both `rwx*` and `-wx*` (W^X violations),
    /// and classifies anonymous, heap, stack, named-anon, memfd, and deleted
    /// mappings as unbacked (`is_anonymous = true`).
    pub fn parse_maps_line(line: &str) -> Option<MemoryRegion> {
        let rest = line.trim_start();
        if rest.is_empty() {
            return None;
        }

        let (addr_range, rest) = split_next_token(rest)?;
        let (perms, rest) = split_next_token(rest)?;
        let (_offset, rest) = split_next_token(rest)?;
        let (_dev, rest) = split_next_token(rest)?;
        let (inode, rest) = split_next_token(rest)?;

        let (start_hex, end_hex) = addr_range.split_once('-')?;
        let start_addr = u64::from_str_radix(start_hex, 16).ok()?;
        let end_addr = u64::from_str_radix(end_hex, 16).ok()?;
        if end_addr < start_addr {
            return None;
        }

        let perm_bytes = perms.as_bytes();
        if perm_bytes.len() != 4 {
            return None;
        }
        let valid_perms = (perm_bytes[0] == b'r' || perm_bytes[0] == b'-')
            && (perm_bytes[1] == b'w' || perm_bytes[1] == b'-')
            && (perm_bytes[2] == b'x' || perm_bytes[2] == b'-')
            && (perm_bytes[3] == b'p' || perm_bytes[3] == b's');
        if !valid_perms {
            return None;
        }

        // Flag any simultaneous write+execute mapping (`rwxp`, `rwxs`, `-wxp`, `-wxs`).
        let is_rwx = perm_bytes[1] == b'w' && perm_bytes[2] == b'x';

        let raw_pathname = rest.trim();
        let has_zero_inode = inode == "0";
        let is_unbacked_path = match raw_pathname {
            "" => true,
            p => {
                p == "[heap]"
                    || p == "[stack]"
                    || p.starts_with("[stack:")
                    || p.starts_with("[anon:")
                    || p.starts_with("[anon_shmem:")
                    || p.starts_with("/memfd:")
                    || p.starts_with("anon_inode:")
                    || p.starts_with("/dev/zero")
                    || p.ends_with(" (deleted)")
            }
        };
        let is_anonymous = has_zero_inode || is_unbacked_path;

        let pathname = if raw_pathname.is_empty() {
            None
        } else {
            Some(sanitize_untrusted_text(raw_pathname, MAX_PATHNAME_LEN))
        };

        Some(MemoryRegion {
            start_addr,
            end_addr,
            permissions: perms.to_string(),
            pathname,
            is_rwx,
            is_anonymous,
        })
    }
}

fn is_strict_pid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

fn split_next_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

fn open_proc_regular_file(path: &Path) -> io::Result<File> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "proc entry is not a regular file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x800)
        opts.custom_flags(0x20000 | 0x800);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x10000) | O_NONBLOCK (0x800)
        opts.custom_flags(0x10000 | 0x800);
    }

    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "proc entry changed to non-regular file",
        ));
    }
    Ok(file)
}

fn read_bounded_into(mut reader: impl Read, out: &mut Vec<u8>, max_bytes: usize) -> io::Result<()> {
    out.clear();
    let mut chunk = [0u8; 1024];
    let mut interrupts: u32 = 0;

    while out.len() < max_bytes {
        let remaining = max_bytes - out.len();
        let to_read = remaining.min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                interrupts = 0;
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                interrupts = interrupts.saturating_add(1);
                if interrupts > MAX_EINTR_RETRIES {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }

    Ok(())
}

fn read_proc_comm(path: &Path) -> String {
    let file = match open_proc_regular_file(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };

    let mut buf = Vec::with_capacity(MAX_COMM_BYTES as usize);
    if read_bounded_into(file.take(MAX_COMM_BYTES), &mut buf, MAX_COMM_BYTES as usize).is_err() {
        return String::new();
    }

    let lossy = String::from_utf8_lossy(&buf);
    sanitize_untrusted_text(lossy.trim(), MAX_COMM_LEN)
}

fn read_proc_cmdline(path: &Path) -> String {
    let file = match open_proc_regular_file(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };

    // Pre-allocate exact max capacity so raw cmdline bytes never reallocate and
    // are completely zeroized on drop.
    let mut raw = ZeroizingVec::with_capacity(MAX_CMDLINE_BYTES as usize);
    if read_bounded_into(
        file.take(MAX_CMDLINE_BYTES),
        raw.as_mut_vec(),
        MAX_CMDLINE_BYTES as usize,
    )
    .is_err()
    {
        return String::new();
    }

    sanitize_and_redact_cmdline(raw.as_slice(), MAX_CMDLINE_LEN)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
) -> io::Result<Option<bool>> {
    out.clear();
    let mut truncated = false;
    let mut saw_any = false;
    let mut interrupts: u32 = 0;

    loop {
        let (consumed, found_newline, reached_eof) = {
            let available = match reader.fill_buf() {
                Ok(buf) => {
                    interrupts = 0;
                    buf
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    interrupts = interrupts.saturating_add(1);
                    if interrupts > MAX_EINTR_RETRIES {
                        return Err(e);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            if available.is_empty() {
                (0, false, true)
            } else {
                saw_any = true;
                let (take_len, found_nl) = match available.iter().position(|&b| b == b'\n') {
                    Some(pos) => (pos + 1, true),
                    None => (available.len(), false),
                };

                let copy_len = if found_nl { take_len - 1 } else { take_len };
                let copy_slice = &available[..copy_len];

                if out.len() < max_line_bytes {
                    let remaining = max_line_bytes - out.len();
                    if copy_slice.len() <= remaining {
                        out.extend_from_slice(copy_slice);
                    } else {
                        out.extend_from_slice(&copy_slice[..remaining]);
                        truncated = true;
                    }
                } else if !copy_slice.is_empty() {
                    truncated = true;
                }

                (take_len, found_nl, false)
            }
        };

        if reached_eof {
            return if saw_any {
                Ok(Some(truncated))
            } else {
                Ok(None)
            };
        }

        reader.consume(consumed);
        if found_newline {
            return Ok(Some(truncated));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_process_audit_fsm_transitions() {
        assert_eq!(
            ProcessAuditState::Uninspected.transition(ProcessAuditState::InspectingMappings),
            Ok(ProcessAuditState::InspectingMappings)
        );
        assert_eq!(
            ProcessAuditState::InspectingMappings.transition(ProcessAuditState::Clean),
            Ok(ProcessAuditState::Clean)
        );
        assert_eq!(
            ProcessAuditState::InspectingMappings.transition(ProcessAuditState::Suspicious),
            Ok(ProcessAuditState::Suspicious)
        );
        assert_eq!(
            ProcessAuditState::Clean.transition(ProcessAuditState::InspectingMappings),
            Ok(ProcessAuditState::InspectingMappings)
        );

        // Invalid direct jumps must be rejected.
        assert!(ProcessAuditState::Uninspected
            .transition(ProcessAuditState::Clean)
            .is_err());
        assert!(ProcessAuditState::Uninspected
            .transition(ProcessAuditState::Suspicious)
            .is_err());
        assert!(ProcessAuditState::Clean
            .transition(ProcessAuditState::Suspicious)
            .is_err());
        assert!(ProcessAuditState::Suspicious
            .transition(ProcessAuditState::Uninspected)
            .is_err());
    }

    #[test]
    fn test_parse_maps_detects_evasions_and_ignores_benign() {
        // Anonymous RWX page
        let anon = ProcessScanner::parse_maps_line("7f0000001000-7f0000002000 rwxp 00000000 00:00 0 ")
            .expect("valid anon map");
        assert!(anon.is_rwx && anon.is_anonymous);
        assert_eq!(anon.pathname, None);

        // Write+Execute without Read (-wxp) W^X bypass attempt
        let wx = ProcessScanner::parse_maps_line("7f0000002000-7f0000003000 -wxp 00000000 00:00 0")
            .expect("valid -wx map");
        assert!(wx.is_rwx && wx.is_anonymous);

        // PR_SET_VMA_ANON_NAME evasion attempt
        let named_anon = ProcessScanner::parse_maps_line(
            "7f0000003000-7f0000004000 rwxp 00000000 00:00 0 [anon:innocent]",
        )
        .expect("valid named anon");
        assert!(named_anon.is_rwx && named_anon.is_anonymous);

        // Fileless memfd execution
        let memfd = ProcessScanner::parse_maps_line(
            "7f0000004000-7f0000005000 rwxp 00000000 00:01 12345 /memfd:stage (deleted)",
        )
        .expect("valid memfd");
        assert!(memfd.is_rwx && memfd.is_anonymous);

        // Thread stack
        let tstack = ProcessScanner::parse_maps_line(
            "7f0000005000-7f0000006000 rwxp 00000000 00:00 0 [stack:999]",
        )
        .expect("valid thread stack");
        assert!(tstack.is_rwx && tstack.is_anonymous);

        // Normal disk-backed executable segment (not writable -> not flagged)
        let libc = ProcessScanner::parse_maps_line(
            "7f0000010000-7f0000020000 r-xp 00000000 08:02 99999 /usr/lib/libc.so.6",
        )
        .expect("valid libc");
        assert!(!libc.is_rwx);
        assert!(!libc.is_anonymous);

        // Malformed lines rejected
        assert!(ProcessScanner::parse_maps_line("bad line").is_none());
        assert!(ProcessScanner::parse_maps_line("2000-1000 rwxp 0000 00:00 0").is_none());
    }

    #[test]
    fn test_scan_synthetic_proc_handles_non_utf8_and_redacts_cmdline() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "warden_proc_test_{}_{}",
            std::process::id(),
            uniq
        ));
        let pid_dir = root.join("4242");
        fs::create_dir_all(&pid_dir).expect("create fake proc pid dir");

        // Write non-UTF8 path inside maps alongside an unbacked RWX region
        let mut maps_file = File::create(pid_dir.join("maps")).expect("create maps");
        maps_file
            .write_all(b"7f0000010000-7f0000020000 r-xp 00000000 08:02 123 /tmp/\xffbad.so\n")
            .expect("write non-utf8 line");
        maps_file
            .write_all(b"7f0000030000-7f0000031000 rwxp 00000000 00:00 0 [anon:shellcode]\n")
            .expect("write rwx line");

        fs::write(pid_dir.join("comm"), b"evil\x1b[31m\n").expect("write comm");
        fs::write(
            pid_dir.join("cmdline"),
            b"/tmp/evil\0--token\0topsecret123\0",
        )
        .expect("write cmdline");

        let summary = ProcessScanner::scan_proc_root_with_summary(&root);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(summary.scanned_pids, 1);
        assert_eq!(summary.anomalies.len(), 1);
        let info = &summary.anomalies[0];
        assert_eq!(info.pid, 4242);
        assert_eq!(info.audit_state, ProcessAuditState::Suspicious);
        assert!(!info.name.contains('\x1b'));
        assert!(!info.cmdline.contains("topsecret123"));
        assert!(info.cmdline.contains("--token [REDACTED]"));
    }
}
