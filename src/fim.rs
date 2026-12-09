use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;

use crate::sanitize::{constant_time_eq, safe_prefix, sanitize_untrusted_text, ZeroizingBuffer};

pub const MAX_FIM_FILE_SIZE: u64 = 256 * 1024 * 1024;
pub const MAX_BASELINE_FILES: usize = 100_000;
pub const MAX_BASELINE_JSON_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_WALK_DEPTH: usize = 32;

const MAX_PATH_BYTES: usize = 4_096;
const MAX_DISPLAY_PATH_LEN: usize = 512;
const MAX_EINTR_RETRIES: u32 = 16;
const MAX_TEMP_FILE_ATTEMPTS: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FimVerificationState {
    Baseline,
    Validating,
    VerifiedIntact,
    Tampered,
    Missing,
}

impl Default for FimVerificationState {
    fn default() -> Self {
        FimVerificationState::Baseline
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FimStateError {
    #[error("invalid FIM verification state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: FimVerificationState,
        to: FimVerificationState,
    },
}

impl FimVerificationState {
    /// Exhaustive transition table for File Integrity Monitoring verification.
    pub fn can_transition_to(self, next: FimVerificationState) -> bool {
        matches!(
            (self, next),
            (
                FimVerificationState::Baseline,
                FimVerificationState::Validating
            ) | (
                FimVerificationState::Validating,
                FimVerificationState::VerifiedIntact
            ) | (
                FimVerificationState::Validating,
                FimVerificationState::Tampered
            ) | (
                FimVerificationState::Validating,
                FimVerificationState::Missing
            ) | (
                FimVerificationState::VerifiedIntact,
                FimVerificationState::Validating
            ) | (
                FimVerificationState::Tampered,
                FimVerificationState::Validating
            ) | (
                FimVerificationState::Missing,
                FimVerificationState::Validating
            )
        )
    }

    /// Transitions to `next` if permitted by the finite state machine.
    pub fn transition(
        self,
        next: FimVerificationState,
    ) -> Result<FimVerificationState, FimStateError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(FimStateError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }

    /// Returns true if this state is a valid at-rest state for persisted baselines.
    pub fn is_valid_persisted_state(self) -> bool {
        !matches!(self, FimVerificationState::Validating)
    }
}

#[derive(Debug, Error)]
pub enum FimError {
    #[error("invalid FIM state: {0}")]
    State(#[from] FimStateError),
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse or serialize baseline JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("refusing to process symlink at '{path}'")]
    SymlinkRejected { path: String },
    #[error("refusing to process non-regular file at '{path}'")]
    NonRegularFile { path: String },
    #[error("file '{path}' exceeds maximum allowed size ({max_bytes} bytes)")]
    FileTooLarge { path: String, max_bytes: u64 },
    #[error("baseline contains {count} entries, exceeding maximum ({max})")]
    BaselineLimitExceeded { count: usize, max: usize },
    #[error("baseline target yielded zero hashable regular files")]
    NoFilesIndexed,
    #[error("baseline file has invalid persisted state: {state:?}")]
    InvalidPersistedState { state: FimVerificationState },
    #[error("file '{path}' changed identity while being opened (possible TOCTOU race)")]
    IdentityChanged { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileBaseline {
    pub files: HashMap<String, String>, // Path -> SHA256
    #[serde(default)]
    pub state: FimVerificationState,
}

impl FileBaseline {
    pub fn transition_state(
        &mut self,
        next: FimVerificationState,
    ) -> Result<FimVerificationState, FimStateError> {
        let updated = self.state.transition(next)?;
        self.state = updated;
        Ok(updated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FimBaselineReport {
    pub baseline: FileBaseline,
    pub skipped_entries: usize,
    pub truncated: bool,
}

enum SafeOpenError {
    NotFound,
    Symlink,
    NonRegular,
    TooLarge,
    IdentityChanged,
    Io(io::Error),
}

impl SafeOpenError {
    fn into_io_error(self) -> io::Error {
        match self {
            SafeOpenError::NotFound => io::Error::new(ErrorKind::NotFound, "file not found"),
            SafeOpenError::Symlink => io::Error::new(
                ErrorKind::InvalidInput,
                "refusing to follow symlink during FIM operation",
            ),
            SafeOpenError::NonRegular => io::Error::new(
                ErrorKind::InvalidInput,
                "refusing to read non-regular file during FIM operation",
            ),
            SafeOpenError::TooLarge => io::Error::new(
                ErrorKind::InvalidData,
                "file exceeds maximum FIM size limit",
            ),
            SafeOpenError::IdentityChanged => io::Error::new(
                ErrorKind::Other,
                "file identity changed during open (possible TOCTOU race)",
            ),
            SafeOpenError::Io(e) => e,
        }
    }

    fn into_fim_error(self, display_path: String, max_bytes: u64) -> FimError {
        match self {
            SafeOpenError::NotFound => FimError::Io {
                path: display_path,
                source: io::Error::new(ErrorKind::NotFound, "file not found"),
            },
            SafeOpenError::Symlink => FimError::SymlinkRejected { path: display_path },
            SafeOpenError::NonRegular => FimError::NonRegularFile { path: display_path },
            SafeOpenError::TooLarge => FimError::FileTooLarge {
                path: display_path,
                max_bytes,
            },
            SafeOpenError::IdentityChanged => FimError::IdentityChanged { path: display_path },
            SafeOpenError::Io(source) => FimError::Io {
                path: display_path,
                source,
            },
        }
    }
}

fn open_regular_file_safe(path: &Path, max_bytes: u64) -> Result<File, SafeOpenError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(SafeOpenError::NotFound),
        Err(e) => return Err(SafeOpenError::Io(e)),
    };

    if lmeta.file_type().is_symlink() {
        return Err(SafeOpenError::Symlink);
    }
    if !lmeta.file_type().is_file() {
        return Err(SafeOpenError::NonRegular);
    }
    if lmeta.len() > max_bytes {
        return Err(SafeOpenError::TooLarge);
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

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(SafeOpenError::NotFound),
        Err(e) => {
            #[cfg(all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ))]
            if e.raw_os_error() == Some(40) {
                return Err(SafeOpenError::Symlink);
            }
            return Err(SafeOpenError::Io(e));
        }
    };

    let fmeta = file.metadata().map_err(SafeOpenError::Io)?;
    if !fmeta.file_type().is_file() {
        return Err(SafeOpenError::NonRegular);
    }
    if fmeta.len() > max_bytes {
        return Err(SafeOpenError::TooLarge);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(SafeOpenError::IdentityChanged);
        }
    }

    Ok(file)
}

fn hash_open_file(mut file: File, max_bytes: u64) -> Result<String, SafeOpenError> {
    let mut hasher = Sha256::new();
    // Wipe sensitive file bytes (e.g. /etc/shadow, /etc/sudoers) on every exit path.
    let mut buffer = ZeroizingBuffer::<8192>::new();
    let mut total_read: u64 = 0;
    let mut interrupts: u32 = 0;

    loop {
        match file.read(buffer.as_mut_slice()) {
            Ok(0) => break,
            Ok(count) => {
                interrupts = 0;
                total_read = total_read.saturating_add(count as u64);
                if total_read > max_bytes {
                    return Err(SafeOpenError::TooLarge);
                }
                hasher.update(&buffer.as_slice()[..count]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                interrupts = interrupts.saturating_add(1);
                if interrupts > MAX_EINTR_RETRIES {
                    return Err(SafeOpenError::Io(e));
                }
            }
            Err(e) => return Err(SafeOpenError::Io(e)),
        }
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn read_bounded_file(mut file: File, max_bytes: u64) -> Result<Vec<u8>, SafeOpenError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut total_read: u64 = 0;
    let mut interrupts: u32 = 0;

    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                interrupts = 0;
                total_read = total_read.saturating_add(count as u64);
                if total_read > max_bytes {
                    return Err(SafeOpenError::TooLarge);
                }
                out.extend_from_slice(&chunk[..count]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                interrupts = interrupts.saturating_add(1);
                if interrupts > MAX_EINTR_RETRIES {
                    return Err(SafeOpenError::Io(e));
                }
            }
            Err(e) => return Err(SafeOpenError::Io(e)),
        }
    }

    Ok(out)
}

fn is_safe_baseline_path(path_str: &str) -> bool {
    if path_str.is_empty() || path_str.len() > MAX_PATH_BYTES || path_str.contains('\0') {
        return false;
    }
    !Path::new(path_str)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn merge_verification_outcome(
    current: FimVerificationState,
    file_outcome: FimVerificationState,
) -> FimVerificationState {
    match (current, file_outcome) {
        (FimVerificationState::Tampered, _) | (_, FimVerificationState::Tampered) => {
            FimVerificationState::Tampered
        }
        (FimVerificationState::Missing, _) | (_, FimVerificationState::Missing) => {
            FimVerificationState::Missing
        }
        _ => FimVerificationState::VerifiedIntact,
    }
}

pub struct FimEngine;

impl FimEngine {
    pub fn hash_file<P: AsRef<Path>>(path: P) -> io::Result<String> {
        let file = open_regular_file_safe(path.as_ref(), MAX_FIM_FILE_SIZE)
            .map_err(SafeOpenError::into_io_error)?;
        hash_open_file(file, MAX_FIM_FILE_SIZE).map_err(SafeOpenError::into_io_error)
    }

    fn index_single_target(
        target: &Path,
        files: &mut HashMap<String, String>,
        skipped_entries: &mut usize,
        truncated: &mut bool,
    ) -> Result<(), FimError> {
        let display_target =
            sanitize_untrusted_text(&target.to_string_lossy(), MAX_DISPLAY_PATH_LEN);
        let lmeta = fs::symlink_metadata(target).map_err(|source| FimError::Io {
            path: display_target.clone(),
            source,
        })?;

        if lmeta.file_type().is_file() {
            if files.len() >= MAX_BASELINE_FILES {
                *truncated = true;
                return Ok(());
            }
            let file = open_regular_file_safe(target, MAX_FIM_FILE_SIZE)
                .map_err(|e| e.into_fim_error(display_target.clone(), MAX_FIM_FILE_SIZE))?;
            let hash = hash_open_file(file, MAX_FIM_FILE_SIZE)
                .map_err(|e| e.into_fim_error(display_target, MAX_FIM_FILE_SIZE))?;
            files.insert(target.to_string_lossy().to_string(), hash);
            Ok(())
        } else if lmeta.file_type().is_dir()
            || (lmeta.file_type().is_symlink()
                && fs::metadata(target).map(|m| m.is_dir()).unwrap_or(false))
        {
            // Resolve only a top-level symlinked directory (e.g. `/bin` -> `/usr/bin`);
            // never follow symlinks encountered inside the walked directory.
            let walk_root = if lmeta.file_type().is_symlink() {
                fs::canonicalize(target).map_err(|source| FimError::Io {
                    path: display_target,
                    source,
                })?
            } else {
                target.to_path_buf()
            };

            for entry_res in WalkDir::new(&walk_root)
                .follow_links(false)
                .max_depth(MAX_WALK_DEPTH)
            {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(_) => {
                        *skipped_entries = skipped_entries.saturating_add(1);
                        continue;
                    }
                };

                let ft = entry.file_type();
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }

                if files.len() >= MAX_BASELINE_FILES {
                    *truncated = true;
                    break;
                }

                let entry_path = entry.path();
                match Self::hash_file(entry_path) {
                    Ok(hash) => {
                        files.insert(entry_path.to_string_lossy().to_string(), hash);
                    }
                    Err(_) => {
                        *skipped_entries = skipped_entries.saturating_add(1);
                    }
                }
            }
            Ok(())
        } else if lmeta.file_type().is_symlink() {
            Err(FimError::SymlinkRejected {
                path: display_target,
            })
        } else {
            Err(FimError::NonRegularFile {
                path: display_target,
            })
        }
    }

    pub fn create_baseline(targets: &[PathBuf]) -> FileBaseline {
        let mut files = HashMap::new();
        let mut skipped_entries: usize = 0;
        let mut truncated = false;

        for target in targets {
            if truncated {
                break;
            }
            let _ = Self::index_single_target(
                target,
                &mut files,
                &mut skipped_entries,
                &mut truncated,
            );
        }

        FileBaseline {
            files,
            state: FimVerificationState::Baseline,
        }
    }

    pub fn create_baseline_checked(targets: &[PathBuf]) -> Result<FimBaselineReport, FimError> {
        if targets.is_empty() {
            return Err(FimError::NoFilesIndexed);
        }

        let mut files = HashMap::new();
        let mut skipped_entries: usize = 0;
        let mut truncated = false;

        for target in targets {
            if truncated {
                break;
            }
            Self::index_single_target(target, &mut files, &mut skipped_entries, &mut truncated)?;
        }

        if files.is_empty() {
            return Err(FimError::NoFilesIndexed);
        }

        Ok(FimBaselineReport {
            baseline: FileBaseline {
                files,
                state: FimVerificationState::Baseline,
            },
            skipped_entries,
            truncated,
        })
    }

    /// Atomically persists a baseline to disk with owner-only permissions
    /// (`0600` on Unix) and refuses to overwrite symlinks or directories.
    pub fn save_baseline<P: AsRef<Path>>(
        baseline: &FileBaseline,
        output: P,
    ) -> Result<(), FimError> {
        if !baseline.state.is_valid_persisted_state() {
            return Err(FimError::InvalidPersistedState {
                state: baseline.state,
            });
        }
        if baseline.files.len() > MAX_BASELINE_FILES {
            return Err(FimError::BaselineLimitExceeded {
                count: baseline.files.len(),
                max: MAX_BASELINE_FILES,
            });
        }

        let out_path = output.as_ref();
        let display_out =
            sanitize_untrusted_text(&out_path.to_string_lossy(), MAX_DISPLAY_PATH_LEN);

        match fs::symlink_metadata(out_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(FimError::SymlinkRejected { path: display_out });
                }
                if !meta.file_type().is_file() {
                    return Err(FimError::NonRegularFile { path: display_out });
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(FimError::Io {
                    path: display_out,
                    source,
                });
            }
        }

        let json = serde_json::to_string_pretty(baseline)?;

        let parent_dir = match out_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };

        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        let mut tmp_path_and_file: Option<(PathBuf, File)> = None;
        for attempt in 0..MAX_TEMP_FILE_ATTEMPTS {
            let candidate =
                parent_dir.join(format!(".warden-baseline-{}-{}-{}.tmp", pid, nanos, attempt));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    tmp_path_and_file = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(FimError::Io {
                        path: display_out.clone(),
                        source,
                    });
                }
            }
        }

        let (tmp_path, mut tmp_file) = tmp_path_and_file.ok_or_else(|| FimError::Io {
            path: display_out.clone(),
            source: io::Error::new(
                ErrorKind::AlreadyExists,
                "could not allocate unique temporary baseline file",
            ),
        })?;

        let write_result = (|| -> io::Result<()> {
            tmp_file.write_all(json.as_bytes())?;
            tmp_file.sync_all()?;
            Ok(())
        })();

        drop(tmp_file);

        if let Err(source) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(FimError::Io {
                path: display_out,
                source,
            });
        }

        if let Err(source) = fs::rename(&tmp_path, out_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(FimError::Io {
                path: display_out,
                source,
            });
        }

        Ok(())
    }

    /// Safely loads a baseline JSON file with symlink/type checks, bounded
    /// file size, entry count cap, and FSM persisted-state validation.
    pub fn load_baseline<P: AsRef<Path>>(path: P) -> Result<FileBaseline, FimError> {
        let p = path.as_ref();
        let display_path = sanitize_untrusted_text(&p.to_string_lossy(), MAX_DISPLAY_PATH_LEN);

        let file = open_regular_file_safe(p, MAX_BASELINE_JSON_BYTES)
            .map_err(|e| e.into_fim_error(display_path.clone(), MAX_BASELINE_JSON_BYTES))?;
        let raw = read_bounded_file(file, MAX_BASELINE_JSON_BYTES)
            .map_err(|e| e.into_fim_error(display_path, MAX_BASELINE_JSON_BYTES))?;

        let baseline: FileBaseline = serde_json::from_slice(&raw)?;

        if baseline.files.len() > MAX_BASELINE_FILES {
            return Err(FimError::BaselineLimitExceeded {
                count: baseline.files.len(),
                max: MAX_BASELINE_FILES,
            });
        }
        if !baseline.state.is_valid_persisted_state() {
            return Err(FimError::InvalidPersistedState {
                state: baseline.state,
            });
        }

        Ok(baseline)
    }

    fn verify_baseline_core(
        files: &HashMap<String, String>,
        state: &mut FimVerificationState,
    ) -> Result<Vec<(String, String)>, FimStateError> {
        *state = state.transition(FimVerificationState::Validating)?;

        let mut discrepancies = Vec::new();

        if files.is_empty() {
            discrepancies.push((
                "<baseline>".to_string(),
                "Baseline contains no monitored files".to_string(),
            ));
            *state = state.transition(FimVerificationState::Tampered)?;
            return Ok(discrepancies);
        }

        if files.len() > MAX_BASELINE_FILES {
            discrepancies.push((
                "<baseline>".to_string(),
                format!(
                    "Baseline entry count ({}) exceeds maximum allowed ({})",
                    files.len(),
                    MAX_BASELINE_FILES
                ),
            ));
            *state = state.transition(FimVerificationState::Tampered)?;
            return Ok(discrepancies);
        }

        let mut sorted_entries: Vec<(&String, &String)> = files.iter().collect();
        sorted_entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut aggregate = FimVerificationState::VerifiedIntact;

        for (path_str, expected_hash) in sorted_entries {
            let safe_display_path = sanitize_untrusted_text(path_str, MAX_DISPLAY_PATH_LEN);
            let mut file_state = FimVerificationState::Baseline;
            file_state = file_state.transition(FimVerificationState::Validating)?;

            if !is_safe_baseline_path(path_str) {
                file_state = file_state.transition(FimVerificationState::Tampered)?;
                discrepancies.push((
                    safe_display_path,
                    "Invalid baseline path (empty, NUL, oversized, or parent traversal)"
                        .to_string(),
                ));
                aggregate = merge_verification_outcome(aggregate, file_state);
                continue;
            }

            if !is_valid_sha256_hex(expected_hash) {
                file_state = file_state.transition(FimVerificationState::Tampered)?;
                discrepancies.push((
                    safe_display_path,
                    "Malformed expected SHA-256 digest in baseline".to_string(),
                ));
                aggregate = merge_verification_outcome(aggregate, file_state);
                continue;
            }

            let path = Path::new(path_str);
            let hash_result = open_regular_file_safe(path, MAX_FIM_FILE_SIZE)
                .and_then(|file| hash_open_file(file, MAX_FIM_FILE_SIZE));

            match hash_result {
                Ok(current_hash) => {
                    let expected_lower = expected_hash.to_ascii_lowercase();
                    if constant_time_eq(current_hash.as_bytes(), expected_lower.as_bytes()) {
                        file_state =
                            file_state.transition(FimVerificationState::VerifiedIntact)?;
                    } else {
                        file_state = file_state.transition(FimVerificationState::Tampered)?;
                        discrepancies.push((
                            safe_display_path,
                            format!(
                                "Hash mismatch: expected {}..., found {}...",
                                safe_prefix(&expected_lower, 8),
                                safe_prefix(&current_hash, 8)
                            ),
                        ));
                    }
                }
                Err(SafeOpenError::NotFound) => {
                    file_state = file_state.transition(FimVerificationState::Missing)?;
                    discrepancies.push((
                        safe_display_path,
                        "File deleted or missing".to_string(),
                    ));
                }
                Err(SafeOpenError::Symlink) => {
                    file_state = file_state.transition(FimVerificationState::Tampered)?;
                    discrepancies.push((
                        safe_display_path,
                        "Symlink detected where regular file expected (possible tampering)"
                            .to_string(),
                    ));
                }
                Err(SafeOpenError::NonRegular) => {
                    file_state = file_state.transition(FimVerificationState::Tampered)?;
                    discrepancies.push((
                        safe_display_path,
                        "Non-regular file detected where regular file expected (possible tampering)"
                            .to_string(),
                    ));
                }
                Err(SafeOpenError::TooLarge) => {
                    file_state = file_state.transition(FimVerificationState::Tampered)?;
                    discrepancies.push((
                        safe_display_path,
                        format!(
                            "File exceeds maximum verification size ({} bytes)",
                            MAX_FIM_FILE_SIZE
                        ),
                    ));
                }
                Err(SafeOpenError::IdentityChanged) => {
                    file_state = file_state.transition(FimVerificationState::Tampered)?;
                    discrepancies.push((
                        safe_display_path,
                        "File replaced during verification (TOCTOU race detected)".to_string(),
                    ));
                }
                Err(SafeOpenError::Io(e)) => {
                    file_state = file_state.transition(FimVerificationState::Tampered)?;
                    discrepancies.push((
                        safe_display_path,
                        format!("Read error: {}", sanitize_untrusted_text(&e.to_string(), 256)),
                    ));
                }
            }

            aggregate = merge_verification_outcome(aggregate, file_state);
        }

        *state = state.transition(aggregate)?;
        Ok(discrepancies)
    }

    /// Verifies every file in `baseline` and drives `baseline.state` through the
    /// explicit `FimVerificationState` finite state machine.
    pub fn verify_baseline_mut(
        baseline: &mut FileBaseline,
    ) -> Result<Vec<(String, String)>, FimStateError> {
        Self::verify_baseline_core(&baseline.files, &mut baseline.state)
    }

    /// Verifies `baseline` using the explicit FIM state machine without mutating
    /// the caller's `FileBaseline` struct.
    pub fn verify_baseline(baseline: &FileBaseline) -> Vec<(String, String)> {
        let mut local_state = baseline.state;
        match Self::verify_baseline_core(&baseline.files, &mut local_state) {
            Ok(discrepancies) => discrepancies,
            Err(err) => vec![("<baseline>".to_string(), err.to_string())],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "warden_fim_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_fim_fsm_transitions() {
        assert_eq!(
            FimVerificationState::Baseline.transition(FimVerificationState::Validating),
            Ok(FimVerificationState::Validating)
        );
        assert_eq!(
            FimVerificationState::Validating.transition(FimVerificationState::VerifiedIntact),
            Ok(FimVerificationState::VerifiedIntact)
        );
        assert_eq!(
            FimVerificationState::VerifiedIntact.transition(FimVerificationState::Validating),
            Ok(FimVerificationState::Validating)
        );
        assert_eq!(
            FimVerificationState::Validating.transition(FimVerificationState::Tampered),
            Ok(FimVerificationState::Tampered)
        );
        assert_eq!(
            FimVerificationState::Validating.transition(FimVerificationState::Missing),
            Ok(FimVerificationState::Missing)
        );

        // Invalid direct transitions must fail.
        assert!(FimVerificationState::Baseline
            .transition(FimVerificationState::VerifiedIntact)
            .is_err());
        assert!(FimVerificationState::Validating
            .transition(FimVerificationState::Validating)
            .is_err());
        assert!(FimVerificationState::VerifiedIntact
            .transition(FimVerificationState::Tampered)
            .is_err());
    }

    #[test]
    fn test_fim_create_verify_tamper_and_missing_states() {
        let dir = unique_test_dir("lifecycle");
        let file_a = dir.join("a.conf");
        let file_b = dir.join("b.conf");
        fs::write(&file_a, b"alpha=1\n").expect("write a");
        fs::write(&file_b, b"beta=2\n").expect("write b");

        // Directory baselining works via WalkDir
        let report = FimEngine::create_baseline_checked(&[dir.clone()]).expect("create baseline");
        assert_eq!(report.baseline.files.len(), 2);
        assert_eq!(report.baseline.state, FimVerificationState::Baseline);

        let mut baseline = report.baseline;
        let diffs = FimEngine::verify_baseline_mut(&mut baseline).expect("verify intact");
        assert!(diffs.is_empty());
        assert_eq!(baseline.state, FimVerificationState::VerifiedIntact);

        // Delete file_b -> Missing
        fs::remove_file(&file_b).expect("remove b");
        let diffs = FimEngine::verify_baseline_mut(&mut baseline).expect("verify missing");
        assert_eq!(diffs.len(), 1);
        assert_eq!(baseline.state, FimVerificationState::Missing);

        // Tamper file_a -> Tampered takes precedence over Missing
        fs::write(&file_a, b"alpha=TAMPERED\n").expect("tamper a");
        let diffs = FimEngine::verify_baseline_mut(&mut baseline).expect("verify tampered");
        assert_eq!(diffs.len(), 2);
        assert_eq!(baseline.state, FimVerificationState::Tampered);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fim_handles_malformed_hashes_traversal_and_empty_baseline_without_panic() {
        let mut files = HashMap::new();
        // Short hash & multi-byte UTF-8 hash (previously panicked on `&expected_hash[..8]`)
        files.insert("/tmp/nonexistent_short".to_string(), "abc".to_string());
        files.insert("/tmp/nonexistent_utf8".to_string(), "🔒🔒🔒".to_string());
        files.insert(
            "../../etc/passwd".to_string(),
            "0".repeat(64),
        );

        let mut baseline = FileBaseline {
            files,
            state: FimVerificationState::Baseline,
        };
        let diffs = FimEngine::verify_baseline_mut(&mut baseline).expect("verify malformed");
        assert_eq!(diffs.len(), 3);
        assert_eq!(baseline.state, FimVerificationState::Tampered);

        // Empty baseline must NOT report intact
        let mut empty = FileBaseline {
            files: HashMap::new(),
            state: FimVerificationState::Baseline,
        };
        let diffs = FimEngine::verify_baseline_mut(&mut empty).expect("verify empty");
        assert_eq!(diffs.len(), 1);
        assert_eq!(empty.state, FimVerificationState::Tampered);

        // Stuck Validating state must be rejected
        let mut stuck = FileBaseline {
            files: HashMap::new(),
            state: FimVerificationState::Validating,
        };
        assert!(FimEngine::verify_baseline_mut(&mut stuck).is_err());
    }

    #[test]
    fn test_fim_save_and_load_baseline_roundtrip() {
        let dir = unique_test_dir("roundtrip");
        let target = dir.join("critical.conf");
        let out_file = dir.join("baseline.json");
        fs::write(&target, b"secure=true\n").expect("write target");

        let report = FimEngine::create_baseline_checked(&[target]).expect("create baseline");
        FimEngine::save_baseline(&report.baseline, &out_file).expect("save baseline");

        let mut loaded = FimEngine::load_baseline(&out_file).expect("load baseline");
        let diffs = FimEngine::verify_baseline_mut(&mut loaded).expect("verify loaded");
        assert!(diffs.is_empty());
        assert_eq!(loaded.state, FimVerificationState::VerifiedIntact);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_fim_rejects_symlink_substitution() {
        use std::os::unix::fs::symlink;

        let dir = unique_test_dir("symlink");
        let real_file = dir.join("real.conf");
        let decoy_file = dir.join("decoy.conf");
        fs::write(&real_file, b"original").expect("write real");
        fs::write(&decoy_file, b"original").expect("write decoy");

        let mut baseline = FimEngine::create_baseline(&[real_file.clone()]);
        fs::remove_file(&real_file).expect("remove real");
        symlink(&decoy_file, &real_file).expect("create symlink");

        let diffs = FimEngine::verify_baseline_mut(&mut baseline).expect("verify symlink");
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].1.contains("Symlink"));
        assert_eq!(baseline.state, FimVerificationState::Tampered);

        let _ = fs::remove_dir_all(&dir);
    }
}
