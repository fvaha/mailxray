// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Vahid

//! Ledger of refused messages.
//!
//! A message refused at DATA leaves nothing behind: the sender gets the SMTP
//! error and the recipient never learns it existed. That is the right trade for
//! safety, but a false positive then looks like silence. This keeps one JSON line
//! per refusal, with the envelope, the subject, the attachment names and the
//! reason codes, and never the attachment bytes, so the webmail can tell the
//! recipient what happened without storing anything dangerous.
//!
//! The file is bounded: when it grows past `MAX_LINES`, the newest half is
//! rewritten. One line per refusal is a few hundred bytes, so this is a slow
//! rotation, not a maintenance job.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

const MAX_LINES: usize = 2000;

/// One refused attachment inside a refused message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedAttachment {
    pub name: String,
    /// Reason codes from the report, e.g. `pdf-javascript`.
    pub codes: Vec<String>,
}

/// One refused message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blocked {
    /// Unix epoch milliseconds; the webmail formats it in the reader's locale.
    pub at_ms: u64,
    /// MTA queue id, for the operator's journal search.
    pub queue: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    /// Worst verdict across the attachments: blocked, suspicious or partial.
    pub verdict: String,
    pub attachments: Vec<BlockedAttachment>,
}

fn ledger_path(store: &Path) -> std::path::PathBuf {
    store.join("blocked.jsonl")
}

/// Appends one refusal. Failure is reported to the caller but never fails the
/// SMTP decision: the refusal stands even if the ledger cannot be written.
pub fn record(store: &Path, entry: &Blocked) -> std::io::Result<()> {
    let path = ledger_path(store);
    let mut line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
    line.push('\n');
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        file.write_all(line.as_bytes())?;
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        // Cheap bound: the file only grows by one short line per refusal.
        if meta.len() > 512 * 1024 {
            rotate(&path)?;
        }
    }
    Ok(())
}

fn rotate(path: &Path) -> std::io::Result<()> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= MAX_LINES {
        return Ok(());
    }
    let keep = &lines[lines.len() - MAX_LINES / 2..];
    let mut out = String::new();
    for line in keep {
        out.push_str(line);
        out.push('\n');
    }
    let tmp = path.with_extension("jsonl.tmp");
    std::fs::write(&tmp, out)?;
    std::fs::rename(&tmp, path)
}

/// Newest first, at most `limit` entries.
pub fn recent(store: &Path, limit: usize) -> Vec<Blocked> {
    let text = std::fs::read_to_string(ledger_path(store)).unwrap_or_default();
    let mut entries: Vec<Blocked> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    entries.reverse();
    entries.truncate(limit.clamp(1, MAX_LINES));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: usize) -> Blocked {
        Blocked {
            at_ms: 1_796_000_000_000 + n as u64,
            queue: format!("q{n}"),
            from: "a@example.com".into(),
            to: vec!["b@example.com".into()],
            subject: "test".into(),
            verdict: "blocked".into(),
            attachments: vec![BlockedAttachment {
                name: "los.pdf".into(),
                codes: vec!["pdf-javascript".into()],
            }],
        }
    }

    #[test]
    fn newest_first_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("mailxray-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(ledger_path(&dir));
        for n in 0..3 {
            record(&dir, &entry(n)).unwrap();
        }
        let recent_entries = recent(&dir, 2);
        assert_eq!(recent_entries.len(), 2);
        assert_eq!(recent_entries[0].queue, "q2");
        assert_eq!(recent_entries[0].attachments[0].codes, vec!["pdf-javascript"]);
    }
}
