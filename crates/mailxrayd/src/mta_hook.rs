// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Vahid

//! MTA hook endpoint: the SMTP-time half of the inspection.
//!
//! Stalwart (and any MTA that speaks the same JSON protocol) posts the message
//! here at the DATA stage. Every attachment is inspected by mailxray-core, the
//! reports are cached by content hash (so the webmail can fetch them later with
//! `GET /report/{hash}`), and the answer is one of:
//!
//!   blocked     -> reject the message (or quarantine it, see MAILXRAY_MTA_ACTION)
//!   suspicious  -> accept it, add `X-Quarantine: true` and a verdict header
//!   clean       -> accept it, add a verdict header with the report hash
//!
//! The message is never rendered and never written to disk by this path.

use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use mailxray_core::Verdict;
use serde::{Deserialize, Serialize};

use crate::{App, blocked, enrich};

/// Inspect at most this many attachments per message. A message with more
/// parts than this is reported, not silently accepted as clean.
const MAX_PARTS: usize = 50;
/// Largest part that is inspected. Bigger parts are skipped with a reason, which
/// makes the verdict `partial` rather than `clean`.
const MAX_PART_BYTES: usize = 32 * 1024 * 1024;
/// Headers are only ever added, never replaced; keep the names stable.
const HDR_VERDICT: &str = "X-Mailxray-Verdict";
const HDR_REPORT: &str = "X-Mailxray-Report";
const HDR_ATTACHMENTS: &str = "X-Mailxray-Attachments";

#[derive(Debug, Deserialize)]
pub struct HookRequest {
    #[serde(default)]
    context: Option<serde_json::Value>,
    #[serde(default)]
    envelope: Option<serde_json::Value>,
    #[serde(default)]
    message: Option<Message>,
}

#[derive(Debug, Deserialize)]
struct Message {
    /// Pairs of header name and raw value, as the MTA received them.
    #[serde(default)]
    headers: Vec<(String, String)>,
    /// The body, exactly as the MTA received it.
    #[serde(default)]
    contents: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Serialize)]
struct HookResponse {
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<Reply>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    modifications: Vec<Modification>,
}

#[derive(Debug, Serialize)]
struct Reply {
    status: u16,
    enhanced_status: String,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type")]
enum Modification {
    #[serde(rename = "addHeader")]
    AddHeader { name: String, value: String },
}

impl HookResponse {
    fn accept(modifications: Vec<Modification>) -> Self {
        Self { action: "accept", response: None, modifications }
    }

    fn quarantine(modifications: Vec<Modification>) -> Self {
        Self { action: "quarantine", response: None, modifications }
    }

    fn reject(message: String) -> Self {
        Self {
            action: "reject",
            response: Some(Reply { status: 550, enhanced_status: "5.7.1".into(), message }),
            modifications: Vec::new(),
        }
    }
}

/// What a message adds up to once every attachment is inspected.
#[derive(Default)]
struct Summary {
    attachments: usize,
    blocked: Vec<String>,
    suspicious: Vec<String>,
    reports: Vec<String>,
    /// (attachment name, reason codes) for everything that did not come out clean.
    findings: Vec<(String, Vec<String>)>,
    partial: bool,
}

impl Summary {
    fn verdict(&self) -> Verdict {
        if !self.blocked.is_empty() {
            Verdict::Blocked
        } else if !self.suspicious.is_empty() {
            Verdict::Suspicious
        } else if self.partial {
            Verdict::Partial
        } else {
            Verdict::Clean
        }
    }
}

pub async fn handle(State(app): State<Arc<App>>, body: axum::body::Bytes) -> Response {
    let req: HookRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            // A malformed request is not the sender's fault; let the message
            // through and let the MTA log the error.
            eprintln!("mailxrayd: mta-hook: bad request: {e}");
            return (StatusCode::BAD_REQUEST, "bad request").into_response();
        }
    };

    let Some(message) = req.message.as_ref() else {
        // Every stage except DATA carries no message.
        return Json(HookResponse::accept(Vec::new())).into_response();
    };

    let summary = scan(&app, message).await;
    let decision = decision(&app, &summary);
    // One line per inspected message: the queue id and sender are what an
    // operator needs to find it again in the MTA log.
    let queue = req
        .context
        .as_ref()
        .and_then(|c| c.get("queue"))
        .and_then(|q| q.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let from = req
        .envelope
        .as_ref()
        .and_then(|e| e.get("from"))
        .and_then(|f| f.get("address"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    eprintln!(
        "mailxrayd: mta-hook queue={queue} from={from} attachments={} verdict={:?} action={}",
        summary.attachments,
        summary.verdict(),
        decision.action
    );
    if decision.action == "reject" {
        record_refusal(&app, &req, &summary, queue, from);
    }
    Json(decision).into_response()
}

/// Keep one line per refusal, without the attachment bytes, so the webmail can
/// tell the recipient that a message was refused and why. A ledger write never
/// changes the SMTP decision.
fn record_refusal(
    app: &App,
    req: &HookRequest,
    summary: &Summary,
    queue: &str,
    from: &str,
) {
    let to: Vec<String> = req
        .envelope
        .as_ref()
        .and_then(|e| e.get("to"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|r| r.get("address").and_then(|x| x.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let subject = req
        .message
        .as_ref()
        .and_then(|m| {
            m.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("Subject"))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_default();
    let entry = blocked::Blocked {
        at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        queue: queue.to_string(),
        from: from.to_string(),
        to,
        subject,
        verdict: verdict_name(summary.verdict()).to_string(),
        attachments: summary
            .findings
            .iter()
            .map(|(name, codes)| blocked::BlockedAttachment {
                name: name.clone(),
                codes: codes.clone(),
            })
            .collect(),
    };
    if let Err(e) = blocked::record(&app.store, &entry) {
        eprintln!("mailxrayd: could not write the refusal ledger: {e}");
    }
}

async fn scan(app: &App, message: &Message) -> Summary {
    let raw = rebuild(message);
    let parsed = match mailparse::parse_mail(&raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            // Unparsable MIME: say so instead of pretending it was clean.
            let mut summary = Summary { partial: true, ..Summary::default() };
            summary.suspicious.push(format!("unparsable message: {e}"));
            return summary;
        }
    };

    let mut summary = Summary::default();
    let mut parts = Vec::new();
    collect_parts(&parsed, &mut parts, &mut summary);

    for (name, bytes) in parts {
        let mut report = mailxray_core::inspect(Some(&name), &bytes, &app.policy);
        enrich(app, &bytes, &mut report).await;
        summary.reports.push(report.hash.clone());
        let label = format!("{name} ({})", report.real_type);
        if report.verdict != Verdict::Clean {
            let codes = report.reasons.iter().map(|r| r.code.clone()).collect();
            summary.findings.push((name.clone(), codes));
        }
        match report.verdict {
            Verdict::Blocked => summary.blocked.push(label),
            Verdict::Suspicious => summary.suspicious.push(label),
            Verdict::Partial => summary.partial = true,
            Verdict::Clean => {}
        }
        let json = serde_json::to_vec(&report).unwrap_or_default();
        let path = app.store.join(format!("{}.json", report.hash));
        let tmp = app.store.join(format!(".{}.json.tmp", report.hash));
        if tokio::fs::write(&tmp, &json).await.is_ok() {
            let _ = tokio::fs::rename(&tmp, &path).await;
        }
    }

    summary
}

/// Collect every attachment, recursion included. A part counts as an attachment
/// when it carries a filename or an attachment disposition; plain text and HTML
/// bodies are the message itself, not payload.
fn collect_parts(
    part: &mailparse::ParsedMail<'_>,
    out: &mut Vec<(String, Vec<u8>)>,
    summary: &mut Summary,
) {
    let filename = part_filename(part);
    let disposition = part.get_content_disposition().disposition;
    let is_attachment = filename.is_some()
        || matches!(disposition, mailparse::DispositionType::Attachment);
    let mimetype = part.ctype.mimetype.to_ascii_lowercase();

    if is_attachment && !mimetype.starts_with("multipart/") {
        if out.len() >= MAX_PARTS {
            summary.partial = true;
            summary
                .suspicious
                .push(format!("more than {MAX_PARTS} attachments, rest not inspected"));
        } else {
            match part.get_body_raw() {
                Ok(bytes) if bytes.len() > MAX_PART_BYTES => {
                    summary.partial = true;
                    summary.suspicious.push(format!(
                        "{} larger than {} MB, not inspected",
                        filename.unwrap_or_else(|| mimetype.clone()),
                        MAX_PART_BYTES / (1024 * 1024)
                    ));
                }
                Ok(bytes) => {
                    summary.attachments += 1;
                    out.push((filename.unwrap_or_else(|| default_name(&mimetype)), bytes));
                }
                Err(e) => {
                    summary.partial = true;
                    summary.suspicious.push(format!("unreadable part: {e}"));
                }
            }
        }
    }

    for sub in &part.subparts {
        collect_parts(sub, out, summary);
    }
}

/// Filename from the disposition, falling back to the Content-Type name
/// parameter (inline images carry theirs there). Never trusted as a type.
fn part_filename(part: &mailparse::ParsedMail<'_>) -> Option<String> {
    part.get_content_disposition()
        .params
        .get("filename")
        .cloned()
        .or_else(|| part.ctype.params.get("name").cloned())
}

fn default_name(mimetype: &str) -> String {
    let ext = match mimetype {
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        _ => "bin",
    };
    format!("attachment.{ext}")
}

/// Put the message back together for the MIME parser. The MTA sends the header
/// values with their leading space and line ending already attached.
fn rebuild(message: &Message) -> Vec<u8> {
    let mut raw = Vec::with_capacity(message.size as usize + 1024);
    for (name, value) in &message.headers {
        raw.extend_from_slice(name.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(value.as_bytes());
        if !value.ends_with('\n') {
            raw.extend_from_slice(b"\r\n");
        }
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(message.contents.as_bytes());
    raw
}

fn decision(app: &App, summary: &Summary) -> HookResponse {
    let mut modifications = Vec::new();
    if summary.attachments > 0 {
        modifications.push(Modification::AddHeader {
            name: HDR_ATTACHMENTS.into(),
            value: summary.attachments.to_string(),
        });
    }

    let verdict = summary.verdict();
    if !summary.reports.is_empty() {
        modifications.push(Modification::AddHeader {
            name: HDR_REPORT.into(),
            value: summary.reports.join(" "),
        });
    }

    let detail = summary
        .blocked
        .iter()
        .chain(summary.suspicious.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");

    // Policy: only a fully clean attachment rides along. Blocked, suspicious and
    // partial (recognised but not fully inspected) are refused at SMTP time when
    // the action is reject, which is the default; MAILXRAY_MTA_ACTION=quarantine
    // delivers them marked instead.
    let not_cleared = !matches!(verdict, Verdict::Clean);
    if not_cleared && app.mta_action == MtaAction::Reject {
        return HookResponse::reject(format!("Attachment refused by mailxray: {detail}"));
    }

    modifications.push(Modification::AddHeader {
        name: HDR_VERDICT.into(),
        value: format!("{}{}", verdict_name(verdict), if detail.is_empty() { String::new() } else { format!(": {detail}") }),
    });

    match verdict {
        // Quarantine covers both the blocked-but-not-rejected case and anything
        // the policy considers suspect: Stalwart turns the action into an
        // X-Quarantine header, and a Sieve rule can file it.
        Verdict::Blocked | Verdict::Suspicious => HookResponse::quarantine(modifications),
        _ => HookResponse::accept(modifications),
    }
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Clean => "clean",
        Verdict::Partial => "partial",
        Verdict::Suspicious => "suspicious",
        Verdict::Blocked => "blocked",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaAction {
    /// Refuse the SMTP transaction for a blocked attachment (default).
    Reject,
    /// Accept the message and mark it, leaving delivery to a Sieve rule.
    Quarantine,
}

impl MtaAction {
    pub fn from_env() -> Self {
        match std::env::var("MAILXRAY_MTA_ACTION").as_deref() {
            Ok("quarantine") => MtaAction::Quarantine,
            _ => MtaAction::Reject,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_message(filename: &str, content_type: &str, payload: &[u8]) -> Message {
        let mut body = String::new();
        body.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=BOUND\r\n--BOUND\r\nContent-Type: text/plain\r\n\r\nhello\r\n--BOUND\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        ));
        body.push_str(&base64(payload));
        body.push_str("\r\n--BOUND--\r\n");
        Message {
            headers: vec![
                ("From".into(), " a@example.com\r\n".into()),
                ("To".into(), " b@example.com\r\n".into()),
                ("Subject".into(), " test\r\n".into()),
                ("Content-Type".into(), " multipart/mixed; boundary=BOUND\r\n".into()),
            ],
            size: body.len() as u64,
            contents: body,
        }
    }

    fn base64(data: &[u8]) -> String {
        // Small test-only encoder, so the tests do not pull a dependency in.
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[(n >> 18 & 63) as usize] as char);
            out.push(T[(n >> 12 & 63) as usize] as char);
            out.push(if chunk.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    fn summary_of(app_policy: bool, filename: &str, ctype: &str, payload: &[u8]) -> Summary {
        let message = data_message(filename, ctype, payload);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("mailxray-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let app = App {
                policy: mailxray_core::Policy::default(),
                store: dir,
                runner: crate::sandbox::Runner::new(),
                mta_action: if app_policy { MtaAction::Reject } else { MtaAction::Quarantine },
            };
            scan(&app, &message).await
        })
    }

    #[test]
    fn executable_attachment_is_blocked() {
        // ELF header: an executable is refused outright by the core.
        let summary = summary_of(true, "invoice.pdf", "application/pdf", b"\x7fELF\x02\x01\x01\x00");
        assert_eq!(summary.verdict(), Verdict::Blocked);
        assert_eq!(summary.attachments, 1);
    }

    #[test]
    fn pdf_with_javascript_is_suspicious() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
        let summary = summary_of(true, "doc.pdf", "application/pdf", pdf);
        assert_ne!(summary.verdict(), Verdict::Clean);
        assert_eq!(summary.attachments, 1);
    }

    #[test]
    fn plain_text_has_no_attachments() {
        let message = Message {
            headers: vec![("Subject".into(), " hi\r\n".into())],
            size: 5,
            contents: "hello".into(),
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let summary = rt.block_on(async {
            let dir = std::env::temp_dir().join("mailxray-test-plain");
            std::fs::create_dir_all(&dir).unwrap();
            let app = App {
                policy: mailxray_core::Policy::default(),
                store: dir,
                runner: crate::sandbox::Runner::new(),
                mta_action: MtaAction::Reject,
            };
            scan(&app, &message).await
        });
        assert_eq!(summary.attachments, 0);
        assert_eq!(summary.verdict(), Verdict::Clean);
    }
}
