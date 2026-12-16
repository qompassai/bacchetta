//! The curriculum artefact tools, folded into the bacchetta
//! server (Owner ruling 2026-12-15: no separate
//! `bacchetta-curriculum` server; the tools live in the host).
//!
//! The bacchetta curriculum (see `docs/curriculum/`) works through
//! four living artefacts: the audit calendar (Module 01), the
//! risk register (Module 02), the evidence tree (Modules 01/03),
//! and the per-module task packs. These tools read instances of
//! those artefacts from one root directory and answer the
//! questions the workflows actually ask: what is overdue, what
//! are the open Highs, which obligation is missing its closure
//! memo, how far through Module 10 are we.
//!
//! Artefact root layout (see `docs/curriculum/templates/` for the
//! templates these instances are built from):
//!
//! ```text
//! <root>/
//!   audit-calendar.md     (the Module 01 calendar instance)
//!   risk-register.md      (the Module 02 register instance)
//!   evidence/<obligation>/…  (charter/scope, report,
//!                             remediation tracker, closure memo)
//!   tasks/*.md            (task packs, checkbox items)
//! ```
//!
//! Read-only by construction: no tool writes, and every result is
//! derived from files the operator can open and check. Parsing is
//! deliberately small — markdown tables found by their header
//! names, checkbox lines, directory listings — with hard caps on
//! file count, row count, and file size, so a malformed artefact
//! degrades to an honest error, never a hang or a panic.
//!
//! The host's era guard owns the stdio front door and the host's
//! catalog declares these tools (group `curriculum`, wire names
//! `bacchetta_curriculum_*`); this module is only the pure
//! dispatch over the artefact files. Root resolution follows
//! xdg-standard/1 §1: `--root`, then `$BACCHETTA_CURRICULUM_ROOT`,
//! then the config file's `curriculum_root`, then the compiled
//! default under the member's data home (see `default_root`) —
//! never the process CWD. A root that is not a
//! directory makes the tools refuse in-band (see `ArtefactRoot`)
//! rather than answer from an empty set.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

/// Hard caps (Tiger Style: bounded work, no hidden behaviour).
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ROWS: usize = 10_000;
pub const MAX_FILES: usize = 256;

/// A malformed-argument failure: answered as a protocol error
/// (`-32602`) by the server, carrying this message.
#[derive(Debug)]
pub struct ArgsError(pub String);

/// An in-band tool failure (a missing or unreadable artefact):
/// answered as a tool result with `isError`, never a protocol
/// error — the request was well-formed, the world said no.
#[derive(Debug)]
pub struct ToolError(pub String);

pub enum CallError {
    Args(ArgsError),
    Tool(ToolError),
}

type CallResult = Result<Value, CallError>;

fn args_err(message: impl Into<String>) -> CallError {
    CallError::Args(ArgsError(message.into()))
}

fn tool_err(message: impl Into<String>) -> CallError {
    CallError::Tool(ToolError(message.into()))
}

// ---------------------------------------------------------------------
// The artefact root: resolved once at server construction. The
// standalone server refused to *start* against a non-directory
// root; the folded tools refuse *in-band* instead — the host
// server carries an unrelated device surface that a missing
// curriculum root must not take down, and answering from an
// empty artefact set is the failure the refusal exists to
// prevent.

/// Environment variable naming the artefact root when no
/// explicit root is given.
pub const ROOT_ENV: &str = "BACCHETTA_CURRICULUM_ROOT";

/// The systemd directory declaration a system-mode launcher
/// sets (`StateDirectory=`): when present, the member is in
/// system mode for its data of record and the declared path is
/// the data home (xdg-standard/1 §2.2, step 2).
const STATE_DIRECTORY_ENV: &str = "STATE_DIRECTORY";

/// The resolved artefact root and whether it is servable.
#[derive(Clone, Debug)]
pub struct ArtefactRoot {
    path: PathBuf,
    available: bool,
}

impl ArtefactRoot {
    /// Precedence (xdg-standard/1 §1): an explicit root (the
    /// host's `--root`), then `$BACCHETTA_CURRICULUM_ROOT`, then
    /// the config file's `curriculum_root`, then the compiled
    /// default under the member's data home (see
    /// `default_root`). The CWD is never a resolution step; when
    /// no step yields a path the root is empty and `require`
    /// refuses in-band.
    pub fn resolve(explicit: Option<PathBuf>) -> ArtefactRoot {
        let path = explicit
            .or_else(|| {
                std::env::var_os(ROOT_ENV)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                // The XDG config file's `curriculum_root`, under
                // the flag and the env var. A file that failed to
                // load degrades to the default here; the store
                // and MDM paths surface that error properly.
                crate::config::file_config()
                    .ok()
                    .and_then(|f| f.curriculum_root.clone())
            })
            .or_else(default_root)
            .unwrap_or_default();
        let available = path.is_dir();
        ArtefactRoot { path, available }
    }

    /// The root to read from, or the refusal message: the tools
    /// never serve an empty artefact set.
    pub fn require(&self) -> Result<&Path, String> {
        if self.available {
            Ok(&self.path)
        } else if self.path.as_os_str().is_empty() {
            Err(format!(
                "curriculum artefact root could not be resolved: no --root, ${ROOT_ENV}, ${}, ${STATE_DIRECTORY_ENV}, $XDG_DATA_HOME, or $HOME is set; refusing to serve an empty artefact set",
                crate::store::ENV_HOME
            ))
        } else {
            Err(format!(
                "curriculum artefact root {:?} is not a directory; refusing to serve an empty artefact set (set --root or ${ROOT_ENV})",
                self.path
            ))
        }
    }
}

/// The compiled default artefact root:
/// `<data home>/curriculum-artefacts`, with the data home
/// resolved per xdg-standard/1 §1–§2 by `default_root_from`.
fn default_root() -> Option<PathBuf> {
    default_root_from(|name| std::env::var_os(name))
}

/// The resolution behind `default_root`, over an injected
/// environment lookup so the order is testable without touching
/// the process environment:
///
/// 1. `$BACCHETTA_HOME` — the member's home override (the
///    store's home of record; the artefacts live beside the
///    inventory they are served alongside);
/// 2. the first absolute entry of `$STATE_DIRECTORY` — a
///    system launcher's declaration (system-mode data of
///    record rides the state directory);
/// 3. `$XDG_DATA_HOME/bacchetta` — absolute values only; the
///    XDG spec ignores relative ones;
/// 4. `$HOME/.local/share/bacchetta` — the user-mode default
///    base.
///
/// `None` when no step yields a path. The process CWD and the
/// install tree are never resolution steps (§1): a member
/// that cannot resolve a data home refuses rather than scatter.
fn default_root_from(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    if let Some(home) = get(crate::store::ENV_HOME).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join("curriculum-artefacts"));
    }
    if let Some(dir) = get(STATE_DIRECTORY_ENV)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.to_string_lossy().split(':').next().map(PathBuf::from))
        .filter(|p| p.is_absolute())
    {
        return Some(dir.join("curriculum-artefacts"));
    }
    if let Some(xdg) = get("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Some(xdg.join("bacchetta").join("curriculum-artefacts"));
    }
    get("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local/share/bacchetta/curriculum-artefacts"))
}

// ---------------------------------------------------------------------
// Dates: a small civil-date implementation (Howard Hinnant's
// algorithms), so the crate needs no date dependency. Dates are
// the only arithmetic the obligations tool does.

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    /// Days since 1970-01-01.
    pub fn to_days(self) -> i64 {
        let y = if self.month <= 2 {
            self.year - 1
        } else {
            self.year
        } as i64;
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = (self.month as i64 + 9) % 12;
        let doy = (153 * mp + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(days: i64) -> Date {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        Date {
            year: (if month <= 2 { y + 1 } else { y }) as i32,
            month,
            day,
        }
    }

    /// Parse a strict `YYYY-MM-DD` date.
    pub fn parse(text: &str) -> Option<Date> {
        let text = text.trim();
        let (y, rest) = text.split_once('-')?;
        let (m, d) = rest.split_once('-')?;
        if y.len() != 4 || m.len() != 2 || d.len() != 2 {
            return None;
        }
        let date = Date {
            year: y.parse().ok()?,
            month: m.parse().ok()?,
            day: d.parse().ok()?,
        };
        // Round-trip rejects impossibilities like 2027-02-31.
        if Date::from_days(date.to_days()) == date {
            Some(date)
        } else {
            None
        }
    }

    pub fn today() -> Date {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Date::from_days(secs.div_euclid(86_400))
    }

    pub fn add_months(self, months: i32) -> Date {
        let total = (self.year * 12 + (self.month as i32 - 1)) + months;
        let year = total.div_euclid(12);
        let month = (total.rem_euclid(12) + 1) as u32;
        // Clamp the day to the target month's length by
        // round-tripping through the last valid day.
        let mut day = self.day;
        loop {
            let candidate = Date { year, month, day };
            if Date::from_days(candidate.to_days()) == candidate {
                return candidate;
            }
            day -= 1;
        }
    }

    fn render(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

// ---------------------------------------------------------------------
// Markdown table reading: find a table by the names in its header
// row, so prose around it (and other tables) never confuses the
// tools. The templates fix the headers; instances keep them.

fn split_row(line: &str) -> Vec<String> {
    let line = line.trim();
    let line = line.strip_prefix('|').unwrap_or(line);
    let line = line.strip_suffix('|').unwrap_or(line);
    line.split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

fn is_separator_row(line: &str) -> bool {
    let cells = split_row(line);
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

/// The first table in `text` whose header contains every required
/// name (case-insensitive substring per column). Returns the
/// header cells and the data rows, capped at MAX_ROWS.
pub fn find_table(text: &str, required: &[&str]) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    let lines: Vec<&str> = text.lines().collect();
    for i in 0..lines.len() {
        if !lines[i].trim_start().starts_with('|') {
            continue;
        }
        let header = split_row(lines[i]);
        let lowered: Vec<String> = header.iter().map(|h| h.to_lowercase()).collect();
        if !required
            .iter()
            .all(|req| lowered.iter().any(|h| h.contains(&req.to_lowercase())))
        {
            continue;
        }
        if i + 1 >= lines.len() || !is_separator_row(lines[i + 1]) {
            continue;
        }
        let mut rows = Vec::new();
        for line in &lines[i + 2..] {
            if !line.trim_start().starts_with('|') || rows.len() >= MAX_ROWS {
                break;
            }
            rows.push(split_row(line));
        }
        return Some((header, rows));
    }
    None
}

fn column_index(header: &[String], name: &str) -> Option<usize> {
    header
        .iter()
        .position(|h| h.trim().eq_ignore_ascii_case(name))
        .or_else(|| {
            header
                .iter()
                .position(|h| h.to_lowercase().contains(&name.to_lowercase()))
        })
}

fn cell(row: &[String], index: Option<usize>) -> String {
    index.and_then(|i| row.get(i)).cloned().unwrap_or_default()
}

fn read_artefact(root: &Path, name: &str) -> Result<String, CallError> {
    let path = root.join(name);
    let metadata = std::fs::metadata(&path)
        .map_err(|e| tool_err(format!("cannot read artefact {name} at {path:?}: {e}")))?;
    if metadata.len() > MAX_FILE_BYTES {
        return Err(tool_err(format!(
            "artefact {name} exceeds the {MAX_FILE_BYTES}-byte cap"
        )));
    }
    std::fs::read_to_string(&path)
        .map_err(|e| tool_err(format!("cannot read artefact {name} at {path:?}: {e}")))
}

// ---------------------------------------------------------------------
// Tool dispatch, over the short (unprefixed) names; the host
// server strips its `bacchetta_` wire prefix before calling.
// Unknown tools and malformed arguments are ArgsError; missing
// artefacts are ToolError. The host maps both onto its own
// in-band typed-error dialect (see `server.rs`).

pub fn call_tool(root: &Path, name: &str, args: &Value) -> CallResult {
    match name {
        "curriculum_obligations" => obligations(root, args),
        "curriculum_risks" => risks(root, args),
        "curriculum_evidence" => evidence(root),
        "curriculum_tasks" => tasks(root, args),
        other => Err(args_err(format!("unknown tool: {other}"))),
    }
}

fn str_arg(args: &Value, key: &str) -> Result<Option<String>, CallError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(args_err(format!("argument {key} must be a string"))),
    }
}

fn obligations(root: &Path, args: &Value) -> CallResult {
    let text = read_artefact(root, "audit-calendar.md")?;
    let as_of = match str_arg(args, "as_of")? {
        Some(raw) => Date::parse(&raw)
            .ok_or_else(|| args_err(format!("as_of must be YYYY-MM-DD, got {raw:?}")))?,
        None => Date::today(),
    };
    let window_days: i64 = match args.get("window_days") {
        None | Some(Value::Null) => 90,
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|v| (0..=3660).contains(v))
            .ok_or_else(|| args_err("window_days must be an integer in 0..=3660"))?,
        Some(_) => return Err(args_err("window_days must be an integer")),
    };
    let (header, rows) = find_table(&text, &["obligation", "cadence", "next due"])
        .ok_or_else(|| tool_err("audit-calendar.md: no obligations table found"))?;
    let idx = |name: &str| column_index(&header, name);
    let (ob_i, dr_i, ow_i, ca_i, la_i, ne_i, st_i) = (
        idx("obligation"),
        idx("driver"),
        idx("owner"),
        idx("cadence"),
        idx("last completed"),
        idx("next due"),
        idx("status"),
    );
    let mut out = Vec::new();
    let (mut overdue, mut due_soon, mut undated) = (0u32, 0u32, 0u32);
    for row in &rows {
        let obligation = cell(row, ob_i);
        if obligation.is_empty() {
            continue;
        }
        let cadence = cell(row, ca_i);
        let last = cell(row, la_i);
        let stated_due = cell(row, ne_i);
        let (due, due_source) = match Date::parse(&stated_due) {
            Some(d) => (Some(d), "stated"),
            None => {
                let months = match cadence.to_lowercase().as_str() {
                    c if c.contains("month") && !c.contains("quarter") => Some(1),
                    c if c.contains("quarter") => Some(3),
                    c if c.contains("annual") || c.contains("year") => Some(12),
                    _ => None,
                };
                match (months, Date::parse(&last)) {
                    (Some(m), Some(l)) => (Some(l.add_months(m)), "computed"),
                    _ => (None, "none"),
                }
            }
        };
        let state = match due {
            None => {
                undated += 1;
                "undated"
            }
            Some(d) if d < as_of => {
                overdue += 1;
                "overdue"
            }
            Some(d) if (d.to_days() - as_of.to_days()) <= window_days => {
                due_soon += 1;
                "due_soon"
            }
            Some(_) => "scheduled",
        };
        out.push(json!({
            "obligation": obligation,
            "driver": cell(row, dr_i),
            "owner": cell(row, ow_i),
            "cadence": cadence,
            "last_completed": last,
            "next_due": due.map(|d| d.render()),
            "due_source": due_source,
            "status": cell(row, st_i),
            "state": state,
        }));
    }
    Ok(json!({
        "as_of": as_of.render(),
        "window_days": window_days,
        "counts": {"overdue": overdue, "due_soon": due_soon, "undated": undated, "total": out.len()},
        "obligations": out,
    }))
}

fn risk_rank(level: &str) -> Option<i32> {
    match level.trim().to_lowercase().as_str() {
        "very low" => Some(0),
        "low" => Some(1),
        "moderate" | "mod" | "medium" => Some(2),
        "high" => Some(3),
        "very high" | "critical" => Some(4),
        _ => None,
    }
}

fn risks(root: &Path, args: &Value) -> CallResult {
    let text = read_artefact(root, "risk-register.md")?;
    let min_rank = match str_arg(args, "min_risk")? {
        Some(raw) => Some(
            risk_rank(&raw)
                .ok_or_else(|| args_err(format!("min_risk is not a known level: {raw:?}")))?,
        ),
        None => None,
    };
    let status_filter = str_arg(args, "status")?.map(|s| s.to_lowercase());
    let (header, rows) = find_table(&text, &["id", "risk", "status"])
        .ok_or_else(|| tool_err("risk-register.md: no register table found"))?;
    let risk_col = header
        .iter()
        .position(|h| h.trim().eq_ignore_ascii_case("risk"))
        .ok_or_else(|| tool_err("risk-register.md: no exact Risk column"))?;
    let (id_i, as_i, ri_i, ow_i, du_i, st_i) = (
        column_index(&header, "id"),
        column_index(&header, "asset"),
        Some(risk_col),
        column_index(&header, "owner"),
        column_index(&header, "due"),
        column_index(&header, "status"),
    );
    let mut by_risk = serde_json::Map::new();
    let mut by_status = serde_json::Map::new();
    let mut out = Vec::new();
    for row in &rows {
        let id = cell(row, id_i);
        if id.is_empty() {
            continue;
        }
        let risk = cell(row, ri_i);
        let status = cell(row, st_i);
        let n = by_risk.get(&risk).and_then(Value::as_i64).unwrap_or(0);
        by_risk.insert(risk.clone(), json!(n + 1));
        let n = by_status.get(&status).and_then(Value::as_i64).unwrap_or(0);
        by_status.insert(status.clone(), json!(n + 1));
        if let Some(min) = min_rank
            && risk_rank(&risk).map(|r| r < min).unwrap_or(true)
        {
            continue;
        }
        if let Some(filter) = &status_filter
            && !status.to_lowercase().contains(filter.as_str())
        {
            continue;
        }
        out.push(json!({
            "id": id,
            "asset": cell(row, as_i),
            "risk": risk,
            "owner": cell(row, ow_i),
            "due": cell(row, du_i),
            "status": status,
        }));
    }
    Ok(json!({
        "counts": {"by_risk": by_risk, "by_status": by_status},
        "rows": out,
    }))
}

const EVIDENCE_KINDS: [(&str, &[&str]); 4] = [
    ("charter/scope", &["charter", "scope"]),
    ("report", &["report"]),
    ("remediation tracker", &["remediation"]),
    ("closure memo", &["closure"]),
];

fn evidence(root: &Path) -> CallResult {
    let dir: PathBuf = root.join("evidence");
    let entries = std::fs::read_dir(&dir)
        .map_err(|e| tool_err(format!("cannot read evidence tree at {dir:?}: {e}")))?;
    let mut obligations = Vec::new();
    let mut complete = 0u32;
    for entry in entries.take(MAX_FILES) {
        let entry = entry.map_err(|e| tool_err(format!("evidence tree read failed: {e}")))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let mut files: Vec<String> = Vec::new();
        if let Ok(inner) = std::fs::read_dir(&path) {
            for f in inner.take(MAX_FILES).flatten() {
                files.push(f.file_name().to_string_lossy().to_lowercase());
            }
        }
        let (mut present, mut missing) = (Vec::new(), Vec::new());
        for (kind, needles) in EVIDENCE_KINDS {
            if files.iter().any(|f| needles.iter().any(|n| f.contains(n))) {
                present.push(kind);
            } else {
                missing.push(kind);
            }
        }
        if missing.is_empty() {
            complete += 1;
        }
        obligations.push(json!({
            "obligation": name,
            "present": present,
            "missing": missing,
        }));
    }
    obligations.sort_by_key(|o| o["obligation"].as_str().unwrap_or("").to_string());
    Ok(json!({
        "obligations": obligations,
        "counts": {"complete": complete, "total": obligations.len()},
    }))
}

fn tasks(root: &Path, args: &Value) -> CallResult {
    let module_filter: Option<u32> = match args.get("module") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(
            n.as_u64()
                .filter(|v| *v <= 99)
                .ok_or_else(|| args_err("module must be an integer in 0..=99"))? as u32,
        ),
        Some(_) => return Err(args_err("module must be an integer")),
    };
    let dir = root.join("tasks");
    let entries = std::fs::read_dir(&dir)
        .map_err(|e| tool_err(format!("cannot read task packs at {dir:?}: {e}")))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries.take(MAX_FILES) {
        let entry = entry.map_err(|e| tool_err(format!("task pack read failed: {e}")))?;
        let path = entry.path();
        if path.extension().is_some_and(|x| x == "md") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut packs = Vec::new();
    let (mut total_all, mut done_all) = (0u32, 0u32);
    for path in paths {
        let text = read_artefact(
            root,
            &format!("tasks/{}", path.file_name().unwrap().to_string_lossy()),
        )?;
        let module = text
            .lines()
            .find_map(|l| l.strip_prefix("module:"))
            .and_then(|v| v.trim().parse::<u32>().ok());
        if let Some(want) = module_filter
            && module != Some(want)
        {
            continue;
        }
        let (mut total, mut done) = (0u32, 0u32);
        for line in text.lines() {
            let line = line.trim_start();
            if line.starts_with("- [ ]") {
                total += 1;
            } else if line.starts_with("- [x]") || line.starts_with("- [X]") {
                total += 1;
                done += 1;
            }
        }
        total_all += total;
        done_all += done;
        packs.push(json!({
            "file": path.file_name().unwrap().to_string_lossy(),
            "module": module,
            "total": total,
            "done": done,
            "open": total - done,
        }));
    }
    Ok(json!({
        "packs": packs,
        "totals": {"total": total_all, "done": done_all, "open": total_all - done_all},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_with(files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-curr-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for (name, body) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        dir
    }

    #[test]
    fn artefact_root_refuses_a_non_directory() {
        let root = ArtefactRoot::resolve(Some(PathBuf::from("/definitely/not/a/real/directory")));
        let err = root.require().expect_err("a non-directory must refuse");
        assert!(err.contains("is not a directory"), "{err}");
    }

    #[test]
    fn artefact_root_accepts_a_directory() {
        let dir = root_with(&[("audit-calendar.md", CALENDAR)]);
        let root = ArtefactRoot::resolve(Some(dir));
        assert!(root.require().is_ok());
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        let map: std::collections::HashMap<String, std::ffi::OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), std::ffi::OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn default_root_prefers_bacchetta_home() {
        let got = default_root_from(env_of(&[
            (crate::store::ENV_HOME, "/srv/bacchetta"),
            ("XDG_DATA_HOME", "/xdg/data"),
            ("HOME", "/home/op"),
        ]));
        assert_eq!(
            got,
            Some(PathBuf::from("/srv/bacchetta/curriculum-artefacts"))
        );
    }

    #[test]
    fn default_root_uses_state_directory_declaration() {
        let got = default_root_from(env_of(&[
            (STATE_DIRECTORY_ENV, "/run/state/bacchetta:/other"),
            ("XDG_DATA_HOME", "/xdg/data"),
            ("HOME", "/home/op"),
        ]));
        assert_eq!(
            got,
            Some(PathBuf::from("/run/state/bacchetta/curriculum-artefacts"))
        );
    }

    #[test]
    fn default_root_uses_absolute_xdg_data_home() {
        let got = default_root_from(env_of(&[
            ("XDG_DATA_HOME", "/xdg/data"),
            ("HOME", "/home/op"),
        ]));
        assert_eq!(
            got,
            Some(PathBuf::from("/xdg/data/bacchetta/curriculum-artefacts"))
        );
    }

    #[test]
    fn default_root_ignores_relative_xdg_data_home() {
        let got = default_root_from(env_of(&[
            ("XDG_DATA_HOME", "relative/data"),
            ("HOME", "/home/op"),
        ]));
        assert_eq!(
            got,
            Some(PathBuf::from(
                "/home/op/.local/share/bacchetta/curriculum-artefacts"
            ))
        );
    }

    #[test]
    fn default_root_home_fallback() {
        let got = default_root_from(env_of(&[("HOME", "/home/op")]));
        assert_eq!(
            got,
            Some(PathBuf::from(
                "/home/op/.local/share/bacchetta/curriculum-artefacts"
            ))
        );
    }

    #[test]
    fn default_root_unresolved_without_any_home() {
        assert_eq!(default_root_from(env_of(&[])), None);
    }

    #[test]
    fn date_parse_and_arithmetic() {
        let d = Date::parse("2027-01-30").unwrap();
        assert_eq!(d.render(), "2027-01-30");
        assert_eq!(Date::parse("2027-02-31"), None);
        assert_eq!(Date::parse("30-01-2027"), None);
        assert_eq!(
            Date::parse("2026-12-31").unwrap().add_months(3).render(),
            "2027-03-31"
        );
        assert_eq!(
            Date::parse("2027-01-31").unwrap().add_months(1).render(),
            "2027-02-28"
        );
        assert_eq!(
            Date::parse("2026-12-15").unwrap().add_months(12).render(),
            "2027-12-15"
        );
    }

    const CALENDAR: &str = "\
# Calendar

| Obligation | Driver | Owner | Cadence | Last completed | Next due | Status | Evidence |
|---|---|---|---|---|---|---|---|
| Penetration test | Policy | IT lead | Annual | 2026-05-01 |  | In remediation | audits/pen-test/ |
| Risk assessment | Law | Security Official | Annual |  | 2025-06-01 | Overdue | audits/sra/ |
| Access reviews | Law | IT lead | Quarterly | 2026-10-01 |  | Running | audits/access/ |
";

    #[test]
    fn obligations_states_and_computed_due() {
        let root = root_with(&[("audit-calendar.md", CALENDAR)]);
        let out = call_tool(
            &root,
            "curriculum_obligations",
            &json!({"as_of": "2026-12-15", "window_days": 90}),
        )
        .unwrap();
        assert_eq!(out["counts"]["overdue"], 1);
        let rows = out["obligations"].as_array().unwrap();
        let pen = &rows[0];
        assert_eq!(pen["next_due"], "2027-05-01");
        assert_eq!(pen["due_source"], "computed");
        assert_eq!(pen["state"], "scheduled");
        let sra = &rows[1];
        assert_eq!(sra["state"], "overdue");
        let access = &rows[2];
        assert_eq!(access["next_due"], "2027-01-01");
        assert_eq!(access["state"], "due_soon");
    }

    const REGISTER: &str = "\
# Risk Register

| ID | Asset | Threat source → event | Vulnerability / predisposing condition | Existing safeguards | Likelihood (init × success) | Impact | Risk | Response (mitigate/accept/transfer/avoid) | Owner | Due | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R-01 | Blob storage | External actor → bulk download | Public access not disabled | Entra auth; TLS | Mod × Low | High | High | Mitigate | IT lead | 2027-01-30 | Open |
| R-02 | Identity tenant | Phishing → credential theft | SMS MFA for admins | CA policies | High × Mod | High | Moderate | Mitigate | IT lead | 2027-02-01 | Open |
| R-03 | Site gateway | Outage → clinic offline | Single gateway per site | UPS | Low × Low | Moderate | Low | Accept (signed) | IT lead |  | Closed |
";

    #[test]
    fn risks_counts_and_filters() {
        let root = root_with(&[("risk-register.md", REGISTER)]);
        let out = call_tool(&root, "curriculum_risks", &json!({})).unwrap();
        assert_eq!(out["counts"]["by_risk"]["High"], 1);
        assert_eq!(out["rows"].as_array().unwrap().len(), 3);
        let highs = call_tool(&root, "curriculum_risks", &json!({"min_risk": "High"})).unwrap();
        let rows = highs["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "R-01");
        let open = call_tool(&root, "curriculum_risks", &json!({"status": "open"})).unwrap();
        assert_eq!(open["rows"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn evidence_completeness() {
        let root = root_with(&[
            ("evidence/pen-test/report-2026.pdf", "x"),
            ("evidence/pen-test/closure-memo.md", "x"),
            ("evidence/sra/charter.md", "x"),
            ("evidence/sra/report.md", "x"),
            ("evidence/sra/remediation-tracker.md", "x"),
            ("evidence/sra/closure-memo.md", "x"),
        ]);
        let out = call_tool(&root, "curriculum_evidence", &json!({})).unwrap();
        assert_eq!(out["counts"]["total"], 2);
        assert_eq!(out["counts"]["complete"], 1);
        let pen = &out["obligations"].as_array().unwrap()[0];
        assert_eq!(pen["obligation"], "pen-test");
        assert_eq!(pen["missing"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn tasks_progress() {
        let root = root_with(&[
            (
                "tasks/module-01.md",
                "---\nmodule: 01\n---\n- [ ] M01-01 a\n- [x] M01-02 b\n- [ ] M01-03 c\n",
            ),
            (
                "tasks/module-02.md",
                "---\nmodule: 02\n---\n- [X] M02-01 a\n",
            ),
        ]);
        let out = call_tool(&root, "curriculum_tasks", &json!({})).unwrap();
        assert_eq!(out["totals"]["total"], 4);
        assert_eq!(out["totals"]["done"], 2);
        let only2 = call_tool(&root, "curriculum_tasks", &json!({"module": 2})).unwrap();
        assert_eq!(only2["packs"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn missing_artefact_is_an_in_band_error() {
        let root = root_with(&[]);
        match call_tool(&root, "curriculum_risks", &json!({})) {
            Err(CallError::Tool(_)) => {}
            other => panic!("expected in-band tool error, got {other:?}"),
        }
    }

    #[test]
    fn unknown_tool_is_an_args_error() {
        let root = root_with(&[]);
        match call_tool(&root, "nope", &json!({})) {
            Err(CallError::Args(_)) => {}
            other => panic!("expected args error, got {other:?}"),
        }
    }
}

impl std::fmt::Debug for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Args(e) => write!(f, "Args({:?})", e.0),
            CallError::Tool(e) => write!(f, "Tool({:?})", e.0),
        }
    }
}
