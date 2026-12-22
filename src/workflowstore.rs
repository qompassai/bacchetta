//! Persistence for the workflow core: one JSON file beside
//! the inventory (`workflows.json` in the server home), in the
//! registry store's pattern — bounded on read, rewritten whole
//! on change, write-then-rename so a crash cannot tear it. A
//! corrupt file is an error, never a silent reset: a workflow
//! run is an audit record of a procedure performed on a person
//! and their devices, and losing it quietly is the failure the
//! record exists to prevent.

use std::path::{Path, PathBuf};

use crate::workflow::{MAX_RUNS, Workflows};

/// Hard bound on the workflows file. 1 MiB is hundreds of runs
/// with their step records; larger is corruption or abuse.
pub const MAX_WORKFLOWS_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub struct WorkflowStoreError {
    pub code: &'static str,
    pub message: String,
}

impl WorkflowStoreError {
    fn new(code: &'static str, message: String) -> WorkflowStoreError {
        WorkflowStoreError { code, message }
    }
}

pub struct WorkflowStore {
    path: PathBuf,
    pub workflows: Workflows,
}

impl WorkflowStore {
    /// The workflows file's place: beside `inventory.json` in
    /// the server home the inventory store already resolved.
    pub fn path_in_home(home: &Path) -> PathBuf {
        home.join("workflows.json")
    }

    /// Load the workflow state, or start empty when the file
    /// does not exist yet. Oversize, unparseable, and
    /// over-bound files are errors.
    pub fn load(path: PathBuf) -> Result<WorkflowStore, WorkflowStoreError> {
        let workflows = match std::fs::metadata(&path) {
            Ok(meta) => {
                if meta.len() > MAX_WORKFLOWS_BYTES {
                    return Err(WorkflowStoreError::new(
                        "workflows_too_large",
                        format!(
                            "workflows file is {} bytes; bound is {MAX_WORKFLOWS_BYTES}",
                            meta.len()
                        ),
                    ));
                }
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    WorkflowStoreError::new(
                        "workflows_read_failed",
                        format!("cannot read {}: {e}", path.display()),
                    )
                })?;
                serde_json::from_str::<Workflows>(&text).map_err(|e| {
                    WorkflowStoreError::new(
                        "workflows_parse_failed",
                        format!("cannot parse {}: {e}", path.display()),
                    )
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Workflows::default(),
            Err(e) => {
                return Err(WorkflowStoreError::new(
                    "workflows_read_failed",
                    format!("cannot stat {}: {e}", path.display()),
                ));
            }
        };
        if workflows.runs.len() > MAX_RUNS {
            return Err(WorkflowStoreError::new(
                "workflows_over_bound",
                format!(
                    "workflows hold {} runs; bound is {MAX_RUNS}",
                    workflows.runs.len()
                ),
            ));
        }
        Ok(WorkflowStore { path, workflows })
    }

    /// Persist the whole state, write-then-rename.
    pub fn save(&self) -> Result<(), WorkflowStoreError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                WorkflowStoreError::new(
                    "workflows_write_failed",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
        let text = serde_json::to_string_pretty(&self.workflows).map_err(|e| {
            WorkflowStoreError::new(
                "workflows_write_failed",
                format!("cannot serialize workflows: {e}"),
            )
        })?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| {
            WorkflowStoreError::new(
                "workflows_write_failed",
                format!("cannot write {}: {e}", tmp.display()),
            )
        })?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            WorkflowStoreError::new(
                "workflows_write_failed",
                format!("cannot replace {}: {e}", self.path.display()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Acceptance;
    use crate::workflow::plan_start;

    fn at() -> &'static str {
        "2026-12-22T18:00:00Z"
    }

    fn acceptance(plan: String) -> Acceptance {
        Acceptance::new("operator", None, false, plan, at())
    }

    fn temp_store(tag: &str) -> (PathBuf, WorkflowStore) {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-workflow-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("workflows.json");
        let store = WorkflowStore::load(path.clone()).expect("fresh workflows load");
        (path, store)
    }

    #[test]
    fn workflows_round_trip_through_disk() {
        let (path, mut store) = temp_store("roundtrip");
        let run = store
            .workflows
            .start(
                "password_reset",
                "user label",
                None,
                None,
                &acceptance(plan_start("password_reset", "user label")),
                at(),
            )
            .expect("start");
        store.save().expect("save");
        let reloaded = WorkflowStore::load(path).expect("reload");
        assert_eq!(reloaded.workflows.runs.len(), 1);
        assert_eq!(reloaded.workflows.runs[0].id, run.id);
        assert_eq!(reloaded.workflows.runs[0].steps.len(), run.steps.len());
    }

    #[test]
    fn corrupt_workflows_are_an_error_not_a_reset() {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-workflow-test-{}-corrupt",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("workflows.json");
        std::fs::write(&path, "{not json").expect("write corrupt file");
        match WorkflowStore::load(path) {
            Ok(_) => panic!("corrupt file must error, not load"),
            Err(e) => assert_eq!(e.code, "workflows_parse_failed"),
        }
    }
}
