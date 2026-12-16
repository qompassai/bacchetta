//! The declared tool surface. Schemas and annotations are born
//! with the tools (Tiger Style MCP Rules 3 and 5): every input
//! schema is an object with an explicit `properties` key, and
//! every tool declares its access hints. Four tools, all
//! read-only — the server's whole surface, well inside the
//! 25-tool budget. No `outputSchema` is published: results are
//! derived views over operator-owned markdown whose shape the
//! tools document in prose; a schema that is not enforced is
//! decoration (the host server's Rule 3 reasoning, followed here).

use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Map, Value, json};

/// The tool names, in catalog order.
pub const TOOL_NAMES: [&str; 4] = [
    "curriculum_obligations",
    "curriculum_risks",
    "curriculum_evidence",
    "curriculum_tasks",
];

fn schema(props: &[(&str, Value)], required: &[&str]) -> Map<String, Value> {
    let mut map = Map::new();
    for (name, prop) in props {
        map.insert((*name).to_string(), prop.clone());
    }
    let value = json!({
        "type": "object",
        "properties": map,
        "required": required,
        "additionalProperties": false,
    });
    match value {
        Value::Object(map) => map,
        _ => unreachable!("schema literal is an object"),
    }
}

fn read_ann() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

pub fn tool_definitions() -> Vec<Tool> {
    vec![
        Tool::new(
            "curriculum_obligations",
            "The audit-calendar obligations (Module 01): every row of the calendar instance with its due date — stated, or computed from last completed + cadence — and its state as of the given date: overdue, due_soon (within window_days), scheduled, or undated.",
            schema(
                &[
                    ("as_of", json!({"type": "string", "description": "YYYY-MM-DD; defaults to today."})),
                    ("window_days", json!({"type": "integer", "description": "Due-soon window in days; default 90."})),
                ],
                &[],
            ),
        )
        .with_annotations(read_ann()),
        Tool::new(
            "curriculum_risks",
            "The HIPAA risk register (Module 02): counts by risk level and status, plus the register rows, optionally filtered to a minimum risk level (Very Low < Low < Moderate < High < Very High) and/or a status substring.",
            schema(
                &[
                    ("min_risk", json!({"type": "string"})),
                    ("status", json!({"type": "string"})),
                ],
                &[],
            ),
        )
        .with_annotations(read_ann()),
        Tool::new(
            "curriculum_evidence",
            "Evidence-tree completeness (Modules 01/03): for each obligation directory under evidence/, which of the four artefact kinds are present — charter/scope, report, remediation tracker, closure memo — and which are missing.",
            schema(&[], &[]),
        )
        .with_annotations(read_ann()),
        Tool::new(
            "curriculum_tasks",
            "Task-pack progress: per curriculum task pack, the checkbox totals (total / done / open), with overall totals; optionally restricted to one module number.",
            schema(&[("module", json!({"type": "integer"}))], &[]),
        )
        .with_annotations(read_ann()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_is_four_read_only_tools_in_order() {
        let defs = tool_definitions();
        let names: Vec<String> = defs.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names, TOOL_NAMES);
        for tool in &defs {
            let ann = tool.annotations.as_ref().expect("annotations");
            assert_eq!(ann.read_only_hint, Some(true));
            assert_eq!(ann.destructive_hint, Some(false));
            assert_eq!(ann.idempotent_hint, Some(true));
            assert_eq!(ann.open_world_hint, Some(false));
            assert_eq!(tool.input_schema.get("type"), Some(&json!("object")));
            assert!(tool.input_schema.contains_key("properties"));
        }
    }
}
