// ==============================================================================
// schema.rs - triage_report tool schema
// ==============================================================================
// Description: The forced-tool-use input_schema from docs/spec.md §5. Note
//              `status` (new/recurring/escalating/resolved) is deliberately
//              absent — it's computed by triage-collector's history, never
//              asked of the model (spec §5). The run's event total and health
//              verdict are absent too: the analyst computes them (ADR-032).
// Author: Matt Barham
// Created: 2026-09-09
// Modified: 2027-01-01
// Version: 0.3.0
// ==============================================================================

use serde_json::{json, Value};

pub const TRIAGE_REPORT_TOOL_NAME: &str = "triage_report";

/// The severities `finding.severity` accepts.
pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

pub fn triage_report_tool() -> Value {
    json!({
        "name": TRIAGE_REPORT_TOOL_NAME,
        "description": "Record the triage report for this run's aggregated log templates. Call this exactly once with the complete report: a short overall summary and one finding per template that represents a genuine issue (omit templates that are routine/benign — an empty findings array is a valid, good report).",
        "strict": true,
        "input_schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["summary", "findings"],
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "1-3 sentence overview of this run's log activity."
                },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "template_ref",
                            "severity",
                            "service",
                            "issue",
                            "count",
                            "first_seen",
                            "last_seen",
                            "recommendation"
                        ],
                        "properties": {
                            "template_ref": {
                                "type": "string",
                                "description": "The template_ref this finding is about (for example \"t12\"), copied verbatim from the input data. When one finding covers several templates with the same root cause, list them comma-separated or as a range (for example \"t3, t7-t9\"), most representative first."
                            },
                            "severity": {
                                "type": "string",
                                "enum": SEVERITIES
                            },
                            "service": {
                                "type": "string",
                                "description": "service_name copied verbatim from the input data."
                            },
                            "issue": {
                                "type": "string",
                                "description": "What's happening. For any claim of a process signal, crash, shutdown, restart, OOM, or worker recycling, must include a verbatim >=20 char fragment from an exemplar line per the Evidence Rules."
                            },
                            "count": {
                                "type": "integer",
                                "description": "Occurrence count, copied verbatim from the input data."
                            },
                            "first_seen": {
                                "type": "string",
                                "description": "Copied verbatim from the input data."
                            },
                            "last_seen": {
                                "type": "string",
                                "description": "Copied verbatim from the input data."
                            },
                            "recommendation": {
                                "type": "string",
                                "description": "A specific remediation step for CRITICAL/HIGH findings. May be empty for LOW/INFO."
                            }
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Totals and the verdict are computed by the analyst; asking the model for
    /// them produced wrong sums and a `degraded` with nothing above MEDIUM.
    #[test]
    fn model_is_not_asked_for_values_the_analyst_computes() {
        let tool = triage_report_tool();
        assert_eq!(tool["input_schema"]["required"], json!(["summary", "findings"]));
        let properties = tool["input_schema"]["properties"].as_object().unwrap();
        assert!(!properties.contains_key("total_events"));
        assert!(!properties.contains_key("health"));
    }
}
