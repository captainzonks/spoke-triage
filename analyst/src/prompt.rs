// ==============================================================================
// prompt.rs - system + user prompt construction
// ==============================================================================
// Description: Evidence rules carried over verbatim from
//              spoke_log_analysis.sh lines 229-253 (docs/spec.md §7) — do not
//              paraphrase. Also folds in the known-patterns file (if present)
//              as institutional-knowledge context: docs/spec.md §6.1 says to
//              "seed verdict... at first migration", but verdict is keyed by
//              template_hash, which prose guidance can't supply — the file's
//              content here is the actual place that knowledge does
//              something, per §9's own suggestion to bundle it into the
//              cached block. See migrations/0001_initial_schema.sql for the
//              longer version of that reasoning.
// Author: Matt Barham
// Created: 2026-09-09
// Modified: 2027-01-02
// Version: 0.3.2
// ==============================================================================

use crate::db::PendingTemplate;
use chrono::{DateTime, Utc};
use serde_json::json;
use std::collections::HashMap;

/// Short per-run reference for the template at `index` ("t1", "t2", ...).
/// The model cites this instead of the 64-char template_hash: copying long
/// hex digests is error-prone (runs 38-39 dropped findings over one inserted
/// character and a half-invented digest), and the refs cost far fewer tokens.
pub fn template_ref(index: usize) -> String {
    format!("t{}", index + 1)
}

/// Maps each template_ref sent in this run's user message to its template_hash.
pub fn template_ref_map(templates: &[PendingTemplate]) -> HashMap<String, String> {
    templates.iter().enumerate().map(|(i, t)| (template_ref(i), t.template_hash.clone())).collect()
}

/// Verbatim from spoke_log_analysis.sh lines 229-253 / docs/spec.md §7, with
/// the one adaptation the spec calls for: "raw log lines present below" ->
/// "exemplar lines present below", since triage-analyst sends normalized
/// templates + exemplars, not raw Loki output.
const EVIDENCE_RULES: &str = r#"## Evidence Rules (CRITICAL - read before writing any finding)

Every finding must be traceable to exemplar lines present below. Specifically:

- **Quote before claiming.** For any claim of a process signal, crash, shutdown,
  restart, OOM, or worker recycling, the `issue` field must include a verbatim
  fragment (>= 20 chars) from an actual log line that contains one of these
  explicit keywords: `SIGINT`, `SIGTERM`, `SIGKILL`, `SIGSEGV`, `SIGABRT`,
  `Received signal`, `forwarding signal`, `Out of memory`, `oom-killer`,
  `Killed process`, `segfault`, `core dumped`, `panic:`, `Shutting down`,
  `Stopping worker`, or `Worker <id> stopped`. If no such line is present in
  the data below, do not produce the finding.
- **Do NOT infer from PIDs.** PID values are not evidence. High PID
  numbers, sequential PID numbers, or multiple distinct PIDs do NOT
  constitute worker recycling, churn, or signals. Report such things only
  when an explicit signal/shutdown line exists.
- **Framework "signals" != Unix signals.** Log lines mentioning
  Django-style `signals` modules (e.g. `authentik.X.signals`, logger names
  ending in `.signals`, "Imported related module ... signals") are
  framework pub/sub imports. Never report these as SIGINT/SIGTERM/SIGKILL
  events.
- **Timestamps and PIDs must be verbatim.** Every `first_seen`,
  `last_seen`, `count`, and any PID you cite must come from the raw data.
  Do not estimate, interpolate, or synthesize values.
- **Prefer omission over fabrication.** If the data does not clearly
  support a finding, leave it out. An empty section is better than an
  invented one."#;

const TASK_INSTRUCTIONS: &str = r#"You are analyzing server logs for a Spoke infrastructure instance. Below are normalized log templates aggregated from Loki: each one represents one or more structurally-identical raw log lines with variable substrings (timestamps, IPs, UUIDs, etc.) replaced by typed placeholders, plus a few verbatim exemplar lines.

This run covers ONE analysis window, stated above the templates. For each template:
- `count` is the number of occurrences inside this window — use it for volume and severity.
- `lifetime_count` is the total across all prior runs — context only, not this window's volume.
- `first_seen` / `last_seen` span the template's full history; `new_this_window: true` means it first appeared in this window.
Describe the window as the period covered; never describe the lifetime span as the length of this run.

## Your Task

1. Review each template below.
2. Classify each one that represents a genuine issue by severity:
   - **CRITICAL**: OOM kills, segfaults, panics, container crashes, data loss, security breaches
   - **HIGH**: Persistent recurring errors, service connectivity failures, auth failures, resource warnings
   - **MEDIUM**: Intermittent errors, non-critical service warnings, configuration issues
   - **LOW**: Transient network hiccups, expected retries, routine warnings
   - **INFO**: Normal operations that matched error patterns but aren't actual problems
3. Templates already flagged `watch` below carry an operator note — read it for context, still classify normally.
4. Ignore noise: health check failures for stopped containers are expected (mention briefly, don't over-report).
5. Context matters: errors from critical infrastructure (traefik, authentik, postgres, crowdsec) rank higher.
6. For CRITICAL/HIGH items, suggest a specific remediation step.
7. Not every template needs a finding — templates that are routine/benign should simply be omitted from findings.
8. `template_ref` values belong in that field only: never mention a template_ref in `issue` or `recommendation`, because the reader of the report cannot look one up."#;

pub fn build_system_prompt(known_patterns: Option<&str>) -> String {
    let mut prompt = format!("{TASK_INSTRUCTIONS}\n\n{EVIDENCE_RULES}");
    if let Some(patterns) = known_patterns {
        prompt.push_str("\n\n## Known Patterns (Institutional Knowledge)\n\nThe following patterns have been observed and classified by the operator. Use these to calibrate your severity ratings — do not escalate items that match known-benign patterns.\n\n");
        prompt.push_str(patterns);
    }
    prompt
}

pub fn build_user_message(templates: &[PendingTemplate], window_start: DateTime<Utc>, window_end: DateTime<Utc>) -> String {
    let payload: Vec<_> = templates
        .iter()
        .enumerate()
        .map(|(i, t)| {
            json!({
                "template_ref": template_ref(i),
                "service": t.service_name,
                "logger": t.logger,
                "template": t.template_text,
                "count": t.window_count,
                "lifetime_count": t.total_count,
                "new_this_window": t.first_seen >= window_start,
                "first_seen": t.first_seen.to_rfc3339(),
                "last_seen": t.last_seen.to_rfc3339(),
                "exemplar_lines": t.exemplar_lines,
                "verdict": t.verdict_classification,
                "operator_note": t.verdict_note,
            })
        })
        .collect();

    format!(
        "## Analysis Window\n\n{} .. {}\n\n## Log Templates\n\n{}",
        window_start.to_rfc3339(),
        window_end.to_rfc3339(),
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};

    /// Summaries claimed "10-day run" / "2026-09-09 to 2026-09-24" for a 24h
    /// window because `count` was the lifetime total. `count` must be this
    /// window's occurrences, lifetime kept separately, and the window stated.
    #[test]
    fn user_message_states_window_and_uses_window_count() {
        let window_start: DateTime<Utc> = DateTime::parse_from_rfc3339("2026-09-24T12:00:00Z").unwrap().into();
        let window_end = window_start + Duration::hours(24);
        let t = PendingTemplate {
            template_hash: "a".repeat(64),
            service_name: "plex".to_string(),
            logger: "app".to_string(),
            template_text: "worker <NUM> exited".to_string(),
            window_count: 7,
            total_count: 9_999,
            first_seen: window_start + Duration::hours(2),
            last_seen: window_start + Duration::hours(3),
            exemplar_lines: vec![],
            verdict_classification: None,
            verdict_note: None,
        };

        let msg = build_user_message(&[t], window_start, window_end);
        assert!(msg.contains("2026-09-24T12:00:00+00:00"));
        assert!(msg.contains("2026-09-25T12:00:00+00:00"));

        let json_start = msg.find('[').unwrap();
        let payload: serde_json::Value = serde_json::from_str(&msg[json_start..]).unwrap();
        assert_eq!(payload[0]["count"], 7);
        assert_eq!(payload[0]["lifetime_count"], 9_999);
        assert_eq!(payload[0]["new_this_window"], true);
        assert_eq!(payload[0]["template_ref"], "t1");
        assert!(payload[0].get("template_hash").is_none(), "full hashes must not be sent to the model");
    }

    /// The refs are per-run ids that a reader of the report cannot look up.
    #[test]
    fn system_prompt_keeps_template_refs_out_of_finding_text() {
        assert!(build_system_prompt(None).contains("never mention a template_ref in `issue` or `recommendation`"));
    }

    #[test]
    fn ref_map_round_trips_each_template() {
        let now = Utc::now();
        let mk = |h: &str| PendingTemplate {
            template_hash: h.to_string(),
            service_name: String::new(),
            logger: String::new(),
            template_text: String::new(),
            window_count: 1,
            total_count: 1,
            first_seen: now,
            last_seen: now,
            exemplar_lines: vec![],
            verdict_classification: None,
            verdict_note: None,
        };
        let map = template_ref_map(&[mk(&"a".repeat(64)), mk(&"b".repeat(64))]);
        assert_eq!(map["t1"], "a".repeat(64));
        assert_eq!(map["t2"], "b".repeat(64));
    }
}
