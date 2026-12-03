// ==============================================================================
// loki.rs - Loki query_range client
// ==============================================================================
// Description: Queries Loki for the same four severity buckets as
//              spoke_log_analysis.sh (docs/spec.md §3.1 step 1), from
//              scripts/maintenance/spoke_log_analysis.sh lines 192-195 in the
//              spoke repo, with the level buckets widened to any casing. Log
//              queries require query_range — Loki's instant-query endpoint
//              rejects log-selector queries.
// Author: Matt Barham
// Created: 2026-09-09
// Modified: 2026-12-03
// Version: 0.2.0
// ==============================================================================

use serde::Deserialize;
use std::collections::HashMap;

/// (label, LogQL query, limit) — from spoke_log_analysis.sh. Label matchers are
/// case-sensitive and services disagree on casing (`error`, `Error`, `ERROR`),
/// so the level buckets match case-insensitively. Their limit is Loki's default
/// `max_entries_limit_per_query`.
pub const SEVERITY_QUERIES: &[(&str, &str, u32)] = &[
    (
        "critical_fatal",
        r#"{job="docker"} |~ `(?i)(\bfatal\b|\bpanic\b|\bsegfault\b|out of memory|\boom[-_ ]?kill|core dump|\bSIGKILL\b|\bSIGSEGV\b|\bSIGABRT\b)`"#,
        5000,
    ),
    (
        "errors",
        r#"{job="docker"} | json | level=~`(?i)error|err`"#,
        5000,
    ),
    (
        "warnings",
        r#"{job="docker"} | json | level=~`(?i)warn|warning`"#,
        5000,
    ),
    (
        "system_issues",
        r#"{job="system"} |~ `(?i)(\berror\b|\bfailed\b|\bcritical\b|\bpanic\b|\boom[-_ ]?kill)`"#,
        5000,
    ),
];

#[derive(Debug, Deserialize)]
struct QueryRangeResponse {
    data: QueryRangeData,
}

#[derive(Debug, Deserialize)]
struct QueryRangeData {
    result: Vec<Stream>,
}

#[derive(Debug, Deserialize)]
pub struct Stream {
    pub stream: HashMap<String, String>,
    /// [unix_nanos_as_string, log_line] per entry; a 3rd structured-metadata
    /// element may be present depending on Loki version, hence Vec<String>
    /// rather than a fixed-size tuple.
    pub values: Vec<Vec<String>>,
}

pub struct LokiClient {
    http: reqwest::Client,
    base_url: String,
    tenant_id: String,
}

impl LokiClient {
    pub fn new(base_url: String, tenant_id: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url,
            tenant_id,
        }
    }

    /// `start_ns`/`end_ns` are Unix nanosecond timestamps, per Loki's
    /// query_range contract.
    pub async fn query_range(
        &self,
        query: &str,
        start_ns: i64,
        end_ns: i64,
        limit: u32,
    ) -> anyhow::Result<Vec<Stream>> {
        let url = format!("{}/loki/api/v1/query_range", self.base_url);
        let response = self
            .http
            .get(&url)
            .header("X-Scope-OrgID", &self.tenant_id)
            .query(&[
                ("query", query.to_string()),
                ("start", start_ns.to_string()),
                ("end", end_ns.to_string()),
                ("limit", limit.to_string()),
            ])
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await?
            .error_for_status()?
            .json::<QueryRangeResponse>()
            .await?;

        Ok(response.data.result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    fn bucket(name: &str) -> (&'static str, u32) {
        let (_, query, limit) = SEVERITY_QUERIES.iter().find(|(label, ..)| *label == name).unwrap();
        (query, *limit)
    }

    /// Loki anchors label matchers at both ends; reproduce that here.
    fn level_matcher(name: &str) -> Regex {
        let pattern = bucket(name).0.split_once("level=~`").unwrap().1.split('`').next().unwrap();
        Regex::new(&format!("^(?:{pattern})$")).unwrap()
    }

    #[test]
    fn errors_bucket_matches_every_level_casing() {
        let re = level_matcher("errors");
        for level in ["error", "Error", "ERROR", "err", "Err", "ERR"] {
            assert!(re.is_match(level), "missed {level}");
        }
        assert!(!re.is_match("warn"));
    }

    #[test]
    fn warnings_bucket_matches_every_level_casing() {
        let re = level_matcher("warnings");
        for level in ["warn", "Warn", "WARN", "warning", "Warning", "WARNING"] {
            assert!(re.is_match(level), "missed {level}");
        }
        assert!(!re.is_match("error"));
    }

    #[test]
    fn level_buckets_ask_for_lokis_default_entry_ceiling() {
        assert_eq!(bucket("errors").1, 5000);
        assert_eq!(bucket("warnings").1, 5000);
    }
}
