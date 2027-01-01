// ==============================================================================
// main.rs - triage-analyst entrypoint
// ==============================================================================
// Description: The only-egress side of spoke-triage (docs/spec.md §3.2).
//              Reads aggregated templates from Postgres, calls the Anthropic
//              Messages API for a structured report (a forced tool call, except
//              on models that must think first, ADR-033), records cost, and
//              writes findings. Never receives raw log lines.
// Author: Matt Barham
// Created: 2026-09-09
// Modified: 2027-01-01
// Version: 0.4.1
// ==============================================================================

mod anthropic;
mod config;
mod cost;
mod db;
mod mail;
mod prompt;
mod report;
mod report_render;
mod schema;

use anthropic::{AnthropicTransport, MessageParam, MessagesRequest, SystemBlock, ToolChoice, Transport};
use config::{Config, Secrets};
use mail::{MailTransport, RelayTransport, SendRequest};
use report_render::ReportContext;
use sqlx::postgres::PgPoolOptions;
use std::time::Instant;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let secrets = Secrets::from_env()?;
    let cfg = Config::from_env()?;
    // Spec §8: "render ... skip the API call and the mail send, print what
    // would have happened." Reads (next_pending_run, load_pending_templates,
    // month_to_date_spend_usd) still run for real — they're the boundary
    // already crossed by triage-collector — but every write and the
    // Anthropic/mail calls are replaced with a printed preview so a dry run
    // leaves the real pending run untouched for a later real run to process.
    let dry_run = std::env::args().any(|a| a == "--dry-run");

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(secrets.database_url.expose())
        .await?;

    let Some(pending) = db::next_pending_run(&pool).await? else {
        eprintln!("no pending run");
        return Ok(());
    };
    let run_id = pending.run_id;
    eprintln!("run {run_id}: analyzing window {} .. {}", pending.window_start, pending.window_end);

    // Runs older than this one are still `running` only because their analyst
    // never finished. Retire them now so they are not drained one-per-cycle
    // later, which would leave every future report a run behind (see
    // db::next_pending_run). Skipped under --dry-run, which writes nothing.
    if !dry_run {
        let retired = db::abandon_superseded_runs(&pool, run_id).await?;
        if retired > 0 {
            eprintln!("retired {retired} superseded run(s) left in 'running' by an earlier failed analyst");
        }
    }

    let mail_transport = RelayTransport::new(&cfg.mail_relay_host, cfg.mail_relay_port);

    // Hard monthly budget gate (spec §9/§1.1 point 7): degrade to
    // aggregation-and-history-only rather than silently exceeding budget —
    // and still email, saying so plainly, per spec §9's "degrade, never
    // fail silently".
    let spend = db::month_to_date_spend_usd(&pool).await?;
    if spend >= cfg.monthly_budget_usd {
        eprintln!("month-to-date spend ${spend:.2} >= budget ${:.2} — skipping model triage", cfg.monthly_budget_usd);
        let ctx = ReportContext {
            instance_name: &cfg.instance_name,
            window_start: pending.window_start,
            window_end: pending.window_end,
            health: "unknown",
            total_events: 0,
            summary: "Monthly budget exhausted — AI triage skipped this run. Aggregation and history are still current; no severity classification was performed.",
            findings: &[],
            model: &cfg.model,
            run_cost_usd: 0.0,
            month_to_date_usd: spend,
            monthly_budget_usd: cfg.monthly_budget_usd,
            generated_at: chrono::Utc::now(),
        };
        if dry_run {
            println!("=== DRY RUN — run {run_id} — budget exhausted — no Postgres writes, no mail sent ===");
            println!("{}", report_render::build_text(&ctx));
        } else {
            db::mark_run_status(&pool, run_id, "budget_exhausted").await?;
            send_report(&mail_transport, &cfg, ctx).await;
        }
        return Ok(());
    }

    let eligible = db::load_pending_templates(&pool, run_id).await?;
    let eligible_count = eligible.len();
    let templates = db::select_for_prompt(eligible, pending.window_start, cfg.max_templates_per_run.max(0) as usize);
    if templates.is_empty() {
        if eligible_count > 0 {
            eprintln!("{eligible_count} templates eligible but TRIAGE_MAX_TEMPLATES_PER_RUN <= 0 — none sent");
        } else {
            eprintln!("no non-benign templates this run");
        }
        if dry_run {
            println!("=== DRY RUN — run {run_id} — no non-benign templates — no Postgres write ===");
        } else {
            db::mark_run_status(&pool, run_id, "completed").await?;
        }
        return Ok(());
    }
    eprintln!(
        "{eligible_count} templates after benign suppression; {} sent to the model ({} over TRIAGE_MAX_TEMPLATES_PER_RUN, not analyzed this run)",
        templates.len(),
        eligible_count - templates.len()
    );

    if dry_run {
        let system_text = prompt::build_system_prompt(known_patterns_ref(&cfg).as_deref());
        let user_text = prompt::build_user_message(&templates, pending.window_start, pending.window_end);
        println!("=== DRY RUN — run {run_id} — {} templates — no Anthropic call, no mail sent ===", templates.len());
        let request = build_request(&cfg, system_text, user_text);
        println!("{}", describe_request(&request));
        println!("--- user message that would be sent ---");
        println!("{}", request.messages[0].content);
        let ctx = ReportContext {
            instance_name: &cfg.instance_name,
            window_start: pending.window_start,
            window_end: pending.window_end,
            health: "unknown",
            total_events: window_total(&templates),
            summary: "DRY RUN — Anthropic was not called, so no severity classification is shown here. See the user message above for exactly what would have been sent.",
            findings: &[],
            model: &cfg.model,
            run_cost_usd: 0.0,
            month_to_date_usd: spend,
            monthly_budget_usd: cfg.monthly_budget_usd,
            generated_at: chrono::Utc::now(),
        };
        println!("--- email that would be sent to {} ---", cfg.mail_to.as_deref().unwrap_or("(TRIAGE_MAIL_TO unset — would skip)"));
        println!("{}", report_render::build_text(&ctx));
        return Ok(());
    }

    let transport = AnthropicTransport::new(secrets.anthropic_api_key);
    match run_analysis(&transport, &cfg, &templates, pending.window_start, pending.window_end).await {
        Ok((analysis, usage, latency_ms)) => {
            let cost = cost::estimate_cost_usd(
                &cfg.model,
                usage.input_tokens,
                usage.output_tokens,
                usage.cache_creation_input_tokens,
                usage.cache_read_input_tokens,
            );
            db::record_api_call(
                &pool,
                run_id,
                &cfg.model,
                usage.input_tokens,
                usage.output_tokens,
                usage.cache_creation_input_tokens,
                usage.cache_read_input_tokens,
                latency_ms,
                cost,
            )
            .await?;
            eprintln!(
                "usage: {} in / {} out / {} cache-write / {} cache-read (${cost:.4})",
                usage.input_tokens, usage.output_tokens, usage.cache_creation_input_tokens, usage.cache_read_input_tokens
            );

            let report = match analysis {
                Analysis::Report(report) => report,
                // The call is billed and recorded above. Say so by mail and
                // fail the run, so it is visible rather than an empty report.
                Analysis::NoReport { reason } => {
                    db::mark_run_status(&pool, run_id, "failed").await?;
                    let summary = no_report_summary(&reason);
                    send_report(
                        &mail_transport,
                        &cfg,
                        ReportContext {
                            instance_name: &cfg.instance_name,
                            window_start: pending.window_start,
                            window_end: pending.window_end,
                            health: "unknown",
                            total_events: window_total(&templates),
                            summary: &summary,
                            findings: &[],
                            model: &cfg.model,
                            run_cost_usd: cost,
                            month_to_date_usd: spend + cost,
                            monthly_budget_usd: cfg.monthly_budget_usd,
                            generated_at: chrono::Utc::now(),
                        },
                    )
                    .await;
                    anyhow::bail!("no usable report: {reason}");
                }
            };
            let health = report::health_for(&report.findings);
            let total_events = window_total(&templates);
            let model_summary = report::clean_summary(&report.summary);
            let refs = prompt::template_ref_map(&templates);
            let scored = report.into_scored_findings(&refs);
            for r in &scored.rejected {
                eprintln!("dropped finding with unknown template_ref {:?}: {}", r.template_ref, r.issue);
            }
            let summary = if scored.rejected.is_empty() {
                model_summary
            } else {
                format!(
                    "{model_summary}\n\nNote: {} finding(s) were dropped because the model cited a template_ref that was not in this run's input (see the triage journal).",
                    scored.rejected.len()
                )
            };
            db::write_run_summary(&pool, run_id, health, &summary, total_events).await?;
            eprintln!("{} findings", scored.kept.len());
            let written = db::write_findings(&pool, run_id, &scored.kept).await?;
            db::mark_run_status(&pool, run_id, "completed").await?;

            send_report(
                &mail_transport,
                &cfg,
                ReportContext {
                    instance_name: &cfg.instance_name,
                    window_start: pending.window_start,
                    window_end: pending.window_end,
                    health,
                    total_events,
                    summary: &summary,
                    findings: &written,
                    model: &cfg.model,
                    run_cost_usd: cost,
                    month_to_date_usd: spend + cost,
                    monthly_budget_usd: cfg.monthly_budget_usd,
                    generated_at: chrono::Utc::now(),
                },
            )
            .await;
        }
        Err(err) => {
            eprintln!("analysis failed: {err}");
            db::mark_run_status(&pool, run_id, "failed").await.ok();
            return Err(err);
        }
    }

    Ok(())
}

/// What the model did with the request.
enum Analysis {
    Report(report::Report),
    /// A billed reply with nothing usable in it: a refusal, no tool call, or
    /// a tool call that is empty or does not fit the schema.
    NoReport { reason: String },
}

fn no_report_summary(reason: &str) -> String {
    format!(
        "AI triage produced no report for this run: {reason}. \
         Aggregation and history are still current; no severity classification was performed."
    )
}

/// Claude Haiku 5.5 skips thinking when the tool call is forced, and then
/// often fills the report with placeholders, which a strict schema makes worse.
fn needs_thinking(model: &str) -> bool {
    model == "claude-haiku-5-5"
}

/// `max_tokens` floor for a request that thinks: thinking counts toward it.
const THINKING_MAX_TOKENS: u32 = 16_000;

fn build_request(cfg: &Config, system_text: String, user_text: String) -> MessagesRequest {
    let mut request = MessagesRequest {
        model: cfg.model.clone(),
        max_tokens: cfg.max_tokens,
        // No cache_control: the analyst makes one call a day, so a cached
        // system prompt is never read back before it expires, and each
        // write costs 25% more than plain input (ADR-027).
        system: vec![SystemBlock { block_type: "text", text: system_text }],
        messages: vec![MessageParam { role: "user", content: user_text }],
        tools: vec![schema::triage_report_tool()],
        tool_choice: ToolChoice::Tool { name: schema::TRIAGE_REPORT_TOOL_NAME.to_string() },
        output_config: None,
    };
    if needs_thinking(&cfg.model) {
        request.tool_choice = ToolChoice::Auto {};
        request.output_config = Some(serde_json::json!({"effort": "medium"}));
        request.max_tokens = cfg.max_tokens.max(THINKING_MAX_TOKENS);
        if let Some(tool) = request.tools[0].as_object_mut() {
            tool.remove("strict");
        }
        request.system[0].text.push_str(&format!(
            "\n\nReport your analysis by calling the {} tool exactly once. Do not answer in plain text.",
            schema::TRIAGE_REPORT_TOOL_NAME
        ));
    }
    request
}

/// A report with the right shape and nothing in it: no summary, the word
/// `placeholder`, or findings of which none cites a template. No findings at
/// all is a normal quiet window.
fn is_skeleton(report: &report::Report) -> bool {
    let summary = report.summary.trim();
    let cites_nothing = !report.findings.is_empty() && report.findings.iter().all(|f| f.template_ref.trim().is_empty());
    summary.is_empty() || summary.eq_ignore_ascii_case("placeholder") || cites_nothing
}

/// One line about a request, for --dry-run.
fn describe_request(request: &MessagesRequest) -> String {
    format!(
        "model: {}  max_tokens: {}  system_prompt: {} chars  user_message: {} chars",
        request.model,
        request.max_tokens,
        request.system[0].text.len(),
        request.messages[0].content.len()
    )
}

fn read_analysis(response: &anthropic::MessagesResponse) -> Analysis {
    let no_report = |reason: String| Analysis::NoReport { reason };
    if response.stop_reason.as_deref() == Some("refusal") {
        let category = response.stop_details.as_ref().and_then(|d| d.category.as_deref()).unwrap_or("unspecified");
        return no_report(format!("the model declined the request (category: {category})"));
    }
    // A cut-off tool call can still parse, with findings missing.
    if let Some(stop @ ("max_tokens" | "model_context_window_exceeded")) = response.stop_reason.as_deref() {
        return no_report(format!("the reply was cut off (stop_reason: {stop})"));
    }
    let report = match report::parse_report(response) {
        Ok(report) => report,
        Err(err) => {
            let stop = response.stop_reason.as_deref().unwrap_or("unknown");
            return no_report(format!("the reply did not match the report schema (stop_reason: {stop}): {err}"));
        }
    };
    if is_skeleton(&report) {
        return no_report("the model returned an empty or placeholder report".to_string());
    }
    if let Some(f) = report.findings.iter().find(|f| !schema::SEVERITIES.contains(&f.severity.as_str())) {
        return no_report(format!("the model used an unknown severity {:?}", f.severity));
    }
    Analysis::Report(report)
}

/// Events in this window across the templates sent to the model.
fn window_total(templates: &[db::PendingTemplate]) -> i64 {
    templates.iter().map(|t| t.window_count).sum()
}

async fn run_analysis(
    transport: &dyn Transport,
    cfg: &Config,
    templates: &[db::PendingTemplate],
    window_start: chrono::DateTime<chrono::Utc>,
    window_end: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<(Analysis, anthropic::Usage, i32)> {
    let system_text = prompt::build_system_prompt(known_patterns_ref(cfg).as_deref());
    let user_text = prompt::build_user_message(templates, window_start, window_end);

    let request = build_request(cfg, system_text, user_text);

    let started = Instant::now();
    let response = transport.create_message(&request).await?;
    let latency_ms = started.elapsed().as_millis() as i32;

    let analysis = read_analysis(&response);
    Ok((analysis, response.usage, latency_ms))
}

/// Best-effort: a mail relay outage shouldn't mark an otherwise-successful
/// triage run as failed. Findings are already durably in Postgres by the
/// time this is called; email is a convenience delivery, not the record.
async fn send_report(transport: &dyn MailTransport, cfg: &Config, ctx: ReportContext<'_>) {
    let Some(to) = cfg.mail_to.as_deref() else {
        eprintln!("TRIAGE_MAIL_TO not set — skipping email, findings remain in Postgres");
        return;
    };

    let subject = format!("[{}] Daily Log Report - {}", cfg.instance_name, ctx.generated_at.format("%Y-%m-%d"));
    let req = SendRequest {
        to: to.to_string(),
        subject,
        body_text: report_render::build_text(&ctx),
        body_html: report_render::build_html(&ctx),
    };

    match transport.send(&req).await {
        Ok(()) => eprintln!("report emailed to {to}"),
        Err(err) => eprintln!("mail relay send failed (findings still in Postgres): {err}"),
    }
}

fn known_patterns_ref(cfg: &Config) -> Option<String> {
    cfg.known_patterns_path
        .as_deref()
        .and_then(|path| std::fs::read_to_string(path).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anthropic::mock::MockTransport;
    use anthropic::{ContentBlock, MessagesResponse, Usage};
    use chrono::{DateTime, Utc};
    use db::PendingTemplate;
    use serde_json::json;

    fn test_config() -> Config {
        Config {
            model: "claude-haiku-4-5".to_string(),
            monthly_budget_usd: 20.0,
            known_patterns_path: None,
            max_tokens: 4096,
            max_templates_per_run: 150,
            instance_name: "spoke".to_string(),
            mail_relay_host: "mail-relay".to_string(),
            mail_relay_port: 8000,
            mail_to: Some("admin@example.test".to_string()),
        }
    }

    fn test_template(hash: &str) -> PendingTemplate {
        PendingTemplate {
            template_hash: hash.to_string(),
            service_name: "plex".to_string(),
            logger: "app".to_string(),
            template_text: "worker <NUM> exited".to_string(),
            window_count: 5,
            total_count: 5,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            exemplar_lines: vec!["worker 42 exited".to_string()],
            verdict_classification: None,
            verdict_note: None,
        }
    }

    /// Spec §8: the mocked transport proves the pipeline end-to-end (prompt
    /// -> forced tool call -> parsed report -> usage) without ever making a
    /// paid Anthropic call, and lets us assert on exactly what was sent.
    #[tokio::test]
    async fn run_analysis_sends_forced_tool_choice_and_parses_the_report() {
        let mock = MockTransport::new(MessagesResponse {
            content: vec![ContentBlock::ToolUse {
                name: schema::TRIAGE_REPORT_TOOL_NAME.to_string(),
                input: json!({
                    "summary": "one recurring worker exit",
                    "findings": [{
                        "template_ref": "t1",
                        "severity": "LOW",
                        "service": "plex",
                        "issue": "worker exited: \"worker 42 exited\"",
                        "count": 5,
                        "first_seen": "2026-09-09T00:00:00Z",
                        "last_seen": "2026-09-09T01:00:00Z",
                        "recommendation": ""
                    }]
                }),
            }],
            usage: Usage {
                input_tokens: 5000,
                output_tokens: 200,
                cache_creation_input_tokens: 4200,
                cache_read_input_tokens: 0,
            },
            stop_reason: Some("tool_use".to_string()),
            stop_details: None,
        });

        let cfg = test_config();
        let templates = vec![test_template(&"a".repeat(64))];

        let (analysis, usage, _latency_ms) = run_analysis(&mock, &cfg, &templates, Utc::now(), Utc::now()).await.unwrap();
        let Analysis::Report(report) = analysis else {
            panic!("expected a report");
        };

        assert_eq!(report.summary, "one recurring worker exit");
        assert_eq!(report.findings.len(), 1);
        assert_eq!(usage.input_tokens, 5000);

        let sent = mock.requests.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(matches!(&sent[0].tool_choice, ToolChoice::Tool { name } if name == schema::TRIAGE_REPORT_TOOL_NAME));
        assert_eq!(sent[0].tools.len(), 1);
        assert_eq!(sent[0].tools[0]["strict"], json!(true));
        assert!(sent[0].output_config.is_none());
        assert_eq!(sent[0].max_tokens, 4096);
        let body = serde_json::to_string(&sent[0]).unwrap();
        assert!(!body.contains("cache_control"), "request must not ask for prompt caching (ADR-027)");
        assert!(sent[0].messages[0].content.contains("\"template_ref\": \"t1\""));
        assert!(!sent[0].messages[0].content.contains(&"a".repeat(64)), "full hashes stay out of the prompt");
    }

    #[test]
    fn window_total_adds_up_the_counts_of_the_templates_sent() {
        let templates = [test_template(&"c".repeat(64)), test_template(&"d".repeat(64))];
        assert_eq!(window_total(&templates), 10);
        assert_eq!(window_total(&[]), 0);
    }

    async fn analyse(model: &str, response: serde_json::Value) -> (Analysis, Usage, MockTransport) {
        let response: MessagesResponse = serde_json::from_value(response).unwrap();
        let mock = MockTransport::new(response);
        let cfg = Config { model: model.to_string(), ..test_config() };
        let templates = vec![test_template(&"b".repeat(64))];
        let (analysis, usage, _) = run_analysis(&mock, &cfg, &templates, Utc::now(), Utc::now()).await.unwrap();
        (analysis, usage, mock)
    }

    fn reason_of(analysis: Analysis) -> String {
        match analysis {
            Analysis::NoReport { reason } => reason,
            Analysis::Report(_) => panic!("expected no usable report"),
        }
    }

    fn reply(stop_reason: &str, content: serde_json::Value) -> serde_json::Value {
        json!({"content": content, "stop_reason": stop_reason, "usage": {"input_tokens": 900, "output_tokens": 3}})
    }

    /// Haiku 5.5 skips thinking on a forced tool call, and with a strict
    /// schema often returns an empty skeleton. It gets neither.
    #[tokio::test]
    async fn haiku_5_5_is_asked_without_forcing_or_strict_so_it_can_think() {
        let (_, _, mock) = analyse("claude-haiku-5-5", reply("end_turn", json!([]))).await;

        let sent = mock.requests.lock().unwrap();
        assert!(matches!(sent[0].tool_choice, ToolChoice::Auto {}));
        assert!(sent[0].tools[0].get("strict").is_none());
        assert_eq!(sent[0].output_config, Some(json!({"effort": "medium"})));
        assert_eq!(sent[0].max_tokens, 16_000, "thinking counts toward max_tokens");
        assert!(sent[0].system[0].text.contains("calling the triage_report tool"));
        assert_eq!(serde_json::to_value(&sent[0]).unwrap()["tool_choice"], json!({"type": "auto"}));
    }

    /// Every case below is a billed HTTP 200. None may surface as an error:
    /// the run has to record the spend and say why there is no triage.
    #[tokio::test]
    async fn a_reply_without_the_tool_call_is_no_report_but_keeps_its_usage() {
        let text = json!([{"type": "text", "text": "Here is what I found."}]);
        let (analysis, usage, _) = analyse("claude-haiku-5-5", reply("end_turn", text)).await;

        assert!(reason_of(analysis).contains("end_turn"));
        assert_eq!(usage.input_tokens, 900);
    }

    #[tokio::test]
    async fn a_placeholder_skeleton_is_no_report() {
        let skeleton = json!([{"type": "tool_use", "name": schema::TRIAGE_REPORT_TOOL_NAME, "input": {
            "summary": "placeholder",
            "findings": [{"template_ref": "", "severity": "INFO", "service": "", "issue": "", "count": 0,
                          "first_seen": "", "last_seen": "", "recommendation": ""}]
        }}]);
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", skeleton)).await;

        assert!(reason_of(analysis).contains("placeholder"));
    }

    /// Without a strict schema the input is only usually right. A bad shape or
    /// a severity the `finding` table rejects must not lose the usage record.
    #[tokio::test]
    async fn a_malformed_report_is_no_report() {
        let bad = json!([{"type": "tool_use", "name": schema::TRIAGE_REPORT_TOOL_NAME, "input": {"summary": "x"}}]);
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", bad)).await;

        assert!(reason_of(analysis).contains("schema"));
    }

    #[tokio::test]
    async fn an_unknown_severity_is_no_report() {
        let bad = json!([{"type": "tool_use", "name": schema::TRIAGE_REPORT_TOOL_NAME, "input": {
            "summary": "one worker exit",
            "findings": [{"template_ref": "t1", "severity": "WARNING", "service": "plex", "issue": "worker exited",
                          "count": 1, "first_seen": "", "last_seen": "", "recommendation": ""}]
        }}]);
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", bad)).await;

        assert!(reason_of(analysis).contains("severity"));
    }

    fn tool_call(input: serde_json::Value) -> serde_json::Value {
        json!([{"type": "tool_use", "name": schema::TRIAGE_REPORT_TOOL_NAME, "input": input}])
    }

    /// A truncated tool call can still parse, so the stop reason has to be
    /// read before the content is trusted.
    #[tokio::test]
    async fn a_cut_off_reply_is_no_report_even_if_it_parses() {
        for stop in ["max_tokens", "model_context_window_exceeded"] {
            let quiet = tool_call(json!({"summary": "all quiet", "findings": []}));
            let (analysis, _, _) = analyse("claude-haiku-5-5", reply(stop, quiet)).await;

            assert!(reason_of(analysis).contains(stop));
        }
    }

    #[tokio::test]
    async fn an_empty_summary_is_no_report() {
        let empty = tool_call(json!({"summary": "  ", "findings": []}));
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", empty)).await;

        assert!(reason_of(analysis).contains("empty"));
    }

    #[tokio::test]
    async fn findings_that_all_cite_nothing_are_no_report() {
        let skeleton = tool_call(json!({"summary": "TODO", "findings": [{"template_ref": "", "severity": "INFO",
            "service": "", "issue": "", "count": 0, "first_seen": "", "last_seen": "", "recommendation": ""}]}));
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", skeleton)).await;

        assert!(reason_of(analysis).contains("empty"));
    }

    #[tokio::test]
    async fn a_quiet_window_with_a_summary_and_no_findings_is_a_report() {
        let quiet = tool_call(json!({"summary": "nothing needs attention", "findings": []}));
        let (analysis, _, _) = analyse("claude-haiku-5-5", reply("tool_use", quiet)).await;

        assert!(matches!(analysis, Analysis::Report(_)));
    }

    /// --dry-run must describe the request a real run would send.
    #[test]
    fn dry_run_describes_the_request_that_would_be_sent() {
        let cfg = Config { model: "claude-haiku-5-5".to_string(), ..test_config() };
        let request = build_request(&cfg, "system".to_string(), "user".to_string());
        let line = describe_request(&request);

        assert!(line.contains("max_tokens: 16000"), "{line}");
        assert!(line.contains(&format!("system_prompt: {} chars", request.system[0].text.len())), "{line}");
    }

    #[tokio::test]
    async fn a_refusal_names_its_category() {
        let mut response = reply("refusal", json!([]));
        response["stop_details"] = json!({"type": "refusal", "category": "cyber"});
        let (analysis, usage, _) = analyse("claude-haiku-5-5", response).await;

        assert!(reason_of(analysis).contains("category: cyber"));
        assert_eq!(usage.input_tokens, 900);
    }

    #[tokio::test]
    async fn a_refusal_that_names_no_category_says_so() {
        let mut response = reply("refusal", json!([]));
        response["stop_details"] = json!({"type": "refusal", "category": null});
        let (analysis, _, _) = analyse("claude-haiku-5-5", response).await;

        assert!(reason_of(analysis).contains("category: unspecified"));
    }

    #[tokio::test]
    async fn send_report_skips_when_mail_to_unset() {
        let mock = mail::mock::MockMailTransport::new();
        let mut cfg = test_config();
        cfg.mail_to = None;
        send_report(&mock, &cfg, test_report_ctx()).await;
        assert!(mock.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn send_report_sends_when_mail_to_set() {
        let mock = mail::mock::MockMailTransport::new();
        let cfg = test_config();
        send_report(&mock, &cfg, test_report_ctx()).await;
        let sent = mock.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, "admin@example.test");
    }

    #[tokio::test]
    async fn send_report_does_not_panic_on_relay_failure() {
        let mock = mail::mock::MockMailTransport::failing();
        let cfg = test_config();
        send_report(&mock, &cfg, test_report_ctx()).await;
    }

    fn test_report_ctx() -> ReportContext<'static> {
        ReportContext {
            instance_name: "spoke",
            window_start: DateTime::parse_from_rfc3339("2026-09-08T12:00:00Z").unwrap().with_timezone(&Utc),
            window_end: DateTime::parse_from_rfc3339("2026-09-09T12:00:00Z").unwrap().with_timezone(&Utc),
            health: "degraded",
            total_events: 5,
            summary: "test summary",
            findings: &[],
            model: "claude-haiku-4-5",
            run_cost_usd: 0.01,
            month_to_date_usd: 1.0,
            monthly_budget_usd: 20.0,
            generated_at: chrono::Utc::now(),
        }
    }
}
