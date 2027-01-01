#![forbid(unsafe_code)]

use crate::cli::{DeepSearchArgs, GlobalOptionsArgs, SearchCommand};
use crate::output::exit_codes::CliExitCode;
use crate::output::format::{OutputContext, OutputFormat};
use anyhow::{Context, Result};
use kdft_case::{
    deep_search_page_read_only, DeepSearchCursor, DeepSearchOptions, DeepSearchResult,
};
use serde::Serialize;
use std::io::{self, Write};

const CLI_DEEP_SEARCH_PAGE_SIZE: usize = 500;

#[derive(Debug, Serialize)]
pub struct DeepSearchRunSummary {
    pub results_returned: usize,
    pub complete: bool,
    pub truncated: bool,
    pub stop_reason: Option<&'static str>,
    pub examiner_result_limit: Option<usize>,
    pub continuation: Option<DeepSearchCursor>,
    pub coverage: Option<serde_json::Value>,
    /// Present only when a timeframe was applied.
    pub timeframe: Option<DeepSearchTimeframeSummary>,
}

/// Timeframe accounting for one `search deep` run. Undated hits are never
/// dropped silently: either they are counted here, or the examiner explicitly
/// opted out with `--exclude-undated`.
#[derive(Debug, Serialize)]
pub struct DeepSearchTimeframeSummary {
    /// UTC-normalised inclusive bounds; `None` means open-ended.
    pub from_utc: Option<String>,
    pub to_utc: Option<String>,
    pub exclude_undated: bool,
    /// Returned hits that carry no evidence timestamp (always 0 when
    /// `exclude_undated` is set).
    pub undated_results_returned: usize,
    /// Returned hits with at least one timestamp inside the window.
    pub dated_results_returned: usize,
}

fn timeframe_summary(
    args: &DeepSearchArgs,
    timeframe: Option<&kdft_case::DeepSearchTimeframe>,
    results_returned: usize,
    undated_results_returned: usize,
) -> Option<DeepSearchTimeframeSummary> {
    timeframe.map(|frame| DeepSearchTimeframeSummary {
        from_utc: frame.from_utc.clone(),
        to_utc: frame.to_utc.clone(),
        exclude_undated: args.exclude_undated,
        undated_results_returned,
        dated_results_returned: results_returned.saturating_sub(undated_results_returned),
    })
}

/// Validates the timeframe before any database work and maps CLI arguments to
/// library options. `max_results` is the per-page response bound.
fn deep_search_options(args: &DeepSearchArgs, max_results: usize) -> Result<DeepSearchOptions> {
    let options = DeepSearchOptions {
        query: args.query.clone(),
        evidence_id: args.evidence_id,
        include_content: args.include_content,
        max_results,
        max_file_bytes: args.max_file_bytes,
        category: args.category.clone(),
        file_types: args.file_types.clone(),
        match_mode: args.match_mode.map(Into::into),
        from_utc: args.from_utc.clone(),
        to_utc: args.to_utc.clone(),
        exclude_undated: args.exclude_undated,
    };
    // Reject malformed or inverted bounds up front; the continuation token
    // is also bound to the normalised timeframe.
    options.timeframe()?;
    Ok(options)
}

pub fn run_deep_search_pages(
    args: &DeepSearchArgs,
    mut emit: impl FnMut(&DeepSearchResult) -> Result<()>,
) -> Result<DeepSearchRunSummary> {
    let examiner_limit = (args.max_results > 0).then_some(args.max_results);
    let timeframe = kdft_case::DeepSearchTimeframe::parse(
        args.from_utc.as_deref(),
        args.to_utc.as_deref(),
        args.exclude_undated,
    )?;
    let mut cursor = None;
    let mut results_returned = 0_usize;
    let mut undated_results_returned = 0_usize;

    loop {
        let page_size = examiner_limit
            .map(|limit| {
                limit
                    .saturating_sub(results_returned)
                    .min(CLI_DEEP_SEARCH_PAGE_SIZE)
            })
            .unwrap_or(CLI_DEEP_SEARCH_PAGE_SIZE);
        if page_size == 0 {
            anyhow::bail!("internal Deep Search paging reached a zero-sized page");
        }
        let page = deep_search_page_read_only(
            &args.case,
            deep_search_options(args, page_size)?,
            cursor,
            page_size,
        )?;
        let coverage = serde_json::to_value(&page.coverage)?;
        for result in &page.results {
            emit(result)?;
        }
        results_returned = results_returned.saturating_add(page.results.len());
        undated_results_returned = undated_results_returned.saturating_add(page.undated_results);

        if page.complete {
            return Ok(DeepSearchRunSummary {
                results_returned,
                complete: true,
                truncated: false,
                stop_reason: None,
                examiner_result_limit: examiner_limit,
                continuation: None,
                coverage: Some(coverage),
                timeframe: timeframe_summary(
                    args,
                    timeframe.as_ref(),
                    results_returned,
                    undated_results_returned,
                ),
            });
        }
        let next_cursor = page
            .next_cursor
            .context("incomplete Deep Search page did not provide a continuation")?;
        if examiner_limit.is_some_and(|limit| results_returned >= limit) {
            let probe = deep_search_page_read_only(
                &args.case,
                deep_search_options(args, 1)?,
                Some(next_cursor.clone()),
                1,
            )?;
            if probe.complete && probe.results.is_empty() {
                return Ok(DeepSearchRunSummary {
                    results_returned,
                    complete: true,
                    truncated: false,
                    stop_reason: None,
                    examiner_result_limit: examiner_limit,
                    continuation: None,
                    coverage: Some(coverage),
                    timeframe: timeframe_summary(
                        args,
                        timeframe.as_ref(),
                        results_returned,
                        undated_results_returned,
                    ),
                });
            }
            return Ok(DeepSearchRunSummary {
                results_returned,
                complete: false,
                truncated: true,
                stop_reason: Some("examiner_result_limit"),
                examiner_result_limit: examiner_limit,
                continuation: Some(next_cursor),
                coverage: Some(coverage),
                timeframe: timeframe_summary(
                    args,
                    timeframe.as_ref(),
                    results_returned,
                    undated_results_returned,
                ),
            });
        }
        cursor = Some(next_cursor);
    }
}

pub fn run(global: &GlobalOptionsArgs, command: SearchCommand) -> Result<CliExitCode> {
    match command {
        SearchCommand::Deep(args) => {
            // Reject a malformed or inverted timeframe before anything is
            // written, so a failed run leaves stdout empty rather than a
            // truncated JSON fragment.
            kdft_case::DeepSearchTimeframe::parse(
                args.from_utc.as_deref(),
                args.to_utc.as_deref(),
                args.exclude_undated,
            )?;
            let out = OutputContext::resolve(global, args.json);
            match out.format {
                OutputFormat::Json => {
                    let stdout = io::stdout();
                    let mut output = io::BufWriter::new(stdout.lock());
                    output.write_all(b"{\"results\":[")?;
                    let mut first = true;
                    let summary = run_deep_search_pages(&args, |result| {
                        if !first {
                            output.write_all(b",")?;
                        }
                        first = false;
                        serde_json::to_writer(&mut output, result)?;
                        Ok(())
                    })?;
                    output.write_all(b"],\"summary\":")?;
                    serde_json::to_writer(&mut output, &summary)?;
                    output.write_all(b"}\n")?;
                    output.flush()?;
                    Ok(if summary.truncated {
                        CliExitCode::SuccessWithDiagnostics
                    } else {
                        CliExitCode::Success
                    })
                }
                OutputFormat::Jsonl => {
                    let stdout = io::stdout();
                    let mut output = io::BufWriter::new(stdout.lock());
                    let summary = run_deep_search_pages(&args, |result| {
                        serde_json::to_writer(
                            &mut output,
                            &serde_json::json!({ "type": "result", "data": result }),
                        )?;
                        output.write_all(b"\n")?;
                        Ok(())
                    })?;
                    serde_json::to_writer(
                        &mut output,
                        &serde_json::json!({ "type": "summary", "data": summary }),
                    )?;
                    output.write_all(b"\n")?;
                    output.flush()?;
                    Ok(if summary.truncated {
                        CliExitCode::SuccessWithDiagnostics
                    } else {
                        CliExitCode::Success
                    })
                }
                OutputFormat::Human => {
                    let summary = run_deep_search_pages(&args, |result| {
                        println!("{result:#?}");
                        Ok(())
                    })?;
                    println!(
                        "Deep Search: {} result(s); state={}; generic indexed content={} bytes/file; parser text=all persisted supported-parser segments.",
                        summary.results_returned,
                        if summary.complete { "complete" } else { "truncated" },
                        summary
                            .coverage
                            .as_ref()
                            .and_then(|value| value["generic_file_content_bytes_per_file"].as_u64())
                            .unwrap_or(4096)
                    );
                    if let Some(frame) = summary.timeframe.as_ref() {
                        let bound = |value: &Option<String>| {
                            value.clone().unwrap_or_else(|| "open".to_string())
                        };
                        println!(
                            "Timeframe: {} .. {} (UTC, inclusive); dated hits={}; undated hits={} ({}).",
                            bound(&frame.from_utc),
                            bound(&frame.to_utc),
                            frame.dated_results_returned,
                            frame.undated_results_returned,
                            if frame.exclude_undated {
                                "excluded by --exclude-undated"
                            } else {
                                "returned; exclude with --exclude-undated"
                            }
                        );
                    }
                    if summary.truncated {
                        println!(
                            "TRUNCATED by explicit --max-results {}. More indexed matches exist; rerun with --max-results 0 for all cursor pages.",
                            summary.examiner_result_limit.unwrap_or(0)
                        );
                    }
                    Ok(if summary.truncated {
                        CliExitCode::SuccessWithDiagnostics
                    } else {
                        CliExitCode::Success
                    })
                }
            }
        }
    }
}
