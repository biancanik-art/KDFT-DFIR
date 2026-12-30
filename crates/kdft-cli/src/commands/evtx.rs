#![forbid(unsafe_code)]

//! Read-only native EVTX paging and shared normalized-v1 CSV export.

use crate::cli::{EvtxCommand, EvtxExportArgs, EvtxListArgs, EvtxScopeArgs, GlobalOptionsArgs};
use crate::output::exit_codes::{classify_error, CliCommandError, CliExitCode};
use crate::output::format::OutputContext;
use anyhow::Result;
use kdft_case::CategoryEntryCursor;
use kdft_desktop_core::artifacts::{
    ArtifactExportFilters, ArtifactPageQuery, ArtifactRow, NativeArtifactService,
    MAX_ARTIFACTS_PAGE_SIZE,
};
use kdft_desktop_core::evtx::{EvtxCsvExport, EvtxCsvExportOptions, NativeEvtxExportService};
use serde::Serialize;

const NATIVE_KIND: &str = "evtx_event_record";
const CATEGORY_MAIN: &str = "Operating System";
const CATEGORY_SUB: &str = "Windows EVTX records";
const COORDINATE_NOTE: &str = "Verified offsets are bytes within the original logical EVTX file, not filesystem/media/container offsets. Null means unavailable or unproven; zero is never substituted.";

#[derive(Debug, Serialize)]
pub struct EvtxListRow {
    pub entry_id: i64,
    pub evidence_id: i64,
    pub record_id: Option<String>,
    pub parser_status: Option<String>,
    pub timestamp_utc: Option<String>,
    pub event_id: Option<String>,
    pub event_title: Option<String>,
    pub level: Option<String>,
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub computer: Option<String>,
    pub user: Option<String>,
    pub payload_preview: Option<String>,
    pub display_name: String,
    pub logical_path: String,
    pub source_entry_id: Option<i64>,
    pub source_logical_path: Option<String>,
    pub record_file_offset: Option<u64>,
    pub record_length: Option<u64>,
    pub record_offset_exact: bool,
    pub has_warnings: bool,
}

impl From<ArtifactRow> for EvtxListRow {
    fn from(row: ArtifactRow) -> Self {
        Self {
            entry_id: row.id,
            evidence_id: row.evidence_id,
            record_id: row.evtx_record_id,
            parser_status: row.evtx_parser_status,
            timestamp_utc: row.evtx_timestamp_utc,
            event_id: row.evtx_event_id,
            event_title: row.evtx_event_title,
            level: row.evtx_level,
            provider: row.evtx_provider,
            channel: row.evtx_channel,
            computer: row.evtx_computer,
            user: row.evtx_user,
            payload_preview: row.evtx_payload_preview,
            display_name: row.display_name,
            logical_path: row.logical_path,
            source_entry_id: row.source_entry_id,
            source_logical_path: row.source_logical_path,
            record_offset_exact: row.evtx_record_file_offset.is_some()
                && row.evtx_record_length.is_some(),
            record_file_offset: row.evtx_record_file_offset,
            record_length: row.evtx_record_length,
            has_warnings: row.has_warnings,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EvtxListPage {
    pub schema: &'static str,
    pub case_generation: i64,
    pub evidence_id: Option<i64>,
    pub filters: ArtifactExportFilters,
    pub limit: usize,
    pub rows_returned: usize,
    pub rows: Vec<EvtxListRow>,
    pub has_more: bool,
    pub next_cursor: Option<CategoryEntryCursor>,
    pub coordinate_note: &'static str,
    pub coverage_note: &'static str,
}

fn invalid(message: impl Into<String>) -> anyhow::Error {
    CliCommandError::new(CliExitCode::InvalidArguments, message).into()
}

fn validate_scope(scope: &EvtxScopeArgs) -> Result<()> {
    if scope.evidence_id.is_some_and(|id| id <= 0) {
        return Err(invalid("--evidence-id must be positive"));
    }
    let parse_bound = |value: &Option<String>, label| -> Result<_> {
        value
            .as_deref()
            .map(|value| {
                chrono::DateTime::parse_from_rfc3339(value).map_err(|_| {
                    invalid(format!(
                        "{label} must be RFC3339 with Z or an explicit offset"
                    ))
                })
            })
            .transpose()
    };
    let from = parse_bound(&scope.from_utc, "--from-utc")?;
    let to = parse_bound(&scope.to_utc, "--to-utc")?;
    if from.zip(to).is_some_and(|(from, to)| from > to) {
        return Err(invalid("--from-utc must not be later than --to-utc"));
    }
    Ok(())
}

fn export_filters(scope: &EvtxScopeArgs) -> ArtifactExportFilters {
    ArtifactExportFilters {
        category_main: CATEGORY_MAIN.to_string(),
        category_sub: Some(CATEGORY_SUB.to_string()),
        name_filter: scope.name.clone(),
        entry_type_filter: Some(NATIVE_KIND.to_string()),
        date_from_utc: scope.from_utc.clone(),
        date_to_utc: scope.to_utc.clone(),
        ..ArtifactExportFilters::default()
    }
}

fn page_query(scope: &EvtxScopeArgs, limit: usize) -> ArtifactPageQuery {
    ArtifactPageQuery {
        case_path: scope.case.clone(),
        evidence_id: scope.evidence_id,
        request_id: 0,
        category_main: CATEGORY_MAIN.to_string(),
        category_sub: Some(CATEGORY_SUB.to_string()),
        name_filter: scope.name.clone(),
        extension_filter: None,
        entry_type_filter: Some(NATIVE_KIND.to_string()),
        deleted_only: false,
        date_from_utc: scope.from_utc.clone(),
        date_to_utc: scope.to_utc.clone(),
        cursor: None,
        limit,
    }
}

pub fn execute_list(args: &EvtxListArgs) -> Result<EvtxListPage> {
    validate_scope(&args.scope)?;
    if !(1..=MAX_ARTIFACTS_PAGE_SIZE).contains(&args.limit) {
        return Err(invalid(
            "--limit must be in 1..=1000; use next_cursor for continuation",
        ));
    }
    let mut query = page_query(&args.scope, args.limit);
    query.cursor = args.cursor.clone();
    // This shared query opens read-only snapshots, verifies source references,
    // and rejects stale generation-bound keyset cursors. It does not prepare
    // schemas/indexes or reopen original evidence.
    let page = NativeArtifactService::query_artifacts_page_snapshot(&query)?;
    if page
        .rows
        .iter()
        .any(|row| row.artifact_kind.as_deref() != Some(NATIVE_KIND))
    {
        return Err(CliCommandError::new(
            CliExitCode::IntegrityVerificationFailed,
            "native EVTX query returned a non-native artifact; no result page was emitted",
        )
        .into());
    }
    let rows = page
        .rows
        .into_iter()
        .map(EvtxListRow::from)
        .collect::<Vec<_>>();
    Ok(EvtxListPage {
        schema: "kdft.evtx.query.v1",
        case_generation: page.case_generation,
        evidence_id: page.evidence_id,
        filters: export_filters(&args.scope),
        limit: page.limit,
        rows_returned: rows.len(),
        rows,
        has_more: page.has_more,
        next_cursor: page.next_cursor,
        coordinate_note: COORDINATE_NOTE,
        coverage_note: "Only persisted canonical native events are listed, not adapter observations. A page is not proof of source-log or processing completeness; exact filtered totals are not calculated on this interactive path.",
    })
}

pub fn execute_export(args: &EvtxExportArgs) -> Result<EvtxCsvExport> {
    validate_scope(&args.scope)?;
    {
        // The prepared exporter intentionally skips migrations. Validate KDFT
        // application identity even for all-evidence exports, and validate an
        // explicit source with a primary-key existence lookup, not an artifact
        // query/count. No new rusqlite dependency is needed for these methods
        // on the read-only connection returned by the shared case library.
        let conn = kdft_case::open_existing_case_read_only(&args.scope.case, 2_000)?;
        let case_id = kdft_case::active_case_id(&conn)?;
        if let Some(evidence_id) = args.scope.evidence_id {
            let exists: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM evidence_sources WHERE case_id = ?1 AND id = ?2 AND attach_status <> 'superseded')",
                [case_id, evidence_id],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Err(invalid(format!(
                    "--evidence-id {evidence_id} is not an attached evidence source in this case"
                )));
            }
        }
    }
    NativeEvtxExportService::export_normalized_csv_prepared_filtered(
        &args.scope.case,
        &args.output,
        &EvtxCsvExportOptions {
            evidence_id: args.scope.evidence_id,
            include_raw_rendered_json: args.include_raw_rendered_json,
        },
        &export_filters(&args.scope),
    )
    .map_err(export_error)
}

fn export_error(error: anyhow::Error) -> anyhow::Error {
    match classify_error(&error) {
        CliExitCode::CaseBusy | CliExitCode::Cancelled => {
            // Context retains the original typed/string cause so the command
            // dispatcher can preserve documented busy/cancellation exit codes.
            error.context("normalized EVTX CSV export did not complete")
        }
        _ => CliCommandError::new(
            CliExitCode::ExportFailed,
            format!("normalized EVTX CSV export failed: {error:#}"),
        )
        .into(),
    }
}

fn human_page(page: &EvtxListPage) -> String {
    use std::fmt::Write as _;
    let mut text = format!(
        "Native EVTX events: {} returned (limit {}; more: {}). Case generation: {}.\n",
        page.rows_returned, page.limit, page.has_more, page.case_generation,
    );
    fn show(value: &Option<String>) -> &str {
        value.as_deref().unwrap_or("not recorded")
    }
    for row in &page.rows {
        let _ = writeln!(
            text,
            "#{} record={} event={} time={} [{}; parser={}]",
            row.entry_id,
            show(&row.record_id),
            show(&row.event_id),
            show(&row.timestamp_utc),
            show(&row.level),
            show(&row.parser_status)
        );
        let _ = writeln!(
            text,
            "  provider={} | channel={} | computer={} | user={}",
            show(&row.provider),
            show(&row.channel),
            show(&row.computer),
            show(&row.user)
        );
        let _ = writeln!(text, "  {}", row.display_name);
        let _ = writeln!(text, "  source={}", show(&row.source_logical_path));
        if let (Some(offset), Some(length)) = (row.record_file_offset, row.record_length) {
            let _ = writeln!(text, "  original EVTX file offset=0x{offset:X} ({offset}), record length={length} bytes; verified exact");
        } else {
            let _ = writeln!(text, "  original EVTX record range: unavailable/unproven (not substituted with offset 0)");
        }
        if let Some(preview) = row.payload_preview.as_deref() {
            let _ = writeln!(text, "  payload preview: {preview}");
        }
    }
    let _ = writeln!(text, "{}\n{}", page.coordinate_note, page.coverage_note);
    if let Some(cursor) = page.next_cursor.as_ref() {
        if let Ok(cursor) = serde_json::to_string(cursor) {
            let _ = writeln!(
                text,
                "Next cursor (JSON; pass with --cursor and the same filters): {cursor}"
            );
        }
    }
    text
}

pub fn run(global: &GlobalOptionsArgs, command: EvtxCommand) -> Result<CliExitCode> {
    match command {
        EvtxCommand::List(args) => {
            let out = OutputContext::resolve(global, args.json);
            let page = execute_list(&args)?;
            out.emit_human_or_structured(&page, || human_page(&page))?;
            Ok(if page.rows.iter().any(|row| row.has_warnings) {
                CliExitCode::SuccessWithDiagnostics
            } else {
                CliExitCode::Success
            })
        }
        EvtxCommand::Export(args) => {
            let out = OutputContext::resolve(global, args.json);
            let export = execute_export(&args)?;
            out.emit_human_or_structured(&export, || format!(
                "Exported {} native EVTX row(s) to {} ({}).\nManifest: {}\nIncomplete rows: {}. Existing files are never replaced.\nVerified record coordinates are available through `kdft evtx list`; CSV retains the unchanged normalized v1 columns.",
                export.rows_exported, export.destination.display(), export.schema,
                export.manifest_path.display(), export.incomplete_rows,
            ))?;
            Ok(if export.incomplete_rows > 0 {
                CliExitCode::SuccessWithDiagnostics
            } else {
                CliExitCode::Success
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evtx_export_error_preserves_busy_and_cancel_exit_codes() {
        assert_eq!(
            classify_error(&export_error(anyhow::anyhow!("database is locked"))),
            CliExitCode::CaseBusy
        );
        assert_eq!(
            classify_error(&export_error(anyhow::anyhow!("EVTX CSV export cancelled"))),
            CliExitCode::Cancelled
        );
        assert_eq!(
            classify_error(&export_error(anyhow::anyhow!(
                "destination cannot be written"
            ))),
            CliExitCode::ExportFailed
        );
    }
}
