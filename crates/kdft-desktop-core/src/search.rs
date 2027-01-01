#![forbid(unsafe_code)]

//! Native Deep Search service.
//!
//! Provides paginated full-text and pattern search across metadata, logical paths,
//! captured content, and parser-derived text with explicit coverage disclosures.

use anyhow::{bail, Result};
use kdft_case::{
    deep_search_page_with_cancel, deep_search_projection_ready, DeepSearchCursor,
    DeepSearchOptions, DeepSearchPage, SearchMatchMode,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_SEARCH_PAGE_SIZE: usize = 100;
pub const MAX_SEARCH_PAGE_SIZE: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NativeMatchMode {
    #[default]
    Contains,
    Exact,
    WholeWord,
}

impl From<NativeMatchMode> for SearchMatchMode {
    fn from(m: NativeMatchMode) -> Self {
        match m {
            NativeMatchMode::Contains => SearchMatchMode::Contains,
            NativeMatchMode::Exact => SearchMatchMode::Exact,
            NativeMatchMode::WholeWord => SearchMatchMode::WholeWord,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSearchQuery {
    pub case_path: PathBuf,
    pub query: String,
    pub match_mode: NativeMatchMode,
    pub evidence_id: Option<i64>,
    pub include_content: bool,
    pub category: Option<String>,
    pub file_types: Option<Vec<String>>,
    pub cursor: Option<DeepSearchCursor>,
    pub page_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSearchResponse {
    pub results: Vec<DeepSearchResultSummary>,
    pub next_cursor: Option<DeepSearchCursor>,
    pub has_more: bool,
    pub coverage_statement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepSearchResultSummary {
    pub entry_id: i64,
    pub evidence_id: i64,
    pub display_name: String,
    /// Collision-safe indexed path used for byte access and navigation.
    pub logical_path: String,
    /// Parser-native source path used for examiner-facing presentation.
    pub source_path_exact: Option<String>,
    pub entry_kind: String,
    pub size_bytes: Option<u64>,
    pub match_field: String,
    pub match_snippet: String,
    /// Logical-file byte offset. Present only when the search engine can
    /// truthfully bind the match to bytes in the original logical file.
    pub byte_offset: Option<u64>,
    pub byte_length: Option<u64>,
}

impl DeepSearchResultSummary {
    pub fn display_path(&self) -> &str {
        self.source_path_exact
            .as_deref()
            .unwrap_or(&self.logical_path)
    }

    pub fn has_file_byte_match(&self) -> bool {
        self.match_field == "content" && self.byte_offset.is_some()
    }
}

pub struct NativeSearchService;

impl NativeSearchService {
    pub fn search_projection_ready(case_path: &std::path::Path) -> bool {
        deep_search_projection_ready(case_path)
    }

    /// Executes one paginated Deep Search pass.
    pub fn search_page(query: &NativeSearchQuery) -> Result<NativeSearchResponse> {
        let cancel = AtomicBool::new(false);
        Self::search_page_with_cancel(query, &cancel)
    }

    /// Executes one paginated Deep Search pass and cooperatively stops at the
    /// next bounded database/result chunk when `cancel` is requested.
    pub fn search_page_with_cancel(
        query: &NativeSearchQuery,
        cancel: &AtomicBool,
    ) -> Result<NativeSearchResponse> {
        Self::search_page_with_progress(query, cancel, |_, _| {})
    }

    /// Drives bounded engine scan batches until one result page is filled or
    /// the search completes. Progress must not retain an unbounded history.
    pub fn search_page_with_progress(
        query: &NativeSearchQuery,
        cancel: &AtomicBool,
        mut progress: impl FnMut(usize, usize),
    ) -> Result<NativeSearchResponse> {
        let trimmed = query.query.trim();
        if trimmed.is_empty() {
            bail!("Search query cannot be empty");
        }

        let page_size = query.page_size.clamp(1, MAX_SEARCH_PAGE_SIZE);

        let options = DeepSearchOptions {
            query: trimmed.to_string(),
            evidence_id: query.evidence_id,
            include_content: query.include_content,
            max_results: page_size,
            max_file_bytes: 64 * 1024,
            category: query.category.clone(),
            file_types: query.file_types.clone(),
            match_mode: Some(query.match_mode.into()),
            from_utc: None,
            to_utc: None,
            exclude_undated: false,
        };

        let mut results = Vec::new();
        let mut cursor = query.cursor.clone();
        let mut batches = 0_usize;
        let next_cursor = loop {
            let page: DeepSearchPage = deep_search_page_with_cancel(
                &query.case_path,
                options.clone(),
                cursor,
                page_size.saturating_sub(results.len()),
                &|| cancel.load(Ordering::Relaxed),
            )?;
            results.extend(page.results.into_iter().map(summarize_result));
            batches += 1;
            progress(batches, results.len());
            if page.complete || results.len() >= page_size {
                break page.next_cursor;
            }
            cursor = Some(page.next_cursor.ok_or_else(|| {
                anyhow::anyhow!("incomplete Deep Search batch did not provide a continuation")
            })?);
        };
        let has_more = next_cursor.is_some();

        // Coverage is a property of the configured search phases, not of this
        // result page.  Recounting every filesystem row, content BLOB, and
        // parsed segment after each bounded FTS page made a sub-second indexed
        // lookup take minutes on large cases.  Keep the disclosure exact about
        // what is searched without performing an unrelated whole-case scan.
        let coverage = search_coverage_statement(query.include_content).to_string();

        Ok(NativeSearchResponse {
            results,
            next_cursor,
            has_more,
            coverage_statement: coverage,
        })
    }
}

fn summarize_result(r: kdft_case::DeepSearchResult) -> DeepSearchResultSummary {
    let is_file_byte_match = r.match_kind == "content";
    DeepSearchResultSummary {
        entry_id: r.entry_id,
        evidence_id: r.evidence_id,
        display_name: r.display_name,
        logical_path: r.internal_path_key,
        source_path_exact: r.source_path_exact,
        entry_kind: r.entry_kind,
        size_bytes: None,
        match_field: r.match_kind,
        match_snippet: r.data_preview.unwrap_or_default(),
        byte_offset: is_file_byte_match
            .then(|| r.selection_offset.map(|o| o.max(0) as u64))
            .flatten(),
        byte_length: is_file_byte_match
            .then(|| r.selection_length.map(|length| length.max(0) as u64))
            .flatten(),
    }
}

fn search_coverage_statement(include_content: bool) -> &'static str {
    if include_content {
        "Indexed filenames, logical paths and decoded metadata values, captured content heads when present (up to 64 KB per file), and parser-derived text segments. Unindexed raw-byte disk sectors are not searched."
    } else {
        "Indexed filenames and directory paths, and decoded metadata values. Content search is disabled."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_match_mode_conversion() {
        let mode: SearchMatchMode = NativeMatchMode::Exact.into();
        assert_eq!(mode, SearchMatchMode::Exact);
    }

    #[test]
    fn summary_preserves_source_path_and_truthful_file_byte_selection() {
        let summary = summarize_result(kdft_case::DeepSearchResult {
            evidence_id: 9,
            entry_id: 17,
            logical_path: "/internal/collision-safe-key".to_string(),
            internal_path_key: "/internal/collision-safe-key".to_string(),
            source_path_exact: Some("C:\\Evidence\\transfer.bin".to_string()),
            display_name: "transfer.bin".to_string(),
            entry_kind: "file".to_string(),
            match_kind: "content".to_string(),
            selection_offset: Some(767),
            selection_length: Some(8),
            data_preview: Some("transfer".to_string()),
            parsed_segment_kind: None,
            parsed_segment_provenance: None,
            record_context: None,
        });

        assert_eq!(summary.display_path(), "C:\\Evidence\\transfer.bin");
        assert_eq!(summary.logical_path, "/internal/collision-safe-key");
        assert_eq!(summary.byte_offset, Some(767));
        assert_eq!(summary.byte_length, Some(8));
        assert!(summary.has_file_byte_match());
    }

    #[test]
    fn parsed_text_hit_does_not_fabricate_original_file_byte_offset() {
        let summary = summarize_result(kdft_case::DeepSearchResult {
            evidence_id: 9,
            entry_id: 18,
            logical_path: "/internal/document".to_string(),
            internal_path_key: "/internal/document".to_string(),
            source_path_exact: None,
            display_name: "document.docx".to_string(),
            entry_kind: "file".to_string(),
            match_kind: "parsed_content".to_string(),
            selection_offset: Some(123),
            selection_length: Some(8),
            data_preview: Some("word/document.xml: transfer".to_string()),
            parsed_segment_kind: Some("visible_text".to_string()),
            parsed_segment_provenance: None,
            record_context: None,
        });

        assert_eq!(summary.byte_offset, None);
        assert_eq!(summary.byte_length, None);
        assert!(!summary.has_file_byte_match());
    }

    #[test]
    fn coverage_disclosure_does_not_require_a_whole_case_recount() {
        let with_content = search_coverage_statement(true);
        assert!(with_content.contains("captured content heads when present"));
        assert!(with_content.contains("parser-derived text segments"));
        assert!(with_content.contains("Unindexed raw-byte disk sectors are not searched"));

        let metadata_only = search_coverage_statement(false);
        assert!(metadata_only.contains("Indexed filenames and directory paths"));
        assert!(metadata_only.contains("Content search is disabled"));
    }

    #[test]
    fn sparse_search_drives_empty_batches_reports_progress_and_cancels() -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let scratch = std::env::temp_dir().join(format!(
            "kdft-search-progress-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&scratch)?;
        let case_path = scratch.join("scratch.sqlite");
        let source = scratch.join("synthetic.txt");
        std::fs::write(&source, "synthetic evidence")?;
        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Search regression".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source,
                kind: kdft_case::EvidenceKind::Auto,
                read_file_system_requested: false,
                notes: None,
            },
        )?;
        let mut conn = kdft_case::open_existing_case(&case_path)?;
        let tx = conn.transaction()?;
        for ordinal in 0..2200 {
            tx.execute("INSERT INTO filesystem_entries(case_id, evidence_id, logical_path, name, entry_kind, metadata_json)
                        VALUES(1, ?1, ?2, ?3, 'record', ?4)", rusqlite::params![
                evidence_id, format!("/Synthetic/{ordinal:05}.record"), format!("Record {ordinal}"),
                if ordinal == 2199 { r#"{"registry_key_path":"late-synthetic-match"}"# } else { "{}" }
            ])?;
        }
        tx.commit()?;
        let query = NativeSearchQuery {
            case_path: case_path.clone(),
            query: "late-synthetic-match".to_string(),
            match_mode: NativeMatchMode::Contains,
            evidence_id: Some(evidence_id),
            include_content: false,
            category: None,
            file_types: None,
            cursor: None,
            page_size: 100,
        };
        let cancel = AtomicBool::new(false);
        let mut samples = Vec::new();
        let page =
            NativeSearchService::search_page_with_progress(&query, &cancel, |batches, matches| {
                samples.push((batches, matches))
            })?;
        assert_eq!(page.results.len(), 1);
        assert!(!page.has_more);
        assert!(samples.len() >= 3);
        assert_eq!(samples[0].1, 0);
        assert!(!NativeSearchService::search_projection_ready(&case_path));
        let error = NativeSearchService::search_page_with_progress(&query, &cancel, |_, _| {
            cancel.store(true, Ordering::Relaxed)
        })
        .expect_err("search must stop after cancellation between empty batches");
        assert!(error
            .to_string()
            .contains("Deep Search cancelled by examiner"));
        drop(conn);
        // Generated scratch case only; no examiner evidence is used by this test.
        std::fs::remove_dir_all(scratch)?;
        Ok(())
    }
}
