#![forbid(unsafe_code)]

//! Native Timeline service.
//!
//! Extracts, unifies, and normalizes persisted timestamps into a coherent,
//! paginated forensic event stream without conflating distinct temporal semantics.

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_TIMELINE_PAGE_SIZE: usize = 100;
pub const MAX_TIMELINE_PAGE_SIZE: usize = 1_000;
// Version 4 excludes unproven EVTX adapter-only observations from Event Log
// events. Native legacy records remain eligible without an explicit proof flag.
// Version 3 added proven-UTC Linux/AWS normalized artifact events; raw-only
// local/syslog timestamps still never receive fabricated UTC timeline entries.
const TIMELINE_PROJECTION_VERSION: i64 = 4;
const TIMELINE_SEARCH_PROJECTION_VERSION: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimelineTextSearch {
    None,
    Fts,
    Like,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub entry_id: i64,
    pub evidence_id: i64,
    pub timestamp_utc: String,
    pub timestamp_type: String,
    pub basis: String,
    /// Distinguishes raw filesystem timestamps from decoded parser output.
    pub event_origin: String,
    pub artifact_kind: String,
    pub display_name: String,
    pub logical_path: String,
    pub category: String,
    pub is_deleted: bool,
    pub is_bookmarked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineQuery {
    pub case_path: PathBuf,
    pub evidence_id: Option<i64>,
    pub from_utc: Option<String>,
    pub to_utc: Option<String>,
    pub category_filter: Option<String>,
    pub timestamp_type_filter: Option<String>,
    pub text_filter: Option<String>,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePage {
    pub events: Vec<TimelineEvent>,
    pub total_matching: usize,
    pub page: usize,
    pub has_more: bool,
}

/// Result of a bounded-memory export of every event matching a timeline query.
/// `page` and `page_size` are deliberately ignored by the exporter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineCsvExport {
    pub destination: PathBuf,
    pub rows_exported: usize,
    pub total_matching: usize,
    pub exported_at_utc: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineFacets {
    pub categories: Vec<String>,
    pub timestamp_types: Vec<String>,
    pub projection_materialized: bool,
}

pub struct NativeTimelineService;

impl NativeTimelineService {
    /// Lightweight readiness check used only to explain a first text search to
    /// the examiner. Missing legacy projection state is expected, not an error.
    pub fn search_projection_ready(case_path: &Path) -> bool {
        let Ok(conn) = Connection::open_with_flags(case_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            return false;
        };
        conn.query_row(
            "SELECT projection_version
               FROM timeline_search_projection_state
              WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
            == Some(TIMELINE_SEARCH_PROJECTION_VERSION)
    }

    /// Queries unified timeline events for the case.
    pub fn query_timeline(query: &TimelineQuery) -> Result<TimelinePage> {
        let page_size = query.page_size.clamp(1, MAX_TIMELINE_PAGE_SIZE);
        let offset = query.page * page_size;

        let mut conn = Connection::open(&query.case_path)?;
        conn.execute_batch("PRAGMA busy_timeout = 15000;")?;
        ensure_timeline_projection(&mut conn)?;

        let raw_text_filter = query
            .text_filter
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let text_search = match raw_text_filter {
            Some(value) => {
                ensure_timeline_search_projection(&mut conn)?;
                if value.chars().count() >= 3 {
                    TimelineTextSearch::Fts
                } else {
                    TimelineTextSearch::Like
                }
            }
            None => TimelineTextSearch::None,
        };

        let mut bookmarked_set = std::collections::HashSet::new();
        if let Ok(mut stmt) =
            conn.prepare("SELECT entry_id FROM bookmark_items WHERE entry_id IS NOT NULL")
        {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) {
                for id in rows.flatten() {
                    bookmarked_set.insert(id);
                }
            }
        }

        let cat_param =
            like_filter(query.category_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let text_param = like_filter(raw_text_filter);
        let fts_param = raw_text_filter
            .map(fts5_phrase_query)
            .unwrap_or_else(|| "\"\"".to_string());
        let type_param =
            like_filter(query.timestamp_type_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let from_param = normalize_utc_boundary(query.from_utc.as_deref(), false)?;
        let to_param = normalize_utc_boundary(query.to_utc.as_deref(), true)?;
        let from_sort = utc_boundary_to_julian(from_param.as_deref())?.unwrap_or(-1.0e308);
        let to_sort = utc_boundary_to_julian(to_param.as_deref())?.unwrap_or(1.0e308);

        let count_sql = format!(
            "{} SELECT COUNT(*) FROM filtered_events",
            timeline_events_cte(text_search)
        );
        let total_matching = conn.query_row(
            &count_sql,
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
            },
            |row| row.get::<_, i64>(0),
        )?;
        let total_matching = usize::try_from(total_matching)
            .context("timeline match count exceeds this platform's address space")?;

        let page_sql = format!(
            "{} SELECT page.entry_id, page.evidence_id, page.timestamp_utc,
                       page.timestamp_type, page.basis, page.event_origin,
                       page.artifact_kind, fe.name, fe.logical_path,
                       page.category, fe.is_deleted
                  FROM (
                       SELECT * FROM filtered_events
                        ORDER BY timestamp_sort DESC, timestamp_utc DESC, entry_id ASC
                        LIMIT :limit OFFSET :offset
                  ) AS page
                  JOIN filesystem_entries AS fe ON fe.id = page.entry_id
                 ORDER BY page.timestamp_sort DESC, page.timestamp_utc DESC, page.entry_id ASC",
            timeline_events_cte(text_search)
        );
        let mut stmt = conn.prepare(&page_sql)?;
        let rows = stmt.query_map(
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
                ":limit": page_size as i64,
                ":offset": offset as i64,
            },
            |row| {
                Ok(TimelineEvent {
                    entry_id: row.get(0)?,
                    evidence_id: row.get(1)?,
                    timestamp_utc: row.get(2)?,
                    timestamp_type: row.get(3)?,
                    basis: row.get(4)?,
                    event_origin: row.get(5)?,
                    artifact_kind: row.get(6)?,
                    display_name: row.get(7)?,
                    logical_path: row.get(8)?,
                    category: row.get(9)?,
                    is_deleted: row.get::<_, i64>(10)? != 0,
                    is_bookmarked: false,
                })
            },
        )?;
        let mut events = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        for event in &mut events {
            event.is_bookmarked = bookmarked_set.contains(&event.entry_id);
        }

        let has_more = offset.saturating_add(events.len()) < total_matching;

        Ok(TimelinePage {
            events,
            total_matching,
            page: query.page,
            has_more,
        })
    }

    /// Streams all timeline events matching `query` to an RFC 4180 CSV file.
    ///
    /// The count and rows are read inside one SQLite snapshot, the output is
    /// published atomically without replacing an existing examiner file, and
    /// events are written one row at a time rather than accumulated in RAM.
    pub fn export_timeline_csv(
        query: &TimelineQuery,
        destination: &Path,
    ) -> Result<TimelineCsvExport> {
        let mut conn = Connection::open(&query.case_path)
            .with_context(|| format!("opening case database {}", query.case_path.display()))?;
        conn.execute_batch("PRAGMA busy_timeout = 15000;")?;
        ensure_timeline_projection(&mut conn)?;

        let raw_text_filter = query
            .text_filter
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let text_search = match raw_text_filter {
            Some(value) => {
                ensure_timeline_search_projection(&mut conn)?;
                if value.chars().count() >= 3 {
                    TimelineTextSearch::Fts
                } else {
                    TimelineTextSearch::Like
                }
            }
            None => TimelineTextSearch::None,
        };
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let cat_param =
            like_filter(query.category_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let text_param = like_filter(raw_text_filter);
        let fts_param = raw_text_filter
            .map(fts5_phrase_query)
            .unwrap_or_else(|| "\"\"".to_string());
        let type_param =
            like_filter(query.timestamp_type_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let from_param = normalize_utc_boundary(query.from_utc.as_deref(), false)?;
        let to_param = normalize_utc_boundary(query.to_utc.as_deref(), true)?;
        let from_sort = utc_boundary_to_julian(from_param.as_deref())?.unwrap_or(-1.0e308);
        let to_sort = utc_boundary_to_julian(to_param.as_deref())?.unwrap_or(1.0e308);

        let count_sql = format!(
            "{} SELECT COUNT(*) FROM filtered_events",
            timeline_events_cte(text_search)
        );
        let total_matching = tx.query_row(
            &count_sql,
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
            },
            |row| row.get::<_, i64>(0),
        )?;
        let total_matching = usize::try_from(total_matching)
            .context("timeline export count exceeds this platform's address space")?;

        let export_sql = format!(
            "{} SELECT filtered_events.entry_id, filtered_events.evidence_id,
                       filtered_events.timestamp_utc, filtered_events.timestamp_type,
                       filtered_events.basis, filtered_events.event_origin,
                       filtered_events.artifact_kind, fe.name, fe.logical_path,
                       filtered_events.category, fe.is_deleted,
                       EXISTS(SELECT 1 FROM bookmark_items bi
                               WHERE bi.entry_id = filtered_events.entry_id)
                  FROM filtered_events
                  JOIN filesystem_entries AS fe ON fe.id = filtered_events.entry_id
                 ORDER BY filtered_events.timestamp_sort DESC,
                          filtered_events.timestamp_utc DESC,
                          filtered_events.entry_id ASC",
            timeline_events_cte(text_search)
        );
        let mut stmt = tx.prepare(&export_sql)?;
        let mut rows = stmt.query(rusqlite::named_params! {
            ":evidence_id": query.evidence_id,
            ":text_param": text_param.as_deref().unwrap_or("%"),
            ":fts_param": fts_param,
            ":cat_param": cat_param,
            ":type_param": type_param,
            ":from_sort": from_sort,
            ":to_sort": to_sort,
        })?;

        let mut output = kdft_case::AtomicOutput::create(destination)?;
        // UTF-8 BOM keeps non-ASCII paths legible in Excel while remaining a
        // standards-compliant UTF-8 CSV for other forensic tooling.
        output.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(
            &mut output,
            &[
                "timestamp_utc",
                "timestamp_type",
                "basis",
                "event_origin",
                "category",
                "artifact_kind",
                "display_name",
                "logical_path",
                "evidence_id",
                "entry_id",
                "is_deleted",
                "is_bookmarked",
            ],
        )?;

        let mut rows_exported = 0usize;
        while let Some(row) = rows.next()? {
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let timestamp_utc: String = row.get(2)?;
            let timestamp_type: String = row.get(3)?;
            let basis: String = row.get(4)?;
            let event_origin: String = row.get(5)?;
            let artifact_kind: String = row.get(6)?;
            let display_name: String = row.get(7)?;
            let logical_path: String = row.get(8)?;
            let category: String = row.get(9)?;
            let is_deleted = row.get::<_, i64>(10)? != 0;
            let is_bookmarked = row.get::<_, i64>(11)? != 0;
            let evidence_id = evidence_id.to_string();
            let entry_id = entry_id.to_string();
            let is_deleted = is_deleted.to_string();
            let is_bookmarked = is_bookmarked.to_string();
            write_csv_record(
                &mut output,
                &[
                    &timestamp_utc,
                    &timestamp_type,
                    &basis,
                    &event_origin,
                    &category,
                    &artifact_kind,
                    &display_name,
                    &logical_path,
                    &evidence_id,
                    &entry_id,
                    &is_deleted,
                    &is_bookmarked,
                ],
            )?;
            rows_exported = rows_exported.saturating_add(1);
        }
        drop(rows);
        drop(stmt);
        tx.commit()?;

        if rows_exported != total_matching {
            bail!(
                "timeline export snapshot count mismatch: expected {total_matching}, wrote {rows_exported}"
            );
        }
        output.commit()?;
        Ok(TimelineCsvExport {
            destination: destination.to_path_buf(),
            rows_exported,
            total_matching,
            exported_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        })
    }

    /// Strictly read-only Timeline query (never creates WAL/SHM/projections or
    /// mutates legacy cases). Uses the persisted `timeline_events` projection
    /// when already current, otherwise derives identical events read-only from
    /// `filesystem_entries`.
    pub fn query_timeline_read_only(query: &TimelineQuery) -> Result<TimelinePage> {
        let page_size = query.page_size.clamp(1, MAX_TIMELINE_PAGE_SIZE);
        let offset = query.page.saturating_mul(page_size);
        let conn = kdft_case::open_existing_case_read_only(&query.case_path, 2_000)?;
        let use_projection = timeline_projection_is_current_ro(&conn);
        let raw_text_filter = query
            .text_filter
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let use_fts = use_projection
            && raw_text_filter.is_some_and(|v| v.chars().count() >= 3)
            && timeline_search_projection_is_current_ro(&conn);

        let cat_param =
            like_filter(query.category_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let text_param = like_filter(raw_text_filter);
        let fts_param = raw_text_filter
            .map(fts5_phrase_query)
            .unwrap_or_else(|| "\"\"".to_string());
        let type_param =
            like_filter(query.timestamp_type_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let from_param = normalize_utc_boundary(query.from_utc.as_deref(), false)?;
        let to_param = normalize_utc_boundary(query.to_utc.as_deref(), true)?;
        let from_sort = sqlite_julian_boundary(&conn, from_param.as_deref())?.unwrap_or(-1.0e308);
        let to_sort = sqlite_julian_boundary(&conn, to_param.as_deref())?.unwrap_or(1.0e308);

        let cte = read_only_timeline_cte(use_projection, raw_text_filter.is_some(), use_fts);
        let count_sql = format!("{cte} SELECT COUNT(*) FROM filtered_events");
        let total_matching: i64 = conn.query_row(
            &count_sql,
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
            },
            |row| row.get(0),
        )?;
        let total_matching = usize::try_from(total_matching).unwrap_or(0);

        let page_sql = format!(
            "{cte} SELECT page.entry_id, page.evidence_id, page.timestamp_utc,
                          page.timestamp_type, page.basis, page.event_origin,
                          page.artifact_kind, fe.name, fe.logical_path,
                          page.category, fe.is_deleted,
                          EXISTS(SELECT 1 FROM bookmark_items bi WHERE bi.entry_id = page.entry_id)
                     FROM (
                          SELECT * FROM filtered_events
                           ORDER BY timestamp_sort DESC, timestamp_utc DESC, entry_id ASC
                           LIMIT :limit OFFSET :offset
                     ) AS page
                     JOIN filesystem_entries AS fe ON fe.id = page.entry_id
                    ORDER BY page.timestamp_sort DESC, page.timestamp_utc DESC, page.entry_id ASC"
        );
        let mut stmt = conn.prepare(&page_sql)?;
        let rows = stmt.query_map(
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
                ":limit": page_size as i64,
                ":offset": offset as i64,
            },
            |row| {
                Ok(TimelineEvent {
                    entry_id: row.get(0)?,
                    evidence_id: row.get(1)?,
                    timestamp_utc: row.get(2)?,
                    timestamp_type: row.get(3)?,
                    basis: row.get(4)?,
                    event_origin: row.get(5)?,
                    artifact_kind: row.get(6)?,
                    display_name: row.get(7)?,
                    logical_path: row.get(8)?,
                    category: row.get(9)?,
                    is_deleted: row.get::<_, i64>(10)? != 0,
                    is_bookmarked: row.get::<_, i64>(11)? != 0,
                })
            },
        )?;
        let events = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        let has_more = offset.saturating_add(events.len()) < total_matching;
        Ok(TimelinePage {
            events,
            total_matching,
            page: query.page,
            has_more,
        })
    }

    /// Returns distinct persisted timeline categories and timestamp types read-only.
    pub fn list_timeline_facets_read_only(
        case_path: &Path,
        evidence_id: Option<i64>,
    ) -> Result<TimelineFacets> {
        let conn = kdft_case::open_existing_case_read_only(case_path, 2_000)?;
        let use_projection = timeline_projection_is_current_ro(&conn);
        let source_cte = read_only_timeline_source_cte(use_projection);
        let cat_sql = format!(
            "{source_cte} SELECT DISTINCT category FROM timeline_source
              WHERE (:evidence_id IS NULL OR evidence_id = :evidence_id)
              ORDER BY category ASC"
        );
        let mut cat_stmt = conn.prepare(&cat_sql)?;
        let categories = cat_stmt
            .query_map(
                rusqlite::named_params! { ":evidence_id": evidence_id },
                |r| r.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let type_sql = format!(
            "{source_cte} SELECT DISTINCT timestamp_type FROM timeline_source
              WHERE (:evidence_id IS NULL OR evidence_id = :evidence_id)
              ORDER BY timestamp_type ASC"
        );
        let mut type_stmt = conn.prepare(&type_sql)?;
        let timestamp_types = type_stmt
            .query_map(
                rusqlite::named_params! { ":evidence_id": evidence_id },
                |r| r.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        Ok(TimelineFacets {
            categories,
            timestamp_types,
            projection_materialized: use_projection,
        })
    }

    /// Strictly read-only streaming CSV export of every event matching `query`.
    pub fn export_timeline_csv_read_only(
        query: &TimelineQuery,
        destination: &Path,
    ) -> Result<TimelineCsvExport> {
        let mut conn = kdft_case::open_existing_case_read_only(&query.case_path, 2_000)?;
        let use_projection = timeline_projection_is_current_ro(&conn);
        let raw_text_filter = query
            .text_filter
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let use_fts = use_projection
            && raw_text_filter.is_some_and(|v| v.chars().count() >= 3)
            && timeline_search_projection_is_current_ro(&conn);

        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let cat_param =
            like_filter(query.category_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let text_param = like_filter(raw_text_filter);
        let fts_param = raw_text_filter
            .map(fts5_phrase_query)
            .unwrap_or_else(|| "\"\"".to_string());
        let type_param =
            like_filter(query.timestamp_type_filter.as_deref()).unwrap_or_else(|| "%".to_string());
        let from_param = normalize_utc_boundary(query.from_utc.as_deref(), false)?;
        let to_param = normalize_utc_boundary(query.to_utc.as_deref(), true)?;
        let from_sort = sqlite_julian_boundary(&tx, from_param.as_deref())?.unwrap_or(-1.0e308);
        let to_sort = sqlite_julian_boundary(&tx, to_param.as_deref())?.unwrap_or(1.0e308);

        let cte = read_only_timeline_cte(use_projection, raw_text_filter.is_some(), use_fts);
        let count_sql = format!("{cte} SELECT COUNT(*) FROM filtered_events");
        let total_matching: i64 = tx.query_row(
            &count_sql,
            rusqlite::named_params! {
                ":evidence_id": query.evidence_id,
                ":text_param": text_param.as_deref().unwrap_or("%"),
                ":fts_param": fts_param,
                ":cat_param": cat_param,
                ":type_param": type_param,
                ":from_sort": from_sort,
                ":to_sort": to_sort,
            },
            |row| row.get(0),
        )?;
        let total_matching = usize::try_from(total_matching).unwrap_or(0);

        let export_sql = format!(
            "{cte} SELECT filtered_events.entry_id, filtered_events.evidence_id,
                          filtered_events.timestamp_utc, filtered_events.timestamp_type,
                          filtered_events.basis, filtered_events.event_origin,
                          filtered_events.artifact_kind, fe.name, fe.logical_path,
                          filtered_events.category, fe.is_deleted,
                          EXISTS(SELECT 1 FROM bookmark_items bi
                                  WHERE bi.entry_id = filtered_events.entry_id)
                     FROM filtered_events
                     JOIN filesystem_entries AS fe ON fe.id = filtered_events.entry_id
                    ORDER BY filtered_events.timestamp_sort DESC,
                             filtered_events.timestamp_utc DESC,
                             filtered_events.entry_id ASC"
        );
        let mut stmt = tx.prepare(&export_sql)?;
        let mut rows = stmt.query(rusqlite::named_params! {
            ":evidence_id": query.evidence_id,
            ":text_param": text_param.as_deref().unwrap_or("%"),
            ":fts_param": fts_param,
            ":cat_param": cat_param,
            ":type_param": type_param,
            ":from_sort": from_sort,
            ":to_sort": to_sort,
        })?;

        let mut output = kdft_case::AtomicOutput::create(destination)?;
        output.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(
            &mut output,
            &[
                "timestamp_utc",
                "timestamp_type",
                "basis",
                "event_origin",
                "category",
                "artifact_kind",
                "display_name",
                "logical_path",
                "evidence_id",
                "entry_id",
                "is_deleted",
                "is_bookmarked",
            ],
        )?;

        let mut rows_exported = 0usize;
        while let Some(row) = rows.next()? {
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let timestamp_utc: String = row.get(2)?;
            let timestamp_type: String = row.get(3)?;
            let basis: String = row.get(4)?;
            let event_origin: String = row.get(5)?;
            let artifact_kind: String = row.get(6)?;
            let display_name: String = row.get(7)?;
            let logical_path: String = row.get(8)?;
            let category: String = row.get(9)?;
            let is_deleted = row.get::<_, i64>(10)? != 0;
            let is_bookmarked = row.get::<_, i64>(11)? != 0;
            let evidence_id_s = evidence_id.to_string();
            let entry_id_s = entry_id.to_string();
            let is_deleted_s = is_deleted.to_string();
            let is_bookmarked_s = is_bookmarked.to_string();
            write_csv_record(
                &mut output,
                &[
                    &timestamp_utc,
                    &timestamp_type,
                    &basis,
                    &event_origin,
                    &category,
                    &artifact_kind,
                    &display_name,
                    &logical_path,
                    &evidence_id_s,
                    &entry_id_s,
                    &is_deleted_s,
                    &is_bookmarked_s,
                ],
            )?;
            rows_exported = rows_exported.saturating_add(1);
        }
        drop(rows);
        drop(stmt);
        tx.commit()?;

        if rows_exported != total_matching {
            bail!(
                "timeline export snapshot count mismatch: expected {total_matching}, wrote {rows_exported}"
            );
        }
        output.commit()?;
        Ok(TimelineCsvExport {
            destination: destination.to_path_buf(),
            rows_exported,
            total_matching,
            exported_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        })
    }
}

fn timeline_projection_is_current_ro(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT projection_version FROM timeline_projection_state WHERE singleton = 1",
        [],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
        == Some(TIMELINE_PROJECTION_VERSION)
}

fn timeline_search_projection_is_current_ro(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT projection_version FROM timeline_search_projection_state WHERE singleton = 1",
        [],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
        == Some(TIMELINE_SEARCH_PROJECTION_VERSION)
}

fn read_only_timeline_source_cte(use_projection: bool) -> String {
    if use_projection {
        "WITH timeline_source AS (
            SELECT entry_id, evidence_id, timestamp_utc, timestamp_sort,
                   timestamp_type, basis, event_origin, artifact_kind, category
              FROM timeline_events
         )"
        .to_string()
    } else {
        r#"WITH event_types(event_kind, timestamp_type, basis, event_origin, fixed_category) AS (
            VALUES
              (1, 'Created', 'Filesystem creation time (UTC)', 'Raw filesystem metadata', NULL),
              (2, 'Modified', 'Filesystem last written/modified time (UTC)', 'Raw filesystem metadata', NULL),
              (3, 'Browser Visit', 'Browser history visit timestamp', 'Parsed browser artifact', 'Browser Activity'),
              (4, 'Event Log', 'EVTX System.TimeCreated', 'Parsed event-log artifact', 'Windows Event Logs'),
              (5, 'Registry Last Write', 'Parsed Registry key LastWrite timestamp (UTC); Registry values do not have an individual modification timestamp', 'Parsed Registry artifact', 'Windows Registry'),
              (6, 'Linux/AWS Event', 'Parsed Linux/AWS artifact event time (proven UTC only; raw local/syslog timestamps are excluded)', 'Parsed Linux/AWS artifact', NULL)
        ), raw_events AS (
            SELECT fe.id AS entry_id, fe.evidence_id, event_types.event_kind,
                   COALESCE(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.canonical_event_proven'), 0) AS canonical_event_proven,
                   CASE event_types.event_kind
                     WHEN 1 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.created_at'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.ntfs_creation_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.fat_created'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.file_created'))
                     WHEN 2 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.modified_at'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.ntfs_modification_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.fat_modified'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.file_modified'))
                     WHEN 3 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.visit_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.last_visit_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.visit_time'))
                     WHEN 4 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.evtx_logged_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.time_created'))
                     WHEN 5 THEN json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.registry_key_last_write_utc')
                     WHEN 6 THEN CASE
                         WHEN COALESCE(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.linux_cloud_derived'), 0) = 1
                         THEN json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.artifact_time_utc')
                         ELSE NULL
                     END
                   END AS timestamp_utc,
                   event_types.timestamp_type, event_types.basis, event_types.event_origin,
                   COALESCE(NULLIF(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.artifact_kind'), ''), 'filesystem_entry') AS artifact_kind,
                   COALESCE(event_types.fixed_category, NULLIF(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.category_main'), ''), 'Filesystem') AS category
              FROM filesystem_entries AS fe
              CROSS JOIN event_types
        ), timeline_source AS (
            SELECT entry_id, evidence_id, CAST(timestamp_utc AS TEXT) AS timestamp_utc,
                   julianday(timestamp_utc) AS timestamp_sort,
                   timestamp_type, basis, event_origin, artifact_kind, category
              FROM raw_events
             WHERE timestamp_utc IS NOT NULL
               AND trim(CAST(timestamp_utc AS TEXT)) <> ''
               AND julianday(timestamp_utc) IS NOT NULL
               AND (event_kind <> 5 OR artifact_kind = 'registry_key')
               AND (event_kind <> 4
                    OR artifact_kind NOT IN ('evtx_adapter_observation', 'evtx_external_record')
                    OR canonical_event_proven = 1)
        )"#.to_string()
    }
}

fn read_only_timeline_cte(use_projection: bool, has_text: bool, use_fts: bool) -> String {
    let source = read_only_timeline_source_cte(use_projection);
    let text_clause = if !has_text {
        " AND :text_param = :text_param AND :fts_param = :fts_param".to_string()
    } else if use_fts {
        " AND (
            ts.entry_id IN (SELECT rowid FROM timeline_entry_search WHERE timeline_entry_search MATCH :fts_param)
            OR ts.timestamp_type LIKE :text_param ESCAPE '\\'
            OR ts.artifact_kind LIKE :text_param ESCAPE '\\'
            OR ts.category LIKE :text_param ESCAPE '\\'
        )"
        .to_string()
    } else {
        " AND :fts_param = :fts_param
          AND EXISTS (
            SELECT 1 FROM filesystem_entries AS fe_txt
             WHERE fe_txt.id = ts.entry_id
               AND (
                   fe_txt.name LIKE :text_param ESCAPE '\\'
                   OR fe_txt.logical_path LIKE :text_param ESCAPE '\\'
                   OR ts.timestamp_type LIKE :text_param ESCAPE '\\'
                   OR ts.artifact_kind LIKE :text_param ESCAPE '\\'
                   OR ts.category LIKE :text_param ESCAPE '\\'
               )
        )"
        .to_string()
    };
    format!(
        "{source}, filtered_events AS (
            SELECT ts.entry_id, ts.evidence_id, ts.timestamp_utc, ts.timestamp_sort,
                   ts.timestamp_type, ts.basis, ts.event_origin, ts.artifact_kind, ts.category
              FROM timeline_source AS ts
             WHERE (:evidence_id IS NULL OR ts.evidence_id = :evidence_id)
               AND ts.category LIKE :cat_param ESCAPE '\\'
               AND ts.timestamp_type LIKE :type_param ESCAPE '\\'
               AND ts.timestamp_sort >= :from_sort
               AND ts.timestamp_sort <= :to_sort
               {text_clause}
        )"
    )
}

fn write_csv_record(output: &mut impl Write, fields: &[&str]) -> Result<()> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            output.write_all(b",")?;
        }
        output.write_all(b"\"")?;
        for chunk in field.split_inclusive('"') {
            if let Some(prefix) = chunk.strip_suffix('"') {
                output.write_all(prefix.as_bytes())?;
                output.write_all(b"\"\"")?;
            } else {
                output.write_all(chunk.as_bytes())?;
            }
        }
        output.write_all(b"\"")?;
    }
    output.write_all(b"\r\n")?;
    Ok(())
}

fn like_filter(value: Option<&str>) -> Option<String> {
    let trimmed = value.unwrap_or("").trim();
    (!trimmed.is_empty()).then(|| format!("%{}%", trimmed.to_lowercase()))
}

fn fts5_phrase_query(value: &str) -> String {
    // Preserve literal contains-search semantics instead of interpreting
    // examiner punctuation as FTS5 query syntax.
    format!("\"{}\"", value.trim().replace('"', "\"\""))
}

/// Normalize examiner input to an inclusive UTC boundary. Supported forms:
/// YYYY, YYYY-MM-DD, YYYY-MM-DD HH:MM[:SS[.fraction]], and RFC 3339.
pub fn normalize_utc_boundary(value: Option<&str>, end_boundary: bool) -> Result<Option<String>> {
    let raw = value.unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(None);
    }

    let utc = if raw.len() == 4 && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        let year: i32 = raw.parse()?;
        let date = if end_boundary {
            NaiveDate::from_ymd_opt(year, 12, 31)
        } else {
            NaiveDate::from_ymd_opt(year, 1, 1)
        }
        .ok_or_else(|| anyhow::anyhow!("year is outside the supported UTC range"))?;
        let naive = if end_boundary {
            date.and_hms_nano_opt(23, 59, 59, 999_999_999)
        } else {
            date.and_hms_opt(0, 0, 0)
        }
        .ok_or_else(|| anyhow!("UTC day boundary is outside the supported range"))?;
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    } else if let Ok(value) = DateTime::parse_from_rfc3339(raw) {
        value.with_timezone(&Utc)
    } else if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        let naive = if end_boundary {
            date.and_hms_nano_opt(23, 59, 59, 999_999_999)
        } else {
            date.and_hms_opt(0, 0, 0)
        }
        .ok_or_else(|| anyhow!("UTC day boundary is outside the supported range"))?;
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    } else {
        let without_z = raw.strip_suffix('Z').unwrap_or(raw);
        let formats = [
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M",
        ];
        let naive = formats
            .iter()
            .find_map(|format| NaiveDateTime::parse_from_str(without_z, format).ok());
        let Some(naive) = naive else {
            bail!(
                "Invalid UTC date/time '{raw}'. Use YYYY, YYYY-MM-DD, YYYY-MM-DD HH:MM:SS, or RFC 3339 such as 2026-10-27T14:32:05.123456Z."
            );
        };
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    };

    Ok(Some(utc.to_rfc3339_opts(SecondsFormat::Nanos, true)))
}

fn sqlite_julian_boundary(conn: &Connection, value: Option<&str>) -> Result<Option<f64>> {
    match value {
        Some(v) => {
            let jd: Option<f64> = conn.query_row("SELECT julianday(?1)", [v], |row| row.get(0))?;
            Ok(Some(jd.ok_or_else(|| {
                anyhow!("SQLite could not compute julianday for UTC boundary {v}")
            })?))
        }
        None => Ok(None),
    }
}

fn utc_boundary_to_julian(value: Option<&str>) -> Result<Option<f64>> {
    value
        .map(|value| {
            let parsed = DateTime::parse_from_rfc3339(value)
                .with_context(|| format!("parsing normalized UTC boundary {value}"))?
                .with_timezone(&Utc);
            Ok(parsed.timestamp() as f64 / 86_400.0
                + parsed.timestamp_subsec_nanos() as f64 / 86_400_000_000_000.0
                + 2_440_587.5)
        })
        .transpose()
}

/// The original Timeline query expanded five JSON timestamp projections for
/// every request. On a multi-million-row case, the COUNT and page reads each
/// rescanned the entire `filesystem_entries` table and could run for minutes.
/// This derived, reproducible projection is built once for legacy cases and
/// then maintained by triggers. It contains no evidence bytes and can always
/// be reconstructed from the canonical entry metadata.
fn ensure_timeline_projection(conn: &mut Connection) -> Result<()> {
    ensure_timeline_projection_schema(conn)?;
    let current_version = conn
        .query_row(
            "SELECT projection_version
               FROM timeline_projection_state
              WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    if current_version == Some(TIMELINE_PROJECTION_VERSION) {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Bulk-load the reproducible projection before building its secondary
    // indexes. Maintaining two large b-trees for every inserted event made a
    // legacy-case upgrade several times slower than the underlying scan.
    tx.execute_batch(
        "DROP INDEX IF EXISTS ix_timeline_events_timestamp;
         DROP INDEX IF EXISTS ix_timeline_events_evidence_timestamp;
         DELETE FROM timeline_events;",
    )?;
    tx.execute_batch(timeline_projection_backfill_sql())
        .context("building normalized Timeline projection")?;
    tx.execute_batch(
        "CREATE INDEX ix_timeline_events_timestamp
             ON timeline_events(timestamp_sort DESC, timestamp_utc DESC, entry_id ASC);
         CREATE INDEX ix_timeline_events_evidence_timestamp
             ON timeline_events(evidence_id, timestamp_sort DESC, timestamp_utc DESC, entry_id ASC);",
    )
    .context("indexing normalized Timeline projection")?;
    tx.execute(
        "INSERT OR REPLACE INTO timeline_projection_state(
             singleton, projection_version, completed_at
         ) VALUES(1, ?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        [TIMELINE_PROJECTION_VERSION],
    )?;
    tx.commit()?;
    Ok(())
}

fn ensure_timeline_projection_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS timeline_events (
             entry_id INTEGER NOT NULL
                 REFERENCES filesystem_entries(id) ON DELETE CASCADE,
             evidence_id INTEGER NOT NULL,
             timestamp_utc TEXT NOT NULL,
             timestamp_sort REAL NOT NULL,
             timestamp_type TEXT NOT NULL,
             basis TEXT NOT NULL,
             event_origin TEXT NOT NULL,
             artifact_kind TEXT NOT NULL,
             category TEXT NOT NULL,
             PRIMARY KEY(entry_id, timestamp_type)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS ix_timeline_events_timestamp
             ON timeline_events(timestamp_sort DESC, timestamp_utc DESC, entry_id ASC);
         CREATE INDEX IF NOT EXISTS ix_timeline_events_evidence_timestamp
             ON timeline_events(evidence_id, timestamp_sort DESC, timestamp_utc DESC, entry_id ASC);
         CREATE TABLE IF NOT EXISTS timeline_projection_state (
             singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
             projection_version INTEGER NOT NULL,
             completed_at TEXT NOT NULL
         );",
    )
    .context("ensuring normalized Timeline projection schema")?;

    // Older projection triggers have timestamp/provenance expressions baked into
    // their bodies. SQLite's `CREATE TRIGGER IF NOT EXISTS` does not replace
    // them, so merely bumping the projection-state version would backfill the
    // current rows correctly but leave every later EVTX/browser insert broken.
    // Remove the obsolete trigger sets, then install the current versioned set.
    let trigger_sql = format!(
        "DROP TRIGGER IF EXISTS kdft_timeline_entry_insert_v1;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_update_v1;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_delete_v1;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_insert_v2;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_update_v2;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_delete_v2;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_insert_v3;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_update_v3;
         DROP TRIGGER IF EXISTS kdft_timeline_entry_delete_v3;
         CREATE TRIGGER IF NOT EXISTS kdft_timeline_entry_insert_v4
             AFTER INSERT ON filesystem_entries
             WHEN EXISTS(
                 SELECT 1 FROM timeline_projection_state
                  WHERE singleton = 1 AND projection_version = {TIMELINE_PROJECTION_VERSION}
             )
         BEGIN
             {insert}
         END;
         CREATE TRIGGER IF NOT EXISTS kdft_timeline_entry_update_v4
             AFTER UPDATE OF evidence_id, metadata_json ON filesystem_entries
             WHEN EXISTS(
                 SELECT 1 FROM timeline_projection_state
                  WHERE singleton = 1 AND projection_version = {TIMELINE_PROJECTION_VERSION}
             )
         BEGIN
             DELETE FROM timeline_events WHERE entry_id = NEW.id;
             {insert}
         END;
         CREATE TRIGGER IF NOT EXISTS kdft_timeline_entry_delete_v4
             AFTER DELETE ON filesystem_entries
         BEGIN
             DELETE FROM timeline_events WHERE entry_id = OLD.id;
         END;",
        insert = timeline_projection_trigger_inserts()
    );
    conn.execute_batch(&trigger_sql)
        .context("ensuring normalized Timeline projection maintenance")?;
    Ok(())
}

fn timeline_projection_trigger_inserts() -> String {
    let metadata = "CASE WHEN json_valid(NEW.metadata_json) THEN NEW.metadata_json ELSE '{}' END";
    let artifact_kind = format!(
        "COALESCE(NULLIF(json_extract({metadata}, '$.artifact_kind'), ''), 'filesystem_entry')"
    );
    let category =
        format!("COALESCE(NULLIF(json_extract({metadata}, '$.category_main'), ''), 'Filesystem')");
    let created = format!(
        "COALESCE(json_extract({metadata}, '$.created_at'), json_extract({metadata}, '$.ntfs_creation_time_utc'), json_extract({metadata}, '$.fat_created'), json_extract({metadata}, '$.file_created'))"
    );
    let modified = format!(
        "COALESCE(json_extract({metadata}, '$.modified_at'), json_extract({metadata}, '$.ntfs_modification_time_utc'), json_extract({metadata}, '$.fat_modified'), json_extract({metadata}, '$.file_modified'))"
    );
    let visit = format!(
        "COALESCE(json_extract({metadata}, '$.visit_time_utc'), json_extract({metadata}, '$.last_visit_time_utc'), json_extract({metadata}, '$.visit_time'))"
    );
    let event = format!(
        "COALESCE(json_extract({metadata}, '$.evtx_logged_utc'), json_extract({metadata}, '$.time_created'))"
    );
    let event_proven = format!(
        "{artifact_kind} NOT IN ('evtx_adapter_observation', 'evtx_external_record') OR COALESCE(json_extract({metadata}, '$.canonical_event_proven'), 0) = 1"
    );
    let registry = format!("json_extract({metadata}, '$.registry_key_last_write_utc')");
    let linux_cloud = format!("json_extract({metadata}, '$.artifact_time_utc')");
    let linux_cloud_derived =
        format!("COALESCE(json_extract({metadata}, '$.linux_cloud_derived'), 0) = 1");

    [
        timeline_projection_trigger_insert(
            &created,
            "Created",
            "Filesystem creation time (UTC)",
            "Raw filesystem metadata",
            &artifact_kind,
            &category,
            None,
        ),
        timeline_projection_trigger_insert(
            &modified,
            "Modified",
            "Filesystem last written/modified time (UTC)",
            "Raw filesystem metadata",
            &artifact_kind,
            &category,
            None,
        ),
        timeline_projection_trigger_insert(
            &visit,
            "Browser Visit",
            "Browser history visit timestamp",
            "Parsed browser artifact",
            &artifact_kind,
            "'Browser Activity'",
            None,
        ),
        timeline_projection_trigger_insert(
            &event,
            "Event Log",
            "EVTX System.TimeCreated",
            "Parsed event-log artifact",
            &artifact_kind,
            "'Windows Event Logs'",
            Some(&event_proven),
        ),
        timeline_projection_trigger_insert(
            &registry,
            "Registry Last Write",
            "Parsed Registry key LastWrite timestamp (UTC); Registry values do not have an individual modification timestamp",
            "Parsed Registry artifact",
            &artifact_kind,
            "'Windows Registry'",
            Some(&format!("{artifact_kind} = 'registry_key'")),
        ),
        timeline_projection_trigger_insert(
            &linux_cloud,
            "Linux/AWS Event",
            "Parsed Linux/AWS artifact event time (proven UTC only; raw local/syslog timestamps are excluded)",
            "Parsed Linux/AWS artifact",
            &artifact_kind,
            &category,
            Some(&linux_cloud_derived),
        ),
    ]
    .join("\n")
}

fn timeline_projection_trigger_insert(
    timestamp: &str,
    timestamp_type: &str,
    basis: &str,
    origin: &str,
    artifact_kind: &str,
    category: &str,
    extra_condition: Option<&str>,
) -> String {
    let extra_condition = extra_condition
        .map(|condition| format!(" AND ({condition})"))
        .unwrap_or_default();
    format!(
        "INSERT OR REPLACE INTO timeline_events(
             entry_id, evidence_id, timestamp_utc, timestamp_sort,
             timestamp_type, basis, event_origin, artifact_kind, category
         )
         SELECT NEW.id, NEW.evidence_id, CAST({timestamp} AS TEXT), julianday({timestamp}),
                '{timestamp_type}', '{basis}', '{origin}', {artifact_kind}, {category}
          WHERE {timestamp} IS NOT NULL
            AND trim(CAST({timestamp} AS TEXT)) <> ''
            AND julianday({timestamp}) IS NOT NULL{extra_condition};"
    )
}

fn timeline_projection_backfill_sql() -> &'static str {
    r#"INSERT OR REPLACE INTO timeline_events(
           entry_id, evidence_id, timestamp_utc, timestamp_sort,
           timestamp_type, basis, event_origin, artifact_kind, category
       )
       WITH event_types(event_kind, timestamp_type, basis, event_origin, fixed_category) AS (
           VALUES
             (1, 'Created', 'Filesystem creation time (UTC)',
                 'Raw filesystem metadata', NULL),
             (2, 'Modified', 'Filesystem last written/modified time (UTC)',
                 'Raw filesystem metadata', NULL),
             (3, 'Browser Visit', 'Browser history visit timestamp',
                 'Parsed browser artifact', 'Browser Activity'),
             (4, 'Event Log', 'EVTX System.TimeCreated',
                 'Parsed event-log artifact', 'Windows Event Logs'),
             (5, 'Registry Last Write',
                 'Parsed Registry key LastWrite timestamp (UTC); Registry values do not have an individual modification timestamp',
                 'Parsed Registry artifact', 'Windows Registry'),
             (6, 'Linux/AWS Event',
                 'Parsed Linux/AWS artifact event time (proven UTC only; raw local/syslog timestamps are excluded)',
                 'Parsed Linux/AWS artifact', NULL)
       ), raw_events AS (
           SELECT fe.id AS entry_id, fe.evidence_id, event_types.event_kind,
                  COALESCE(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.canonical_event_proven'), 0) AS canonical_event_proven,
                  CASE event_types.event_kind
                    WHEN 1 THEN COALESCE(
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.created_at'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.ntfs_creation_time_utc'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.fat_created'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.file_created'))
                    WHEN 2 THEN COALESCE(
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.modified_at'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.ntfs_modification_time_utc'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.fat_modified'),
                        json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.file_modified'))
                     WHEN 3 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.visit_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.last_visit_time_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.visit_time'))
                     WHEN 4 THEN COALESCE(
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.evtx_logged_utc'),
                         json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.time_created'))
                    WHEN 5 THEN json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.registry_key_last_write_utc')
                    WHEN 6 THEN CASE
                        WHEN COALESCE(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.linux_cloud_derived'), 0) = 1
                        THEN json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.artifact_time_utc')
                        ELSE NULL
                    END
                  END AS timestamp_utc,
                  event_types.timestamp_type, event_types.basis, event_types.event_origin,
                  COALESCE(
                      NULLIF(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.artifact_kind'), ''),
                      'filesystem_entry'
                  ) AS artifact_kind,
                  COALESCE(
                      event_types.fixed_category,
                      NULLIF(json_extract(CASE WHEN json_valid(fe.metadata_json) THEN fe.metadata_json ELSE '{}' END, '$.category_main'), ''),
                      'Filesystem'
                  ) AS category
             FROM filesystem_entries AS fe
             CROSS JOIN event_types
       )
       SELECT entry_id, evidence_id, CAST(timestamp_utc AS TEXT), julianday(timestamp_utc),
              timestamp_type, basis, event_origin, artifact_kind, category
         FROM raw_events
        WHERE timestamp_utc IS NOT NULL
          AND trim(CAST(timestamp_utc AS TEXT)) <> ''
          AND julianday(timestamp_utc) IS NOT NULL
          AND (event_kind <> 5 OR artifact_kind = 'registry_key')
          AND (event_kind <> 4
               OR artifact_kind NOT IN ('evtx_adapter_observation', 'evtx_external_record')
               OR canonical_event_proven = 1);"#
}

/// Builds one searchable row per canonical entry. The trigram tokenizer keeps
/// the UI's documented "contains" behavior while avoiding JSON extraction and
/// full path scans for every Timeline request. This is reproducible derived
/// state and is transactionally rebuilt for legacy cases.
fn ensure_timeline_search_projection(conn: &mut Connection) -> Result<()> {
    ensure_timeline_search_projection_schema(conn)?;
    let current_version = conn
        .query_row(
            "SELECT projection_version
               FROM timeline_search_projection_state
              WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    if current_version == Some(TIMELINE_SEARCH_PROJECTION_VERSION) {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM timeline_entry_search", [])?;
    let search_text = timeline_search_text_expression("fe");
    tx.execute_batch(&format!(
        "INSERT INTO timeline_entry_search(rowid, search_text)
         SELECT fe.id, {search_text}
           FROM filesystem_entries AS fe;"
    ))
    .context("building Timeline entry search projection")?;
    tx.execute(
        "INSERT OR REPLACE INTO timeline_search_projection_state(
             singleton, projection_version, completed_at
         ) VALUES(1, ?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        [TIMELINE_SEARCH_PROJECTION_VERSION],
    )?;
    tx.commit()?;
    Ok(())
}

fn ensure_timeline_search_projection_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE VIRTUAL TABLE IF NOT EXISTS timeline_entry_search
             USING fts5(search_text, tokenize='trigram');
         CREATE TABLE IF NOT EXISTS timeline_search_projection_state (
             singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
             projection_version INTEGER NOT NULL,
             completed_at TEXT NOT NULL
         );",
    )
    .context("ensuring Timeline entry search projection schema")?;

    let search_text = timeline_search_text_expression("NEW");
    let trigger_sql = format!(
        "CREATE TRIGGER IF NOT EXISTS kdft_timeline_search_entry_insert_v1
             AFTER INSERT ON filesystem_entries
             WHEN EXISTS(
                 SELECT 1 FROM timeline_search_projection_state
                  WHERE singleton = 1
                    AND projection_version = {TIMELINE_SEARCH_PROJECTION_VERSION}
             )
         BEGIN
             INSERT INTO timeline_entry_search(rowid, search_text)
             VALUES(NEW.id, {search_text});
         END;
         CREATE TRIGGER IF NOT EXISTS kdft_timeline_search_entry_update_v1
             AFTER UPDATE OF name, logical_path, metadata_json ON filesystem_entries
             WHEN EXISTS(
                 SELECT 1 FROM timeline_search_projection_state
                  WHERE singleton = 1
                    AND projection_version = {TIMELINE_SEARCH_PROJECTION_VERSION}
             )
         BEGIN
             DELETE FROM timeline_entry_search WHERE rowid = OLD.id;
             INSERT INTO timeline_entry_search(rowid, search_text)
             VALUES(NEW.id, {search_text});
         END;
         CREATE TRIGGER IF NOT EXISTS kdft_timeline_search_entry_delete_v1
             AFTER DELETE ON filesystem_entries
         BEGIN
             DELETE FROM timeline_entry_search WHERE rowid = OLD.id;
         END;"
    );
    conn.execute_batch(&trigger_sql)
        .context("ensuring Timeline entry search projection maintenance")?;
    Ok(())
}

fn timeline_search_text_expression(prefix: &str) -> String {
    let metadata = format!(
        "CASE WHEN json_valid({prefix}.metadata_json) THEN {prefix}.metadata_json ELSE '{{}}' END"
    );
    let fields = [
        format!("COALESCE({prefix}.name, '')"),
        format!("COALESCE({prefix}.logical_path, '')"),
        format!("COALESCE(json_extract({metadata}, '$.source_artifact_path'), '')"),
        format!("COALESCE(json_extract({metadata}, '$.source_artifact_path_exact'), '')"),
        format!("COALESCE(json_extract({metadata}, '$.windows_registry_source_exact_path'), '')"),
        format!("COALESCE(json_extract({metadata}, '$.registry_key_path'), '')"),
    ];
    format!("lower({})", fields.join(" || char(10) || "))
}

fn timeline_events_cte(text_search: TimelineTextSearch) -> &'static str {
    match text_search {
        TimelineTextSearch::Fts => {
            r#"WITH filtered_events AS MATERIALIZED (
               SELECT te.*
                 FROM timeline_entry_search
                 JOIN timeline_events AS te ON te.entry_id = timeline_entry_search.rowid
                WHERE timeline_entry_search MATCH :fts_param
                  AND te.timestamp_sort >= :from_sort
                  AND te.timestamp_sort <= :to_sort
                  AND (:evidence_id IS NULL OR te.evidence_id = :evidence_id)
                  AND lower(te.category) LIKE :cat_param
                  AND lower(te.timestamp_type) LIKE :type_param
                  AND :text_param = :text_param
           )"#
        }
        TimelineTextSearch::Like => {
            r#"WITH filtered_events AS MATERIALIZED (
               SELECT te.*
                 FROM timeline_events AS te
                 JOIN timeline_entry_search AS tes ON tes.rowid = te.entry_id
                WHERE te.timestamp_sort >= :from_sort
                  AND te.timestamp_sort <= :to_sort
                  AND (:evidence_id IS NULL OR te.evidence_id = :evidence_id)
                  AND lower(te.category) LIKE :cat_param
                  AND lower(te.timestamp_type) LIKE :type_param
                  AND lower(tes.search_text) LIKE :text_param
                  AND :fts_param = :fts_param
           )"#
        }
        TimelineTextSearch::None => {
            r#"WITH filtered_events AS (
               SELECT *
                 FROM timeline_events
                WHERE timestamp_sort >= :from_sort
                  AND timestamp_sort <= :to_sort
                  AND :text_param = :text_param
                  AND :fts_param = :fts_param
                  AND (:evidence_id IS NULL OR evidence_id = :evidence_id)
                  AND lower(category) LIKE :cat_param
                  AND lower(timestamp_type) LIKE :type_param
           )"#
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_ID: AtomicU64 = AtomicU64::new(1);

    fn timeline_test_db() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "kdft-timeline-{}-{}.sqlite",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE filesystem_entries(
                 id INTEGER PRIMARY KEY,
                 evidence_id INTEGER NOT NULL,
                 logical_path TEXT NOT NULL,
                 name TEXT NOT NULL,
                 is_deleted INTEGER NOT NULL DEFAULT 0,
                 metadata_json TEXT NOT NULL
             );
             CREATE TABLE bookmark_items(entry_id INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(1, 7, '/transfer.txt', 'transfer.txt', 0, ?1)",
            [serde_json::json!({
                "category_main": "Documents and Office",
                "created_at": "2025-02-03T04:05:06Z",
                "modified_at": "2026-03-04T05:06:07.123456Z"
            })
            .to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(2, 7, '/transfer-no-time.txt', 'transfer-no-time.txt', 0, '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(3, 7, '/other.txt', 'other.txt', 0, ?1)",
            [serde_json::json!({"created_at": "2025-01-01T00:00:00Z"}).to_string()],
        )
        .unwrap();
        drop(conn);
        path
    }

    #[test]
    fn timeline_event_fields_are_distinct() {
        let ev = TimelineEvent {
            entry_id: 1,
            evidence_id: 2,
            timestamp_utc: "2026-10-19T00:00:00Z".to_string(),
            timestamp_type: "Created".to_string(),
            basis: "$STANDARD_INFORMATION".to_string(),
            event_origin: "Raw filesystem metadata".to_string(),
            artifact_kind: "filesystem_entry".to_string(),
            display_name: "test.txt".to_string(),
            logical_path: "/test.txt".to_string(),
            category: "Filesystem".to_string(),
            is_deleted: false,
            is_bookmarked: false,
        };
        assert_eq!(ev.timestamp_type, "Created");
        assert_eq!(ev.basis, "$STANDARD_INFORMATION");
    }

    #[test]
    fn utc_year_boundaries_are_inclusive() {
        assert_eq!(
            normalize_utc_boundary(Some("2025"), false).unwrap(),
            Some("2025-01-01T00:00:00.000000000Z".to_string())
        );
        assert_eq!(
            normalize_utc_boundary(Some("2026"), true).unwrap(),
            Some("2026-12-31T23:59:59.999999999Z".to_string())
        );
    }

    #[test]
    fn utc_precision_and_rfc3339_are_supported() {
        assert_eq!(
            normalize_utc_boundary(Some("2026-10-27 14:32:05.123456"), false).unwrap(),
            Some("2026-10-27T14:32:05.123456000Z".to_string())
        );
        assert_eq!(
            normalize_utc_boundary(Some("2026-10-27T16:32:05+02:00"), false).unwrap(),
            Some("2026-10-27T14:32:05.000000000Z".to_string())
        );
    }

    #[test]
    fn invalid_utc_filter_fails_closed_with_format_guidance() {
        let error = normalize_utc_boundary(Some("27/10/2026"), false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("YYYY-MM-DD"));
        assert!(error.contains("RFC 3339"));
    }

    #[test]
    fn total_counts_timestamped_events_after_all_filters_and_pages_events() {
        let path = timeline_test_db();
        let mut query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: Some("2025".to_string()),
            to_utc: Some("2026".to_string()),
            category_filter: Some("Documents and Office".to_string()),
            timestamp_type_filter: None,
            text_filter: Some("transfer".to_string()),
            page: 0,
            page_size: 1,
        };

        let first = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(first.total_matching, 2);
        assert_eq!(first.events.len(), 1);
        assert!(first.has_more);
        assert_eq!(first.events[0].timestamp_type, "Modified");

        query.page = 1;
        let second = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(second.total_matching, 2);
        assert_eq!(second.events.len(), 1);
        assert!(!second.has_more);
        assert_eq!(second.events[0].timestamp_type, "Created");

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn csv_export_streams_every_matching_event_and_ignores_page_bounds() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute("INSERT INTO bookmark_items(entry_id) VALUES(1)", [])
            .unwrap();
        drop(conn);
        let destination = std::env::temp_dir().join(format!(
            "kdft-timeline-export-{}-{}.csv",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: Some("2025".to_string()),
            to_utc: Some("2026".to_string()),
            category_filter: Some("Documents and Office".to_string()),
            timestamp_type_filter: None,
            text_filter: Some("transfer".to_string()),
            page: 99,
            page_size: 1,
        };

        let report = NativeTimelineService::export_timeline_csv(&query, &destination).unwrap();
        assert_eq!(report.total_matching, 2);
        assert_eq!(report.rows_exported, 2);
        let csv = std::fs::read_to_string(&destination).unwrap();
        assert!(csv.starts_with('\u{feff}'));
        assert!(csv.contains("\"timestamp_utc\",\"timestamp_type\""));
        assert!(csv.contains("2026-03-04T05:06:07.123456Z"));
        assert!(csv.contains("2025-02-03T04:05:06Z"));
        assert!(csv.contains("\"true\"\r\n"));

        std::fs::remove_file(destination).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn registry_source_search_returns_decoded_registry_last_write_events() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(4, 7, '/Windows Artifacts/Registry/99/Hive/Software/Vendor', 'Vendor', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "registry_key",
                "category_main": "Windows Registry",
                "source_artifact_path": "/Users/Alice/NTUSER.DAT",
                "registry_key_path": "Software\\Vendor",
                "registry_key_last_write_utc": "2026-06-28T10:15:30Z"
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let page = NativeTimelineService::query_timeline(&TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: None,
            to_utc: None,
            category_filter: Some("Windows Registry".to_string()),
            timestamp_type_filter: Some("Registry Last Write".to_string()),
            text_filter: Some("/Users/Alice/NTUSER.DAT".to_string()),
            page: 0,
            page_size: 100,
        })
        .unwrap();

        assert_eq!(page.total_matching, 1);
        assert_eq!(page.events[0].event_origin, "Parsed Registry artifact");
        assert_eq!(page.events[0].artifact_kind, "registry_key");
        assert_eq!(page.events[0].timestamp_type, "Registry Last Write");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn canonical_evtx_timestamp_populates_backfill_and_live_projection() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(4, 7, '/Windows Artifacts/evtx/1.record', 'Event 813', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "evtx_event_record",
                "category_main": "Operating System",
                "evtx_logged_utc": "2026-07-29T04:28:11.544579Z",
                "evtx_event_id": 813
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: Some("2026-07-29T04:28:11Z".to_string()),
            to_utc: Some("2026-07-29T04:28:12Z".to_string()),
            category_filter: Some("Windows Event Logs".to_string()),
            timestamp_type_filter: Some("Event Log".to_string()),
            text_filter: None,
            page: 0,
            page_size: 100,
        };

        let backfilled = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(backfilled.total_matching, 1);
        assert_eq!(
            backfilled.events[0].timestamp_utc,
            "2026-07-29T04:28:11.544579Z"
        );
        assert_eq!(
            backfilled.events[0].event_origin,
            "Parsed event-log artifact"
        );
        assert_eq!(backfilled.events[0].artifact_kind, "evtx_event_record");

        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(5, 7, '/Windows Artifacts/evtx/2.record', 'Event 844', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "evtx_event_record",
                "category_main": "Operating System",
                "evtx_logged_utc": "2026-07-29T04:28:11.900000Z",
                "evtx_event_id": 844
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let live = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(live.total_matching, 2);
        assert_eq!(live.events.len(), 2);
        assert!(live
            .events
            .iter()
            .all(|event| event.timestamp_type == "Event Log"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unproven_evtx_adapter_rows_do_not_enter_native_event_log_timeline() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        let native_metadata = serde_json::json!({
            "artifact_kind": "evtx_event_record",
            "category_main": "Operating System",
            "evtx_logged_utc": "2026-07-29T04:28:11.1234567Z",
            "evtx_event_id": 9001
        });
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(4, 7, '/Synthetic/native.record', 'Synthetic native event', 0, ?1)",
            [native_metadata.to_string()],
        )
        .unwrap();
        for (index, kind) in [
            "evtx_adapter_observation",
            "evtx_external_record",
            "evtx_adapter_observation",
            "evtx_external_record",
        ]
        .iter()
        .enumerate()
        {
            let mut metadata = native_metadata.clone();
            metadata["artifact_kind"] = serde_json::json!(kind);
            if index < 2 {
                metadata["canonical_event_proven"] = serde_json::json!(false);
            }
            conn.execute(
                "INSERT INTO filesystem_entries VALUES(?1, 7, ?2, 'Unmatched synthetic adapter row', 0, ?3)",
                rusqlite::params![5 + index as i64, format!("/Synthetic/adapter-{index}.record"), metadata.to_string()],
            )
            .unwrap();
        }
        // This is the exact read-only fallback source used before a legacy
        // case has the current materialized projection.
        let read_only_sql = format!(
            "{} SELECT count(*) FROM timeline_source WHERE timestamp_type = 'Event Log'",
            read_only_timeline_source_cte(false)
        );
        let read_only_count: i64 = conn
            .query_row(&read_only_sql, [], |row| row.get(0))
            .unwrap();
        assert_eq!(read_only_count, 1);
        drop(conn);

        let query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: None,
            to_utc: None,
            category_filter: Some("Windows Event Logs".to_string()),
            timestamp_type_filter: Some("Event Log".to_string()),
            text_filter: None,
            page: 0,
            page_size: 100,
        };
        let backfilled = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(backfilled.total_matching, 1);
        assert_eq!(backfilled.events[0].entry_id, 4);
        assert_eq!(
            backfilled.events[0].timestamp_utc,
            "2026-07-29T04:28:11.1234567Z"
        );

        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(9, 7, '/Synthetic/live-adapter.record', 'Live unmatched adapter row', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "evtx_adapter_observation",
                "evtx_logged_utc": "2026-07-29T04:28:11.999Z",
                "canonical_event_proven": false
            }).to_string()],
        ).unwrap();
        conn.execute(
            "UPDATE filesystem_entries SET metadata_json = json_set(metadata_json, '$.evtx_logged_utc', '2026-07-29T04:28:11.500Z') WHERE id = 5",
            [],
        ).unwrap();
        drop(conn);
        let live = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(live.total_matching, 1);
        assert_eq!(live.events[0].entry_id, 4);

        // Simulate an old projection containing an unproven adapter event.
        // The version bump must rebuild it, not just fix later trigger writes.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "UPDATE timeline_projection_state SET projection_version = 3;
             INSERT INTO timeline_events SELECT 5, evidence_id, timestamp_utc,
                 timestamp_sort, timestamp_type, basis, event_origin,
                 'evtx_external_record', category FROM timeline_events WHERE entry_id = 4;",
        )
        .unwrap();
        assert!(!timeline_projection_is_current_ro(&conn));
        assert_eq!(
            conn.query_row(&read_only_sql, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        drop(conn);
        let rebuilt = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(rebuilt.total_matching, 1);
        assert_eq!(rebuilt.events[0].entry_id, 4);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn canonical_browser_timestamp_populates_backfill_and_live_projection() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(4, 7, '/Parsed Artifacts/Browser/visit-1.record', 'example.test', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "browser_history_visit",
                "category_main": "Internet Activity",
                "url": "https://example.test/transfer",
                "visit_time_utc": "2026-07-29T04:28:11.544579Z"
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: Some("2026-07-29T04:28:11Z".to_string()),
            to_utc: Some("2026-07-29T04:28:12Z".to_string()),
            category_filter: Some("Browser Activity".to_string()),
            timestamp_type_filter: Some("Browser Visit".to_string()),
            text_filter: None,
            page: 0,
            page_size: 100,
        };

        let backfilled = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(backfilled.total_matching, 1);
        assert_eq!(
            backfilled.events[0].timestamp_utc,
            "2026-07-29T04:28:11.544579Z"
        );
        assert_eq!(backfilled.events[0].event_origin, "Parsed browser artifact");
        assert_eq!(backfilled.events[0].artifact_kind, "browser_history_visit");

        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(5, 7, '/Parsed Artifacts/Browser/url-2.record', 'fallback.test', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "browser_history_url",
                "category_main": "Internet Activity",
                "url": "https://fallback.test/",
                "last_visit_time_utc": "2026-07-29T04:28:11.900000Z"
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let live = NativeTimelineService::query_timeline(&query).unwrap();
        assert_eq!(live.total_matching, 2);
        assert_eq!(live.events.len(), 2);
        assert!(live
            .events
            .iter()
            .all(|event| event.timestamp_type == "Browser Visit"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn projection_upgrade_replaces_legacy_trigger_bodies() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE timeline_projection_state(
                 singleton INTEGER PRIMARY KEY,
                 projection_version INTEGER NOT NULL,
                 completed_at TEXT NOT NULL
             );
             INSERT INTO timeline_projection_state VALUES(1, 1, '2026-01-01T00:00:00Z');
             CREATE TRIGGER kdft_timeline_entry_insert_v1
                 AFTER INSERT ON filesystem_entries
              BEGIN
                  SELECT 1;
              END;
             CREATE TRIGGER kdft_timeline_entry_insert_v3
                 AFTER INSERT ON filesystem_entries
              BEGIN
                  SELECT 1;
              END;",
        )
        .unwrap();
        drop(conn);

        NativeTimelineService::query_timeline(&TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: None,
            to_utc: None,
            category_filter: None,
            timestamp_type_filter: None,
            text_filter: None,
            page: 0,
            page_size: 100,
        })
        .unwrap();

        let conn = Connection::open(&path).unwrap();
        let v1_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                  WHERE type = 'trigger' AND name LIKE 'kdft_timeline_entry_%_v1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let v2_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                  WHERE type = 'trigger' AND name LIKE 'kdft_timeline_entry_%_v2'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let v3_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                  WHERE type = 'trigger' AND name LIKE 'kdft_timeline_entry_%_v3'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let v4_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                  WHERE type = 'trigger' AND name LIKE 'kdft_timeline_entry_%_v4'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(v1_count, 0);
        assert_eq!(v2_count, 0);
        assert_eq!(v3_count, 0);
        assert_eq!(v4_count, 3);
        drop(conn);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn linux_proven_utc_events_enter_timeline_while_raw_only_syslog_rows_do_not() {
        let path = timeline_test_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(50, 7, '/Parsed Artifacts/Linux/audit.record', 'USER_LOGIN (alice)', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "linux_audit_event",
                "linux_cloud_derived": true,
                "linux_cloud_family": "linux",
                "category_main": "Linux Artifacts",
                "artifact_time_utc": "2026-04-01T10:15:22.123Z",
                "normalized_fields": {
                    "raw_timestamp": "audit(1775038522.123:42)",
                    "username": "alice"
                }
            })
            .to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(51, 7, '/Parsed Artifacts/Linux/syslog.record', 'sshd (messages:1)', 0, ?1)",
            [serde_json::json!({
                "artifact_kind": "linux_syslog_event",
                "linux_cloud_derived": true,
                "linux_cloud_family": "linux",
                "category_main": "Linux Artifacts",
                "artifact_time_utc": null,
                "normalized_fields": {
                    "raw_timestamp": "Oct 12 08:14:22",
                    "program": "sshd"
                }
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let page = NativeTimelineService::query_timeline(&TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: None,
            to_utc: None,
            category_filter: Some("Linux Artifacts".to_string()),
            timestamp_type_filter: None,
            text_filter: None,
            page: 0,
            page_size: 100,
        })
        .unwrap();

        assert_eq!(page.total_matching, 1);
        assert_eq!(page.events[0].entry_id, 50);
        assert_eq!(page.events[0].timestamp_utc, "2026-04-01T10:15:22.123Z");
        assert_eq!(page.events[0].timestamp_type, "Linux/AWS Event");
        assert_eq!(page.events[0].category, "Linux Artifacts");
        assert!(page.events.iter().all(|e| e.entry_id != 51));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn projection_triggers_keep_new_entries_visible_to_trigram_contains_search() {
        let path = timeline_test_db();
        let base_query = TimelineQuery {
            case_path: path.clone(),
            evidence_id: Some(7),
            from_utc: Some("2027-01-01".to_string()),
            to_utc: Some("2027-01-02".to_string()),
            category_filter: None,
            timestamp_type_filter: None,
            text_filter: Some("ter-bui".to_string()),
            page: 0,
            page_size: 100,
        };
        assert_eq!(
            NativeTimelineService::query_timeline(&base_query)
                .unwrap()
                .total_matching,
            0
        );

        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries VALUES(9, 7, '/after-build.txt', 'after-build.txt', 0, ?1)",
            [serde_json::json!({
                "created_at": "2027-01-01T12:34:56Z",
                "category_main": "Documents and Office"
            })
            .to_string()],
        )
        .unwrap();
        drop(conn);

        let page = NativeTimelineService::query_timeline(&base_query).unwrap();
        assert_eq!(page.total_matching, 1);
        assert_eq!(page.events[0].display_name, "after-build.txt");
        assert_eq!(page.events[0].timestamp_type, "Created");
        std::fs::remove_file(path).unwrap();
    }
}
