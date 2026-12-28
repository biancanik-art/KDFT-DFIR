#![forbid(unsafe_code)]

use crate::cli::{BookmarkCommand, GlobalOptionsArgs};
use crate::output::exit_codes::CliExitCode;
use crate::output::format::OutputContext;
use anyhow::{Context, Result};
use kdft_case::{
    add_bookmark_item, create_bookmark, create_bookmark_folder, list_bookmark_folders,
    list_bookmark_items, list_bookmarks, remove_bookmark, remove_bookmark_item, BookmarkType,
    CreateBookmarkItemOptions, CreateBookmarkOptions,
};

pub fn run(global: &GlobalOptionsArgs, command: BookmarkCommand) -> Result<CliExitCode> {
    match command {
        BookmarkCommand::FolderCreate(args) => {
            let out = OutputContext::resolve(global, args.json);
            let id = create_bookmark_folder(
                &args.case,
                args.parent_id,
                &args.name,
                args.comment.as_deref(),
                args.show_in_report,
            )?;
            let payload = serde_json::json!({ "folder_id": id });
            out.emit_human_or_structured(&payload, || format!("Created bookmark folder {id}"))?;
        }
        BookmarkCommand::FolderList(args) => {
            let out = OutputContext::resolve(global, args.json);
            let folders = list_bookmark_folders(&args.case)?;
            out.emit_value(&folders)?;
        }
        BookmarkCommand::Create(args) => {
            let out = OutputContext::resolve(global, args.json);
            let source_ref_json =
                parse_optional_json_object(args.source_ref_json, "source-ref-json")?;
            let content_ref_json =
                parse_optional_json_object(args.content_ref_json, "content-ref-json")?;
            let id = create_bookmark(
                &args.case,
                CreateBookmarkOptions {
                    folder_id: args.folder_id,
                    bookmark_type: BookmarkType::parse(&args.bookmark_type)?,
                    data_type: args.data_type,
                    title: args.title,
                    examiner_comment: args.comment,
                    in_report: args.in_report,
                    source_ref_json,
                    content_ref_json,
                },
            )?;
            let payload = serde_json::json!({ "bookmark_id": id });
            out.emit_human_or_structured(&payload, || format!("Created bookmark {id}"))?;
        }
        BookmarkCommand::List(args) => {
            let out = OutputContext::resolve(global, args.json);
            let bookmarks = list_bookmarks(&args.case)?;
            out.emit_value(&bookmarks)?;
        }
        BookmarkCommand::ItemAdd(args) => {
            let out = OutputContext::resolve(global, args.json);
            let item_ref_json = parse_optional_json_object(args.item_ref_json, "item-ref-json")?;
            let created_item = add_bookmark_item(
                &args.case,
                CreateBookmarkItemOptions {
                    bookmark_id: args.bookmark_id,
                    evidence_id: args.evidence_id,
                    entry_id: args.entry_id,
                    item_order: args.item_order,
                    display_name: args.display_name,
                    logical_path: args.logical_path,
                    selection_offset: args.selection_offset,
                    selection_length: args.selection_length,
                    data_preview: args.data_preview,
                    item_ref_json,
                },
            )?;
            out.emit_human_or_structured(&created_item, || {
                format!("Added bookmark item {}", created_item.id)
            })?;
        }
        BookmarkCommand::ItemList(args) => {
            let out = OutputContext::resolve(global, args.json);
            let items = list_bookmark_items(&args.case, args.bookmark_id)?;
            out.emit_value(&items)?;
        }
        BookmarkCommand::Remove(args) => {
            let out = OutputContext::resolve(global, args.json);
            let result = remove_bookmark(&args.case, args.bookmark_id)?;
            out.emit_value(&result)?;
        }
        BookmarkCommand::ItemRemove(args) => {
            let out = OutputContext::resolve(global, args.json);
            let result = remove_bookmark_item(&args.case, args.item_id)?;
            out.emit_value(&result)?;
        }
    }
    Ok(CliExitCode::Success)
}

fn parse_optional_json_object(value: Option<String>, field: &str) -> Result<serde_json::Value> {
    let value = match value {
        Some(value) => {
            serde_json::from_str(&value).with_context(|| format!("parsing --{field} as JSON"))?
        }
        None => serde_json::json!({}),
    };
    if value.is_object() {
        Ok(value)
    } else {
        anyhow::bail!("--{field} must be a JSON object");
    }
}
