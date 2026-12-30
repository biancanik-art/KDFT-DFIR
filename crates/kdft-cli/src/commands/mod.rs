#![forbid(unsafe_code)]

pub mod bookmarks;
pub mod case;
pub mod evidence;
pub mod evtx;
pub mod misc;
pub mod reports;
pub mod search;

use crate::cli::{Cli, Command};
use crate::output::exit_codes::CliExitCode;
use anyhow::Result;

pub fn dispatch(cli: Cli) -> Result<CliExitCode> {
    let global = cli.global;
    match cli.command {
        Command::Case { command } => case::run(&global, command),
        Command::Evidence { command } => evidence::run(&global, command),
        Command::Evtx { command } => evtx::run(&global, command),
        Command::Bookmark { command } => bookmarks::run(&global, command),
        Command::Options { command } => misc::run_options(&global, command),
        Command::Resources { command } => misc::run_resources(&global, command),
        Command::Report { command } => reports::run(&global, command),
        Command::Search { command } => search::run(&global, command),
        Command::History { command } => misc::run_history(&global, command),
        Command::Corpus { command } => misc::run_corpus(&global, command),
    }
}
