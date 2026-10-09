use anyhow::Result;
use clap::Parser;

mod capture;
mod cli;
mod record;
mod recordable;
mod replay;
mod replayer;
mod warpspeed;
mod shared_files;
mod trace_file;
mod viewer;

fn main() -> Result<()> {
    // Record and replay need the same host (and so guest) address space layout.
    if let Some(program) = appbox::guest::prepare()? {
        // A guest the recorded one spawned, which isn't recorded.
        appbox::guest::Guest::builder(program).run()?.end_process();
    }

    let args = cli::Cli::parse();

    // RUST_LOG, if set, on top of -v's level, e.g. RUST_LOG=appbox::vm=debug.
    env_logger::Builder::new()
        .filter_level(args.verbose.log_level_filter())
        .parse_default_env()
        .init();

    match args.command {
        cli::Command::Record(args) => {
            record::record(&args)
        }
        cli::Command::Replay(args) => {
            replay::replay(&args)
        }
    }
}
