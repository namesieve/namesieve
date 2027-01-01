//! Declarative DNS filter with Pi-hole compatible block decisions.
#![forbid(unsafe_code)]

mod cache;
mod chain;
mod check;
mod compare;
mod download;
mod explain;
mod files;
mod handler;
mod leases;
mod lights;
mod listen;
mod lists;
mod log;
mod metrics;
mod neighbors;
mod padding;
mod peer;
mod policy;
mod querylog;
mod rate;
mod serve;
mod slots;
mod tls;
mod update;
mod upstream;
mod zone;

use clap::{Parser, Subcommand};
use namesieve_core::config::{Config, ConfigError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// `make` and CI set these values. See scripts/ci/rust-checks.sh.
const VERSION: &str = match option_env!("BUILD_VERSION") {
    Some(version) => version,
    None => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};
const BUILD_INFO: &str = concat!("commit:  ", env!("BUILD_COMMIT"), "\nbuilt:   ", env!("BUILD_DATE"), "\n");

#[derive(Parser)]
#[command(version = VERSION, about, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Show the commit and the UTC time of the build.
    #[arg(long, exclusive = true)]
    build_info: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a config file.
    Check {
        /// The config file.
        config: PathBuf,
    },
    /// Answer DNS queries until SIGTERM.
    Serve {
        /// The config file.
        config: PathBuf,
    },
    /// Switch lights out of a group on the running server, or show all groups.
    LightsOut {
        /// The config file of the server.
        #[arg(long)]
        config: PathBuf,
        /// The group that gets only its allowed names.
        #[arg(long, value_name = "GROUP", conflicts_with = "disable")]
        enable: Option<String>,
        /// The group that goes back to its lists.
        #[arg(long, value_name = "GROUP")]
        disable: Option<String>,
    },
    /// Compare the decisions with a live Pi-hole. It does not change Pi-hole.
    Compare {
        /// The API of the Pi-hole, such as `http://pihole.example/api`.
        #[arg(long, value_name = "URL")]
        pihole: String,
        /// The config file.
        #[arg(long)]
        config: PathBuf,
        /// The file with the password of the Pi-hole API.
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// A file with one domain on each line.
        names: PathBuf,
    },
    /// Make the key that signs the local domain, and print its trust anchor.
    ZoneKey {
        /// The key file. An existing key stays.
        file: PathBuf,
        /// The local domain.
        domain: String,
    },
    /// Install a newer release if it is time, and go back if it is not healthy. Root runs this.
    Update {
        /// The config file of the server.
        #[arg(long)]
        config: PathBuf,
        /// Do not ask the peer, and try a version again that was not healthy.
        #[arg(long)]
        force: bool,
    },
    /// Show the decision for a domain and its cause.
    Explain {
        /// The domain to look up.
        domain: String,
        /// The config file.
        #[arg(long)]
        config: PathBuf,
        /// IP address or MAC address of the client.
        #[arg(long)]
        client: Option<String>,
        /// Type of the query.
        #[arg(long = "type", default_value = "A", ignore_case = true)]
        query_type: explain::Type,
    },
}

/// Read and validate a config file. The error has one line for each problem.
fn load_config(path: &Path) -> Result<Config, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("error: cannot read {}: {e}", path.display()))?;
    let parsed = Config::parse(&text);
    for warning in parsed.iter().flat_map(Config::warnings) {
        log::write(format!("warning: {warning}"));
    }
    parsed.map_err(|error| match error {
        ConfigError::Invalid(errors) => {
            errors.iter().map(|e| format!("error: {e}")).collect::<Vec<_>>().join("\n")
        }
        error => format!("error: {}: {error}", path.display()),
    })
}

fn main() -> ExitCode {
    let _flush = log::FlushAtEnd;
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            // `--help` and `--version` are also reported as errors, on standard output.
            let code = if error.use_stderr() { ExitCode::FAILURE } else { ExitCode::SUCCESS };
            return if error.print().is_ok() { code } else { ExitCode::FAILURE };
        }
    };
    if cli.build_info {
        print!("{BUILD_INFO}");
        return ExitCode::SUCCESS;
    }
    let Some(command) = cli.command else {
        // `--build-info` and a missing command are the only ways to get here without one.
        log::write("error: a command is required".into());
        return ExitCode::FAILURE;
    };
    let result = match command {
        Command::Check { config } => check::run(&config),
        Command::Serve { config } => serve::run(&config),
        Command::Compare { pihole, config, password_file, names } => {
            compare::run(&pihole, &config, password_file, &names)
        }
        Command::LightsOut { config, enable, disable } => {
            lights::command(&config, enable.as_deref(), disable.as_deref())
        }
        Command::ZoneKey { file, domain } => zone::key_command(&file, &domain),
        Command::Update { config, force } => update::run(&config, force),
        Command::Explain { domain, config, client, query_type } => {
            explain::run(&domain, &config, client.as_deref(), query_type)
        }
    };
    match result {
        Ok(output) => {
            // `serve` has no output, and the query log can hold a blocked standard output.
            if !output.is_empty() {
                print!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            log::write(message);
            ExitCode::FAILURE
        }
    }
}
