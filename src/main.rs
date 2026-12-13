use clap::{Parser, Subcommand};
use grist_cli::registry::{self, Operation};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "grist",
    version,
    about = "Grist CLI (milestone 1: API registry only; no HTTP transport or auth yet)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect the registry of Grist API operations (no requests are made)
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
}

#[derive(Subcommand)]
enum ApiAction {
    /// List registered operations
    List {
        /// Only operations with this tag
        #[arg(long)]
        tag: Option<String>,
        /// Emit JSON
        #[arg(long)]
        json: bool,
    },
    /// Describe one operation by id (operationId)
    Describe {
        id: String,
        /// Emit JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let Command::Api { action } = Cli::parse().command;
    let reg = registry::load();
    match action {
        ApiAction::List { tag, json } => {
            let ops: Vec<&Operation> = reg
                .operations
                .iter()
                .filter(|o| tag.as_deref().is_none_or(|t| o.tag == t))
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&ops).unwrap());
            } else {
                for o in ops {
                    println!("{}\t{}\t{}", o.id, o.method, o.path);
                }
            }
            ExitCode::SUCCESS
        }
        ApiAction::Describe { id, json } => match reg.operations.iter().find(|o| o.id == id) {
            None => {
                eprintln!("error: unknown operation id `{id}`; see `grist api list`");
                ExitCode::from(2)
            }
            Some(o) if json => {
                println!("{}", serde_json::to_string_pretty(o).unwrap());
                ExitCode::SUCCESS
            }
            Some(o) => {
                println!("id:           {}", o.id);
                println!("operation:    {} {}", o.method, o.path);
                println!("tag:          {}", o.tag);
                println!("summary:      {}", o.summary);
                println!("deprecated:   {}", o.deprecated);
                println!("path params:  {}", o.path_params.join(", "));
                println!("query params: {}", o.query_params.join(", "));
                println!("request body: {}", o.has_request_body);
                println!("status:       registered only; HTTP execution not implemented");
                ExitCode::SUCCESS
            }
        },
    }
}
