use clap::{Parser, Subcommand};
use grist_cli::registry::{self, Operation};
use grist_cli::request::{self, Body, Params, Prepared};
use grist_cli::transport::{self, Error};
use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "grist",
    version,
    about = "Grist CLI (milestone 2: registry + generic REST execution; no profiles/OAuth yet)"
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
    /// Send `METHOD /api/...` to the same Grist origin
    Request {
        method: String,
        /// Absolute path starting with /api (may include ?query)
        path: String,
        #[command(flatten)]
        io: IoArgs,
    },
}

#[derive(clap::Args)]
struct IoArgs {
    /// Grist origin, e.g. https://docs.getgrist.com (no path)
    #[arg(long, env = "GRIST_BASE_URL")]
    base_url: String,
    /// Query parameter NAME=VALUE (repeatable; value is percent-encoded)
    #[arg(long = "query", short = 'q')]
    query: Vec<String>,
    /// Extra header `Name: value` (repeatable)
    #[arg(long = "header", short = 'H')]
    header: Vec<String>,
    /// JSON body: literal, @file, or - for stdin
    #[arg(long, conflicts_with = "form")]
    json: Option<String>,
    /// Multipart field: NAME=VALUE or NAME=@file[;type=MIME][;filename=NAME] (repeatable)
    #[arg(long = "form", short = 'F')]
    form: Vec<String>,
    /// Write response body to this file instead of stdout
    #[arg(long, short = 'o')]
    output: Option<std::path::PathBuf>,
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
    /// Execute one registered operation by id (operationId)
    Call {
        id: String,
        /// Path parameter NAME=VALUE (repeatable; value is percent-encoded)
        #[arg(long = "path", short = 'p')]
        path: Vec<String>,
        #[command(flatten)]
        io: IoArgs,
    },
    /// Describe one operation by id (operationId)
    Describe {
        id: String,
        /// Emit JSON
        #[arg(long)]
        json: bool,
    },
}

fn usage(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(2)
}

fn read_json(arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        Ok(buf)
    } else if let Some(path) = arg.strip_prefix('@') {
        std::fs::read(path).map_err(|e| format!("cannot read `{path}`: {e}"))
    } else {
        Ok(arg.as_bytes().to_vec())
    }
}

fn build_body(io: &IoArgs) -> Result<Body, String> {
    if let Some(j) = &io.json {
        return Ok(Body::Json(read_json(j)?));
    }
    if io.form.is_empty() {
        return Ok(Body::None);
    }
    io.form
        .iter()
        .map(|f| request::parse_form_arg(f))
        .collect::<Result<_, _>>()
        .map(Body::Multipart)
}

fn build_params(io: &IoArgs, path: &[String]) -> Result<Params, String> {
    Ok(Params {
        path: path
            .iter()
            .map(|s| request::parse_kv(s))
            .collect::<Result<_, _>>()?,
        query: io
            .query
            .iter()
            .map(|s| request::parse_kv(s))
            .collect::<Result<_, _>>()?,
        headers: io
            .header
            .iter()
            .map(|s| request::parse_header(s))
            .collect::<Result<_, _>>()?,
    })
}

fn is_textual(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|c| {
        let c = c.to_ascii_lowercase();
        c.starts_with("text/") || c.contains("json") || c.contains("xml")
    })
}

fn send(io: &IoArgs, prepared: Prepared) -> ExitCode {
    let origin = match transport::parse_origin(&io.base_url) {
        Ok(o) => o,
        Err(e) => return usage(e),
    };
    // Interim credential source until profiles/OAuth land; never sent cross-origin.
    let token = std::env::var("GRIST_API_KEY")
        .ok()
        .filter(|t| !t.is_empty());
    let resp = match transport::execute(&origin, &prepared, token.as_deref()) {
        Ok(r) => r,
        Err(Error::Usage(m)) => return usage(m),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(3);
        }
    };
    if !(200..300).contains(&resp.status) {
        eprintln!(
            "error: HTTP {} for {} {}",
            resp.status,
            prepared.method,
            resp.final_url.path()
        );
        eprintln!("{}", String::from_utf8_lossy(&resp.body));
        return ExitCode::from(4);
    }
    let written = match &io.output {
        Some(p) => std::fs::write(p, &resp.body),
        None if !is_textual(resp.content_type.as_deref()) && std::io::stdout().is_terminal() => {
            eprintln!(
                "error: binary response ({}) not written to a terminal; use --output FILE or redirect stdout",
                resp.content_type.as_deref().unwrap_or("unknown type")
            );
            return ExitCode::from(2);
        }
        None => std::io::stdout().write_all(&resp.body),
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: writing output: {e}");
            ExitCode::from(3)
        }
    }
}

fn main() -> ExitCode {
    let reg = registry::load();
    let action = match Cli::parse().command {
        Command::Api { action } => action,
        Command::Request { method, path, io } => {
            let prepared = build_params(&io, &[])
                .and_then(|p| build_body(&io).map(|b| (p, b)))
                .and_then(|(p, b)| request::prepare_raw(&method, &path, &p, &b));
            return match prepared {
                Ok(p) => send(&io, p),
                Err(e) => usage(e),
            };
        }
    };
    match action {
        ApiAction::Call { id, path, io } => {
            let Some(op) = registry::find(&reg, &id) else {
                return usage(format!("unknown operation id `{id}`; see `grist api list`"));
            };
            let prepared = build_params(&io, &path)
                .and_then(|p| build_body(&io).map(|b| (p, b)))
                .and_then(|(p, b)| request::prepare_operation(op, &p, &b));
            match prepared {
                Ok(p) => send(&io, p),
                Err(e) => usage(e),
            }
        }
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
        ApiAction::Describe { id, json } => match registry::find(&reg, &id) {
            None => usage(format!("unknown operation id `{id}`; see `grist api list`")),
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
                println!("required qry: {}", o.required_query_params.join(", "));
                println!("header params: {}", o.header_params.join(", "));
                println!(
                    "request body: {} ({})",
                    o.has_request_body,
                    o.request_content_types.join(", ")
                );
                println!("body required: {}", o.request_body_required);
                println!(
                    "execute:      grist api call {} --base-url ORIGIN ...",
                    o.id
                );
                ExitCode::SUCCESS
            }
        },
    }
}
