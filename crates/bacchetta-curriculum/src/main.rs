//! bacchetta-curriculum — read-only MCP over the curriculum's
//! own artefacts (audit calendar, risk register, evidence tree,
//! task packs). See the crate README and `docs/curriculum/`.
//!
//! Bootstrap mirrors the fleet shape: resolve the artefact root
//! (fail fast if it is not a directory — serving an empty root
//! would answer every question with a plausible-looking zero),
//! then run the era guard between real stdio and the rmcp SDK
//! over an in-process duplex.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use bacchetta_curriculum::guard::{self, SharedStdout};
use bacchetta_curriculum::server::CurriculumServer;
use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;

fn resolve_root() -> Result<PathBuf, String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--root requires a directory argument".to_string())?;
                return Ok(PathBuf::from(value));
            }
            "--help" | "-h" => {
                println!(
                    "bacchetta-curriculum — read-only MCP over curriculum artefacts\n\n\
                     Usage: bacchetta-curriculum [--root <dir>]\n\
                     Root resolution: --root, else $BACCHETTA_CURRICULUM_ROOT, \
                     else ./curriculum-artefacts"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other} (try --help)")),
        }
    }
    if let Ok(env_root) = std::env::var("BACCHETTA_CURRICULUM_ROOT")
        && !env_root.is_empty()
    {
        return Ok(PathBuf::from(env_root));
    }
    Ok(PathBuf::from("curriculum-artefacts"))
}

fn main() -> ExitCode {
    let root = match resolve_root() {
        Ok(root) => root,
        Err(message) => {
            eprintln!("bacchetta-curriculum: {message}");
            return ExitCode::FAILURE;
        }
    };
    if !root.is_dir() {
        eprintln!(
            "bacchetta-curriculum: artefact root {root:?} is not a directory; \
             refusing to serve an empty artefact set"
        );
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("bacchetta-curriculum: cannot build the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(root)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("bacchetta-curriculum: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(root: PathBuf) -> Result<(), String> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (guard_write, pump_read) = guard::split_duplex(client_io);
    let (server_read, server_write) = tokio::io::split(server_io);

    let shared_stdout = SharedStdout::new(tokio::io::stdout());
    let pump = tokio::spawn(guard::pump_responses(
        pump_read,
        shared_stdout.clone(),
    ));

    let server = CurriculumServer::new(root);
    let transport = AsyncRwTransport::new_server(server_read, server_write);
    let serve_task = tokio::spawn(async move {
        match server.serve(transport).await {
            Ok(running) => {
                let _ = running.waiting().await;
                Ok(())
            }
            Err(error) => Err(format!("serve failed: {error}")),
        }
    });

    guard::run(tokio::io::stdin(), guard_write, shared_stdout).await;

    // stdin closed: the session is over — the client closed the
    // pipe, which is the normal end of a stdio session. Give the
    // serve a bounded moment to finish on its own; if it is
    // still winding down (the fleet's other guards see the same
    // lag), stop it and count the session complete.
    let mut serve_task = serve_task;
    let serve_result = match tokio::time::timeout(Duration::from_secs(5), &mut serve_task).await {
        Ok(joined) => match joined {
            Ok(result) => result,
            Err(error) => Err(format!("serve task failed: {error}")),
        },
        Err(_) => {
            serve_task.abort();
            Ok(())
        }
    };
    match tokio::time::timeout(Duration::from_secs(2), pump).await {
        Ok(_) => {}
        Err(_) => {
            // The pump ends when the duplex closes; a timeout here
            // is not an error worth failing the session over.
        }
    }
    serve_result
}
