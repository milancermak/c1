//! CLI entrypoint for `c1-cored` (durable C1 Core project coordinator daemon).

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use c1_cored::models::C1ModelMode;
use c1_cored::paths::{load_or_create_core_keypair, resolve_c1_paths};
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, DaemonMode};
use c1_cored::web_gateway::{C1WebGateway, WebGatewayConfig};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    RpcConnection, RpcConnector, StdioRpcConnection, UnixRpcConnector, bridge_streams,
};
use serde::Serialize;

#[derive(Debug, Clone)]
struct ParsedListenAddr {
    host: String,
    port: u16,
}

fn parse_listen_address(raw: &str) -> Result<ParsedListenAddr, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(format!(
                "invalid --web-listen {raw:?}; expected [ipv6]:port or host:port"
            ));
        };
        let port = port_part
            .parse::<u16>()
            .map_err(|_| format!("invalid port in --web-listen {raw:?}"))?;
        return Ok(ParsedListenAddr {
            host: host.to_owned(),
            port,
        });
    }
    let Some((host, port_part)) = trimmed.rsplit_once(':') else {
        return Err(format!(
            "invalid --web-listen {raw:?}; expected host:port (e.g. 127.0.0.1:4310)"
        ));
    };
    if host.is_empty() {
        return Err(format!("invalid empty host in --web-listen {raw:?}"));
    }
    let port = port_part
        .parse::<u16>()
        .map_err(|_| format!("invalid port in --web-listen {raw:?}"))?;
    Ok(ParsedListenAddr {
        host: host.to_owned(),
        port,
    })
}

enum CliCommand {
    Serve(Box<CliArgs>),
    Attach { socket: PathBuf },
}

struct CliArgs {
    socket_path: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    owner_id: String,
    project_id: String,
    project_name: Option<String>,
    workspace_path: PathBuf,
    execd_socket: String,
    core_seed_hex: Option<String>,
    mode: DaemonMode,
    model_mode: C1ModelMode,
    keychain_bin: Option<PathBuf>,
    keychain_service: Option<String>,
    allow_insecure_textual_keyring: bool,
    web_listen: Option<ParsedListenAddr>,
    web_dist_dir: Option<PathBuf>,
    web_origin: Option<String>,
    web_allow_remote_proxy: bool,
    web_pair_token: Option<String>,
}

fn parse_args() -> Result<CliCommand, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    parse_args_from(&argv)
}

fn parse_args_from(argv: &[String]) -> Result<CliCommand, String> {
    if argv.first().map(String::as_str) == Some("attach") {
        let mut socket: Option<PathBuf> = None;
        let mut idx = 1;
        while idx < argv.len() {
            let arg = argv[idx].as_str();
            let Some(value) = argv.get(idx + 1) else {
                return Err(format!("missing value for attach argument {arg}"));
            };
            match arg {
                "--socket" => socket = Some(PathBuf::from(value)),
                other => return Err(format!("unknown attach argument {other}")),
            }
            idx += 2;
        }
        return Ok(CliCommand::Attach {
            socket: socket.ok_or_else(|| "attach requires --socket <path>".to_owned())?,
        });
    }

    let default_paths = resolve_c1_paths();
    let mut socket_path: Option<PathBuf> = None;
    let mut config_dir: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut owner_id: Option<String> = None;
    let mut project_id: Option<String> = None;
    let mut project_name: Option<String> = None;
    let mut workspace_path: Option<PathBuf> = None;
    let mut execd_socket: Option<String> = None;
    let mut core_seed_hex = std::env::var("C1_CORE_SEED")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut mode = DaemonMode::Active;
    let mut faux = false;
    let mut keychain_bin: Option<PathBuf> = None;
    let mut keychain_service: Option<String> = None;
    let mut allow_insecure_textual_keyring = false;
    let mut web_listen: Option<ParsedListenAddr> = None;
    let mut web_dist_dir: Option<PathBuf> = None;
    let mut web_origin: Option<String> = None;
    let mut web_allow_remote_proxy = false;

    let mut idx = 0;
    while idx < argv.len() {
        let arg = argv[idx].as_str();
        match arg {
            "--faux" => {
                faux = true;
                idx += 1;
                continue;
            }
            "--allow-insecure-textual-keyring" => {
                allow_insecure_textual_keyring = true;
                idx += 1;
                continue;
            }
            "--web-allow-remote-proxy" => {
                web_allow_remote_proxy = true;
                idx += 1;
                continue;
            }
            _ => {}
        }
        let Some(value) = argv.get(idx + 1) else {
            return Err(format!("missing value for CLI flag {arg}"));
        };
        match arg {
            "--socket" => socket_path = Some(PathBuf::from(value)),
            "--config-dir" => config_dir = Some(PathBuf::from(value)),
            "--data-dir" => data_dir = Some(PathBuf::from(value)),
            "--owner-id" => owner_id = Some(value.clone()),
            "--project-id" => project_id = Some(value.clone()),
            "--project-name" => project_name = Some(value.clone()),
            "--workspace" => workspace_path = Some(PathBuf::from(value)),
            "--execd-socket" => execd_socket = Some(value.clone()),
            "--core-seed" => core_seed_hex = Some(value.clone()),
            "--mode" => mode = DaemonMode::parse(value)?,
            "--keychain-bin" => keychain_bin = Some(PathBuf::from(value)),
            "--keychain-service" => keychain_service = Some(value.clone()),
            "--web-listen" => web_listen = Some(parse_listen_address(value)?),
            "--web-dist" => web_dist_dir = Some(PathBuf::from(value)),
            "--web-origin" => web_origin = Some(value.clone()),
            other => return Err(format!("unknown CLI flag {other}")),
        }
        idx += 2;
    }

    let resolved_data_dir = data_dir.unwrap_or_else(|| default_paths.data_dir.clone());
    let resolved_config_dir = config_dir.unwrap_or_else(|| default_paths.config_dir.clone());
    let resolved_socket =
        socket_path.unwrap_or_else(|| default_paths.run_dir.join("c1-cored.sock"));
    let resolved_workspace = match workspace_path {
        Some(ws) => ws,
        None => std::env::current_dir()
            .map_err(|err| format!("failed to resolve current directory for --workspace: {err}"))?,
    };
    let resolved_execd = execd_socket.ok_or_else(|| "missing required --execd-socket".to_owned())?;
    let web_pair_token = std::env::var("C1_WEB_PAIR_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());

    Ok(CliCommand::Serve(Box::new(CliArgs {
        socket_path: resolved_socket,
        config_dir: resolved_config_dir,
        data_dir: resolved_data_dir,
        owner_id: owner_id.unwrap_or_else(|| "local-core".to_owned()),
        project_id: project_id.unwrap_or_else(|| "default".to_owned()),
        project_name,
        workspace_path: resolved_workspace,
        execd_socket: resolved_execd,
        core_seed_hex,
        mode,
        model_mode: if faux {
            C1ModelMode::Faux
        } else {
            C1ModelMode::Live
        },
        keychain_bin,
        keychain_service,
        allow_insecure_textual_keyring,
        web_listen,
        web_dist_dir,
        web_origin,
        web_allow_remote_proxy,
        web_pair_token,
    })))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReadyBanner {
    ready: bool,
    owner_id: String,
    project_id: String,
    socket: String,
    mode: &'static str,
    model_mode: &'static str,
    core_pubkey: String,
    pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_pair_token_path: Option<String>,
}

async fn run() -> Result<(), String> {
    let args = match parse_args()? {
        CliCommand::Attach { socket } => {
            let uid = rustix::process::getuid().as_raw();
            let remote = UnixRpcConnector::new(&socket)
                .with_expected_uid(uid)
                .connect()
                .await
                .map_err(|err| format!("failed attaching to Core socket {}: {err}", socket.display()))?;
            let (_peer, remote_in, remote_out) = remote.into_split();
            let (_stdio_peer, local_in, local_out) = StdioRpcConnection::stdio().into_split();
            bridge_streams(local_in, local_out, remote_in, remote_out)
                .await
                .map_err(|err| format!("attach stdio bridge failed: {err}"))?;
            return Ok(());
        }
        CliCommand::Serve(serve_args) => *serve_args,
    };
    let keypair = match &args.core_seed_hex {
        Some(seed_hex) => ComponentKeypair::from_seed_hex(seed_hex.trim())?,
        None => load_or_create_core_keypair(&args.config_dir)?,
    };
    let core_pubkey = keypair.public_key().to_hex();

    let daemon = Arc::new(
        C1CoreDaemon::start(CoreDaemonConfig {
            socket_path: args.socket_path.clone(),
            config_dir: args.config_dir.clone(),
            data_dir: args.data_dir.clone(),
            owner_id: args.owner_id.clone(),
            project_id: args.project_id.clone(),
            project_name: args.project_name.clone(),
            workspace_path: args.workspace_path.clone(),
            execd_socket: args.execd_socket.clone(),
            core_keypair: Some(keypair),
            mode: args.mode,
            model_mode: args.model_mode,
            faux_command: None,
            keychain_bin: args.keychain_bin.clone(),
            keychain_service: args.keychain_service.clone(),
            allow_insecure_textual_keyring: args.allow_insecure_textual_keyring,
            mcp_secrets: None,
        })
        .await?,
    );

    let web_gateway = if let Some(listen) = &args.web_listen {
        let mut gw_cfg = WebGatewayConfig::new(&listen.host, listen.port, &args.config_dir);
        gw_cfg.web_dist_dir = args.web_dist_dir.clone();
        gw_cfg.public_origin = args.web_origin.clone();
        gw_cfg.allow_remote_proxy = args.web_allow_remote_proxy;
        gw_cfg.pair_token = args.web_pair_token.clone();
        Some(C1WebGateway::start(Arc::clone(&daemon) as _, gw_cfg).await?)
    } else {
        None
    };

    let banner = ReadyBanner {
        ready: true,
        owner_id: args.owner_id,
        project_id: args.project_id,
        socket: args.socket_path.to_string_lossy().into_owned(),
        mode: args.mode.as_str(),
        model_mode: match args.model_mode {
            C1ModelMode::Live => "live",
            C1ModelMode::Faux => "faux",
        },
        core_pubkey,
        pid: std::process::id(),
        web_origin: web_gateway.as_ref().map(|gw| gw.origin().to_owned()),
        web_port: web_gateway.as_ref().map(C1WebGateway::port),
        web_pair_token_path: web_gateway
            .as_ref()
            .map(|gw| gw.token_path().to_string_lossy().into_owned()),
    };
    let line = serde_json::to_string(&banner)
        .map_err(|err| format!("failed to serialize ready banner: {err}"))?;
    {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }

    let mut shutdown_rx = daemon.wait_for_shutdown();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| format!("failed to install SIGTERM handler: {err}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|err| format!("failed to install SIGINT handler: {err}"))?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
        _ = async {
            while !*shutdown_rx.borrow_and_update() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }

    if let Some(gw) = web_gateway {
        gw.stop().await;
    }
    let _ = daemon.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "c1-cored fatal: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_attach_subcommand() {
        let cmd = parse_args_from(&[
            "attach".to_owned(),
            "--socket".to_owned(),
            "/tmp/c1-core.sock".to_owned(),
        ]);
        assert!(matches!(
            cmd,
            Ok(CliCommand::Attach { ref socket }) if socket == &PathBuf::from("/tmp/c1-core.sock")
        ));

        let err = parse_args_from(&["attach".to_owned()]);
        assert!(err.is_err());

        let err = parse_args_from(&[
            "attach".to_owned(),
            "--socket".to_owned(),
            "/tmp/c1-core.sock".to_owned(),
            "--bogus".to_owned(),
        ]);
        assert!(err.is_err());
    }

    #[test]
    fn parse_args_defaults_to_serve() {
        assert!(parse_args_from(&["--faux".to_owned()]).is_err());

        let cmd = parse_args_from(&[
            "--faux".to_owned(),
            "--mode".to_owned(),
            "standby".to_owned(),
            "--execd-socket".to_owned(),
            "/tmp/c1-execd.sock".to_owned(),
        ]);
        assert!(matches!(
            cmd,
            Ok(CliCommand::Serve(ref args))
                if args.mode == DaemonMode::Standby && args.model_mode == C1ModelMode::Faux
        ));
    }
}
