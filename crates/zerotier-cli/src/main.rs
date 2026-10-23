//! ManyTier CLI -- ZeroTier-compatible command-line interface.
//!
//! This is the `manytier` binary providing all subcommands for interacting
//! with the ManyTier service via its HTTP API on localhost:9993.

use clap::{Parser, Subcommand};
use tracing_subscriber::filter::LevelFilter;

mod client;
mod commands;

#[derive(Parser)]
#[command(
    name = "manytier",
    about = "ManyTier ZeroTier-compatible network tool",
    version
)]
struct Cli {
    /// Auth token (reads authtoken.secret from the current directory,
    /// ./manytier-data or /var/lib/manytier if not provided)
    #[arg(long, env = "ZT_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Service API port
    #[arg(short, long, default_value = "9993")]
    port: u16,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show node status
    Status,
    /// List peers
    Peers,
    /// List joined networks
    Listnetworks,
    /// Join a network
    Join {
        /// 16-character hex network ID
        #[arg(value_parser = parse_hex_id)]
        network_id: String,
    },
    /// Leave a network
    Leave {
        /// 16-character hex network ID
        #[arg(value_parser = parse_hex_id)]
        network_id: String,
    },
    /// Identity management
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Moon (custom root) file management
    Moon {
        #[command(subcommand)]
        action: MoonAction,
    },
    /// Add a custom root server (moon)
    Orbit {
        /// Hex moon ID (up to 16 characters)
        #[arg(value_parser = parse_moon_id)]
        moon_id: String,
    },
    /// Remove a custom root server
    Deorbit {
        /// Hex moon ID (up to 16 characters)
        #[arg(value_parser = parse_moon_id)]
        moon_id: String,
    },
    /// Start the ManyTier service daemon
    Service {
        /// Data directory for identity, planet, authtoken, and controller DB
        #[arg(long, default_value = "./manytier-data")]
        data_dir: String,

        /// TCP port for the local REST API
        #[arg(long, default_value = "9993")]
        api_port: u16,

        /// UDP port for ZeroTier protocol traffic
        #[arg(long, default_value = "9993")]
        udp_port: u16,

        /// Enable controller mode
        #[arg(long)]
        controller_mode: bool,

        /// Path to identity.secret (default: {data-dir}/identity.secret)
        #[arg(long)]
        identity: Option<String>,
    },
}

/// Accept a 16-character hex network ID (case-insensitive), so a
/// typo is reported before it becomes an HTTP request.
fn parse_hex_id(value: &str) -> Result<String, String> {
    if value.len() == 16 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err(format!("'{value}' is not a 16-character hex ID"))
    }
}

/// Moon IDs historically accept short hexadecimal values; normalize them
/// without narrowing that interface while rejecting path separators.
fn parse_moon_id(value: &str) -> Result<String, String> {
    if !value.is_empty() && value.len() <= 16 && value.bytes().all(|c| c.is_ascii_hexdigit()) {
        let id = u64::from_str_radix(value, 16).map_err(|_| "invalid moon ID")?;
        Ok(format!("{id:016x}"))
    } else {
        Err(format!(
            "'{value}' is not a hexadecimal moon ID of 1 to 16 characters"
        ))
    }
}

#[derive(Subcommand)]
enum IdentityAction {
    /// Generate a new identity
    Generate,
    /// Show current identity
    Show,
}

#[derive(Subcommand)]
enum MoonAction {
    /// Generate a signed .moon world file from a secret identity (offline)
    Generate {
        /// Path to identity.secret of the moon's root node
        #[arg(long)]
        identity: String,

        /// Stable public endpoint of the root, ip:port (repeatable)
        #[arg(long = "endpoint", required = true)]
        endpoints: Vec<String>,

        /// Output file (default: <moon-id>.moon)
        #[arg(long)]
        output: Option<String>,

        /// Override the moon world ID (16-char hex; default: root address)
        #[arg(long)]
        moon_id: Option<String>,
    },
}

/// Where to look for the service's token, in order: the current directory,
/// the `service --data-dir` default, then the system data directory.
const AUTH_TOKEN_PATHS: [&str; 3] = [
    "authtoken.secret",
    "manytier-data/authtoken.secret",
    "/var/lib/manytier/authtoken.secret",
];

/// The API auth token: `--auth-token`/`ZT_AUTH_TOKEN`, else the first
/// readable, non-empty file in `paths`. Failing here beats sending an empty
/// token and reporting the service's 401.
fn resolve_auth_token(explicit: Option<&str>, paths: &[&str]) -> anyhow::Result<String> {
    if let Some(token) = explicit {
        return Ok(token.to_string());
    }
    let mut tried = Vec::new();
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(token) if !token.trim().is_empty() => return Ok(token.trim().to_string()),
            Ok(_) => tried.push(format!("  {path}: empty")),
            Err(error) => tried.push(format!("  {path}: {error}")),
        }
    }
    anyhow::bail!(
        "no API auth token; pass --auth-token or set ZT_AUTH_TOKEN. Tried:\n{}",
        tried.join("\n")
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(true)
        .with_max_level(LevelFilter::INFO)
        .try_init();

    let cli = Cli::parse();

    // Only the commands that talk to the API need a token.
    let auth_token = || resolve_auth_token(cli.auth_token.as_deref(), &AUTH_TOKEN_PATHS);

    match cli.command {
        Commands::Status => commands::status::run(&auth_token()?, cli.port).await?,
        Commands::Peers => commands::peers::run(&auth_token()?, cli.port).await?,
        Commands::Listnetworks => commands::networks::run(&auth_token()?, cli.port).await?,
        Commands::Join { network_id } => {
            commands::join::run(&auth_token()?, cli.port, &network_id).await?
        }
        Commands::Leave { network_id } => {
            commands::leave::run(&auth_token()?, cli.port, &network_id).await?
        }
        Commands::Identity { action } => match action {
            IdentityAction::Generate => commands::identity::generate()?,
            IdentityAction::Show => commands::identity::show()?,
        },
        Commands::Moon { action } => match action {
            MoonAction::Generate {
                identity,
                endpoints,
                output,
                moon_id,
            } => commands::moon::generate(
                &identity,
                &endpoints,
                output.as_deref(),
                moon_id.as_deref(),
            )?,
        },
        Commands::Orbit { moon_id } => {
            commands::orbit::run(&auth_token()?, cli.port, &moon_id, true).await?
        }
        Commands::Deorbit { moon_id } => {
            commands::orbit::run(&auth_token()?, cli.port, &moon_id, false).await?
        }
        Commands::Service {
            data_dir,
            api_port,
            udp_port,
            controller_mode,
            identity,
        } => {
            commands::service::run(&data_dir, api_port, udp_port, controller_mode, identity).await?
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{resolve_auth_token, Cli, Commands};
    use clap::Parser;

    #[test]
    fn identifiers_are_validated_before_the_cli_sends_requests() {
        assert!(Cli::try_parse_from(["manytier", "join", "../network"]).is_err());
        assert!(Cli::try_parse_from(["manytier", "leave", "123"]).is_err());
        for command in ["orbit", "deorbit"] {
            for invalid in ["", "../x", "10000000000000000", "moon"] {
                assert!(Cli::try_parse_from(["manytier", command, invalid]).is_err());
            }
            let cli = Cli::try_parse_from(["manytier", command, "ABCD"]).unwrap();
            let id = match cli.command {
                Commands::Orbit { moon_id } | Commands::Deorbit { moon_id } => moon_id,
                _ => panic!("wrong command"),
            };
            assert_eq!(id, "000000000000abcd");
        }
    }

    #[test]
    fn explicit_token_wins_without_touching_files() {
        let token = resolve_auth_token(Some("abc"), &["/nonexistent/authtoken.secret"]).unwrap();
        assert_eq!(token, "abc");
    }

    #[test]
    fn missing_token_names_every_path_tried() {
        let dir = std::env::temp_dir().join(format!("manytier-cli-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.secret");
        let token_file = dir.join("authtoken.secret");
        std::fs::write(&empty, " \n").unwrap();
        std::fs::write(&token_file, "s3cret\n").unwrap();
        let missing = dir.join("missing.secret");
        let (empty, token_file, missing) = (
            empty.to_str().unwrap(),
            token_file.to_str().unwrap(),
            missing.to_str().unwrap(),
        );

        let err = resolve_auth_token(None, &[missing, empty])
            .unwrap_err()
            .to_string();
        assert!(err.contains("--auth-token"), "{err}");
        assert!(err.contains(missing) && err.contains(empty), "{err}");

        let token = resolve_auth_token(None, &[missing, empty, token_file]).unwrap();
        assert_eq!(token, "s3cret");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
