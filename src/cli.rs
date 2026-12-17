//! The CLI uses subcommands and long options. Keep OS-native path
//! values and split flags with clap_lex, without constructing a command tree.
use clap_lex::RawArgs;
use std::{
    ffi::OsStr,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::exit,
};

use crate::backend::Kind;

#[derive(Default)]
pub struct Cli {
    pub state_dir: Option<PathBuf>,
    pub device_name: Option<String>,
    pub allow_origin: Vec<String>,
    pub lan_ip: Option<Ipv4Addr>,
    pub model: Option<String>,
    pub backend: Option<Kind>,
    pub upstream_url: Option<String>,
    pub http_bind: Option<SocketAddr>,
    pub wt_bind: Option<SocketAddr>,
    pub https_bind: Option<SocketAddr>,
    pub https_cert: Option<PathBuf>,
    pub https_key: Option<PathBuf>,
    pub https_host: Option<String>,
    pub no_https: bool,
    pub trust_local_compat: Option<bool>,
    pub max_concurrency: Option<usize>,
}

pub enum Command {
    Init,
    Pair {
        json: bool,
    },
    Doctor,
    RotateToken,
    Ticket,
    Serve {
        cert_check_seconds: u64,
        confirm: bool,
    },
    Invite {
        origin: String,
    },
}

const COMMANDS: [(&str, &str); 8] = [
    ("init", "Create or update private device state"),
    ("pair", "Print a secret pairing bundle and compact code"),
    (
        "doctor",
        "Check the configured backend without sending prompts",
    ),
    (
        "rotate-token",
        "Revoke all existing pairings, including while serving",
    ),
    (
        "invite",
        "Issue a one-use WebTransport invitation for an exact app origin",
    ),
    (
        "ticket",
        "Write one short-lived native call permit to a pipe",
    ),
    ("serve", "Start the HTTP and WebTransport listeners"),
    (
        "help",
        "Print this message or the help of the given subcommand(s)",
    ),
];

#[cold]
fn invalid(message: &str) -> ! {
    eprintln!("error: {message}\n\nFor more information, try '--help'.");
    exit(2)
}

#[cold]
fn help(name: &str, missing: bool) -> ! {
    use std::fmt::Write;
    let exe = std::env::args_os().next().unwrap_or_default();
    let bin = Path::new(&exe)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy();
    let mut out = String::new();
    if name.is_empty() {
        writeln!(
            out,
            "Local and LAN compute for 4O2\n\nUsage: {bin} [OPTIONS] <COMMAND>\n\nCommands:"
        )
        .unwrap();
        for (cmd, desc) in COMMANDS {
            writeln!(out, "  {cmd:12}  {desc}").unwrap();
        }
    } else {
        let (_, desc) = COMMANDS
            .iter()
            .find(|(cmd, _)| *cmd == name)
            .unwrap_or_else(|| invalid("unknown command"));
        if name == "help" {
            println!(
                "{desc}\n\nUsage: {bin} help [COMMAND]...\n\nArguments:\n  [COMMAND]...  Print help for the subcommand(s)"
            );
            exit(0)
        }
        writeln!(out, "{desc}\n\nUsage: {bin} {name} [OPTIONS]").unwrap();
    }
    out.push_str("\nOptions:\n");
    match name {
        "pair" => out.push_str("      --json\n          Print only the minified PairingBundle\n"),
        "invite" => out.push_str("      --origin <ORIGIN>\n          Trusted app origin (default https://4o2.org)\n"),
        "serve" => out.push_str("      --confirm\n          Allow local browser attachment with terminal confirmation\n      --cert-check-seconds <CERT_CHECK_SECONDS>\n          Seconds between certificate checks (1–3600) [default: 300]\n"),
        _ => {}
    }
    out.push_str(include_str!("options.txt"));
    if name.is_empty() {
        out.push_str("  -V, --version\n          Print version\n");
    }
    if missing {
        eprint!("{out}");
        exit(2)
    }
    print!("{out}");
    exit(0)
}

fn validate_group(flags: &[&str]) {
    if flags.contains(&"https-cert") != flags.contains(&"https-key") {
        invalid("provide --https-cert and --https-key together")
    }
    if flags.contains(&"https-bind") && flags.contains(&"no-https") {
        invalid("--https-bind conflicts with --no-https")
    }
}

impl Cli {
    fn set_value(&mut self, flag: &str, value: &OsStr) -> Option<()> {
        let path = || (!value.is_empty()).then(|| PathBuf::from(value));
        match flag {
            "state-dir" => self.state_dir = Some(path()?),
            "device-name" => self.device_name = Some(value.to_str()?.into()),
            "allow-origin" => self.allow_origin.push(value.to_str()?.into()),
            "lan-ip" => self.lan_ip = Some(value.to_str()?.parse().ok()?),
            "model" => self.model = Some(value.to_str()?.into()),
            "backend" => {
                self.backend = Some(match value.to_str()? {
                    "ollama" => Kind::Ollama,
                    "raw" => Kind::Raw,
                    "openai-compat" => Kind::OpenaiCompat,
                    _ => return None,
                })
            }
            "upstream-url" => self.upstream_url = Some(value.to_str()?.into()),
            "http-bind" => self.http_bind = Some(value.to_str()?.parse().ok()?),
            "wt-bind" => self.wt_bind = Some(value.to_str()?.parse().ok()?),
            "https-bind" => self.https_bind = Some(value.to_str()?.parse().ok()?),
            "https-cert" => self.https_cert = Some(path()?),
            "https-key" => self.https_key = Some(path()?),
            "https-host" => self.https_host = Some(value.to_str()?.into()),
            "max-concurrency" => self.max_concurrency = Some(value.to_str()?.parse().ok()?),
            _ => invalid("unexpected option"),
        }
        Some(())
    }

    pub fn parse() -> (Self, Command) {
        let raw = RawArgs::from_args();
        let mut cursor = raw.cursor();
        raw.next_os(&mut cursor);
        let mut opts = Self::default();
        let mut command = "";
        let mut json = false;
        let mut confirm = false;
        let mut origin = String::from("https://4o2.org");
        let mut cert_check_seconds = 300;
        // Global options are accepted on either side of a subcommand. As in
        // clap, the subcommand's values take precedence over the parent group.
        let mut parent = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        let mut parent_error = None;
        while let Some(arg) = raw.next(&mut cursor) {
            if arg.is_escape() && raw.peek_os(&cursor).is_none() {
                break;
            }
            let (flag, inline) = if let Some((flag, value)) = arg.to_long() {
                (flag.unwrap_or_else(|_| invalid("invalid option")), value)
            } else if let Some(mut short) = arg.to_short() {
                match short.next_flag() {
                    Some(Ok('h')) => ("help", None),
                    Some(Ok('V')) => ("version", None),
                    _ => invalid("unknown short option"),
                }
            } else {
                let cmd = arg
                    .to_value()
                    .unwrap_or_else(|_| invalid("invalid command"));
                if !command.is_empty() || !COMMANDS.iter().any(|(s, _)| *s == cmd) {
                    invalid("expected one command")
                }
                if cmd == "help" {
                    let Some(sub) = raw.next_os(&mut cursor) else {
                        help("", false)
                    };
                    if sub.is_empty() || raw.peek_os(&cursor).is_some() {
                        invalid("unexpected help argument")
                    }
                    help(
                        sub.to_str().unwrap_or_else(|| invalid("invalid command")),
                        false,
                    )
                }
                // A subcommand help flag takes precedence over group
                // conflicts in either scope, as in the original parser.
                parent = std::mem::take(&mut seen);
                command = cmd;
                continue;
            };
            let repeated = seen.contains(&flag);
            if !repeated {
                if flag == "allow-origin" {
                    opts.allow_origin.clear();
                }
                seen.push(flag);
            } else if matches!(flag, "no-https" | "trust-local-compat" | "json" | "confirm") {
                invalid(&format!("duplicate --{flag}"))
            }
            match flag {
                "help" if inline.is_none() => help(command, false),
                "version" if command.is_empty() && inline.is_none() => {
                    println!("4o2-drive {}", env!("CARGO_PKG_VERSION"));
                    exit(0)
                }
                "no-https" if inline.is_none() => {
                    opts.no_https = true;
                    continue;
                }
                "confirm" if command == "serve" && inline.is_none() => {
                    confirm = true;
                    continue;
                }
                "json" if command == "pair" && inline.is_none() => {
                    json = true;
                    continue;
                }
                "trust-local-compat" => {
                    opts.trust_local_compat = Some(match inline {
                        None => true,
                        Some(s) if s == "true" => true,
                        Some(s) if s == "false" => false,
                        _ => invalid("expected --trust-local-compat[=true|false]"),
                    });
                    continue;
                }
                _ => {}
            }
            let value = inline
                .or_else(|| {
                    raw.next(&mut cursor)
                        .filter(|a| !a.is_short() && !a.is_long() && !a.is_escape())
                        .map(|a| a.to_value_os())
                })
                .unwrap_or_else(|| invalid(&format!("missing value for --{flag}")));
            let error = if repeated && flag != "allow-origin" {
                format!("duplicate --{flag}")
            } else if flag == "cert-check-seconds" && command == "serve" {
                cert_check_seconds = value
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (1..=3600).contains(n))
                    .unwrap_or_else(|| invalid("expected --cert-check-seconds in 1..=3600"));
                continue;
            } else if flag == "origin" && command == "invite" {
                origin = value
                    .to_str()
                    .unwrap_or_else(|| invalid("invalid origin"))
                    .to_owned();
                continue;
            } else if opts.set_value(flag, value).is_some() {
                continue;
            } else {
                format!("invalid value for --{flag}")
            };
            // clap checks the final space-separated parent value *after*
            // subcommand help. Inline values are checked immediately.
            if command.is_empty()
                && inline.is_none()
                && raw
                    .peek_os(&cursor)
                    .is_some_and(|s| COMMANDS.iter().any(|(c, _)| s == *c))
            {
                parent_error = Some(error);
            } else {
                invalid(&error)
            }
        }
        if let Some(error) = parent_error {
            invalid(&error)
        }
        validate_group(&parent);
        validate_group(&seen);
        let cmd = match command {
            "init" => Command::Init,
            "serve" => Command::Serve {
                cert_check_seconds,
                confirm,
            },
            "invite" => Command::Invite { origin },
            "pair" => Command::Pair { json },
            "rotate-token" => Command::RotateToken,
            "ticket" => Command::Ticket,
            "doctor" => Command::Doctor,
            _ => help("", true),
        };
        (opts, cmd)
    }
}
