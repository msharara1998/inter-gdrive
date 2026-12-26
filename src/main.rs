use anyhow::{bail, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use inter_gdrive::{
    auth::{self, Store},
    drive::{ClientOptions, DriveClient},
    engine::{self, Account, TransferOptions},
    gcloud,
    grants::Journal,
    progress::{self, Display, Progress},
    types::*,
};
use std::{io::IsTerminal, path::PathBuf, process::ExitCode, sync::Arc};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "igd", version, about = "Fast Google Drive to Google Drive transfers between two accounts")]
struct Cli {
    /// Folder for the saved logins [default: ~/.config/inter-gdrive]
    #[arg(long, global = true, value_name = "DIR", env = "IGD_CONFIG_DIR")]
    config_dir: Option<PathBuf>,
    /// More detail: -v each file, -vv retries and decisions, -vvv everything
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,
    /// Only errors and the exit code. No progress bar, no summary
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,
    /// Also write the log to this file
    #[arg(long, global = true, value_name = "FILE")]
    log_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in to one or more Google accounts in the browser
    Login {
        #[arg(required = true)]
        emails: Vec<String>,
        /// OAuth client JSON from Google Cloud Console. Needed once
        #[arg(long, value_name = "FILE")]
        client_secret: Option<PathBuf>,
        /// Sign in through Google's gcloud program, so no client file is needed. Experimental: Google may block it
        #[arg(long, conflicts_with = "client_secret")]
        gcloud: bool,
        /// Only print the sign-in link
        #[arg(long)]
        no_browser: bool,
    },
    /// Show saved accounts and their storage
    Accounts,
    /// Remove saved logins and revoke them at Google
    Logout {
        #[arg(required = true)]
        emails: Vec<String>,
    },
    /// Copy files from one account to another
    #[command(
        visible_alias = "copy",
        after_help = "LOCATIONS:\n  a@gmail.com               all of My Drive\n  a@gmail.com:Photos/2024   a folder or file by path\n  a@gmail.com:id:1AbC...    a folder or file by Drive ID\n\nThe contents of a source folder go into the destination folder.\nRun the same command again to continue an interrupted transfer."
    )]
    Transfer(TransferArgs),
    /// Remove temporary sharing left behind by a crashed transfer
    Cleanup,
}

#[derive(Args)]
struct TransferArgs {
    /// Source: EMAIL[:PATH] or EMAIL:id:ID
    from: String,
    /// Destination folder: EMAIL[:PATH] or EMAIL:id:ID
    to: String,
    /// Files copied at the same time
    #[arg(short = 'c', long, default_value_t = 16, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=256))]
    concurrency: u16,
    /// Folder listings at the same time
    #[arg(long, default_value_t = 16, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=128))]
    listers: u16,
    /// How the data moves
    #[arg(short, long, value_enum, default_value_t = Mode::Auto)]
    mode: Mode,
    /// What to do when a different file with that name exists
    #[arg(long, value_enum, default_value_t = Conflict::Skip)]
    on_conflict: Conflict,
    /// Show what would be copied and change nothing
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Only copy files that match this glob. Repeatable
    #[arg(long, value_name = "GLOB")]
    include: Vec<String>,
    /// Leave out files or folders that match this glob. Repeatable
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Leave out smaller files, e.g. 10K, 5M, 1G
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    min_size: Option<u64>,
    /// Leave out larger files
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    max_size: Option<u64>,
    /// Highest API requests per second and account. Slows down by itself when Google asks
    #[arg(long, default_value_t = 50.0, value_name = "N", value_parser = parse_tps)]
    tps: f64,
    /// Retries for each failed request
    #[arg(long, default_value_t = 8, value_name = "N", value_parser = clap::value_parser!(u32).range(0..=30))]
    retries: u32,
    /// Seconds to wait until new sharing becomes visible
    #[arg(long, default_value_t = 30, value_name = "SEC", value_parser = clap::value_parser!(u64).range(0..=600))]
    share_wait: u64,
    /// Plain status lines, not bars. Used automatically when the output is not a terminal
    #[arg(long)]
    no_bars: bool,
}

fn parse_tps(s: &str) -> Result<f64, String> {
    match s.parse::<f64>() {
        Ok(v) if v.is_finite() && (0.1..=1000.0).contains(&v) => Ok(v),
        _ => Err("must be between 0.1 and 1000".into()),
    }
}

fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_uppercase();
    let t = t.strip_suffix("IB").or_else(|| t.strip_suffix('B')).unwrap_or(&t);
    let (num, mult) = match t.char_indices().last() {
        Some((i, 'K')) => (&t[..i], 1u64 << 10),
        Some((i, 'M')) => (&t[..i], 1 << 20),
        Some((i, 'G')) => (&t[..i], 1 << 30),
        Some((i, 'T')) => (&t[..i], 1 << 40),
        _ => (t, 1),
    };
    match num.trim().parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => Ok((v * mult as f64) as u64),
        _ => Err(format!("'{s}' is not a size. Use for example 500K, 10M or 2G")),
    }
}

fn parse_location(s: &str) -> Result<(String, Location)> {
    let (email, rest) = s.split_once(':').unwrap_or((s, ""));
    if !email.contains('@') {
        bail!("'{s}' must start with an email, e.g. you@gmail.com:Photos");
    }
    let loc = match rest.strip_prefix("id:") {
        Some("") => bail!("'{s}' has an empty ID"),
        Some(id) => Location::Id(id.into()),
        None => Location::Path(rest.trim_matches('/').into()),
    };
    Ok((email.to_lowercase(), loc))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let store = Store::open(cli.config_dir.clone())?;
    let journal = Journal::new(store.dir.join("grants.json"));
    let display = match &cli.cmd {
        Cmd::Transfer(_) if cli.quiet => Display::Off,
        Cmd::Transfer(a) if a.no_bars || !std::io::stderr().is_terminal() => Display::Plain,
        Cmd::Transfer(_) => Display::Bars,
        _ => Display::Off,
    };
    let progress = Progress::new(display);
    let verbosity = if cli.quiet { -1 } else { cli.verbose.min(3) as i8 };
    progress::init_logging(progress.clone(), verbosity, cli.log_file.as_deref())?;
    let client = |email: &str, opts: ClientOptions| -> Result<DriveClient> {
        Ok(DriveClient::new(store.provider(email)?, opts, progress.clone()))
    };

    match cli.cmd {
        Cmd::Login { emails, client_secret, gcloud, no_browser } => {
            if let Some(p) = client_secret {
                store.import_client(&p)?;
            }
            if !gcloud && !store.has_client() {
                bail!("no OAuth client yet. Create a free one (see \"Set up\" in README.md), then run:\n  igd login {} --client-secret client_secret.json\nOr try to sign in through Google's gcloud program (experimental):\n  igd login --gcloud {}", emails.join(" "), emails.join(" "));
            }
            for email in &emails {
                let done = match gcloud {
                    true => gcloud::login(&store, email, !no_browser).await,
                    false => auth::login(&store, email, !no_browser).await,
                };
                done.with_context(|| format!("login for {email}"))?;
                eprintln!("Signed in: {email}");
            }
        }
        Cmd::Accounts => {
            let accounts = store.accounts()?;
            if accounts.is_empty() {
                println!("No accounts. Run: igd login you@gmail.com other@gmail.com");
            }
            for email in accounts {
                let about = match client(&email, ClientOptions::default()) {
                    Ok(c) => c.about().await.map_err(anyhow::Error::from),
                    Err(e) => Err(e),
                };
                match about {
                    Ok(a) => {
                        let limit = a.limit.map_or("unlimited".into(), |l| indicatif::HumanBytes(l).to_string());
                        let how = if store.uses_gcloud(&email) { "  (gcloud)" } else { "" };
                        println!("{email}  {} of {limit} used{how}", indicatif::HumanBytes(a.usage));
                    }
                    Err(e) => println!("{email}  problem: {e:#}"),
                }
            }
        }
        Cmd::Logout { emails } => {
            for email in &emails {
                store.logout(email).await?;
                eprintln!("Signed out: {email}");
            }
        }
        Cmd::Cleanup => {
            let mut accounts: Vec<_> = journal.pending()?.into_iter().map(|g| g.source_account).collect();
            accounts.sort();
            accounts.dedup();
            let (mut ok, mut bad) = (0, 0);
            for email in accounts {
                let (o, b) = journal.revoke_all(&client(&email, ClientOptions::default())?, &email).await?;
                ok += o;
                bad += b;
            }
            println!("Temporary sharing removed: {ok}. Failed: {bad}.");
            if bad > 0 {
                return Ok(ExitCode::FAILURE);
            }
        }
        Cmd::Transfer(a) => return transfer(a, &client, &journal, progress.clone(), cli.quiet).await,
    }
    Ok(ExitCode::SUCCESS)
}

async fn transfer(
    a: TransferArgs,
    client: &dyn Fn(&str, ClientOptions) -> Result<DriveClient>,
    journal: &Journal,
    progress: Arc<Progress>,
    quiet: bool,
) -> Result<ExitCode> {
    let (src_email, from) = parse_location(&a.from)?;
    let (dst_email, to) = parse_location(&a.to)?;
    let copts = ClientOptions { tps: a.tps, retries: a.retries, ..Default::default() };
    let source = Account { client: client(&src_email, copts.clone())?, email: src_email };
    let dest = Account { client: client(&dst_email, copts)?, email: dst_email };
    let opts = TransferOptions {
        transfers: a.concurrency.into(),
        listers: a.listers.into(),
        mode: a.mode,
        conflict: a.on_conflict,
        dry_run: a.dry_run,
        include: a.include,
        exclude: a.exclude,
        min_size: a.min_size,
        max_size: a.max_size,
        grant_wait_ms: a.share_wait * 1000,
    };
    let old = journal.pending()?.len();
    if old > 0 {
        progress.println(&format!("Note: an earlier run left {old} temporary share(s). If no other transfer is running, remove them with: igd cleanup"));
    }

    let cancel = CancellationToken::new();
    let (c, p) = (cancel.clone(), progress.clone());
    tokio::spawn(async move {
        wait_for_stop().await;
        p.println("Stopping and removing temporary sharing. Press Ctrl-C again to quit at once.");
        c.cancel();
        wait_for_stop().await;
        eprintln!("Stopped early. Run `igd cleanup` to remove temporary sharing.");
        std::process::exit(130);
    });

    let result = engine::transfer(&source, &from, &dest, &to, &opts, journal, progress.clone(), cancel).await;
    progress.finish(result.is_ok() && !quiet && !a.dry_run);
    let report = result?;
    const SHOWN: usize = 20;
    for (path, err) in report.failures.iter().take(SHOWN) {
        progress.println(&format!("failed: {path}: {err}"));
    }
    if report.failures.len() > SHOWN {
        progress
            .println(&format!("... and {} more failures. Use --log-file to see all.", report.failures.len() - SHOWN));
    }
    if report.grants_left > 0 {
        progress.println(&format!("{} temporary share(s) could not be removed. Run: igd cleanup", report.grants_left));
    }
    if report.cancelled {
        progress.println("Stopped. Run the same command again to continue.");
        return Ok(ExitCode::from(130));
    }
    let ok = report.failures.is_empty() && report.grants_left == 0;
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

/// Ctrl-C, or SIGTERM / SIGHUP on unix.
async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut t), Ok(mut h)) = (signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = t.recv() => {}
                _ = h.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("10"), Ok(10));
        assert_eq!(parse_size("1.5k"), Ok(1536));
        assert_eq!(parse_size("2GiB"), Ok(2 << 30));
        assert_eq!(parse_size("5MB"), Ok(5 << 20));
        assert!(parse_size("abc").is_err() && parse_size("-1").is_err() && parse_size("").is_err());
    }

    #[test]
    fn locations() {
        let p = |s: &str| parse_location(s).unwrap();
        assert_eq!(p("A@x.com"), ("a@x.com".into(), Location::Path("".into())));
        assert_eq!(p("a@x.com:/b/c:d/").1, Location::Path("b/c:d".into()));
        assert_eq!(p("a@x.com:id:XyZ").1, Location::Id("XyZ".into()));
        assert!(parse_location("Photos").is_err() && parse_location("a@x.com:id:").is_err());
    }
}
