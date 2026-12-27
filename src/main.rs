use clap::{Parser, Subcommand};
use colored::*;
use reedline::{self, Signal};
use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::io::Read;
use std::ops::Deref;
use std::process;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::Mutex;
use uuid::Uuid;

use ai_provider::{anthropic, ollama, openai, openai_responses, tool_schema, void};
use chat::ChatCompletionResponse;
use feature::access::Access;
use io::{Io, Out, SectionKind};
use line_editor::LineEditor;
use session::{HaiRouterState, ReplMode, SessionState, get_api_base_url, mk_api_client};

mod ai_provider;
mod api;
mod asset_async_writer;
mod asset_cache;
mod asset_editor;
mod asset_helper;
mod asset_reader;
mod asset_sync;
mod chat;
mod clipboard;
mod cmd;
mod cmd_parse;
mod cmd_processor;
mod cmd_registry;
mod config;
mod crypt;
mod ctrlc_handler;
mod db;
mod feature;
mod io;
mod io_ws;
mod jaq_helper;
mod line_editor;
mod loader;
mod logging;
mod reader_view;
mod repl_remote;
mod session;
mod term;
mod term_color;
mod tool;

/// A CLI for interacting with LLMs in a hacker-centric way
#[derive(Parser)]
#[command(name = "hai")]
#[command(
    about = "A CLI for interacting with LLMs in a hacker-centric way",
    version = env!("CARGO_PKG_VERSION")
)]
struct Cli {
    /// Debug mode (logs to ~/.hai/debug.log)
    #[arg(short = 'd', long = "debug")]
    debug: bool, // Defaults to false

    /// Does not log conversation to history.
    /// An incognito AI model can be set in your config
    #[arg(short = 'i', long = "incognito")]
    incognito: bool, // Defaults to false

    /// Use specific account ignoring the last active one
    #[arg(short = 'u', long = "user")]
    user: Option<String>,

    /// Use specific AI model
    #[arg(short = 'm', long = "model")]
    model: Option<String>,

    /// Kernel mode
    #[arg(short = 'k', long = "kernel")]
    kernel: bool,

    /// Non-default path to config file (defaults to ~/.hai/hai.toml)
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    config: Option<String>,

    /// Allowlist: Use exact command or asterisk pattern to match commands.
    #[arg(long = "cmd-allow")]
    cmd_allow: Option<String>,

    /// Denylist: Use exact command, asterisk pattern, or capability
    /// (fs, fs_write, assets, assets_write, tasks, messaging, bot, exec).
    #[arg(long = "cmd-deny")]
    cmd_deny: Option<String>,

    /// Resources allowed to be accessed
    #[arg(long = "access")]
    access: Option<String>,

    /// Subcommands for the CLI
    #[command(subcommand)]
    subcommand: Option<CliSubcommand>,
}

#[derive(Subcommand)]
enum CliSubcommand {
    /// Set API keys
    SetKey {
        /// The AI provider (e.g., openai, anthropic, google, deepseek, xai)
        provider: String,

        /// The API key to save
        key: String,

        /// Write to local config only
        #[arg(long = "local")]
        local: bool,
    },
    /// Login to your hai account
    Login {
        /// Your hai account username or email
        login_id: String,
    },
    /// Login to your hai account using the legacy passwords
    LoginLegacy {
        /// Your hai account username
        username: String,

        /// Your hai account password (if omitted, interactive prompt)
        password: Option<String>,
    },
    /// Start in task mode
    Task {
        /// The fully-qualified name of the task (username/task-name) or file path
        task_ref: String,

        /// Automatically confirm any prompts
        #[arg(long = "trust")]
        trust: bool,

        /// Task key for separate caches
        #[arg(long = "key")]
        key: Option<String>,
    },
    /// Run a set of commands/prompts and quit (alias: "bai").
    /// WARNING: Quote each command with single-quotes to avoid shell expansion.
    #[command(alias = "bai")]
    Bye {
        /// Commands to run. Use '-' to read from stdin into /prep
        #[arg(required = true, num_args = 1..)]
        cmds: Vec<String>,

        /// Automatically confirm any prompts
        #[arg(short = 'y', long = "yes")]
        yes: bool,

        /// Print all interactions (default: only final LLM response for pipe-friendliness)
        #[arg(short = 'p', long = "print-all")]
        print_all: bool,
    },
    /// Bot management commands
    Bot {
        #[command(subcommand)]
        command: BotSubcommand,
    },
    /// Continuously two-way sync asset prefixes with local folders.
    Bisync {
        /// A remote asset prefix (treated as a folder) and a local folder.
        /// Repeat for multiple pairs.
        #[arg(
            short = 's',
            long = "sync",
            num_args = 2,
            value_names = ["PREFIX", "PATH"],
            action = clap::ArgAction::Append,
            required = true
        )]
        sync: Vec<String>,
        /// Machine-readable mode for a controlling process: JSON Lines
        /// events on stdout, JSON commands on stdin (EOF = stop). See
        /// `asset_bisync` module docs for the protocol.
        #[arg(long = "json")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BotSubcommand {
    /// Start the bot
    Start {
        /// Run in background/daemon mode
        #[arg(short = 'd', long = "daemon")]
        daemon: bool,
    },

    /// Stop the bot
    Stop,

    // Status of the bot
    Status,
}

#[tokio::main]
async fn main() -> process::ExitCode {
    // If this is a child process being spawned by another `hai` process, check
    // for keyring handoff and consume if available.
    feature::asset_keyring::init_inherited_keys();

    let args = Cli::parse();

    let config_path_override = args.config;
    if config_path_override.is_none() {
        config::create_config_dir_if_missing().expect("Could not create dir");
    }

    let mut cmd_registry = cmd_registry::Registry::new();
    if let Some(cmd_allow) = &args.cmd_allow {
        let cmds = cmd_allow
            .split_whitespace()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        cmd_registry.add_filter_include(None, cmds.clone());
    }
    if let Some(cmd_deny) = &args.cmd_deny {
        let cmds = cmd_deny
            .split_whitespace()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        cmd_registry.add_filter_exclude(None, cmds.clone());
    }

    let access: Option<Access> = if let Some(access_str) = &args.access {
        match crate::feature::access::access_from_json_str(access_str) {
            Ok(perms) => Some(perms),
            Err(e) => {
                eprintln!("error: bad access JSON: {}", e);
                return process::ExitCode::from(1);
            }
        }
    } else {
        None
    };

    //
    // Setup logging
    //

    // Keep _guard around to ensure logs are flushed on exit
    let _guard = logging::init(args.debug);
    // Log panics
    std::panic::set_hook(Box::new(|info| {
        tracing::error!("panic: {info}");
    }));

    // Typically, reedline (line-editor) is intercepting signals. However, when
    // a tool subprocess is running, reedline isn't blocking, and therefore
    // this signal handler intercepts ctrl+c which no-ops for this process. The
    // child tool subprocess receives the SIGINT.
    let mut ctrlc_handler = ctrlc_handler::CtrlcHandler::new();
    let (repl_mode, init_cmds, exit_when_done, force_yes, mute_all_but_final) = if let Some(
        CliSubcommand::Bye {
            cmds,
            yes,
            print_all,
        },
    ) =
        args.subcommand
    {
        (
                ReplMode::Normal,
                cmds.into_iter()
                    .enumerate()
                    .map(|(idx, prompt)| {
                        if prompt == "-" {
                            if atty::is(atty::Stream::Stdin) {
                                    eprintln!("No input detected on stdin. Did you forget to pipe or redirect a file?");
                                    std::process::exit(1);
                                }
                                let mut stdin_buffer = String::new();
                                std::io::stdin().read_to_string(&mut stdin_buffer).unwrap();
                                session::CmdInput {
                                    input: format!("/prep {}", stdin_buffer),
                                    source: session::CmdSource::HaiBye { step_id: idx as u32 },
                                    who: Some(crate::cmd_registry::Who::User),
                                    reply_channel: None,
                                }
                            } else {
                                session::CmdInput {
                                    input: prompt,
                                    source: session::CmdSource::HaiBye { step_id: idx as u32 },
                                    who: Some(crate::cmd_registry::Who::User),
                                    reply_channel: None,
                                }
                            }
                    })
                    .collect(),
                true,
                yes,
                !print_all,
            )
    } else if let Some(CliSubcommand::Bot { command }) = args.subcommand {
        let db = match db::open_db() {
            Ok(db) => Arc::new(Mutex::new(db)),
            Err(e) => {
                eprintln!("error: failed to open database: {}", e);
                return process::ExitCode::from(1);
            }
        };
        let force_username = args
            .user
            .or(std::env::var("HAI_USER").ok().filter(|s| !s.is_empty()));
        let account = if let Some(force_username) = force_username {
            if force_username == "_" {
                None
            } else {
                match db::get_account_by_username(&*db.lock().await, &force_username) {
                    Ok(Some(account)) => Some(account),
                    Ok(None) => {
                        eprintln!(
                            "error: `{}` is unavailable (try /account-login)",
                            force_username
                        );
                        return process::ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("error: failed to get account: {}", e);
                        return process::ExitCode::from(1);
                    }
                }
            }
        } else {
            match db::get_active_account(&*db.lock().await) {
                Ok(account) => account,
                Err(e) => {
                    eprintln!("error: failed to get active account: {}", e);
                    return process::ExitCode::from(1);
                }
            }
        };
        let out = Out::stdio();
        match command {
            BotSubcommand::Start { daemon } => {
                // (macOS) The bot and every hai it spawns (daemons, kernels)
                // use the OS keyring rather than the Secure Enclave, so that
                // each process doesn't prompt for Touch ID.
                unsafe {
                    std::env::set_var(feature::asset_keyring::NO_SECURE_ENCLAVE_ENV_VAR, "1");
                }
                let cfg = match crate::feature::config_sync::get_merged_config(
                    config_path_override.as_deref(),
                    db.clone(),
                    account.as_ref().map(|a| a.username.as_str()),
                )
                .await
                {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        eprintln!("error: failed to read config: {}", e);
                        return process::ExitCode::from(1);
                    }
                };
                let (asset_blob_path, disable_asset_cache) = match config::mk_asset_blob_cache() {
                    Ok(path) => (path, cfg.asset_blob_cache_size == 0),
                    Err(_e) => (config::get_asset_blob_cache_path(), true),
                };
                let asset_blob_cache = Arc::new(
                    asset_cache::AssetBlobCache::new(asset_blob_path)
                        .with_cache_disabled(disable_asset_cache)
                        .with_max_size(cfg.asset_blob_cache_size),
                );
                let asset_keyring = Arc::new(Mutex::new(
                    feature::asset_keyring::AssetKeyring::new(cfg.use_os_keyring),
                ));
                // Bot is headless: never prompt for input.
                let bot_io = Io::new(io::StdioOutput::new(), io::NoopInput::new());
                let res = crate::feature::haibot::start_bot(
                    &bot_io,
                    account,
                    cmd_registry.get_filters(),
                    access,
                    asset_blob_cache,
                    asset_keyring,
                    daemon,
                )
                .await;
                return process::ExitCode::from(if res.is_ok() { 0 } else { 1 });
            }
            BotSubcommand::Stop => {
                let _ = crate::feature::haibot::stop_bot(&out).await;
                return process::ExitCode::from(0);
            }
            BotSubcommand::Status => {
                let _ = crate::feature::haibot::bot_status(&out).await;
                return process::ExitCode::from(0);
            }
        }
    } else if let Some(CliSubcommand::Bisync { sync, json }) = args.subcommand {
        let sync_pairs: Vec<(String, String)> = sync
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| (c[0].clone(), c[1].clone()))
            .collect();
        let code = feature::asset_bisync::cli_main(
            sync_pairs,
            args.user,
            config_path_override.as_deref(),
            access,
            args.debug,
            json,
            &mut ctrlc_handler,
        )
        .await;
        return process::ExitCode::from(code);
    } else if let Some(CliSubcommand::Login { login_id }) = args.subcommand {
        let account_login_cmd = format!("/account-login {}", login_id);
        (
            ReplMode::Normal,
            // internal() doesn't print the command
            vec![session::CmdInput::internal(
                account_login_cmd,
                Some(crate::cmd_registry::Who::User),
            )],
            true,
            false,
            false,
        )
    } else if let Some(CliSubcommand::LoginLegacy { username, password }) = args.subcommand {
        let account_login_cmd = if let Some(password) = password {
            format!("/account-login-legacy {} {}", username, password)
        } else {
            format!("/account-login-legacy {}", username)
        };
        (
            ReplMode::Normal,
            // internal() doesn't print the command
            vec![session::CmdInput::internal(
                account_login_cmd,
                Some(crate::cmd_registry::Who::User),
            )],
            true,
            false,
            false,
        )
    } else if let Some(CliSubcommand::SetKey {
        provider,
        key,
        local,
    }) = args.subcommand
    {
        let set_key_cmd = if local { "/set-key.local" } else { "/set-key" };
        (
            ReplMode::Normal,
            vec![session::CmdInput::internal(
                format!("{} {} {}", set_key_cmd, provider, key),
                Some(crate::cmd_registry::Who::User),
            )],
            true,
            false,
            false,
        )
    } else if let Some(CliSubcommand::Task {
        task_ref,
        trust,
        key,
    }) = args.subcommand
    {
        // When specified via the command-line, a relative file path may
        // not be prefixed with "./" which will then be incorrectly treated
        // as a task-fqn. To catch this, prefix "./" if the name has a dot
        // (due to a .toml extension) which an fqn cannot have.
        let fixed_task_ref = if !task_ref.starts_with("/")
            && !task_ref.starts_with("./")
            && !task_ref.starts_with("~")
            && task_ref.contains(".")
        {
            format!("./{}", task_ref)
        } else {
            task_ref
        };
        let mut options = vec![];
        if trust {
            options.push("trust".to_string());
        }
        if let Some(key) = key {
            options.push(format!("key=\"{key}\""));
        }
        let task_cmd = if options.is_empty() {
            format!("/task {}", fixed_task_ref)
        } else {
            format!("/task.{} {}", options.join("."), fixed_task_ref)
        };
        (
            ReplMode::Normal,
            vec![session::CmdInput {
                input: task_cmd,
                source: session::CmdSource::User,
                who: Some(crate::cmd_registry::Who::User),
                reply_channel: None,
            }],
            false,
            false,
            false,
        )
    } else {
        (ReplMode::Normal, vec![], false, false, false)
    };
    let db_conn = match db::open_db() {
        Ok(db) => db,
        Err(e) => {
            eprintln!("error: {e}");
            return process::ExitCode::from(1);
        }
    };
    let db = Arc::new(Mutex::new(db_conn));

    // Prioritize command-line specified username/model over env var. Env
    // var will always be specified when `hai` shells out to `hai`.
    let force_username = args
        .user
        .or(std::env::var("HAI_USER").ok().filter(|s| !s.is_empty()));
    let account = if let Some(force_username) = force_username {
        if force_username == "_" {
            None
        } else {
            match db::get_account_by_username(&*db.lock().await, &force_username) {
                Ok(Some(account)) => Some(account),
                Ok(None) => {
                    eprintln!(
                        "error: `{}` is unavailable (try /account-login)",
                        force_username
                    );
                    return process::ExitCode::from(1);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return process::ExitCode::from(1);
                }
            }
        }
    } else {
        match db::get_active_account(&*db.lock().await) {
            Ok(Some(account)) => Some(account),
            Ok(None) => None,
            Err(e) => {
                eprintln!("error: {e}");
                return process::ExitCode::from(1);
            }
        }
    };

    let force_model_str = args
        .model
        .or(std::env::var("HAI_MODEL").ok().filter(|s| !s.is_empty()));
    let force_ai_model = if let Some(force_model_str) = force_model_str {
        if let Some(ai_model) = config::ai_model_from_string(&force_model_str) {
            Some(ai_model)
        } else {
            eprintln!("error: unknown model {}", force_model_str);
            return process::ExitCode::from(1);
        }
    } else {
        None
    };

    let (io, actor_handle) = if args.kernel {
        crate::feature::kernel::run_kernel(ctrlc_handler.clone())
            .await
            .map(|(io, actor_handle)| (io, Some(actor_handle)))
            .expect("Failed to start kernel")
    } else {
        (Io::stdio(), None)
    };

    let repl_res = repl(
        db,
        &io,
        config_path_override.as_deref(),
        args.debug,
        args.incognito,
        account,
        force_ai_model,
        &mut ctrlc_handler,
        repl_mode,
        init_cmds,
        exit_when_done,
        force_yes,
        mute_all_but_final,
        args.kernel,
        cmd_registry,
        access,
    )
    .await;

    drop(io);
    if let Some(actor_handle) = actor_handle {
        let _ = actor_handle.await;
    }

    match repl_res {
        Ok(exit_code) => process::ExitCode::from(exit_code),
        Err(e) => {
            eprintln!("error: {e}");
            process::ExitCode::from(1)
        }
    }
}

/// The main REPL loop.
///
/// # Returns
///
/// Process exit code.
#[allow(clippy::too_many_arguments)]
async fn repl(
    db: Arc<Mutex<db::Connection>>,
    io: &Io,
    config_path_override: Option<&str>,
    debug: bool,
    incognito: bool,
    account: Option<db::Account>,
    force_ai_model: Option<config::AiModel>,
    ctrlc_handler: &mut ctrlc_handler::CtrlcHandler,
    repl_mode: ReplMode,
    init_cmds: Vec<session::CmdInput>,
    exit_when_done: bool,
    force_yes: bool,
    mute_all_but_final_output: bool,
    kernel_mode: bool,
    cmd_registry: cmd_registry::Registry,
    access: Option<Access>,
) -> Result<u8, Box<dyn Error>> {
    let local_cfg_at_startup = match config::get_config(config_path_override) {
        Ok(cfg) => cfg,
        Err(e) => {
            warnln!(io, "{}", e);
            None
        }
    };
    let mut cfg = match crate::feature::config_sync::get_merged_config(
        config_path_override,
        db.clone(),
        account.as_ref().map(|a| a.username.as_str()),
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(e) => {
            errln!(io, "error: failed to read config: {}", e);
            return Ok(1);
        }
    };

    let (asset_blob_path, disable_asset_cache) = match config::mk_asset_blob_cache() {
        Ok(path) => (path, cfg.asset_blob_cache_size == 0),
        Err(_e) => (config::get_asset_blob_cache_path(), true),
    };
    let asset_blob_cache = Arc::new(
        asset_cache::AssetBlobCache::new(asset_blob_path)
            .with_cache_disabled(disable_asset_cache)
            .with_max_size(cfg.asset_blob_cache_size),
    );

    // Use a channel to make asset updates async
    let (update_asset_tx, update_asset_rx) =
        tokio::sync::mpsc::channel::<asset_async_writer::WorkerAssetMsg>(100);
    tokio::spawn(asset_async_writer::worker_update_asset(
        io.out.clone(),
        asset_blob_cache.clone(),
        update_asset_rx,
        db.clone(),
        debug,
    ));

    // Lazily initialize line editor.
    // This is important because initialization prints control characters to
    // the terminal which can be disruptive if stdout isn't a tty and there's
    // no need to prompt the user (e.g. hai-bye mode).
    let mut line_editor: Option<LineEditor> = None;
    let mut editor_prompt = line_editor::EditorPrompt::new();

    //
    // Spawn a task to load the tokenizer async b/c it would otherwise block
    // the REPL by ~100-300ms
    //
    let tokenizer = Arc::new(Mutex::new(None));
    let tokenizer_for_async_task = tokenizer.clone();
    tokio::spawn(async move {
        let loaded_tokenizer = tiktoken_rs::r50k_base().unwrap();
        // Because token counting is a rough approximation in the UI and isn't
        // standardized between different LLMs, we use GPT-3.5's r50k because
        // its smaller vocabulary means it loads 100ms faster on an M1 Max.
        let mut tokenizer_locked = tokenizer_for_async_task.lock().await;
        *tokenizer_locked = Some(loaded_tokenizer);
    });

    let multiple_accounts = db::list_accounts(&*db.lock().await)?.len() > 1;

    let mut session = SessionState::new_from_cfg(
        &io.out,
        repl_mode,
        &cfg,
        account.clone(),
        incognito,
        force_ai_model,
        cmd_registry,
        access,
    );

    if let Some(account) = &account {
        session::account_login_setup_session(
            &io.out,
            &mut session,
            db.clone(),
            &account.user_id,
            &account.username,
            &account.token,
        )
        .await;
    }

    //
    // Download updated asset-backed config if it exists.
    //
    if cfg.check_for_updates {
        // Gated by `check_for_updates` which is the user's universal way of
        // turning off phone-home behavior on start up.
        if local_cfg_at_startup.is_some() {
            // Spawn a task to download updated config in the background. If new,
            // it will be used on next start up.
            let asset_blob_cache_clone = asset_blob_cache.clone();
            let asset_keyring_clone = session.asset_keyring.clone();
            let account_clone = account.clone();
            let db_clone = db.clone();
            let access_clone = session.access.clone();
            tokio::spawn(async move {
                let api_client = session::mk_api_client_from_account(account_clone.as_ref());
                let _ = crate::feature::config_sync::store_remote_config_if_updated(
                    &crate::io::Io::noop(),
                    db_clone,
                    asset_blob_cache_clone,
                    asset_keyring_clone,
                    &api_client,
                    account_clone.as_ref().map(|a| a.username.as_str()),
                    access_clone
                        .as_ref()
                        .map(|v| v.iter().collect::<Vec<_>>())
                        .as_deref(),
                )
                .await;
            });
        } else {
            // Block and download updated config to use immediately.
            let api_client = session::mk_api_client_from_account(account.as_ref());
            let _ = crate::feature::config_sync::store_remote_config_if_updated(
                io,
                db.clone(),
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                account.as_ref().map(|a| a.username.as_str()),
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
            )
            .await;
            if let Ok(merged_cfg) = crate::feature::config_sync::get_merged_config(
                config_path_override,
                db.clone(),
                account.as_ref().map(|a| a.username.as_str()),
            )
            .await
            {
                // WARNING: This can be a bit sketchy since certain cfg values have
                // already been used above and they may now be different.
                cfg = merged_cfg;
            }
        }
    }

    let mut cmd_queue = session.cmd_queue.lock().await;
    cmd_queue.push_group(session::CmdGroup {
        cmds: std::collections::VecDeque::from(init_cmds),
        cascade_error: true,
    });
    drop(cmd_queue);

    if mute_all_but_final_output {
        io.mute();
    }

    //
    // Welcome message (omitted in hai-bye mode)
    //
    if !exit_when_done && !kernel_mode {
        let newer_client_version = if cfg.check_for_updates {
            is_client_update_available(io, db.clone()).await
        } else {
            None
        };

        let update_available_str = newer_client_version
            .as_ref()
            .map(|version| format!(" -- Update available ({})", version))
            .unwrap_or_default();

        outln!(
            io,
            "hai! ({}){}",
            env!("CARGO_PKG_VERSION"),
            update_available_str
        );
        if let Some(version) = newer_client_version {
            outln!(
                io,
                "  - changelog: `/cat /hai/changelog` or `$ cat @/hai/changelog`"
            );
            let os_arch = config::get_machine_os_arch();
            if !os_arch.starts_with("windows") {
                outln!(
                    io,
                    "  - installer (from shell): `curl -LsSf https://hai.dog/hai-installer.sh | sh`"
                );
            } else {
                let asset_name =
                    format!("hai-cli-{}-{}.zip", version, config::get_machine_os_arch());
                outln!(
                    io,
                    "  - download: `/asset-export /hai/client/{} .`",
                    asset_name
                );
                if let Ok(exe_path) = env::current_exe() {
                    outln!(io, "  - install: unpack and copy to {:?}", exe_path);
                }
            }
        }
        outln!(
            io,
            "Type a prompt and press Enter. Use Alt+Enter or Option+Enter for multi-line prompts."
        );
        match env::var("TERM_PROGRAM") {
            Ok(value) if value == "Apple_Terminal" => {
                // This is required, otherwise Option+Enter does not register.
                outln!(
                    io,
                    "For Apple's Terminal, turn on Edit->Use Option as Meta Key."
                );
            }
            _ => {}
        }
        outln!(
            io,
            "/help for more commands | `/task hai/feedback` for ideas & suggestions"
        );
        if cfg.starred_task.len() > 0 {
            outln!(
                io,
                "Your shortcuts: {}",
                cfg.starred_task
                    .iter()
                    .map(|task| task.shortcut.clone())
                    .collect::<Vec<String>>()
                    .join(", ")
            );
        }
    };

    //
    // REPL Loop
    //
    loop {
        let masked_strings = if session.mask_secrets {
            session.masked_strings.clone()
        } else {
            Vec::new()
        };
        let is_first_user_input = session.is_first_user_input();
        let (reported_usage, cost) = session.get_reported_usage_and_cost();
        let shortcuts: Vec<String> = cfg
            .get_starred_shortcuts()
            .into_iter()
            .chain(["bare".to_string()])
            .collect();

        //
        // REPL Read
        // - Can read from queue of waiting cmds
        // - Can read from CLI stdin (reedline)
        // - Can read from WebSocket (kernel mode)
        //
        let mut cmd_input = if let Some(cmd_info) = session.cmd_queue.lock().await.next_cmd() {
            if io.drives_repl() {
                // Update REPL status line: This is especially important in
                // agentic mode with the !hai tool where control isn't returned
                // to the user via repl-prompt for a long time as the LLM
                // issues its own commands without interruption.
                let index = session.history.len().try_into().unwrap();
                let llm_model_name = config::get_ai_model_display_name(&session.ai).to_string();
                let task_mode = if let ReplMode::Task(task_fqn, _, _) = &session.repl_mode {
                    Some(task_fqn.to_owned())
                } else {
                    None
                };
                let (toolbox_as_strings, toolbox_tokens) =
                    get_toolbox_strings_and_tool_schema_input_tokens(
                        &io,
                        &session,
                        tokenizer.clone(),
                    )
                    .await;
                io.repl_status(
                    index,
                    llm_model_name,
                    session.use_hai_router.clone(),
                    session.input_tokens + session.input_loaded_tokens + toolbox_tokens,
                    task_mode,
                    toolbox_as_strings,
                    incognito,
                    session.agentic,
                    reported_usage,
                    cost,
                );
            }
            if let session::CmdSource::Task {
                task_fqn, step_id, ..
            } = &cmd_info.source
            {
                if *step_id > 0 {
                    outln!(io);
                }

                print_step(
                    io,
                    &session.cmd_registry,
                    &task_fqn,
                    *step_id,
                    &cmd_info.input,
                    &masked_strings,
                );
            } else if let session::CmdSource::HaiTool { step_id } = &cmd_info.source {
                // Intention here is to avoid double-printing large code blocks
                // being written by `/asset-write` or `/file-write`.
                let display_input = if (cmd_info.input.starts_with("/asset")
                    || cmd_info.input.starts_with("/file"))
                    && cmd_info.input.contains('\n')
                {
                    format!(
                        "{}\n<truncated>",
                        cmd_info.input.lines().next().unwrap_or(&cmd_info.input)
                    )
                } else {
                    cmd_info.input.clone()
                };
                print_step(
                    io,
                    &session.cmd_registry,
                    "!hai-tool",
                    *step_id,
                    &display_input,
                    &masked_strings,
                );
            } else if let session::CmdSource::HaiBye { step_id } = &cmd_info.source {
                print_step(
                    io,
                    &session.cmd_registry,
                    "bye",
                    *step_id,
                    &cmd_info.input,
                    &masked_strings,
                );
            } else if let session::CmdSource::Internal { print_cmd } = &cmd_info.source {
                if *print_cmd {
                    print_internal_cmd_input(
                        io,
                        &session.cmd_registry,
                        &cmd_info.input,
                        &masked_strings,
                    );
                }
            }
            cmd_info
        } else if io.drives_repl() {
            //
            // Kernel: Read input line via generic I/O which for now is
            // exclusively WebSockets.
            //
            use crate::io::Answer;
            let index = session.history.len().try_into().unwrap();
            let llm_model_name = config::get_ai_model_display_name(&session.ai).to_string();
            let task_mode = if let ReplMode::Task(task_fqn, _, _) = &session.repl_mode {
                Some(task_fqn.to_owned())
            } else {
                None
            };
            let (toolbox_as_strings, toolbox_tokens) =
                get_toolbox_strings_and_tool_schema_input_tokens(&io, &session, tokenizer.clone())
                    .await;
            io.update_config(
                &session.cmd_registry,
                &account,
                &shortcuts,
                is_first_user_input,
            );
            match io.next_repl(
                index,
                llm_model_name,
                session.use_hai_router.clone(),
                session.input_tokens + session.input_loaded_tokens + toolbox_tokens,
                task_mode,
                toolbox_as_strings,
                incognito,
                session.agentic,
                reported_usage,
                cost,
                &session.repl_break_signal,
            ) {
                Answer::Text(buffer) => session::CmdInput {
                    input: buffer,
                    source: session::CmdSource::User,
                    who: Some(crate::cmd_registry::Who::User),
                    reply_channel: None,
                },
                // Client cancelled this line (their equivalent of CtrlC): loop.
                Answer::Cancelled => continue,
                // Client sent EOF (closed / CtrlD): same semantics as reedline EOF.
                Answer::Eof => match on_eof(&session, io) {
                    Some(cmd_input) => {
                        session.cmd_queue.lock().await.push_cmd(cmd_input);
                        continue;
                    }
                    None => break,
                },
            }
        } else {
            //
            // CLI drives its own read (REPL) via reedline over stdin.
            //

            //
            // Set editor prompt info for display purposes
            //
            editor_prompt.set_index(session.history.len().try_into().unwrap());
            editor_prompt
                .set_ai_model_name(config::get_ai_model_display_name(&session.ai).to_string());
            editor_prompt.set_hai_router(session.use_hai_router.clone());
            if let ReplMode::Task(task_fqn, _, _) = &session.repl_mode {
                editor_prompt.set_task_mode(Some(task_fqn.to_owned()));
            } else {
                editor_prompt.set_task_mode(None);
            }
            let (toolbox_tools, tool_mode_tokens) =
                get_toolbox_strings_and_tool_schema_input_tokens(&io, &session, tokenizer.clone())
                    .await;
            editor_prompt.set_toolbox(toolbox_tools);
            editor_prompt.set_input_tokens(
                session.input_tokens + session.input_loaded_tokens + tool_mode_tokens,
            );

            editor_prompt.set_incognito(incognito);
            editor_prompt.set_agentic(session.agentic);
            editor_prompt.set_is_dev(env::var("HAI_BASE_API_URL").is_ok());
            if multiple_accounts {
                editor_prompt.set_username(
                    session
                        .account
                        .as_ref()
                        .map(|account| account.username.clone()),
                );
            }

            let cur_line_editor = line_editor.get_or_insert_with(|| {
                LineEditor::new(incognito, session.repl_break_signal.clone())
            });
            cur_line_editor.set_line_completer(
                session.cmd_registry.clone(),
                mk_api_client(Some(&session)),
                session.account.clone(),
                shortcuts,
                is_first_user_input,
            );
            cur_line_editor.pre_readline();
            let sig = cur_line_editor.reedline.read_line(&editor_prompt);
            cur_line_editor.post_readline();
            match sig {
                // Maintain prefix whitespace as that's how a user can
                // easily make an input guarantee to not match a command.
                // Maintain suffix whitespace as that's how a user can switch
                // a /prompt into a /prep.
                Ok(Signal::Success(buffer)) => session::CmdInput {
                    input: buffer,
                    source: session::CmdSource::User,
                    who: Some(crate::cmd_registry::Who::User),
                    reply_channel: None,
                },
                Ok(Signal::ExternalBreak(_buffer)) => {
                    // WARN: Because the buffer is ignored, this shouldn't be
                    // used if the user may have pending input.
                    continue;
                }
                Ok(Signal::CtrlC) => {
                    continue;
                }
                // CtrlD now routes through the shared helper so kernel EOF and
                // terminal EOF behave identically.
                Ok(Signal::CtrlD) => match on_eof(&session, io) {
                    Some(cmd_input) => {
                        session.cmd_queue.lock().await.push_cmd(cmd_input);
                        continue;
                    }
                    None => break,
                },
                unk => {
                    outln!(io, "Event: {:?}", unk);
                    continue;
                }
            }
        };

        // Shortcut handling
        let shortcut_skip_history =
            if let Some(shortcut_line_rewrite) = cfg.is_starred_shortcut_match(&cmd_input.input) {
                if is_first_user_input {
                    infoln!(io, "Shortcut matched: {}", shortcut_line_rewrite);
                    cmd_input.input = shortcut_line_rewrite;
                } else {
                    infoln!(
                        io,
                        "Shortcut matched but ignored because of ongoing conversation"
                    );
                }
                false
            } else if cmd_input.input.trim_end() == "bare" {
                cmd_input.input = "!-hai".to_string();
                session.disable_default_tool();
                true
            } else {
                false
            };

        let task_step_signature = cmd_input.source.get_task_step_signature();
        // Task steps only have a non-standard retention policy when they are
        // actioned as part of a process-wide task-mode.
        let is_task_mode_step =
            task_step_signature.is_some() && matches!(session.repl_mode, ReplMode::Task(..));
        let trusted = if let ReplMode::Task(_, _, trusted) = session.repl_mode {
            trusted && is_task_mode_step
        } else {
            false
        };
        let task_step_requires_user_confirmation = is_task_mode_step && !trusted;

        // Block further progress until tokenizer has been loaded. Rarely
        // should it take this long. NOTE: It's important that this is placed
        // after the user's input. Though, in task-mode where user input is
        // skipped, this does block more-or-less immediately.
        {
            let tokenizer_locked = tokenizer.lock().await;
            if tokenizer_locked.is_none() {
                drop(tokenizer_locked);
                while tokenizer.lock().await.is_none() {
                    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
                }
            }
        }
        let tokenizer_locked = tokenizer.lock().await;
        let bpe_tokenizer = tokenizer_locked.as_ref().unwrap();

        let mut cmd = match cmd::parse_user_input(
            &session.cmd_registry,
            cmd_input.source.who(),
            &cmd_input.input,
        ) {
            Ok(cmd) => cmd,
            Err(e) => match e {
                cmd_parse::ParseError::UnknownCmd { .. } => {
                    warnln!(io, "{}", e);
                    cmd::Cmd::Prompt(cmd::PromptCmd {
                        prompt: cmd_input.input.clone(),
                        cache: false,
                    })
                }
                _ => {
                    session::session_history_add_user_cmd_and_reply_entries(
                        &cmd_input.input,
                        &format!("error: {}", e),
                        &mut session,
                        bpe_tokenizer,
                        (false, db::LogEntryRetentionPolicy::None),
                        Some(cmd_input.source.clone()),
                        true,
                    );
                    errorln!(io, "{}", e);
                    if exit_when_done && session.cmd_queue.lock().await.is_empty() {
                        wrapup_and_cleanup(&session, update_asset_tx).await;
                        return Ok(0);
                    } else {
                        continue;
                    }
                }
            },
        };

        if !cmd_input.input.starts_with("/prep")
            && cmd_input.input.ends_with("\n\n")
            && matches!(cmd, cmd::Cmd::Prep { .. })
        {
            infoln!(
                io,
                "Message is queued up and will be sent with your next message."
            );
            infoln!(io, "It was not sent because it ended with two blank lines.");
        }

        if exit_when_done
            && session.cmd_queue.lock().await.is_empty()
            && let cmd::Cmd::Noop = cmd
        {
            wrapup_and_cleanup(&session, update_asset_tx).await;
            return Ok(0);
        }

        let api_client = mk_api_client(Some(&session));

        if session.add_msg_on_new_day {
            // Check if it's a new day in local time. If so, add a message to
            // the history so that the AI is aware of this.
            if let Some(last_log_entry) = session.history.last() {
                let last_date = last_log_entry.ts.date_naive();
                let current_date = chrono::Local::now().date_naive();
                if last_date != current_date {
                    let now = chrono::Local::now();
                    let utc_now = chrono::Utc::now();
                    let local_tz = now.offset();
                    let contents = format!(
                        "It's a new day.\nLocal datetime ({}): {}\nUTC datetime: {}\n",
                        local_tz,
                        now.format("%Y-%m-%d %H:%M:%S"),
                        utc_now.format("%Y-%m-%d %H:%M:%S"),
                    );
                    outln!(io);
                    outln!(io, "🕛🕛🕛");
                    outln!(io);
                    out!(io, "{}", contents);
                    session::session_history_add_user_text_entry(
                        &contents,
                        &mut session,
                        bpe_tokenizer,
                        (is_task_mode_step, db::LogEntryRetentionPolicy::None),
                        None,
                        true,
                        None,
                    );
                }
            }
        }

        //
        // REPL Eval/Print Commands
        //
        cmd = preprocess_cmd(&io.out, cmd, &cfg.haivars);
        // Record to capture any stdout output from commands into a message.
        io.record_on();
        let cmd_result = cmd_processor::process_cmd(
            io,
            config_path_override,
            &mut session,
            &mut cfg,
            db.clone(),
            asset_blob_cache.clone(),
            update_asset_tx.clone(),
            ctrlc_handler,
            bpe_tokenizer,
            &api_client,
            &cmd,
            &mut cmd_input,
            force_yes,
            debug,
        )
        .await;
        let transcript = io.transcript_with(false);
        io.clear();
        io.record_off();

        if cmd_result.error {
            session.cmd_queue.lock().await.fail_current();
        }
        if !cmd_result.new_cmds.is_empty() {
            session
                .cmd_queue
                .lock()
                .await
                .push_cmds(cmd_result.new_cmds, cmd_result.new_cmds_cascade_error);
        }
        if !cmd_result.new_temp_files.is_empty() {
            for new_temp_file in cmd_result.new_temp_files.into_iter() {
                session.temp_files.push((new_temp_file, is_task_mode_step));
            }
        }
        if !cmd_result.new_masked_strings.is_empty() {
            for new_masked_string in cmd_result.new_masked_strings.into_iter() {
                session.masked_strings.push(new_masked_string);
            }
        }
        if cmd_result.purge_cmd_queue {
            session.cmd_queue.lock().await.clear();
        }
        if !cmd_result.toolbox_add.is_empty() {
            for toolbox_add in cmd_result.toolbox_add.into_iter() {
                session
                    .toolbox
                    .add_tool(toolbox_add.tool, toolbox_add.user_confirmation);
            }
        }
        if !cmd_result.toolbox_remove.is_empty() {
            for tool_to_remove in cmd_result.toolbox_remove.into_iter() {
                session.toolbox.remove_tool(&tool_to_remove);
            }
        }
        if cmd_result.toolbox_clear {
            session.toolbox.clear();
        }

        match cmd_result.next {
            cmd_processor::ProcessCmdNext::Break | cmd_processor::ProcessCmdNext::Loop
                if !shortcut_skip_history =>
            {
                let mut parent_entry_uuid = None;
                if !cmd_input.input.is_empty() && !cmd_result.discard_cmd_and_output {
                    let (entry_uuid, _token_count) = if transcript.is_empty() {
                        session::session_history_add_user_text_entry(
                            &cmd_input.input,
                            &mut session,
                            bpe_tokenizer,
                            (is_task_mode_step, cmd_result.retention_policy),
                            Some(cmd_input.source.clone()),
                            true,
                            None,
                        )
                    } else {
                        session::session_history_add_user_cmd_and_reply_entries(
                            &cmd_input.input,
                            &transcript,
                            &mut session,
                            bpe_tokenizer,
                            (is_task_mode_step, cmd_result.retention_policy),
                            Some(cmd_input.source.clone()),
                            true,
                        )
                    };
                    parent_entry_uuid = Some(entry_uuid);
                }
                for history_entry in cmd_result.history_entries {
                    match history_entry {
                        cmd_processor::HistoryEntry::UserText(text) => {
                            session::session_history_add_user_text_entry(
                                &text,
                                &mut session,
                                bpe_tokenizer,
                                (is_task_mode_step, cmd_result.retention_policy),
                                None,
                                cmd_result.history_entries_visible,
                                parent_entry_uuid.clone(),
                            );
                        }
                        cmd_processor::HistoryEntry::UserImage(b64, hq, dim) => {
                            session::session_history_add_user_image_entry(
                                &b64,
                                &mut session,
                                (is_task_mode_step, cmd_result.retention_policy),
                                hq,
                                dim,
                                None,
                                cmd_result.history_entries_visible,
                                parent_entry_uuid.clone(),
                            );
                        }
                        cmd_processor::HistoryEntry::AssistantText(text, ai_model) => {
                            session::session_history_add_assistant_text_entry(
                                &text,
                                &mut session,
                                bpe_tokenizer,
                                (is_task_mode_step, cmd_result.retention_policy),
                                ai_model.as_ref(),
                            );
                        }
                    }
                }
            }
            _ => {}
        }

        let (prompt, cache) = match cmd_result.next {
            cmd_processor::ProcessCmdNext::Break => {
                break;
            }
            cmd_processor::ProcessCmdNext::Loop => {
                if exit_when_done && session.cmd_queue.lock().await.is_empty() {
                    if mute_all_but_final_output && !transcript.is_empty() {
                        // Re-enable printing if we're in hai-bye mode and
                        // there is no final LLM prompting. Treat the output of
                        // this final command as the final printable output.
                        io.unmute();
                        out!(io, "{}", transcript);
                    }
                    wrapup_and_cleanup(&session, update_asset_tx).await;
                    return Ok(if cmd_result.error { 1 } else { 0 });
                };
                continue;
            }
            cmd_processor::ProcessCmdNext::PromptAi(prompt, cache) => (prompt, cache),
        };

        //
        // Preflight checks
        //

        // Check model supports tools (if necessary)
        if let cmd::Cmd::Tool(_) = cmd
            && !config::get_ai_model_capability(&session.ai).tool
        {
            errorln!(io, "model does not support tools");
            continue;
        }

        // Check api-key for ai provider is set (prints error msg to stderr)
        if !matches!(session.use_hai_router, HaiRouterState::On)
            && !config::check_api_key(&io.out, &session.ai, &cfg, true)
        {
            continue;
        }

        //
        // REPL Eval/Print Prompt for AI
        //

        let force_tool_api_name = if let cmd::Cmd::Tool(tool_cmd) = &cmd {
            session
                .toolbox
                .add_tool(tool_cmd.tool.clone(), tool_cmd.user_confirmation);
            if tool_cmd.temporary {
                session.toolbox.mark_temporary(&tool_cmd.tool);
            }
            Some(tool_schema::get_tool_name_for_api(&tool_cmd.tool))
        } else {
            None
        };

        //
        // Parse prompt for images
        // - Prints errors to stderr
        //

        let (msg_content, tokens) = chat::prompt_to_chat_message_content(
            &io.out,
            bpe_tokenizer,
            &session.ai,
            &prompt,
            !feature::access::is_unrestricted(session.access.as_ref()),
        )
        .await;

        //
        // Append user-input to message history
        //
        session.input_tokens += tokens;
        session.history.push(db::LogEntry {
            uuid: Uuid::now_v7().to_string(),
            ts: chrono::Local::now(),
            message: chat::Message {
                role: chat::MessageRole::User,
                content: msg_content,
                tool_calls: None,
                tool_call_id: None,
            },
            tokens,
            retention_policy: (is_task_mode_step, db::LogEntryRetentionPolicy::None),
            model: None,
            cmd_source: Some(cmd_input.source.clone()),
            visible: true,
            result_of: None,
            reported_usage: None,
            cost: None,
        });

        loop {
            outln!(io);
            if io.is_terminal() {
                let was_recording = io.record_off();
                outln!(io, "{}", "↓↓↓".truecolor(128, 128, 128));
                io.record_set(was_recording);
            } else {
                outln!(io, "{}", "↓↓↓");
            }
            outln!(io);

            if session.cmd_queue.lock().await.is_empty() && mute_all_but_final_output {
                // Re-enable printing for the AI response if we're in hai-bye mode and
                // we've printed all but the last command.
                io.unmute();
            }

            //
            // Prompt AI
            //

            // Send full history to AI
            let msg_history: Vec<chat::Message> = session
                .history
                .clone()
                .into_iter()
                .map(|log_entry| log_entry.message)
                .collect();

            let ((ai_responses, reported_usage), from_cache) =
                if let Some((ref task_fqn, ref task_key, step_index)) = task_step_signature {
                    let ai_responses_from_cache = if cache {
                        // An error deserializing is likely due to a change
                        // in format due to a version update. Assume that
                        // the cache value will be updated to a compatible
                        // schema once the user enters a new value.
                        db::get_task_step_cache(
                            &*db.lock().await,
                            session
                                .account
                                .as_ref()
                                .map(|a| a.username.as_str())
                                .unwrap_or(""),
                            task_fqn,
                            task_key.as_deref(),
                            step_index,
                            &prompt,
                        )
                        .and_then(|cached_serialized_output| {
                            serde_json::from_str::<Vec<chat::ChatCompletionResponse>>(
                                &cached_serialized_output,
                            )
                            .ok()
                        })
                    } else {
                        None
                    };
                    if let Some(ai_responses_from_cache) = ai_responses_from_cache {
                        // If from cache, mark it as having no reported usage.
                        ((ai_responses_from_cache, None), true)
                    } else {
                        if task_step_requires_user_confirmation && !force_yes {
                            // If we're initializing a task, it's critical that we ask the
                            // user for confirmation. Otherwise, a destructive command could
                            // be hidden in a task.
                            let answer = io
                                .query(&crate::io::Query::confirm("Prompt AI the above? y/[n]:"))
                                .into_option()
                                .unwrap_or_default();
                            let answered_yes = answer.starts_with('y');
                            if !answered_yes {
                                outln!(io, "USER CANCELLED PROMPT. TASK MAY MALFUNCTION.");
                                break;
                            }
                            outln!(io);
                        }
                        (
                            prompt_ai(
                                &io,
                                &msg_history,
                                &masked_strings,
                                &mut session,
                                &cfg,
                                ctrlc_handler,
                                force_tool_api_name.clone(),
                                debug,
                            )
                            .await,
                            false,
                        )
                    }
                } else {
                    (
                        prompt_ai(
                            &io,
                            &msg_history,
                            &masked_strings,
                            &mut session,
                            &cfg,
                            ctrlc_handler,
                            force_tool_api_name.clone(),
                            debug,
                        )
                        .await,
                        false,
                    )
                };

            if from_cache {
                if let Some((ref task_fqn, _, _)) = task_step_signature {
                    let was_recording = io.record_off();
                    outln!(
                        io,
                        "[Retrieved from cache; `/task-forget {task_fqn}` to prompt again]"
                    );
                    io.record_set(was_recording);
                }
                // Because it's from the cache, the response is not yet on the screen.
                for ai_response in &ai_responses {
                    match ai_response {
                        chat::ChatCompletionResponse::Message { text } => {
                            outln!(io, "{}", text);
                        }
                        chat::ChatCompletionResponse::Tool {
                            tool_id,
                            tool_name,
                            arg,
                            ..
                        } => {
                            // Since the tool response is saved raw in the history,
                            // use the JsonObjectAccumulator to process and print
                            // the response in the same user-friendly way as done
                            // in the AI providers.
                            let mut json_obj_acc = ai_provider::util::JsonObjectAccumulator::new(
                                tool_id.clone(),
                                tool_name.clone(),
                                tool_schema::get_syntax_highlighter_token_from_tool_name(tool_name),
                                masked_strings.clone(),
                            );
                            json_obj_acc.acc(arg, &io.out);
                            json_obj_acc.end(&io.out);
                        }
                    };
                }
            } else if cache && let Some((task_fqn, task_key, step_index)) = &task_step_signature {
                db::set_task_step_cache(
                    &*db.lock().await,
                    session
                        .account
                        .as_ref()
                        .map(|a| a.username.as_str())
                        .unwrap_or(""),
                    task_fqn,
                    task_key.as_deref(),
                    *step_index,
                    &prompt,
                    &serde_json::to_string(&ai_responses).unwrap(),
                )
            }

            let mut tool_id_to_entry_uuid_map: HashMap<String, String> = HashMap::new();

            // New log entry for assistant response
            let assistant_msg_uuid = Uuid::now_v7().to_string();
            let mut assistant_msg_content: Vec<chat::MessageContent> = vec![];
            let mut assistant_msg_tool_calls: Vec<chat::ToolCall> = vec![];
            let mut assistant_msg_tokens = 0;

            for ai_response in &ai_responses {
                //
                // Bookkeeping
                //

                // Increment `input_tokens` b/c the AI output will be part of the next input
                assistant_msg_tokens += match ai_response {
                    chat::ChatCompletionResponse::Message { text } => {
                        bpe_tokenizer.encode_with_special_tokens(text).len() as u32
                    }
                    chat::ChatCompletionResponse::Tool { arg, .. } => {
                        bpe_tokenizer.encode_with_special_tokens(arg).len() as u32
                    }
                };

                // Append AI's response to history
                match ai_response {
                    chat::ChatCompletionResponse::Message { text } => {
                        assistant_msg_content
                            .push(chat::MessageContent::Text { text: text.clone() });
                    }
                    chat::ChatCompletionResponse::Tool {
                        tool_id,
                        tool_name,
                        arg,
                    } => {
                        tool_id_to_entry_uuid_map
                            .insert(tool_id.clone(), assistant_msg_uuid.clone());
                        assistant_msg_tool_calls.push(chat::ToolCall {
                            id: tool_id.clone(),
                            type_: "function".to_string(),
                            function: chat::Function {
                                name: tool_name.to_owned(),
                                arguments: arg.clone(),
                            },
                        });
                    }
                }
            }

            let ts = chrono::Local::now();
            session.input_tokens += assistant_msg_tokens;
            let cost = if let Some(reported_usage) = reported_usage
                && let Some(model_pricing) =
                    crate::feature::model_pricing::get_ai_model_pricing(&session.ai)
            {
                Some(model_pricing.cost_mills(&reported_usage, ts.with_timezone(&chrono::Utc)))
            } else {
                None
            };
            session.history.push(db::LogEntry {
                uuid: assistant_msg_uuid,
                ts,
                message: chat::Message {
                    role: chat::MessageRole::Assistant,
                    content: assistant_msg_content,
                    tool_calls: if assistant_msg_tool_calls.is_empty() {
                        None
                    } else {
                        Some(assistant_msg_tool_calls)
                    },
                    tool_call_id: None,
                },
                tokens,
                retention_policy: (is_task_mode_step, db::LogEntryRetentionPolicy::None),
                model: Some(config::ai_model_to_string(&session.ai)),
                cmd_source: None,
                visible: true,
                result_of: None,
                reported_usage,
                cost,
            });

            //
            // Execute optional tool
            //
            let mut ai_follow_up_requested = None;
            for ai_response in &ai_responses {
                if let chat::ChatCompletionResponse::Tool {
                    tool_id,
                    tool_name,
                    arg,
                } = &ai_response
                {
                    let Some(toolbox_tool_policy) = session.toolbox.get_tool_by_api_name(tool_name)
                    else {
                        errorln!(io, "tool not found in toolbox: {}", tool_name);
                        continue;
                    };

                    outln!(io);
                    if io.is_terminal() {
                        println!("{}", "⚙ ⚙ ⚙".white().on_black());
                        io.record_out("⚙ ⚙ ⚙");
                    } else {
                        outln!(io, "⚙ ⚙ ⚙");
                    }
                    outln!(io);

                    // The tools that don't need user-confirmation are those that
                    // don't have destructive potential. !fn-py only assigns a
                    // function but does not execute it. !clip can be abused but
                    // it's more of a nuisance. Also, the prompting of the AI may
                    // still require user confirmation.
                    let tool_needs_user_confirmation = !matches!(
                        toolbox_tool_policy.tool,
                        tool::Tool::FnDef(_) | tool::Tool::CopyToClipboard,
                    );
                    // If the tool is a no-op, then it doesn't need user confirmation.
                    let tool_noops = match &toolbox_tool_policy.tool {
                        tool::Tool::HaiRepl => {
                            if let Ok(hai_repl_arg) =
                                serde_json::from_str::<tool::ToolHaiReplArg>(arg)
                            {
                                hai_repl_arg.cmds.is_empty()
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };

                    let user_confirmed_tool_execute = if !force_yes
                        && !tool_noops
                        && tool_needs_user_confirmation
                        && (cfg.tool_confirm
                            || toolbox_tool_policy.user_confirmation
                            || task_step_requires_user_confirmation)
                    {
                        let answer = io
                            .query(&crate::io::Query::confirm("Execute? y/[n]:"))
                            .into_option()
                            .unwrap_or_default();
                        let answered_yes = answer.starts_with('y');
                        if !answered_yes {
                            let error_text = format!("USER CANCELLED TOOL: Execute? {}", answer);
                            let tokens =
                                bpe_tokenizer.encode_with_special_tokens(&error_text).len() as u32;
                            session.input_tokens += tokens;
                            session.history.push(db::LogEntry {
                                uuid: Uuid::now_v7().to_string(),
                                ts: chrono::Local::now(),
                                message: chat::Message {
                                    role: chat::MessageRole::Tool,
                                    content: vec![chat::MessageContent::Text { text: error_text }],
                                    tool_calls: None,
                                    tool_call_id: Some(tool_id.clone()),
                                },
                                tokens,
                                retention_policy: (
                                    is_task_mode_step,
                                    db::LogEntryRetentionPolicy::None,
                                ),
                                model: None,
                                cmd_source: None,
                                visible: true,
                                result_of: tool_id_to_entry_uuid_map.get(tool_id).cloned(),
                                reported_usage: None,
                                cost: None,
                            });
                        }
                        answered_yes
                    } else {
                        true
                    };

                    if user_confirmed_tool_execute {
                        // Use an AtomicBool since it's lock-free and cannot
                        // deadlock in the signal handler.
                        let interrupted = Arc::new(AtomicBool::new(false));
                        let tool_exec_handler_id = ctrlc_handler.add_handler({
                            let interrupted_clone = interrupted.clone();
                            move || {
                                // Don't use `out` because of the risk of
                                // deadlock.
                                interrupted_clone.store(true, Ordering::SeqCst);
                            }
                        });
                        let _section_guard = io.section_begin(SectionKind::ToolOutput {
                            index: session.history.len() as u32,
                            tool_id: tool_id.clone(),
                        });
                        let (mut output_text, follow_up) =
                            if matches!(toolbox_tool_policy.tool, tool::Tool::HaiRepl) {
                                let mut cmd_queue = session.cmd_queue.lock().await;
                                match tool::execute_hai_repl_tool(
                                    &io.out,
                                    &toolbox_tool_policy.tool,
                                    arg,
                                    Some(cmd_registry::Who::Llm),
                                ) {
                                    Ok((output_text, new_cmds)) => {
                                        cmd_queue.push_cmds(new_cmds, false);
                                        (output_text, None)
                                    }
                                    Err(e) => {
                                        let err_text =
                                            format!("error executing hai-repl tool: {}", e);
                                        outln!(io, "{}", err_text);
                                        (err_text, None)
                                    }
                                }
                            } else if let tool::Tool::FnDef(fn_tool) = &toolbox_tool_policy.tool {
                                let ai_defined_tool_name = if let Some(name) = fn_tool.name.as_ref()
                                    && !session.fn_json_defs.contains_key(&format!("f_{}", name))
                                {
                                    // If name already in use, replaces.
                                    // This makes iteration easier.
                                    format!("f_{}", name)
                                } else {
                                    // Get first free name
                                    let mut i = session.ai_defined_fns.len();
                                    loop {
                                        let test_name = format!("f{}", i);
                                        if !session.ai_defined_fns.contains_key(&test_name) {
                                            break test_name;
                                        }
                                        i += 1;
                                    }
                                };
                                match tool::extract_ai_defined_fn_def(arg) {
                                    Ok(fn_def) => {
                                        session.add_ai_defined_fn(
                                            &ai_defined_tool_name,
                                            &fn_def,
                                            fn_tool.clone(),
                                            is_task_mode_step,
                                        );
                                        let output_text =
                                            format!("Stored as command: /{}", ai_defined_tool_name);
                                        outln!(io, "{}", output_text);
                                        (output_text, None)
                                    }
                                    Err(e) => {
                                        let err_text = format!("error extracting function: {}", e);
                                        outln!(io, "{}", err_text);
                                        (err_text, None)
                                    }
                                }
                            } else if let tool::Tool::FnExec(name) = &toolbox_tool_policy.tool {
                                // Validate structure
                                if let Some((fn_arg_schema, fn_result_schema, _, _)) =
                                    session.fn_json_defs.get(name)
                                {
                                    // Perform validation or other operations with `structured_tool` here
                                    match jsonschema::validator_for(fn_arg_schema) {
                                        Ok(validator) => {
                                            match serde_json::from_str::<serde_json::Value>(&arg) {
                                                Ok(mut arg_json) => {
                                                    if let Some(error) =
                                                        validator.iter_errors(&arg_json).next()
                                                    {
                                                        let err_text = format!(
                                                            "Error at '{}': {}",
                                                            error.instance_path(),
                                                            error
                                                        );
                                                        errorln!(io, "{}", err_text);
                                                        (err_text, None)
                                                    } else {
                                                        let follow_up: Option<String> = arg_json
                                                            .as_object_mut()
                                                            .and_then(|o| o.remove("_continue"))
                                                            .and_then(|v| match v {
                                                                serde_json::Value::String(s) => {
                                                                    Some(s)
                                                                }
                                                                _ => None,
                                                            });

                                                        let fn_name = name[2..].to_string();
                                                        let fn_arg =
                                                            serde_json::to_string(&arg_json)
                                                                .expect("failed to re-serialize");

                                                        let apply_result = io.apply(
                                                            &fn_name,
                                                            &fn_arg,
                                                            fn_result_schema.is_some(),
                                                        );
                                                        let mut tool_output =
                                                            format!("{}({})", fn_name, fn_arg);
                                                        match apply_result {
                                                            Ok(None) => {
                                                                // No result expected
                                                            }
                                                            Ok(Some(r)) => {
                                                                tool_output.push_str("\n");
                                                                tool_output.push_str(&r);
                                                            }
                                                            Err(e) => {
                                                                tool_output.push_str("\n");
                                                                tool_output.push_str(&format!(
                                                                    "error: {}",
                                                                    e
                                                                ));
                                                            }
                                                        }
                                                        (tool_output, follow_up)
                                                    }
                                                }
                                                Err(_) => {
                                                    let err_text = format!("invalid JSON: {}", arg);
                                                    errorln!(io, "{}", err_text);
                                                    (err_text, None)
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let err_text =
                                                format!("Unexpected invalid schema: {}", e);
                                            errorln!(io, "{}", err_text);
                                            (err_text, None)
                                        }
                                    }
                                } else {
                                    let err_text = format!("Structured tool not found: {}", name);
                                    errorln!(io, "{}", err_text);
                                    (err_text, None)
                                }
                            } else if matches!(toolbox_tool_policy.tool, tool::Tool::Html) {
                                match feature::html_tool::execute_html_tool(
                                    &io,
                                    &mut session,
                                    is_task_mode_step,
                                    arg,
                                )
                                .await
                                {
                                    Ok(temp_file_path) => {
                                        let output_text = format!("Updated {}", temp_file_path);
                                        outln!(io, "{}", output_text);
                                        (output_text, None)
                                    }
                                    Err(e) => {
                                        let err_text = format!("error executing HTML tool: {}", e);
                                        outln!(io, "{}", err_text);
                                        (err_text, None)
                                    }
                                }
                            } else {
                                match tool::execute_shell_based_tool(
                                    &io.out,
                                    &toolbox_tool_policy.tool,
                                    arg,
                                    &session.shell,
                                    Some(&session.get_shell_exec_env_vars()),
                                )
                                .await
                                {
                                    Ok((output_text, follow_up)) => (output_text, follow_up),
                                    Err(e) => {
                                        let err_text = format!("error executing tool: {}", e);
                                        outln!(io, "{}", err_text);
                                        (err_text, None)
                                    }
                                }
                            };
                        if ai_follow_up_requested.is_none() {
                            ai_follow_up_requested = follow_up;
                        }
                        ctrlc_handler.remove_handler(tool_exec_handler_id);
                        if interrupted.load(Ordering::SeqCst) {
                            // NOTE: Recordings are not used here, so ^C isn't
                            // added to records.
                            if !io.is_terminal() {
                                // If over websockets, emulate the ^C interrupt.
                                out!(io, "^C");
                            }
                            outln!(io, "Tool Interrupted");
                            output_text.push_str("^CTool Interrupted");
                        }
                        // Increment tokens because the tool output will be part of
                        // the next message's input.
                        let tokens =
                            bpe_tokenizer.encode_with_special_tokens(&output_text).len() as u32;
                        session.input_tokens += tokens;
                        session.history.push(db::LogEntry {
                            uuid: Uuid::now_v7().to_string(),
                            ts: chrono::Local::now(),
                            message: chat::Message {
                                role: chat::MessageRole::Tool,
                                content: vec![chat::MessageContent::Text { text: output_text }],
                                tool_calls: None,
                                tool_call_id: Some(tool_id.clone()),
                            },
                            tokens,
                            retention_policy: (
                                is_task_mode_step,
                                db::LogEntryRetentionPolicy::None,
                            ),
                            model: None,
                            cmd_source: None,
                            visible: true,
                            result_of: tool_id_to_entry_uuid_map.get(tool_id).cloned(),
                            reported_usage: None,
                            cost: None,
                        });
                    }
                }
            }

            session.toolbox.clear_temporary();

            if exit_when_done && session.cmd_queue.lock().await.is_empty() {
                wrapup_and_cleanup(&session, update_asset_tx).await;
                return Ok(0);
            };

            outln!(io);
            if io.is_terminal() {
                let was_recording = io.record_off();
                outln!(io, "{}", "---".truecolor(128, 128, 128));
                io.record_set(was_recording);
            } else {
                outln!(io, "{}", "---");
            }
            outln!(io);
            if let Some(follow_up) = ai_follow_up_requested {
                outln!(io, "{}", follow_up);
                let user_backwards_compat_follow_up_msg = "Go on";
                let tokens = bpe_tokenizer
                    .encode_with_special_tokens(&user_backwards_compat_follow_up_msg)
                    .len() as u32;
                session.input_tokens += tokens;
                session.history.push(db::LogEntry {
                    uuid: Uuid::now_v7().to_string(),
                    ts: chrono::Local::now(),
                    message: chat::Message {
                        role: chat::MessageRole::User,
                        content: vec![chat::MessageContent::Text {
                            text: user_backwards_compat_follow_up_msg.to_string(),
                        }],
                        tool_calls: None,
                        tool_call_id: None,
                    },
                    tokens,
                    retention_policy: (is_task_mode_step, db::LogEntryRetentionPolicy::None),
                    model: None,
                    cmd_source: Some(session::CmdSource::Agentic),
                    visible: true,
                    result_of: None,
                    reported_usage: None,
                    cost: None,
                });
            } else {
                break;
            }
        }
    }

    if !exit_when_done {
        feature::chat_store::save_chat_to_db(&session, db).await;
    }

    wrapup_and_cleanup(&session, update_asset_tx).await;

    Ok(0)
}

// --

/// Handle end-of-input (reedline CtrlD or `Answer::Eof` from a kernel
/// client). Returns the synthetic command to run, or `None` to break the
/// REPL loop.
fn on_eof(session: &SessionState, io: &Io) -> Option<session::CmdInput> {
    if matches!(session.repl_mode, ReplMode::Task(..)) {
        Some(session::CmdInput::internal_printed(
            "/task-end".to_string(),
            Some(crate::cmd_registry::Who::User),
        ))
    } else {
        outln!(io, "バイバイ！");
        None
    }
}

// --

async fn wrapup_and_cleanup(
    session: &SessionState,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
) {
    // IMPORTANT: Because asset writes are committed asynchronously to make
    // the REPL more responsive, it's important to flush remaining writes
    // before exit. Otherwise, there may be lost data and/or corrupted assets.
    asset_async_writer::flush_asset_updates(&update_asset_tx).await;
    if matches!(session.repl_mode, ReplMode::Task(_, _, _)) {
        term::window_title_reset();
    }
}

// --

/// Prints step (a REPL command from a source such as a task-step, bye-step, or
/// hai-tool-step) with appropriate syntax highlighting and accent color.
fn print_step(
    io: &Io,
    cmd_registry: &cmd_registry::Registry,
    name: &str,
    sub_index: u32,
    input: &str,
    masked_strings: &Vec<String>,
) {
    let mut masked_input = input.to_string();
    for masked_string in masked_strings {
        let mask = "*".repeat(masked_string.len());
        masked_input = masked_input.replace(masked_string, &mask);
    }

    let step_badge = format!("{}{{{}}}:", name, sub_index);

    let _section_guard = io.section_begin(SectionKind::Step {
        sub_index,
        name: name.to_string(),
    });
    if cmd::get_cmds_with_markdown_body_re().is_match(input) {
        if io.is_terminal() {
            // Using print! instead of out! here so that colored output isn't
            // sent to the backend.
            print!("{} ", step_badge.black().on_white());
            io.record_out(&format!("{} ", step_badge));
        } else if !io.is_section_aware() {
            out!(io, "{} ", step_badge);
        }
        crate::feature::chat_store::print_user_input(io, cmd_registry, input);
    } else {
        if io.is_terminal() {
            println!("{} {}", step_badge.black().on_white(), &masked_input);
            io.record_out(&format!("{} {}", step_badge, &masked_input));
        } else if io.is_section_aware() {
            outln!(io, "{}", &masked_input);
        } else {
            outln!(io, "{} {}", step_badge, &masked_input);
        }
    }
}

fn print_internal_cmd_input(
    io: &Io,
    cmd_registry: &cmd_registry::Registry,
    input: &str,
    masked_strings: &Vec<String>,
) {
    let mut masked_input = input.to_string();
    for masked_string in masked_strings {
        let mask = "*".repeat(masked_string.len());
        masked_input = masked_input.replace(masked_string, &mask);
    }
    if cmd::get_cmds_with_markdown_body_re().is_match(input) {
        let parsed_cmd = cmd::parse_user_input(&cmd_registry, None, input);
        // For prep & pin, we print the message w/o the command prefix.
        let (message, color) = if let Ok(cmd::Cmd::Pin(cmd::PinCmd { accent, message }))
        | Ok(cmd::Cmd::Prep(cmd::PrepCmd { accent, message })) =
            parsed_cmd.as_ref()
        {
            (
                message,
                match accent {
                    Some(cmd::Accent::Danger) => Some((128, 0, 0)),
                    Some(cmd::Accent::Warn) => Some((153, 102, 0)),
                    Some(cmd::Accent::Info) => Some((0, 51, 102)),
                    Some(cmd::Accent::Success) => Some((0, 102, 51)),
                    _ => None,
                },
            )
        } else {
            (&masked_input, None)
        };
        let lang = if matches!(
            parsed_cmd,
            Ok(cmd::Cmd::Pin(_))
                | Ok(cmd::Cmd::Prep(_))
                | Ok(cmd::Cmd::Prompt(_))
                | Ok(cmd::Cmd::SystemPrompt(_))
        ) {
            Some("markdown")
        } else {
            Some(term_color::HAIREPL_LANG_TOKEN)
        };
        term_color::print_multi_lang_syntax_highlighting(&io.out, &message, &color, lang);
        outln!(io);
    } else {
        if io.is_terminal() {
            println!("{}", &masked_input);
            io.record_out(&format!("{}", &masked_input));
        } else {
            outln!(io, "{}", &masked_input);
        }
    }
}

// --

async fn get_toolbox_strings_and_tool_schema_input_tokens(
    io: &Io,
    session: &SessionState,
    tokenizer: Arc<Mutex<Option<tiktoken_rs::CoreBPE>>>,
) -> (Vec<String>, u32) {
    let mut tool_schema_input_tokens = 0;
    let mut tool_names = vec![];
    for twp in &session.toolbox.tools {
        // We need the tokenizer to be available to calculate the number of
        // tokens the tool schema will consume. Since the tokenizer is loaded
        // lazily, we block further progress until the tokenizer has been
        // loaded.
        {
            let tokenizer_locked = tokenizer.lock().await;
            if tokenizer_locked.is_none() {
                drop(tokenizer_locked);
                while tokenizer.lock().await.is_none() {
                    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
                }
            }
        }
        let tokenizer_locked = tokenizer.lock().await;
        let bpe_tokenizer = tokenizer_locked.as_ref().unwrap();
        let schema_key_name = if matches!(session.ai, config::AiModel::Anthropic(_)) {
            "input_schema"
        } else {
            "parameters"
        };
        let tool_schema = tool_schema::get_tool_schema(
            &io,
            &session.cmd_registry,
            &session.fn_json_defs,
            &twp.tool,
            schema_key_name,
            &session.shell,
            session.agentic,
            matches!(session.ai, config::AiModel::Anthropic(_)),
        );
        let tool_schema_str =
            serde_json::to_string(&tool_schema).expect("Failed to serialize tool schema");
        tool_schema_input_tokens += bpe_tokenizer
            .encode_with_special_tokens(&tool_schema_str)
            .len() as u32;
        tool_names.push(tool::tool_to_bang_cmd(&twp.tool, twp.user_confirmation));
    }
    (tool_names, tool_schema_input_tokens)
}

// --

/// Replace haivars in specific parts of specific commands.
///
/// For now, this only replaces haivars in shell-exec-with-{file,stdin} tool in
/// both the shell-cmd and prompt, which includes the shell-cmd redundantly.
fn preprocess_cmd(out: &Out, cmd: cmd::Cmd, haivars: &HashMap<String, String>) -> cmd::Cmd {
    // Replace variables in the custom command itself for tool execution.
    let tool = match cmd.clone() {
        cmd::Cmd::Tool(cmd::ToolCmd {
            tool: tool::Tool::ShellExecWithFile(shell_cmd, ext),
            ..
        }) => tool::Tool::ShellExecWithFile(
            feature::haivar::replace_haivars(out, &shell_cmd, haivars),
            ext,
        ),
        cmd::Cmd::Tool(cmd::ToolCmd {
            tool: tool::Tool::ShellExecWithStdin(shell_cmd),
            ..
        }) => tool::Tool::ShellExecWithStdin(feature::haivar::replace_haivars(
            out, &shell_cmd, haivars,
        )),
        _ => return cmd,
    };
    if let cmd::Cmd::Tool(cmd::ToolCmd {
        tool: tool::Tool::ShellExecWithFile(_, _) | tool::Tool::ShellExecWithStdin(_),
        prompt,
        user_confirmation,
        temporary,
        cache,
    }) = cmd
    {
        cmd::Cmd::Tool(cmd::ToolCmd {
            tool,
            // Replace vars in the recorded input because the unexpanded
            // vars are sometimes too opaque for the AI to understand.
            prompt: feature::haivar::replace_haivars(out, &prompt, haivars),
            user_confirmation,
            temporary,
            cache,
        })
    } else {
        cmd
    }
}

// --

/// Prompts the AI.
///
/// Responsible for preparing necessary input before passing it along to the AI
/// provider that handles the currently selected AI model.
///
/// If the hai-router rejects the request because the account needs funds, the
/// hai-router is disabled for the session. If the user has an API key
/// configured for the model's provider, the prompt is re-issued directly to
/// the provider.
pub async fn prompt_ai(
    io: &Io,
    msg_history: &[chat::Message],
    masked_strings: &Vec<String>,
    session: &mut SessionState,
    cfg: &config::Config,
    ctrlc_handler: &mut ctrlc_handler::CtrlcHandler,
    force_tool_api_name: Option<String>,
    debug: bool,
) -> (
    Vec<ChatCompletionResponse>,
    Option<crate::ai_provider::usage::TokenUsage>,
) {
    let _section_guard = io.section_begin(SectionKind::AssistantMsg {
        index: session.history.len() as u32,
        model: Some(config::ai_model_to_string(&session.ai)),
    });
    let mut retried = false;
    loop {
        let res = prompt_ai_once(
            io,
            msg_history,
            masked_strings,
            session,
            cfg,
            ctrlc_handler,
            force_tool_api_name.clone(),
            debug,
        )
        .await;
        match res {
            Ok(provider_response) => {
                if let Some(usage) = provider_response.usage {
                    tracing::debug!(?usage, "ai provider token usage");
                }
                return (provider_response.responses, provider_response.usage);
            }
            Err(PromptAiOnceError::AlreadyReported) => return (vec![], None),
            Err(PromptAiOnceError::Provider {
                err,
                used_hai_router,
            }) => {
                errorln!(io, "ai provider: {}", err);
                if used_hai_router
                    && err
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("402 payment required")
                {
                    warnln!(
                        io,
                        "hai account needs funds, disabling hai-router for this session; to make permanent, use `/hai-router off`"
                    );
                    session::hai_router_set(session, false);
                    if !retried {
                        let provider = config::api_key_provider(&session.ai).unwrap_or("");
                        if config::check_api_key(&io.out, &session.ai, cfg, false) {
                            infoln!(io, "Retrying with your {} API key...", provider);
                            outln!(io, "");
                            retried = true;
                            continue;
                        } else {
                            errorln!(
                                io,
                                "To continue: add funds to your account or `/set-key {} <key>`",
                                provider
                            );
                        }
                    }
                }
                return (vec![], None);
            }
        }
    }
}

enum PromptAiOnceError {
    /// Error was already printed; nothing more to do.
    AlreadyReported,
    /// Error from the AI provider.
    Provider {
        err: Box<dyn Error>,
        used_hai_router: bool,
    },
}

/// Single attempt at prompting the AI. Does not print provider errors; that's
/// left to the caller.
#[allow(clippy::too_many_arguments)]
async fn prompt_ai_once(
    io: &Io,
    msg_history: &[chat::Message],
    masked_strings: &Vec<String>,
    session: &mut SessionState,
    cfg: &config::Config,
    ctrlc_handler: &mut ctrlc_handler::CtrlcHandler,
    force_tool_api_name: Option<String>,
    debug: bool,
) -> Result<crate::ai_provider::AiProviderResponse, PromptAiOnceError> {
    let api_base_url = get_api_base_url();
    let mut used_hai_router = false;

    let ai_provider_response = match session.ai {
        config::AiModel::OpenAi(_)
        | config::AiModel::Google(_)
        | config::AiModel::DeepSeek(_)
        | config::AiModel::Xai(_)
        | config::AiModel::LlamaCpp(_) => {
            let openai_reasoning_effort = config::openai_compat_reasoning_effort(&session.ai);
            let openai_verbosity = config::openai_compat_verbosity(&session.ai);
            let deepseek_flatten_nonuser_content =
                matches!(session.ai, config::AiModel::DeepSeek(_));
            let (base_url, api_key, provider_header) =
                if matches!(session.use_hai_router, HaiRouterState::On)
                    && config::is_ai_model_supported_by_hai_router(&session.ai)
                {
                    let api_key = if let Some(ref account) = session.account {
                        account.token.clone()
                    } else {
                        errorln!(io, "you must be logged-in to use the hai-router");
                        return Err(PromptAiOnceError::AlreadyReported);
                    };
                    let provider_header = match session.ai {
                        config::AiModel::OpenAi(_) => "openai".to_string(),
                        config::AiModel::Google(_) => "google".to_string(),
                        config::AiModel::DeepSeek(_) => "deepseek".to_string(),
                        config::AiModel::Xai(_) => "xai".to_string(),
                        _ => {
                            errorln!(io, "unexpected provider");
                            return Err(PromptAiOnceError::AlreadyReported);
                        }
                    };
                    used_hai_router = true;
                    (Some(api_base_url.deref()), api_key, Some(provider_header))
                } else {
                    match session.ai {
                        config::AiModel::OpenAi(_) => {
                            (None, config::get_openai_api_key(cfg).unwrap(), None)
                        }
                        config::AiModel::Google(_) => (
                            Some("https://generativelanguage.googleapis.com/v1beta/openai"),
                            config::get_google_api_key(cfg).unwrap(),
                            None,
                        ),
                        config::AiModel::DeepSeek(_) => (
                            Some("https://api.deepseek.com/v1"),
                            config::get_deepseek_api_key(cfg).unwrap(),
                            None,
                        ),
                        config::AiModel::Xai(_) => (
                            Some("https://api.x.ai/v1"),
                            config::get_xai_api_key(cfg).unwrap(),
                            None,
                        ),
                        config::AiModel::LlamaCpp(_) => (
                            cfg.llama_cpp
                                .as_ref()
                                .and_then(|llama_cpp| llama_cpp.base_url.as_deref())
                                .or(Some("http://127.0.0.1:8080")),
                            "null".to_string(), // No API key needed for llama.cpp
                            None,
                        ),
                        _ => {
                            errln!(io, "error: unexpected provider");
                            return Err(PromptAiOnceError::AlreadyReported);
                        }
                    }
                };

            let tool_schemas = session
                .toolbox
                .tools
                .iter()
                .map(|twp| {
                    tool_schema::get_tool_schema(
                        &io,
                        &session.cmd_registry,
                        &session.fn_json_defs,
                        &twp.tool,
                        "parameters",
                        &session.shell,
                        session.agentic,
                        false,
                    )
                })
                .collect::<Vec<_>>();

            // GPT-5+ deprecated temperature
            let temperature_deprecated = config::openai_temperature_deprecated(&session.ai);

            if config::openai_use_responses_api(&session.ai) {
                openai_responses::send_to_openai(
                    &io.out,
                    base_url,
                    &api_key,
                    provider_header,
                    config::get_ai_model_provider_name(&session.ai),
                    session.ai_temperature,
                    temperature_deprecated,
                    msg_history,
                    &tool_schemas,
                    force_tool_api_name,
                    Some(ctrlc_handler),
                    masked_strings,
                    debug,
                    openai_reasoning_effort,
                    openai_verbosity,
                    config::visible_reasoning(&session.ai),
                    session.prompt_cache,
                )
                .await
            } else {
                openai::send_to_openai(
                    &io.out,
                    base_url,
                    &api_key,
                    provider_header,
                    config::get_ai_model_provider_name(&session.ai),
                    session.ai_temperature,
                    temperature_deprecated,
                    msg_history,
                    &tool_schemas,
                    force_tool_api_name,
                    Some(ctrlc_handler),
                    masked_strings,
                    debug,
                    openai_reasoning_effort,
                    openai_verbosity,
                    config::visible_reasoning(&session.ai),
                    deepseek_flatten_nonuser_content,
                )
                .await
            }
        }
        config::AiModel::Anthropic(ref anthropic_model) => {
            let (api_url, api_key, provider_header) =
                if matches!(session.use_hai_router, HaiRouterState::On) {
                    let api_key = if let Some(ref account) = session.account {
                        account.token.clone()
                    } else {
                        errln!(io, "error: you must be logged-in to use the hai-router");
                        return Err(PromptAiOnceError::AlreadyReported);
                    };
                    used_hai_router = true;
                    (
                        Some(format!("{}/chat/completions", get_api_base_url())),
                        api_key,
                        Some("anthropic".to_string()),
                    )
                } else {
                    (None, config::get_anthropic_api_key(cfg).unwrap(), None)
                };
            let use_thinking = config::anthropic_model_use_deprecated_thinking(&anthropic_model);
            let (use_thinking46, thinking_display_summarized, use_effort) =
                config::anthropic_model_modern_opts(&anthropic_model);
            // Opus 4.7+ deprecated temperature
            let temperature_deprecated =
                config::anthropic_model_temperature_deprecated(&anthropic_model);
            let force_tool_api_name = if config::anthropic_model_cannot_force_tool(&anthropic_model)
            {
                None
            } else {
                force_tool_api_name
            };

            let tool_schemas = session
                .toolbox
                .tools
                .iter()
                .map(|twp| {
                    tool_schema::get_tool_schema(
                        &io,
                        &session.cmd_registry,
                        &session.fn_json_defs,
                        &twp.tool,
                        "input_schema",
                        &session.shell,
                        session.agentic,
                        true,
                    )
                })
                .collect::<Vec<_>>();

            let max_tokens = config::get_ai_model_max_output_tokens(&session.ai);

            anthropic::send_to_anthropic(
                &io.out,
                api_url.as_deref(),
                &api_key,
                provider_header,
                config::get_ai_model_provider_name(&session.ai),
                use_thinking,
                use_thinking46,
                thinking_display_summarized,
                use_effort,
                session.prompt_cache,
                session.ai_temperature,
                temperature_deprecated,
                max_tokens,
                msg_history,
                &tool_schemas,
                force_tool_api_name,
                Some(ctrlc_handler),
                masked_strings,
                debug,
            )
            .await
        }
        config::AiModel::Ollama(_) => {
            let tool_schemas = session
                .toolbox
                .tools
                .iter()
                .map(|twp| {
                    tool_schema::get_tool_schema(
                        &io,
                        &session.cmd_registry,
                        &session.fn_json_defs,
                        &twp.tool,
                        "parameters",
                        &session.shell,
                        session.agentic,
                        false,
                    )
                })
                .collect::<Vec<_>>();
            ollama::send_to_ollama(
                &io.out,
                cfg.ollama
                    .as_ref()
                    .and_then(|ollama| ollama.base_url.as_deref()),
                config::get_ai_model_provider_name(&session.ai),
                session.ai_temperature,
                msg_history,
                &tool_schemas,
                Some(ctrlc_handler),
                masked_strings,
                debug,
            )
            .await
        }
        config::AiModel::Void(_) => {
            void::send_to_void(
                &io.out,
                config::get_ai_model_provider_name(&session.ai),
                masked_strings,
            )
            .await
        }
    };
    ai_provider_response.map_err(|err| PromptAiOnceError::Provider {
        err,
        used_hai_router,
    })
}

/// # Returns
///
/// Latest client version if newer is available.
async fn is_client_update_available(
    io: &Io,
    db: Arc<Mutex<rusqlite::Connection>>,
) -> Option<String> {
    let db_cloned = db.clone();
    tokio::spawn(async move {
        let hai_client = mk_api_client(None);
        let client_version_res = hai_client.account_check_client_version(()).await;
        if let Ok(client_version_res) = client_version_res {
            let conn = &*db_cloned.lock().await;
            let _ = db::set_misc_entry(
                conn,
                "",
                "latest_client_version",
                &client_version_res.version,
            );
        }
    });
    match db::get_misc_entry(&*db.lock().await, "", "latest_client_version") {
        Ok(Some((latest_client_version_str, _))) => {
            let latest_client_version = semver::Version::parse(&latest_client_version_str).ok();
            let cur_client_version = semver::Version::parse(env!("CARGO_PKG_VERSION")).ok();
            if let (Some(latest), Some(current)) = (latest_client_version, cur_client_version) {
                if latest > current {
                    Some(latest_client_version_str)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Ok(_) => None,
        Err(e) => {
            errln!(io, "failed to read db: {}", e);
            None
        }
    }
}
