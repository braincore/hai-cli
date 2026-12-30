use bstr::ByteSlice;
use chrono::{DateTime, Utc};
use colored::*;
use glob::glob;
use num_format::{Locale, ToFormattedString};
use regex::Regex;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Read;
use std::process::Stdio;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::process::Command;
use tokio::sync::Mutex;
use unicode_width::UnicodeWidthStr;
use uuid::Uuid;

use crate::api::client::RequestError;
use crate::session::{
    self, HaiRouterState, ReplMode, SessionState, hai_router_set, hai_router_try_activate,
    mk_api_client,
};
use crate::{
    api::{self, client::HaiClient},
    asset_async_writer,
    asset_cache::AssetBlobCache,
    asset_editor, asset_helper, asset_reader, asset_sync, chat, clipboard, cmd, cmd_registry,
    config, ctrlc_handler,
    db::{self, LogEntryRetentionPolicy},
    feature::{
        access,
        asset_crypt::{self, KeyRecipient},
        chat_store, haivar, model_pricing, ssh,
    },
    io::Io,
    io::Out,
    loader, term, term_color, tool,
};
use crate::{errorln, infoln, out, outln, outln_as, record_outln, successln, warnln};

pub struct ProcessCmdResult {
    pub next: ProcessCmdNext,
    pub discard_cmd_and_output: bool,
    pub retention_policy: LogEntryRetentionPolicy,
    pub history_entries: Vec<HistoryEntry>,
    pub history_entries_visible: bool,
    /// New commands are added to the front of the cmd queue
    pub new_cmds: Vec<session::CmdInput>,
    pub new_cmds_cascade_error: bool,
    pub new_temp_files: Vec<tempfile::NamedTempFile>,
    pub new_masked_strings: Vec<String>,
    pub purge_cmd_queue: bool,
    pub toolbox_add: Vec<crate::tool::ToolWithPolicy>,
    pub toolbox_remove: Vec<tool::Tool>,
    pub toolbox_clear: bool,
    pub error: bool,
}

pub enum HistoryEntry {
    /// text
    UserText(String),
    /// (b64, hq, (w, h))
    UserImage(String, bool, (u32, u32)),
    /// (text, model)
    AssistantText(String, Option<config::AiModel>),
}

impl ProcessCmdResult {
    fn new(
        next: ProcessCmdNext,
        discard_cmd_and_output: bool,
        retention_policy: LogEntryRetentionPolicy,
        history_entries: Vec<HistoryEntry>,
        history_entries_visible: bool,
        new_cmds: Vec<session::CmdInput>,
        new_cmds_cascade_error: bool,
        new_temp_files: Vec<tempfile::NamedTempFile>,
        new_masked_strings: Vec<String>,
        purge_cmd_queue: bool,
        toolbox_add: Vec<crate::tool::ToolWithPolicy>,
        toolbox_remove: Vec<tool::Tool>,
        toolbox_clear: bool,
        error: bool,
    ) -> Self {
        Self {
            next,
            discard_cmd_and_output,
            retention_policy,
            history_entries,
            history_entries_visible,
            new_cmds,
            new_cmds_cascade_error,
            new_temp_files,
            new_masked_strings,
            purge_cmd_queue,
            toolbox_add,
            toolbox_remove,
            toolbox_clear,
            error,
        }
    }

    fn loop_next() -> Self {
        Self::new(
            ProcessCmdNext::Loop,
            false,
            LogEntryRetentionPolicy::None,
            vec![],
            true,
            vec![],
            false,
            vec![],
            vec![],
            false,
            vec![],
            vec![],
            false,
            false,
        )
    }

    fn break_next() -> Self {
        Self::new(
            ProcessCmdNext::Break,
            false,
            LogEntryRetentionPolicy::None,
            vec![],
            true,
            vec![],
            false,
            vec![],
            vec![],
            false,
            vec![],
            vec![],
            false,
            false,
        )
    }

    fn prompt_ai(prompt: String, cache: bool) -> Self {
        Self::new(
            ProcessCmdNext::PromptAi(prompt, cache),
            false,
            LogEntryRetentionPolicy::None,
            vec![],
            true,
            vec![],
            false,
            vec![],
            vec![],
            false,
            vec![],
            vec![],
            false,
            false,
        )
    }

    //
    // Builder methods
    //

    /// Mark the cmd and its output to be discarded.
    pub fn discard_cmd_and_output(mut self) -> Self {
        self.discard_cmd_and_output = true;
        self
    }

    /// Set the retention policy.
    pub fn with_retention_policy(mut self, policy: LogEntryRetentionPolicy) -> Self {
        self.retention_policy = policy;
        self
    }

    /// Replace the history entries.
    pub fn with_history_entries(mut self, history_entries: Vec<HistoryEntry>) -> Self {
        self.history_entries = history_entries;
        self
    }

    /// Set the visibility of the history entries.
    pub fn with_history_entries_visible(mut self, history_entries_visible: bool) -> Self {
        self.history_entries_visible = history_entries_visible;
        self
    }

    /// Replace the new commands (added to the front of the cmd queue).
    pub fn with_new_cmds(mut self, new_cmds: Vec<session::CmdInput>) -> Self {
        self.new_cmds = new_cmds;
        self
    }

    pub fn with_new_cmds_cascade_error(mut self, cascade_error: bool) -> Self {
        self.new_cmds_cascade_error = cascade_error;
        self
    }

    /// Replace the new temp files.
    pub fn with_new_temp_files(mut self, new_temp_files: Vec<tempfile::NamedTempFile>) -> Self {
        self.new_temp_files = new_temp_files;
        self
    }

    /// Replace new masked strings.
    pub fn with_new_masked_strings(mut self, new_masked_strings: Vec<String>) -> Self {
        self.new_masked_strings = new_masked_strings;
        self
    }

    pub fn with_purge_cmd_queue(mut self, purge_cmd_queue: bool) -> Self {
        self.purge_cmd_queue = purge_cmd_queue;
        self
    }

    pub fn with_toolbox_add(mut self, tool_policies: Vec<crate::tool::ToolWithPolicy>) -> Self {
        self.toolbox_add = tool_policies;
        self
    }

    pub fn with_toolbox_remove(mut self, tools: Vec<crate::tool::Tool>) -> Self {
        self.toolbox_remove = tools;
        self
    }

    pub fn with_toolbox_clear(mut self) -> Self {
        self.toolbox_clear = true;
        self
    }

    pub fn with_error(mut self, error: bool) -> Self {
        self.error = error;
        self
    }
}

#[derive(Debug)]
pub enum ProcessCmdNext {
    Loop,
    Break,
    /// (prompt, cache)
    PromptAi(String, bool),
}

const ASSET_ACCOUNT_REQ_MSG: &str =
    "You must be logged-in to use assets. Try /account-login or /account-new";

const BOT_ACCOUNT_REQ_MSG: &str = "You must be logged-in to use bots. Try /account-login";

#[allow(clippy::too_many_arguments)]
pub async fn process_cmd(
    io: &Io,
    config_path_override: Option<&str>,
    session: &mut SessionState,
    cfg: &mut config::Config,
    db: Arc<Mutex<rusqlite::Connection>>,
    asset_blob_cache: Arc<AssetBlobCache>,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    ctrlc_handler: &mut ctrlc_handler::CtrlcHandler,
    bpe_tokenizer: &tiktoken_rs::CoreBPE,
    api_client: &HaiClient,
    cmd: &cmd::Cmd,
    cmd_input: &session::CmdInput,
    force_yes: bool,
    debug: bool,
) -> ProcessCmdResult {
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

    // IMPORTANT: Because asset writes are committed asynchronously to make
    // the REPL more responsive, it's important to flush remaining writes
    // before processing follow up commands, otherwise, we lose read-after-
    // write consistency.
    asset_async_writer::flush_asset_updates(&update_asset_tx).await;

    match cmd.clone() {
        cmd::Cmd::Noop => ProcessCmdResult::loop_next().discard_cmd_and_output(),
        cmd::Cmd::Quit => {
            outln!(io, "さようなら！");
            // Don't want final message to be saved in history (the last
            // resort save in case conversation is resumed later)
            ProcessCmdResult::break_next().discard_cmd_and_output()
        }
        cmd::Cmd::Help(cmd::HelpCmd { history: _ }) => {
            outln!(
                io,
                "{}\n\n- For quick answers, just ask the LLM.\n- `/forget` to unload help from conversation.\n- For more extensive help, use: `/task hai/help`",
                cmd_registry::render_help(&session.cmd_registry, &[])
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Cd(cmd::CdCmd { path }) => {
            let path = if path.is_empty() { "~" } else { &path };
            let cd_target = shellexpand::full(path).unwrap().into_owned();
            if let Err(e) = env::set_current_dir(cd_target) {
                errorln!(io, "Failed to change directory: {}", e);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Ai(cmd::AiCmd { model }) => {
            if let Some(model_name) = model.as_deref() {
                if let Some(selected_ai_model) = config::ai_model_from_string(model_name) {
                    let ai_model_capability = config::get_ai_model_capability(&selected_ai_model);
                    if is_task_mode_step
                        && (matches!(session.use_hai_router, HaiRouterState::Off)
                            || !config::is_ai_model_supported_by_hai_router(&selected_ai_model))
                        && !config::check_api_key(&io.out, &selected_ai_model, cfg, true)
                    {
                        warnln!(
                            io,
                            "Task may behave unexpectedly or fail without requested model",
                        );
                        return ProcessCmdResult::loop_next();
                    }
                    let mut ai_model_viable = true;
                    for msg in &session.history {
                        if !ai_model_capability.tool && msg.message.tool_call_id.is_some() {
                            errorln!(
                                io,
                                "Cannot switch because target model does not support tools. Clear conversation first: /new or /reset"
                            );
                            ai_model_viable = false;
                            break;
                        }
                        for content_part in &msg.message.content {
                            if ai_model_capability.image.is_none()
                                && matches!(content_part, chat::MessageContent::ImageUrl { .. })
                            {
                                errorln!(
                                    io,
                                    "Cannot switch because target model does not support images. Clear conversation first: /new or /reset"
                                );
                                ai_model_viable = false;
                                break;
                            }
                        }
                        if !ai_model_viable {
                            break;
                        }
                    }
                    if ai_model_viable {
                        if matches!(session.use_hai_router, HaiRouterState::On)
                            && !config::is_ai_model_supported_by_hai_router(&selected_ai_model)
                        {
                            warnln!(
                                io,
                                "Disabling hai-router because it does not support {}",
                                model_name
                            );
                            session.use_hai_router = HaiRouterState::OffForModel;
                        } else if matches!(session.use_hai_router, HaiRouterState::OffForModel)
                            && config::is_ai_model_supported_by_hai_router(&selected_ai_model)
                        {
                            infoln!(
                                io,
                                "Activating hai-router because {} is supported",
                                model_name
                            );
                            session.use_hai_router = HaiRouterState::On;
                        }
                        let selected_ai_model_default_agentic =
                            config::model_default_agentic(&selected_ai_model);
                        if !session.agentic && selected_ai_model_default_agentic {
                            infoln!(
                                io,
                                "Activating agentic mode because {} is agentic by default",
                                model_name
                            );
                            session.agentic = true;
                            session.prompt_cache = true;
                        } else if session.agentic && !selected_ai_model_default_agentic {
                            warnln!(
                                io,
                                "Keeping agentic mode on (already active) even though {} is not agentic by default",
                                model_name
                            );
                        }
                        session.ai = selected_ai_model;
                    }
                } else {
                    errorln!(io, "Unknown model: {}", model_name);
                }
            }
            // For ollama, we print out the host information if it's set in the
            // user's config as it may be a source of confusion and errors.
            let host = if matches!(&session.ai, config::AiModel::Ollama(_)) {
                if let Some(ollama_base_url) = cfg
                    .ollama
                    .as_ref()
                    .and_then(|ollama| ollama.base_url.as_deref())
                {
                    format!(" ({})", ollama_base_url).to_owned()
                } else {
                    "".to_string()
                }
            } else {
                "".to_string()
            };
            outln!(
                io,
                "Using AI Model: {}{}",
                config::get_ai_model_display_name(&session.ai),
                host
            );
            if model.is_none() {
                let was_recording = io.record_off();
                outln!(io, "--");
                let need_openai_key = config::get_openai_api_key(cfg).is_none();
                let need_anthropic_key = config::get_anthropic_api_key(cfg).is_none();
                let need_deepseek_key = config::get_deepseek_api_key(cfg).is_none();
                let need_google_key = config::get_google_api_key(cfg).is_none();
                let need_xai_key = config::get_xai_api_key(cfg).is_none();
                let need_key = "  (NEED API KEY: /set-key OR /hai-router)";
                outln!(io, "Try these popular models:");
                outln!(
                    io,
                    "From OpenAI: gpt5, gpt5-mini, o4-mini, o3, openai/___{}",
                    if need_openai_key { need_key } else { "" }
                );
                outln!(
                    io,
                    "From Anthropic: sonnet, haiku, anthropic/___{}",
                    if need_anthropic_key { need_key } else { "" }
                );
                outln!(
                    io,
                    "From DeepSeek: deepseek, r1, deepseek/___{}",
                    if need_deepseek_key { need_key } else { "" }
                );
                outln!(
                    io,
                    "From Google: flash, google/___{}",
                    if need_google_key { need_key } else { "" }
                );
                outln!(
                    io,
                    "From xAI: grok-4, xai/___{}",
                    if need_xai_key { need_key } else { "" }
                );
                outln!(
                    io,
                    "Using Ollama: oss, gemma3, llama, llama-vision, ollama/___ (configure host in config)"
                );
                io.record_set(was_recording);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AiDefault(cmd::AiDefaultCmd { model, local }) => {
            if let Some(model_name) = model {
                if let Err(e) =
                    crate::feature::config_sync::merged_config_insert_config_kv_and_reload(
                        io,
                        cfg,
                        config_path_override,
                        asset_blob_cache,
                        session.asset_keyring.clone(),
                        db,
                        update_asset_tx,
                        api_client,
                        session.account.as_ref().map(|a| a.username.as_str()),
                        local,
                        None,
                        "default_ai_model",
                        &model_name,
                    )
                    .await
                {
                    errorln!(io, "{}", e);
                }
            }
            outln!(
                io,
                "Default AI Model: {}",
                cfg.default_ai_model.clone().unwrap_or("none".into())
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Clip => {
            if let Some(log_entry) = session.history.last() {
                if let Some(chat::MessageContent::Text { text }) = log_entry.message.content.last()
                {
                    clipboard::copy_to_clipboard(text);
                } else {
                    warnln!(io, "Entry type cannot be copied");
                }
            } else {
                warnln!(io, "No entry to copy");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::SetKey(cmd::SetKeyCmd {
            provider,
            key,
            local,
        }) => {
            match provider.as_str() {
                "openai" | "anthropic" | "google" | "deepseek" | "xai" => {
                    if let Err(e) =
                        crate::feature::config_sync::merged_config_insert_config_kv_and_reload(
                            io,
                            cfg,
                            config_path_override,
                            asset_blob_cache,
                            session.asset_keyring.clone(),
                            db,
                            update_asset_tx,
                            api_client,
                            session.account.as_ref().map(|a| a.username.as_str()),
                            local,
                            Some(&provider),
                            "api_key",
                            &key,
                        )
                        .await
                    {
                        errorln!(io, "{}", e);
                    }
                }
                _ => {
                    errorln!(
                        io,
                        "unknown provider: {} (try openai, anthropic, google, deepseek, xai)",
                        provider
                    );
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::SetMaskSecrets(cmd::SetMaskSecretsCmd { on }) => {
            if let Some(on) = on {
                session.mask_secrets = on;
            } else {
                outln!(
                    io,
                    "Mask secrets: {}",
                    if session.mask_secrets { "on" } else { "off" }
                );
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::HaiRouter(cmd::HaiRouterCmd { on }) => {
            let username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(
                    io,
                    "You must be logged-in to use hai-router. Try /account-login"
                );
                return ProcessCmdResult::loop_next();
            };
            if let Some(on) = on {
                hai_router_set(session, on);
                db::set_misc_entry(
                    &*db.lock().await,
                    &username,
                    "hai-router",
                    if matches!(session.use_hai_router, HaiRouterState::Off) {
                        "off"
                    } else {
                        "on"
                    },
                )
                .expect("failed to write to db");
            } else {
                outln!(
                    io,
                    "hai router: {}",
                    if matches!(session.use_hai_router, HaiRouterState::Off) {
                        "off"
                    } else if matches!(session.use_hai_router, HaiRouterState::OffForModel) {
                        "off (unsupported model)"
                    } else {
                        "on"
                    }
                );
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Agentic(cmd::AgenticCmd { on }) => {
            if let Some((on, use_prompt_cache)) = on {
                session.agentic = on;
                session.prompt_cache = use_prompt_cache;
            } else {
                let prompt_cache_status = if config::model_can_turn_on_prompt_cache(&session.ai) {
                    format!(
                        " (prompt-cache: {})",
                        if session.prompt_cache { "on" } else { "off" }
                    )
                } else {
                    "".to_string()
                };
                outln!(
                    io,
                    "agentic mode: {}{}",
                    if session.agentic { "on" } else { "off" },
                    prompt_cache_status
                );
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Temperature(cmd::TemperatureCmd { temperature }) => {
            if let Some(temperature) = temperature {
                session.ai_temperature = Some(temperature);
            } else if let Some(temperature) = session.ai_temperature {
                outln!(io, "AI Temperature: {}", temperature);
            } else {
                outln!(io, "AI Temperature: none (Using AI provider default)");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::New => {
            chat_store::save_chat_to_db(session, db).await;
            session.cmd_new().await;
            let was_recording = io.record_off();
            if let ReplMode::Task(ref task_fqn, ..) = session.repl_mode {
                outln!(io, "Task restarted: {}", task_fqn);
            } else {
                outln!(io, "New conversation begun");
            }
            io.record_set(was_recording);
            // Discard since /new doesn't make sense to add at the end of the
            // previous conversation nor at the start of the next.
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::Reset => {
            chat_store::save_chat_to_db(session, db).await;
            session.cmd_reset().await;
            let was_recording = io.record_off();
            if !session.history.is_empty() {
                if matches!(session.repl_mode, ReplMode::Task(..)) {
                    outln!(
                        io,
                        "Task restarted; /pin /asset-read /file-read /http-get retained"
                    );
                } else {
                    outln!(
                        io,
                        "New conversation begun with {} entries",
                        session.history.len()
                    );
                }
            } else {
                outln!(io, "Nothing was loaded or pinned. New conversation begun");
            }
            io.record_set(was_recording);
            // Discard since /reset doesn't make sense to add at the end of the
            // previous conversation nor at the start of the next.
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::PrintVars => {
            for (key, value) in &cfg.haivars {
                outln!(io, "{} = {}", key, value);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::ReprintHistory => {
            chat_store::reprint_conversation(io, &session.history).await;
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::ConfigSync => {
            match crate::feature::config_sync::store_remote_config_if_updated(
                &io,
                db,
                asset_blob_cache,
                session.asset_keyring.clone(),
                &api_client,
                session.account.as_ref().map(|a| a.username.as_str()),
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
            )
            .await
            {
                Ok(updated) => {
                    if updated {
                        infoln!(io, "config updated");
                    } else {
                        infoln!(io, "config already up-to-date");
                    }
                }
                Err(e) => {
                    errorln!(io, "could not sync config: {}", e);
                }
            }
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::Access => {
            if let Some(access) = &session.access {
                for perm in access.iter() {
                    outln!(io, "{:?}", perm);
                }
            } else {
                outln!(io, "Full access");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::CmdAllow(cmd::CmdAllowCmd { cmds }) => {
            let _filter_id = session.cmd_registry.add_filter_include(None, cmds);
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::CmdDeny(cmd::CmdDenyCmd { cmds }) => {
            let _ = session.cmd_registry.add_filter_exclude(None, cmds);
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Dump => {
            // Undocumented (for manual testing)
            let was_recording = io.record_off();
            for entry in &session.history {
                let role = entry.message.role.to_str();
                if entry.retention_policy.1 == LogEntryRetentionPolicy::ConversationLoad {
                    // Don't print entire files loaded as they flood the terminal.
                    if let chat::MessageContent::Text { text } = &entry.message.content[0] {
                        outln!(
                            io,
                            "{:<9}: {}",
                            role,
                            text.split_once("\n").unwrap_or((text, "")).0
                        );
                    } else if let chat::MessageContent::ImageUrl { image_url, .. } =
                        &entry.message.content[0]
                    {
                        outln!(io, "{:<9}: image: {}", role, &image_url.url[..10]);
                    }
                } else {
                    outln!(io, "{:<9}: {:?}", role, entry.message);
                }
            }
            io.record_set(was_recording);
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::DumpSession => {
            // Undocumented (for manual testing)
            let was_recording = io.record_off();
            outln!(io, "{:#?}", session);
            io.record_set(was_recording);
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::About => {
            outln!(
                io,
                r##"  _          ___
 | |         \_/
 | |___  ___  _
 |  _  |/ _ \/ |
 | | | | (_| | |
 \_| |_/\__,_|\|
"##
            );
            outln!(io, "hai v{} · Hacker AI", env!("CARGO_PKG_VERSION"));
            outln!(io);
            outln!(io, "Authored by Ken Elkabany @ken");
            outln!(io, "ken@elkabany.com");
            outln!(io);
            outln!(io, "Your data is all you need.");
            outln!(io);
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::SetVar(cmd::SetVarCmd { key, value }) => {
            let key_regex = Regex::new(r"^[a-zA-Z][a-zA-Z0-9_]*$").unwrap();
            if key_regex.is_match(&key) {
                cfg.haivars.insert(key.to_owned(), value.to_owned());
            } else {
                errorln!(
                    io,
                    "Variable name '{}' is invalid: must start with a letter and only contain alphanumeric characters or underscores.",
                    key
                );
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Exec(cmd::ExecCmd {
            command,
            cache,
            interactive,
        }) => {
            if interactive {
                if !check_interactive_output(io) {
                    return ProcessCmdResult::loop_next();
                }
            }
            let username = session
                .account
                .as_ref()
                .map(|account| account.username.clone());
            // Use an AtomicBool since it's lock-free and cannot
            // deadlock in the signal handler.
            let interrupted = Arc::new(AtomicBool::new(false));
            let shell_exec_handler_id = ctrlc_handler.add_handler({
                let interrupted = interrupted.clone();
                move || {
                    // Don't use `out` because of the risk of
                    // deadlock.
                    interrupted.store(true, Ordering::SeqCst);
                }
            });

            let (shell_exec_output, from_cache) =
                if let Some((ref task_fqn, ref task_key, step_index)) = task_step_signature {
                    let cached_output = if cache {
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
                            &cmd_input.input,
                        )
                    } else {
                        None
                    };
                    if let Some(cached_output) = cached_output {
                        (Ok(cached_output), true)
                    } else {
                        // If we're initializing a task, it's critical that we ask the
                        // user for confirmation. Otherwise, a destructive command could
                        // be hidden in a task.
                        if !force_yes && !trusted {
                            outln!(io);
                            let answer = io
                                .query(&crate::io::Query::confirm("Execute above command? y/[n]:"))
                                .into_option()
                                .unwrap_or_default();
                            let answered_yes = answer.starts_with('y');
                            if !answered_yes {
                                outln!(io, "USER CANCELLED EXEC. TASK MAY MALFUNCTION.");
                                return ProcessCmdResult::loop_next();
                            }
                        }
                        (
                            shell_exec_with_asset_substitution(
                                io,
                                session,
                                asset_blob_cache.clone(),
                                update_asset_tx.clone(),
                                api_client,
                                username.as_deref(),
                                &command,
                                interactive,
                            )
                            .await,
                            false,
                        )
                    }
                } else {
                    (
                        shell_exec_with_asset_substitution(
                            io,
                            session,
                            asset_blob_cache.clone(),
                            update_asset_tx.clone(),
                            api_client,
                            username.as_deref(),
                            &command,
                            interactive,
                        )
                        .await,
                        false,
                    )
                };
            ctrlc_handler.remove_handler(shell_exec_handler_id);
            if interrupted.load(Ordering::SeqCst) {
                if io.is_terminal() {
                    // ^C shows up in the terminal automatically, so just
                    // record it.
                    io.record_out("^C");
                } else {
                    // If over websockets, emulate the ^C interrupt.
                    out!(io, "^C");
                }
                outln!(io, "Shell Exec Interrupted");
            }
            let shell_exec_output = match shell_exec_output {
                Ok(output) => output,
                Err(e) => {
                    errorln!(io, "shell exec failed: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            if from_cache {
                if let Some((ref task_fqn, _, _)) = task_step_signature {
                    outln!(
                        io,
                        "[Retrieved from cache; `/task-forget {task_fqn}` to execute again]"
                    );
                }
                // Because it's from the cache, the value is not yet on the screen.
                outln!(io, "{}", shell_exec_output);
            } else if cache
                && let Some((ref task_fqn, ref task_key, step_index)) = task_step_signature
            {
                db::set_task_step_cache(
                    &*db.lock().await,
                    session
                        .account
                        .as_ref()
                        .map(|a| a.username.as_str())
                        .unwrap_or(""),
                    task_fqn,
                    task_key.as_deref(),
                    step_index,
                    &cmd_input.input,
                    &shell_exec_output,
                )
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AskHuman(cmd::AskHumanCmd {
            question,
            secret,
            cache,
        }) => {
            // Because there's cache handling, handle prompt records manually
            let prompt = crate::io::Query::line(question)
                .with_secret(secret)
                .with_record_message(false)
                .with_record_answer(false);
            let (answer, from_cache) = if cache {
                if let Some((ref task_fqn, ref task_key, step_index)) = task_step_signature {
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
                        &cmd_input.input,
                    )
                    .map(|a| (Some(a), true))
                    .unwrap_or_else(|| (io.query(&prompt).into_option(), false))
                } else {
                    (io.query(&prompt).into_option(), false)
                }
            } else {
                (io.query(&prompt).into_option(), false)
            };
            let answer = if let Some(answer) = answer {
                answer
            } else {
                let purge_cmd_queue = if is_task_mode_step {
                    // If the user is initializing a task, but they ctrl+c the
                    // question, then abort the entire initialization. Assume
                    // they're uncomfortable with the task and don't want to
                    // proceed.
                    warnln!(io, "user cancelled input: task initialization aborted");
                    true
                } else {
                    false
                };
                return ProcessCmdResult::loop_next().with_purge_cmd_queue(purge_cmd_queue);
            };
            if from_cache {
                if let Some((ref task_fqn, _, _)) = task_step_signature {
                    let was_recording = io.record_off();
                    outln!(
                        io,
                        "[Retrieved from cache; `/task-forget {task_fqn}` to execute again]"
                    );
                    io.record_set(was_recording);
                }
                // Because it's from the cache, the value is not yet on the screen.
                if answer.is_empty() {
                    outln_as!(io, "*You left this blank*", "");
                } else if secret {
                    let mask: String = "*".repeat(answer.len());
                    outln_as!(io, mask, secret);
                } else {
                    outln!(io, "{}", answer);
                }
            } else if cache
                && let Some((ref task_fqn, ref task_key, step_index)) = task_step_signature
            {
                db::set_task_step_cache(
                    &*db.lock().await,
                    session
                        .account
                        .as_ref()
                        .map(|a| a.username.as_str())
                        .unwrap_or(""),
                    task_fqn,
                    task_key.as_deref(),
                    step_index,
                    &cmd_input.input,
                    &answer,
                )
            }
            let masked_string = if secret {
                // Since it was written as a secret, we assume it shouldn't be
                // printed on the screen.
                vec![answer.clone()]
            } else {
                vec![]
            };
            ProcessCmdResult::loop_next()
                .with_history_entries(vec![HistoryEntry::UserText(answer)])
                .with_new_masked_strings(masked_string)
        }
        cmd::Cmd::Prep(cmd::PrepCmd { .. }) | cmd::Cmd::Pin(cmd::PinCmd { .. }) => {
            let retention_policy = if matches!(cmd, cmd::Cmd::Pin(_)) {
                db::LogEntryRetentionPolicy::ConversationPin
            } else {
                db::LogEntryRetentionPolicy::None
            };
            // No UserText(message) is necessary since prep/pin input command
            // contains the full message.
            ProcessCmdResult::loop_next().with_retention_policy(retention_policy)
        }
        cmd::Cmd::SystemPrompt(cmd::SystemPromptCmd { prompt }) => {
            // NOTE: While it might be nice to have a cindexonfig option to set a
            // system-prompt, it would have a different behavior than currently
            // exists with /new, /reset, and /task-end for other message types.
            // To avoid this complexity, the recommendation is to define
            // system-prompts in tasks.
            if prompt.is_none() {
                if let Some(db::LogEntry {
                    message:
                        chat::Message {
                            role: chat::MessageRole::System,
                            content,
                            ..
                        },
                    ..
                }) = session.history.first()
                {
                    outln!(io, "The system prompt is:");
                    for msg in content {
                        if let chat::MessageContent::Text { text } = msg {
                            outln!(io, "{}", text);
                        }
                    }
                } else {
                    outln!(io, "There is no system prompt");
                }
                return ProcessCmdResult::loop_next();
            }
            // Remove existing system prompt (if exists)
            if let Some(db::LogEntry {
                message:
                    chat::Message {
                        role: chat::MessageRole::System,
                        ..
                    },
                tokens,
                ..
            }) = session.history.first()
            {
                session.input_tokens -= tokens;
                session.history.remove(0);
            }
            let prompt = prompt.as_ref().unwrap();
            let system_prompt_tokens = bpe_tokenizer.encode_with_special_tokens(prompt);
            let tokens = system_prompt_tokens.len() as u32;
            session.input_tokens += tokens;
            session.history.insert(
                0,
                db::LogEntry {
                    uuid: Uuid::now_v7().to_string(),
                    ts: chrono::Local::now(),
                    message: chat::Message {
                        role: chat::MessageRole::System,
                        content: vec![chat::MessageContent::Text {
                            text: prompt.to_owned(),
                        }],
                        tool_calls: None,
                        tool_call_id: None,
                    },
                    tokens,
                    // Treat like a /pin. /new clears it unless in task-mode.
                    retention_policy: (
                        is_task_mode_step,
                        db::LogEntryRetentionPolicy::ConversationPin,
                    ),
                    model: None,
                    cmd_source: Some(cmd_input.source.clone()),
                    visible: true,
                    result_of: None,
                    reported_usage: None,
                    cost: None,
                },
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Assistant(cmd::AssistantCmd { message }) => {
            let retention_policy = if matches!(cmd, cmd::Cmd::Pin(_)) {
                db::LogEntryRetentionPolicy::ConversationPin
            } else {
                db::LogEntryRetentionPolicy::None
            };
            ProcessCmdResult::loop_next()
                .discard_cmd_and_output()
                .with_retention_policy(retention_policy)
                .with_history_entries(vec![HistoryEntry::AssistantText(message, None)])
        }
        cmd::Cmd::ImageUri(cmd::ImageUriCmd { data_uri, image_hq }) => {
            let mut history_entries = vec![];
            let image_capability = config::get_ai_model_capability(&session.ai).image;
            let use_thumbnail = image_capability
                .as_ref()
                .map(|cap| !image_hq && !cap.auto_resize)
                .unwrap_or(false);

            match loader::encode_data_uri_to_png_base64(&data_uri, use_thumbnail) {
                Ok((img_png_b64, img_dim)) => {
                    if image_capability.is_none() {
                        errorln!(io, "model does not support images");
                        return ProcessCmdResult::loop_next();
                    }
                    history_entries.push(HistoryEntry::UserImage(
                        img_png_b64.clone(),
                        image_hq,
                        img_dim,
                    ));
                    let was_recording = io.record_off();
                    io.display("image/png", &img_png_b64);
                    io.record_set(was_recording);
                }
                Err(e) => {
                    errorln!(
                        io,
                        "failed to load data-uri: {:?}...: {:?}",
                        &data_uri[..50],
                        e
                    );
                }
            }
            ProcessCmdResult::loop_next()
                .discard_cmd_and_output()
                .with_retention_policy(LogEntryRetentionPolicy::ConversationLoad)
                .with_history_entries(history_entries)
        }
        cmd::Cmd::Forget(cmd::ForgetCmd { mut n }) => {
            fn prepare_preview(preview: String, max_length: usize) -> String {
                let s = preview.replace('\n', " ");
                let s = s.trim();
                if s.chars().count() > max_length {
                    let take = max_length.saturating_sub(3);
                    let truncated: String = s.chars().take(take).collect();
                    format!("{truncated}...")
                } else {
                    s.to_string()
                }
            }
            while n > 0 && !session.history.is_empty() {
                if session.history.last().is_none() {
                    break;
                }
                let log_entry = match session.history.pop() {
                    Some(log_entry) => log_entry,
                    None => break,
                };
                let role_name = log_entry.message.role.to_str();
                let preview = log_entry.mk_preview_string();
                outln!(
                    io,
                    "Forgot {role_name} message: {}",
                    prepare_preview(preview, 80)
                );
                // To make it more intuitive, count "groups" of messages that
                // are results of a previous entry as one logical unit to
                // forget.
                if matches!(log_entry.message.role, chat::MessageRole::User)
                    && log_entry.result_of.is_none()
                {
                    n -= 1;
                }
            }
            session.recalculate_input_tokens();
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::Keep(cmd::KeepCmd { mut bottom, top }) => {
            fn prepare_preview(preview: String, max_length: usize) -> String {
                let s = preview.replace("\n", " ");
                if s.chars().count() > max_length {
                    let truncated: String = s.trim().chars().take(max_length - 3).collect();
                    format!("{}...", truncated)
                } else {
                    s.to_string()
                }
            }

            let mut kept_history = vec![];

            let mut top = top.unwrap_or(0) as i32;
            while !session.history.is_empty() {
                let log_entry = match session.history.first() {
                    Some(log_entry) => log_entry,
                    None => break,
                };
                if matches!(log_entry.message.role, chat::MessageRole::User) {
                    // Because the decrement happens only after user messages,
                    // it allows the system message and all assistance/tool
                    // messages that follow a user-message to be included.
                    top -= 1;
                    if top < 0 {
                        break;
                    }
                }
                let log_entry = session.history.remove(0);
                kept_history.push(log_entry.clone());
            }

            let mut kept_bottom_history = vec![];

            while bottom > 0 && !session.history.is_empty() {
                if session.history.last().is_none() {
                    break;
                }
                let log_entry = match session.history.pop() {
                    Some(log_entry) => log_entry,
                    None => break,
                };
                kept_bottom_history.push(log_entry.clone());
                if matches!(log_entry.message.role, chat::MessageRole::User) {
                    bottom -= 1;
                }
            }
            kept_bottom_history.reverse();
            kept_history.extend(kept_bottom_history);
            for log_entry in &kept_history {
                let role_name = log_entry.message.role.to_str();
                let preview = log_entry.mk_preview_string();
                outln!(
                    io,
                    "Keep {role_name} message: {}",
                    prepare_preview(preview, 80)
                );
            }
            session.history = kept_history;
            session.recalculate_input_tokens();

            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::FileRead(cmd::FileReadCmd {
            paths,
            show_line_numbers,
            image_hq,
        })
        | cmd::Cmd::FileCat(cmd::FileCatCmd {
            paths,
            show_line_numbers,
            image_hq,
        }) => {
            let mut history_entries = vec![];
            let mut newly_loaded_tokens = 0;
            for path in &paths {
                let raw_load_target = path;
                let load_target_deref =
                    haivar::replace_haivars(&io.out, &raw_load_target, &cfg.haivars);
                let load_target = match shellexpand::full(&load_target_deref) {
                    Ok(s) => s.into_owned(),
                    Err(e) => {
                        errorln!(io, "undefined path variable: {}", e.var_name);
                        continue;
                    }
                };
                // Iterate through paths and collect matching files
                let glob_res = glob(&load_target);
                if glob_res.is_err() {
                    errorln!(io, "bad glob: {:?}", glob_res.unwrap_err());
                    continue;
                }
                let glob_paths = glob_res.unwrap();
                let files: Result<Vec<_>, _> = glob_paths.collect();
                match files {
                    Ok(files) if files.is_empty() => {
                        errorln!(io, "no files matched: {}", load_target);
                        continue;
                    }
                    Ok(files) => {
                        for file_path in files {
                            let file_res = fs::File::open(&file_path);
                            if file_res.is_err() {
                                errorln!(
                                    io,
                                    "could not open file: {:?}: {:?}",
                                    file_path,
                                    file_res.unwrap_err()
                                );
                                continue;
                            }
                            let mut file = file_res.unwrap();
                            // Read the file contents into a buffer
                            let mut buffer = Vec::new();
                            if let Err(e) = file.read_to_end(&mut buffer) {
                                errorln!(io, "could not read file: {:?}: {:?}", file_path, e)
                            }
                            let mut loaded = false;
                            if let Ok(file_contents) = std::str::from_utf8(&buffer) {
                                let file_contents_with_delimeters = add_content_delimiters(
                                    "FILE",
                                    file_contents,
                                    &file_path.to_string_lossy(),
                                    None,
                                    show_line_numbers,
                                );
                                let token_count = bpe_tokenizer
                                    .encode_with_special_tokens(&file_contents_with_delimeters)
                                    .len() as u32;

                                let was_recording = io.record_off();
                                if matches!(cmd, cmd::Cmd::FileCat(_)) {
                                    outln!(io, "{}", file_contents);
                                } else {
                                    outln!(
                                        io,
                                        "Loaded: {} ({} tokens)",
                                        &file_path.to_string_lossy(),
                                        token_count.to_formatted_string(&Locale::en)
                                    );
                                }
                                io.record_set(was_recording);
                                history_entries
                                    .push(HistoryEntry::UserText(file_contents_with_delimeters));
                                newly_loaded_tokens += token_count;
                                loaded = true;
                            }
                            if !loaded {
                                let image_capability =
                                    config::get_ai_model_capability(&session.ai).image;
                                let use_thumbnail = image_capability
                                    .as_ref()
                                    .map(|cap| !image_hq && !cap.auto_resize)
                                    .unwrap_or(false);

                                // Not a text file, try opening as image
                                match loader::resolve_image_b64(
                                    &file_path.to_string_lossy().into_owned(),
                                    use_thumbnail,
                                    !session_is_unrestricted(session),
                                )
                                .await
                                {
                                    Ok((img_png_b64, img_dim)) => {
                                        if image_capability.is_none() {
                                            errorln!(io, "model does not support images");
                                            return ProcessCmdResult::loop_next();
                                        }
                                        let token_count = session::calc_image_tokens(
                                            &session.ai,
                                            image_hq,
                                            img_dim,
                                        );
                                        newly_loaded_tokens += token_count;
                                        history_entries.push(HistoryEntry::UserImage(
                                            img_png_b64.clone(),
                                            image_hq,
                                            img_dim,
                                        ));
                                        let was_recording = io.record_off();
                                        if matches!(cmd, cmd::Cmd::FileCat(_)) {
                                            io.display("image/png", &img_png_b64);
                                        } else {
                                            outln!(
                                                io,
                                                "Loaded: {} ({} tokens)",
                                                &file_path.to_string_lossy(),
                                                token_count.to_formatted_string(&Locale::en)
                                            );
                                        }
                                        io.record_set(was_recording);
                                        loaded = true;
                                    }
                                    Err(_e) => {}
                                }
                            }
                            if !loaded {
                                use pdf_inspector::process_pdf;
                                if let Ok(result) = process_pdf(&file_path) {
                                    if let Some(markdown) = &result.markdown {
                                        let pdf_contents_with_delimeters = add_content_delimiters(
                                            "FILE-PDF-TEXT-EXTRACTED",
                                            markdown,
                                            &file_path.to_string_lossy(),
                                            None,
                                            false,
                                        );
                                        let token_count = bpe_tokenizer
                                            .encode_with_special_tokens(
                                                &pdf_contents_with_delimeters,
                                            )
                                            .len()
                                            as u32;
                                        let was_recording = io.record_off();
                                        if matches!(cmd, cmd::Cmd::FileCat(_)) {
                                            outln!(io, "{}", pdf_contents_with_delimeters);
                                        } else {
                                            outln!(
                                                io,
                                                "Loaded: {} ({} tokens)",
                                                &file_path.to_string_lossy(),
                                                token_count.to_formatted_string(&Locale::en)
                                            );
                                        }
                                        io.record_set(was_recording);
                                        history_entries.push(HistoryEntry::UserText(
                                            pdf_contents_with_delimeters,
                                        ));
                                        newly_loaded_tokens += token_count;
                                        loaded = true;
                                    }
                                }
                            }
                            if !loaded {
                                errorln!(
                                    io,
                                    "failed to load as text, image, or PDF: {:?}",
                                    file_path
                                );
                            }
                        }
                    }
                    Err(e) => errorln!(io, "{:?}", e),
                }
            }
            if !matches!(cmd, cmd::Cmd::FileCat(_)) {
                let was_recording = io.record_off();
                outln!(
                    io,
                    "Total tokens loaded: {}",
                    newly_loaded_tokens.to_formatted_string(&Locale::en)
                );
                io.record_set(was_recording);
            }
            if history_entries.is_empty() {
                ProcessCmdResult::loop_next()
            } else {
                ProcessCmdResult::loop_next()
                    .with_retention_policy(LogEntryRetentionPolicy::ConversationLoad)
                    .with_history_entries(history_entries)
                    .with_history_entries_visible(matches!(cmd, cmd::Cmd::FileCat(_)))
            }
        }
        cmd::Cmd::FileWrite(cmd::FileWriteCmd { path, contents }) => {
            let write_target_deref = haivar::replace_haivars(&io.out, &path, &cfg.haivars);
            let write_target = match shellexpand::full(&write_target_deref) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            match fs::write(&write_target, contents.clone().unwrap_or("".to_string())) {
                Ok(_) => {}
                Err(e) => {
                    errorln!(io, "could not write to file: {:?}: {:?}", write_target, e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::FilePatch(cmd::FilePatchCmd {
            path,
            search,
            replace,
        }) => {
            let patch_target_deref = haivar::replace_haivars(&io.out, &path, &cfg.haivars);
            let patch_target = match shellexpand::full(&patch_target_deref) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            match fs::File::open(&patch_target) {
                Ok(mut file) => {
                    // Read the file contents into a buffer
                    let mut buffer = Vec::new();
                    match file.read_to_end(&mut buffer) {
                        Ok(_) => match std::str::from_utf8(&buffer) {
                            Ok(file_contents) => {
                                match search_and_replace(&file_contents, &search, &replace, 10) {
                                    ReplaceResult::Success(new_contents) => {
                                        match fs::write(&patch_target, new_contents) {
                                            Ok(_) => {}
                                            Err(e) => {
                                                errorln!(
                                                    io,
                                                    "could not write to file: {:?}: {:?}",
                                                    patch_target,
                                                    e
                                                );
                                            }
                                        }
                                    }
                                    ReplaceResult::NoMatch => {
                                        errorln!(io, "no matches found");
                                    }
                                    ReplaceResult::MultipleMatches(expanded_matches) => {
                                        let mut msg = format!(
                                            "search string isn't unique (found {} matches)",
                                            expanded_matches.len()
                                        );
                                        for expanded_match in expanded_matches {
                                            msg.push_str("<<<<<<< START EXPANDED MATCH\n");
                                            msg.push_str(&expanded_match);
                                            msg.push_str("\n>>>>>>> END EXPANDED MATCH\n");
                                        }
                                        errorln!(io, "{}", msg);
                                    }
                                }
                            }
                            Err(e) => {
                                errorln!(io, "file is not valid utf-8: {:?}: {}", patch_target, e);
                            }
                        },
                        Err(e) => {
                            errorln!(io, "could not read file: {:?}: {}", patch_target, e);
                        }
                    }
                }
                Err(e) => {
                    errorln!(io, "could not open file: {:?}: {}", patch_target, e);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::HttpGet(cmd::HttpGetCmd {
            url,
            raw,
            show_line_numbers,
            image_hq,
            impersonate,
        })
        | cmd::Cmd::HttpCat(cmd::HttpCatCmd {
            url,
            raw,
            show_line_numbers,
            image_hq,
            impersonate,
        }) => {
            // If a restricted session, do not want to allow unrestricted network access to local
            // addresses. One specific dangerous case is accessing asset-app gateways.
            let client = match crate::feature::net_guard::client_builder_for(
                &url,
                !session_is_unrestricted(session),
            )
            .and_then(|builder| builder.build().map_err(|e| e.to_string()))
            {
                Ok(client) => client,
                Err(e) => {
                    errorln!(io, "failed to fetch url: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let request = client.get(&url);
            let request = if impersonate {
                // Impersonate a desktop Chrome browser. Accept-Encoding is
                // intentionally omitted so reqwest negotiates only encodings
                // it can decode.
                request
                    .header(
                        "User-Agent",
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                    )
                    .header(
                        "Accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                    )
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .header(
                        "sec-ch-ua",
                        "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
                    )
                    .header("sec-ch-ua-mobile", "?0")
                    .header("sec-ch-ua-platform", "\"macOS\"")
                    .header("Sec-Fetch-Dest", "document")
                    .header("Sec-Fetch-Mode", "navigate")
                    .header("Sec-Fetch-Site", "none")
                    .header("Sec-Fetch-User", "?1")
                    .header("Upgrade-Insecure-Requests", "1")
            } else {
                request.header("User-Agent", &format!("hai/{}", env!("CARGO_PKG_VERSION")))
            };
            let http_response = match request.send().await {
                Ok(response) => response,
                Err(e) => {
                    errorln!(io, "failed to fetch url: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let content_type = http_response
                .headers()
                .get("Content-Type")
                .and_then(|value| value.to_str().ok())
                .map(|s| s.to_string());
            let is_html_content_type = content_type
                .as_ref()
                .map(|ct| {
                    ct.trim_start()
                        .to_ascii_lowercase()
                        .starts_with("text/html")
                })
                .unwrap_or(false);
            let mut history_entries = vec![];
            match content_type.as_deref() {
                Some("image/jpeg") | Some("image/png") => {
                    let Some(image_capability) = config::get_ai_model_capability(&session.ai).image
                    else {
                        errorln!(io, "model does not support images");
                        return ProcessCmdResult::loop_next();
                    };
                    let img_bytes = if let Ok(img_bytes) = http_response.bytes().await {
                        img_bytes
                    } else {
                        errorln!(io, "failed to get image from url");
                        return ProcessCmdResult::loop_next();
                    };
                    let use_thumbnail = !image_hq && !image_capability.auto_resize;
                    let (img_png_b64, img_dim) = if let Ok(encode_res) =
                        loader::encode_image_bytes_to_png_base64(img_bytes, use_thumbnail)
                    {
                        encode_res
                    } else {
                        errorln!(io, "failed to encode image as png-base64");
                        return ProcessCmdResult::loop_next();
                    };

                    let was_recording = io.record_off();
                    if matches!(cmd, cmd::Cmd::HttpCat(_)) {
                        io.display("image/png", &img_png_b64);
                    } else {
                        let token_count =
                            session::calc_image_tokens(&session.ai, image_hq, img_dim);
                        outln!(
                            io,
                            "Loaded: {} ({} tokens)",
                            url,
                            token_count.to_formatted_string(&Locale::en)
                        );
                    }
                    io.record_set(was_recording);
                    history_entries.push(HistoryEntry::UserImage(img_png_b64, image_hq, img_dim));
                }
                Some("application/pdf") => {
                    let pdf_bytes = if let Ok(pdf_bytes) = http_response.bytes().await {
                        pdf_bytes
                    } else {
                        errorln!(io, "failed to get PDF from url");
                        return ProcessCmdResult::loop_next();
                    };
                    use pdf_inspector::process_pdf_mem;
                    if let Ok(result) = process_pdf_mem(&pdf_bytes)
                        && let Some(pdf_as_markdown) = &result.markdown
                    {
                        if pdf_as_markdown.len() == 0 {
                            errorln!(io, "extracted text from PDF at url has length 0: {}", url);
                        } else {
                            let pdf_contents_with_delimeters = add_content_delimiters(
                                "URL-PDF-TEXT-EXTRACTED",
                                pdf_as_markdown,
                                &url,
                                None,
                                false,
                            );
                            let was_recording = io.record_off();
                            if matches!(cmd, cmd::Cmd::HttpCat(_)) {
                                outln!(io, "{}", pdf_as_markdown);
                            } else {
                                let token_count = bpe_tokenizer
                                    .encode_with_special_tokens(&pdf_contents_with_delimeters)
                                    .len() as u32;
                                outln!(
                                    io,
                                    "Loaded: {} ({} tokens)",
                                    &url,
                                    token_count.to_formatted_string(&Locale::en)
                                );
                            }
                            io.record_set(was_recording);
                            history_entries
                                .push(HistoryEntry::UserText(pdf_contents_with_delimeters));
                        }
                    } else {
                        errorln!(io, "failed to extract text from PDF at url: {}", url);
                    }
                }
                _ => {
                    let url_body = match http_response.text().await {
                        Ok(body) => body,
                        Err(e) => {
                            errorln!(io, "failed to parse url: {}", e);
                            return ProcessCmdResult::loop_next();
                        }
                    };

                    let (contents, format, title) = if !raw && is_html_content_type {
                        let cfg = dom_smoothie::Config {
                            max_elements_to_parse: 9000,
                            ..Default::default()
                        };
                        let mut readability = dom_smoothie::Readability::new(
                            url_body.clone(),
                            Some(url.as_str()),
                            Some(cfg),
                        )
                        .expect("failed to create readability obj");

                        match readability.parse() {
                            Ok(extracted_article) => {
                                let title = if !extracted_article.title.is_empty() {
                                    Some(
                                        htmd::convert(&extracted_article.title)
                                            .unwrap_or(extracted_article.title),
                                    )
                                } else {
                                    None
                                };
                                match htmd::convert(&extracted_article.content) {
                                    Ok(md) => (md, "markdown".to_string(), title),
                                    Err(_e) => (
                                        extracted_article.content.to_string(),
                                        "html-extracted".to_string(),
                                        title,
                                    ),
                                }
                            }
                            Err(_e) => (
                                url_body,
                                content_type.unwrap_or("html-failed-extract".to_string()),
                                None,
                            ),
                        }
                    } else {
                        (url_body, content_type.unwrap_or("raw".to_string()), None)
                    };

                    let url_contents_with_delimiters =
                        add_content_delimiters("URL", &contents, &url, None, show_line_numbers);
                    let was_recording = io.record_off();
                    if matches!(cmd, cmd::Cmd::HttpCat(_)) {
                        outln!(io, "{}", contents);
                    } else {
                        let token_count = bpe_tokenizer
                            .encode_with_special_tokens(&url_contents_with_delimiters)
                            .len() as u32;
                        outln!(
                            io,
                            "Loaded ({}): {} ({} tokens)",
                            format,
                            title.unwrap_or(url.clone()),
                            token_count.to_formatted_string(&Locale::en)
                        );
                    }
                    io.record_set(was_recording);

                    history_entries
                        .push(HistoryEntry::UserText(url_contents_with_delimiters.clone()));
                }
            }
            ProcessCmdResult::loop_next()
                .with_retention_policy(LogEntryRetentionPolicy::ConversationLoad)
                .with_history_entries(history_entries)
                .with_history_entries_visible(matches!(cmd, cmd::Cmd::HttpCat(_)))
        }
        cmd::Cmd::Task(cmd::TaskCmd {
            task_ref,
            key,
            trust,
        }) => {
            if is_task_mode_step {
                errorln!(io, "cannot use /task within task steps: try /task-include");
                return ProcessCmdResult::loop_next();
            }
            let mut new_cmds = vec![];
            if matches!(session.repl_mode, ReplMode::Task(..)) {
                // If already in task mode, clear the existing session state and start fresh.
                new_cmds.extend(vec![
                    session::CmdInput::internal("/task-end".to_string(), cmd_input.who.clone()),
                    session::CmdInput::internal(cmd_input.input.clone(), cmd_input.who.clone()),
                ]);
            } else if let Some((_, haitask)) = get_haitask_from_task_ref(
                io,
                &api_client,
                session.account.as_ref().map(|a| a.username.as_ref()),
                &task_ref,
            )
            .await
            {
                if let Some(dependencies) = haitask.dependencies.as_ref() {
                    let dependency_re = Regex::new(
                        r"^\s*([a-zA-Z0-9_\-]+)\s*(>=|<=|=|>|<)\s*([0-9A-Za-z\.\-\+]+)\s*$",
                    )
                    .unwrap();
                    for dependency in dependencies {
                        if let Some(caps) = dependency_re.captures(dependency) {
                            let task_dependency_name = &caps[1];
                            let comparison_op = &caps[2];
                            let task_dependency_version = &caps[3];
                            let task_dependency_semver = if let Ok(task_dependency_semver) =
                                semver::Version::parse(task_dependency_version)
                            {
                                task_dependency_semver
                            } else {
                                errorln!(io, "failed to parse semver: {}", task_dependency_version);
                                return ProcessCmdResult::loop_next();
                            };
                            let local_dependency_version = if task_dependency_name == "hai" {
                                semver::Version::parse(env!("CARGO_PKG_VERSION"))
                                    .expect("unexpected unparse-able version")
                            } else {
                                errorln!(io, "unknown dependency: {}", task_dependency_name);
                                return ProcessCmdResult::loop_next();
                            };

                            if comparison_op == ">=" {
                                if local_dependency_version < task_dependency_semver {
                                    errorln!(
                                        io,
                                        "task '{}' requires {} >= {}, but you have {}",
                                        haitask.name,
                                        task_dependency_name,
                                        task_dependency_version,
                                        local_dependency_version
                                    );
                                    return ProcessCmdResult::loop_next();
                                }
                            } else if comparison_op == "<=" {
                                if local_dependency_version > task_dependency_semver {
                                    errorln!(
                                        io,
                                        "task '{}' requires {} <= {}, but you have {}",
                                        haitask.name,
                                        task_dependency_name,
                                        task_dependency_version,
                                        local_dependency_version
                                    );
                                    return ProcessCmdResult::loop_next();
                                }
                            } else if comparison_op == "=" {
                                if local_dependency_version != task_dependency_semver {
                                    errorln!(
                                        io,
                                        "task '{}' requires {} = {}, but you have {}",
                                        haitask.name,
                                        task_dependency_name,
                                        task_dependency_version,
                                        local_dependency_version
                                    );
                                    return ProcessCmdResult::loop_next();
                                }
                            } else if comparison_op == ">" {
                                if local_dependency_version <= task_dependency_semver {
                                    errorln!(
                                        io,
                                        "task '{}' requires {} > {}, but you have {}",
                                        haitask.name,
                                        task_dependency_name,
                                        task_dependency_version,
                                        local_dependency_version
                                    );
                                    return ProcessCmdResult::loop_next();
                                }
                            } else if comparison_op == "<" {
                                if local_dependency_version >= task_dependency_semver {
                                    errorln!(
                                        io,
                                        "task '{}' requires {} < {}, but you have {}",
                                        haitask.name,
                                        task_dependency_name,
                                        task_dependency_version,
                                        local_dependency_version
                                    );
                                    return ProcessCmdResult::loop_next();
                                }
                            } else {
                                errorln!(io, "unknown comparison operator: {}", comparison_op);
                                return ProcessCmdResult::loop_next();
                            }
                        } else {
                            errorln!(io, "malformed dependency: {}", dependency);
                            return ProcessCmdResult::loop_next();
                        }
                    }
                }
                let window_title = format!(
                    "{}{}",
                    haitask.name,
                    if let Some(key) = key.as_deref() {
                        format!(" ({key})")
                    } else {
                        "".to_string()
                    }
                );
                term::window_title_set(&window_title);
                outln!(io);
                let was_recording = io.record_off();
                // Using println! instead of outln! here so that colored output
                // isn't sent to the backend.
                if io.is_terminal() {
                    println!(
                        "{} {}",
                        " TASK MODE ENABLED ".black().on_white(),
                        haitask.name
                    );
                } else {
                    outln!(io, "TASK MODE ENABLED: {}", haitask.name);
                }
                outln!(io, "  - /new -- restarts the task");
                outln!(
                    io,
                    "  - /reset -- restarts the task while retaining /pin /asset-read /file-read /http-get"
                );
                outln!(
                    io,
                    "  - /task-forget {} -- forgets cached/memorized answers",
                    task_ref
                );
                outln!(io, "  - /task-end -- Exit task mode (CTRL+D shortcut)");
                outln!(io);
                io.record_set(was_recording);
                for (index, step) in haitask.steps.into_iter().enumerate() {
                    new_cmds.push(session::CmdInput {
                        input: step.clone(),
                        source: session::CmdSource::Task {
                            step_id: index as u32,
                            task_fqn: haitask.name.clone(),
                            task_key: key.clone(),
                        },
                        who: cmd_input.who.clone(),
                        reply_channel: None,
                    });
                }
                session.repl_mode = ReplMode::Task(haitask.name.clone(), key.clone(), trust);
            }
            ProcessCmdResult::loop_next().with_new_cmds(new_cmds)
        }
        cmd::Cmd::TaskInclude(cmd::TaskIncludeCmd { task_ref, key }) => {
            if let Some((_, haitask)) = get_haitask_from_task_ref(
                io,
                &api_client,
                session.account.as_ref().map(|a| a.username.as_ref()),
                &task_ref,
            )
            .await
            {
                let mut new_cmds = vec![];
                for (index, step) in haitask.steps.into_iter().enumerate() {
                    new_cmds.push(session::CmdInput {
                        input: step.clone(),
                        source: session::CmdSource::Task {
                            step_id: index as u32,
                            task_fqn: haitask.name.clone(),
                            task_key: key.clone(),
                        },
                        who: cmd_input.who.clone(),
                        reply_channel: None,
                    });
                }
                ProcessCmdResult::loop_next().with_new_cmds(new_cmds)
            } else {
                ProcessCmdResult::loop_next()
            }
        }
        cmd::Cmd::StarTask(cmd::StarTaskCmd {
            task_fqn,
            shortcut,
            local,
        }) => {
            use api::types::task::TaskGetArg;
            match api_client
                .task_get(TaskGetArg {
                    task_fqn: task_fqn.to_owned(),
                })
                .await
            {
                Ok(res) => match config::parse_haitask_config(&res.config) {
                    Ok(haitask) => {
                        let shortcut = if let Some(shortcut) = shortcut {
                            shortcut
                        } else {
                            haitask
                                .name
                                .split_once('/')
                                .map(|(_, name)| name)
                                .unwrap_or(&haitask.name)
                                .to_string()
                        };
                        let has_whitespace = shortcut.chars().any(|c| c.is_whitespace());
                        if has_whitespace {
                            errorln!(io, "Shortcut must not contain whitespace");
                            return ProcessCmdResult::loop_next();
                        }
                        match crate::feature::config_sync::merged_config_insert_config_starred_task_and_reload(
                            io,
                            cfg,
                            config_path_override,
                            asset_blob_cache,
                            session.asset_keyring.clone(),
                            db,
                            update_asset_tx,
                            api_client,
                            session.account.as_ref().map(|a| a.username.as_str()),
                            local,
                            &task_fqn,
                            &shortcut,
                        ).await {
                            Ok(_) => {}
                            Err(e) => {
                                errorln!(io, "{}", e);
                                return ProcessCmdResult::loop_next();
                            }
                        }
                        outln!(io, "Task starred: {} [shortcut: {}]", task_fqn, shortcut);
                    }
                    Err(e) => {
                        errorln!(io, "failed to parse haitask config: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                },
                Err(e) => {
                    errorln!(io, "error: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::StarRemove(cmd::StarRemoveCmd { shortcut, local }) => {
            match crate::feature::config_sync::merged_config_remove_config_starred_shortcut_and_reload(
                io,
                cfg,
                config_path_override,
                asset_blob_cache,
                session.asset_keyring.clone(),
                db,
                update_asset_tx,
                api_client,
                session.account.as_ref().map(|a| a.username.as_str()),
                local,
                &shortcut,
            ).await {
                Ok(_) => {}
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Starred => {
            for starred_task in cfg.starred_task.iter() {
                outln!(
                    io,
                    "Task: {} [shortcut: {}]",
                    starred_task.task,
                    starred_task.shortcut
                );
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskCacheFetch(cmd::TaskCacheFetchCmd { task_fqn }) => {
            if config::is_valid_task_fqn(&task_fqn).is_none() {
                errorln!(
                    io,
                    "invalid task fqn (fully-qualified name): format should be username/task-name"
                );
                return ProcessCmdResult::loop_next();
            };
            use api::types::task::TaskGetArg;
            match api_client
                .task_get(TaskGetArg {
                    task_fqn: task_fqn.to_owned(),
                })
                .await
            {
                Ok(res) => {
                    outln!(io, "Fetched {}@{}", res.task_fqn, res.task_version);
                    if let Err(e) = config::parse_haitask_config(&res.config) {
                        errorln!(io, "failed to parse haitask config: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                    if let Err(e) = config::write_task_to_cache_path(
                        session.account.as_ref().map(|a| a.username.as_str()),
                        &res.task_fqn,
                        &res.task_version,
                        &res.config,
                    ) {
                        errorln!(io, "failed to write haitask config: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                }
                Err(e) => {
                    errorln!(io, "error: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskEnd => {
            // Does not clear the conversation history because the user may
            // have accidentally entered task mode and we don't want to lose
            // their history when they exit. This makes accidentally using
            // /task instead of /task-include an inconvenience rather than
            // fatal.
            if session.cmd_task_end().await {
                infoln!(io, "task ended");
            } else {
                errorln!(io, "not in task mode");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskPublish(cmd::TaskPublishCmd { task_path }) => {
            let account = if let Some(ref account) = session.account {
                account
            } else {
                errorln!(
                    io,
                    "You must be logged-in to publish. Try /account-login or /account-new"
                );
                return ProcessCmdResult::loop_next();
            };
            let task_novar_path = haivar::replace_haivars(&io.out, &task_path, &cfg.haivars);
            let task_full_path = match shellexpand::full(&task_novar_path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            let (haitask_contents, haitask) = match config::read_haitask(&task_full_path) {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to load task: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            if !haitask.name.starts_with(&(account.username.clone() + "/")) {
                errorln!(
                    io,
                    "task name must be prefixed with your account username: {}/",
                    account.username
                );
                return ProcessCmdResult::loop_next();
            }

            use api::types::task::TaskPutArg;
            match api_client
                .task_put(TaskPutArg {
                    task_fqn: haitask.name.clone(),
                    config: haitask_contents,
                })
                .await
            {
                Ok(_) => {
                    successln!(
                        io,
                        "{}@{} added to repository.",
                        haitask.name,
                        haitask.version
                    );
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskEdit(cmd::TaskEditCmd { task_fqn }) => {
            let account = if let Some(ref account) = session.account {
                account
            } else {
                errorln!(
                    io,
                    "You must be logged-in to edit a task. Try /account-login or /account-new"
                );
                return ProcessCmdResult::loop_next();
            };
            if config::is_valid_task_fqn(&task_fqn).is_none() {
                errorln!(
                    io,
                    "invalid task fqn (fully-qualified name): format should be username/task-name"
                );
                return ProcessCmdResult::loop_next();
            };

            let (username, task_name) = task_fqn
                .split_once('/')
                .expect("unexpected task fqn format");
            if username != account.username {
                errorln!(io, "you can only edit tasks under your own account");
                return ProcessCmdResult::loop_next();
            }

            let temp_file = match tempfile::Builder::new()
                .prefix(&format!("{}_{}_", account.username, task_name))
                .suffix(".toml")
                .tempfile()
            {
                Ok(temp_file) => temp_file,
                Err(e) => {
                    errorln!(io, "Failed to create temporary file: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let temp_file_path = temp_file.path().to_string_lossy().into_owned();

            use api::types::task::TaskGetArg;
            match api_client
                .task_get(TaskGetArg {
                    task_fqn: task_fqn.to_owned(),
                })
                .await
            {
                Ok(res) => {
                    fs::write(&temp_file_path, res.config).unwrap_or_else(|e| {
                        errorln!(io, "Failed to write to temporary file: {}", e);
                    });
                    outln!(
                        io,
                        "Task available for editing at: {}\nWhen finished, publish your changes with: /task-publish {}",
                        temp_file_path,
                        temp_file_path
                    );
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next().with_new_temp_files(vec![temp_file])
        }
        cmd::Cmd::TaskForget(cmd::TaskForgetCmd { task_ref, key }) => {
            let task_name = if config::is_valid_task_fqn(&task_ref).is_some() {
                task_ref.clone()
            } else if task_ref.starts_with(".")
                || task_ref.starts_with("/")
                || task_ref.starts_with("~")
            {
                let task_path = match shellexpand::full(&task_ref) {
                    Ok(s) => s.into_owned(),
                    Err(e) => {
                        errorln!(io, "undefined path variable: {}", e.var_name);
                        return ProcessCmdResult::loop_next();
                    }
                };
                match config::read_haitask(&task_path) {
                    Ok((_, task)) => task.name,
                    Err(e) => {
                        errorln!(io, "failed to read task: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                }
            } else {
                errorln!(io, "unknown task: {}", task_ref);
                return ProcessCmdResult::loop_next();
            };
            db::forget_task_step_cache(
                &*db.lock().await,
                session
                    .account
                    .as_ref()
                    .map(|account| account.username.as_str())
                    .unwrap_or(""),
                &task_name,
                key.as_deref(),
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskPurge(cmd::TaskPurgeCmd { task_fqn }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.as_ref()
            } else {
                errorln!(io, "purge only supported for logged-in accounts");
                return ProcessCmdResult::loop_next();
            };
            if config::is_valid_task_fqn(&task_fqn).is_none() {
                errorln!(
                    io,
                    "invalid task fqn (fully-qualified name): format should be username/task-name"
                );
                return ProcessCmdResult::loop_next();
            };
            db::purge_task_step_cache(&*db.lock().await, &task_fqn);
            match config::purge_cached_task(username, &task_fqn) {
                Ok(_) => {
                    successln!(io, "{} purged", task_fqn);
                }
                Err(e) => {
                    errorln!(io, "error: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskSearch(cmd::TaskSearchCmd { q }) => {
            fn prepare_description(description: Option<String>, max_length: usize) -> String {
                let s = description.unwrap_or("".to_string()).replace("\n", " ");
                if s.chars().count() > max_length {
                    let truncated: String = s.chars().take(max_length - 3).collect();
                    format!("{}...", truncated)
                } else {
                    s.to_string()
                }
            }

            use api::types::task::TaskSearchArg;
            match api_client
                .task_search(TaskSearchArg { q: q.to_owned() })
                .await
            {
                Ok(res) => {
                    let terminal_width = crossterm::terminal::size()
                        // If the terminal width is less than 80, just treat it as
                        // 80 so that we don't try too hard to shrink the contents.
                        .map(|size| size.0.max(80) as usize)
                        // If this isn't being run in a terminal, be more generous
                        // with the width.
                        .unwrap_or(120);
                    let mut semantic_lines = vec![];
                    for semantic_match in res.semantic_matches {
                        semantic_lines.push((
                            format!(
                                "{} ({}) ({} dls)",
                                semantic_match.task_fqn,
                                semantic_match.task_version,
                                abbreviate_number(semantic_match.downloads),
                            ),
                            semantic_match,
                        ));
                    }
                    let mut syntactic_lines = vec![];
                    for syntactic_match in res.syntactic_matches {
                        syntactic_lines.push((
                            format!(
                                "{} ({}) ({} dls)",
                                syntactic_match.task_fqn,
                                syntactic_match.task_version,
                                abbreviate_number(syntactic_match.downloads),
                            ),
                            syntactic_match,
                        ));
                    }

                    let max_name_width = semantic_lines
                        .iter()
                        .chain(syntactic_lines.iter())
                        .map(|(s, _)| s.len())
                        .max()
                        .unwrap_or(0);

                    // -6 is for the padding and "# "
                    let width_for_description = terminal_width - max_name_width - 6;

                    outln!(io, "=== Semantic Matches ===");
                    for (semantic_line, semantic_match) in semantic_lines {
                        outln!(
                            io,
                            "{:width$}    # {}",
                            semantic_line,
                            prepare_description(semantic_match.description, width_for_description),
                            width = max_name_width,
                        );
                    }
                    outln!(io, "");
                    outln!(io, "=== Syntactic Matches === ");
                    for (syntactic_line, syntactic_match) in syntactic_lines {
                        outln!(
                            io,
                            "{:width$}    # {}",
                            syntactic_line,
                            prepare_description(syntactic_match.description, width_for_description),
                            width = max_name_width,
                        );
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskCat(cmd::TaskCatCmd { task_ref }) => {
            if let Some((config, haitask)) = get_haitask_from_task_ref(
                io,
                &api_client,
                session.account.as_ref().map(|a| a.username.as_ref()),
                &task_ref,
            )
            .await
            {
                outln!(
                    io,
                    "Web link: {}/task/{}@{}",
                    session::get_web_base_url(),
                    haitask.name,
                    haitask.version
                );
                term_color::print_with_syntax_highlighting(io, config.as_str(), "toml");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::TaskVersions(cmd::TaskVersionsCmd { task_fqn }) => {
            if config::is_valid_task_fqn(&task_fqn).is_none() {
                errorln!(
                    io,
                    "invalid task fqn (fully-qualified name): format should be username/task-name"
                );
                return ProcessCmdResult::loop_next();
            };
            use api::types::task::TaskListVersionsArg;
            match api_client
                .task_list_versions(TaskListVersionsArg {
                    task_fqn: task_fqn.to_owned(),
                })
                .await
            {
                Ok(res) => {
                    for version in res.versions {
                        outln!(io, "{}", version);
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Asset(cmd::AssetCmd {
            asset_name,
            editor,
            no_create,
        }) => {
            if !check_interactive_output(io) {
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            // Check access to target asset
            if !session_check_asset_access(io, api_client, session, &asset_name, true, true).await {
                return ProcessCmdResult::loop_next();
            }
            // Check access to prog asset
            if let Some(prog_asset_name) = editor.as_deref().and_then(|e| e.strip_prefix("@"))
                && !session_check_asset_access(
                    io,
                    api_client,
                    session,
                    prog_asset_name,
                    true,
                    false,
                )
                .await
            {
                return ProcessCmdResult::loop_next();
            }
            if let Some(editor) = editor.as_deref()
                && let Some(prog_asset_name) = editor.strip_prefix("@@")
            {
                crate::feature::asset_app::start_app_and_launch_browser(
                    &io,
                    config_path_override,
                    session,
                    db.clone(),
                    asset_blob_cache.clone(),
                    &api_client,
                    session.cmd_registry.get_filters(),
                    Some(&username),
                    update_asset_tx.clone(),
                    is_task_mode_step,
                    prog_asset_name,
                    Some(&asset_name),
                    false,
                    true,
                    None,
                )
                .await;
                ProcessCmdResult::loop_next()
            } else {
                let (decrypted_asset_contents, asset_entry, akm_info) =
                    match asset_reader::get_asset_and_metadata(
                        asset_blob_cache.clone(),
                        &api_client,
                        &asset_name,
                        true,
                        session
                            .access
                            .as_ref()
                            .map(|v| v.iter().collect::<Vec<_>>())
                            .as_deref(),
                    )
                    .await
                    .map(|(ac, mc, ae)| (ac, mc, Some(ae)))
                    {
                        Ok((asset_contents, md_contents, asset_entry)) => {
                            let akm_info = match asset_crypt::extract_akm_from_metadata(
                                io,
                                asset_blob_cache.clone(),
                                session.asset_keyring.clone(),
                                api_client.clone(),
                                Some(&KeyRecipient::User(username.clone())),
                                md_contents.as_deref(),
                            )
                            .await
                            {
                                Ok(akm_info) => akm_info,
                                Err(e) => {
                                    match e {
                                        asset_crypt::AkmSelectionError::Abort(msg) => {
                                            errorln!(io, "{}", msg);
                                        }
                                    }
                                    return ProcessCmdResult::loop_next();
                                }
                            };
                            if let Some(akm_info) = &akm_info {
                                match akm_info.decrypt(&asset_contents) {
                                    Ok(decrypted) => {
                                        (decrypted, asset_entry, Some(akm_info.clone()))
                                    }
                                    Err(e) => {
                                        errorln!(
                                            io,
                                            "failed to decrypt asset '{}': {}",
                                            asset_name,
                                            e
                                        );
                                        return ProcessCmdResult::loop_next();
                                    }
                                }
                            } else {
                                (asset_contents.to_vec(), asset_entry, None)
                            }
                        }
                        Err(asset_reader::GetAssetError::BadName) => {
                            if no_create {
                                errorln!(io, "asset does not exist: {}", asset_name);
                                return ProcessCmdResult::loop_next();
                            }
                            let akm_info = match asset_crypt::choose_akm_for_asset(
                                io,
                                asset_blob_cache.clone(),
                                session.asset_keyring.clone(),
                                api_client.clone(),
                                Some(&KeyRecipient::User(username.clone())),
                                &asset_crypt::extract_key_recipients_from_shared_asset_name(
                                    &asset_name,
                                    &username,
                                ),
                                None,
                                Some(asset_crypt::new_asset_akm_policy_by_asset_name(&asset_name)),
                            )
                            .await
                            {
                                Ok(akm_info) => akm_info,
                                Err(e) => {
                                    match e {
                                        asset_crypt::AkmSelectionError::Abort(msg) => {
                                            errorln!(io, "{}", msg);
                                        }
                                    }
                                    return ProcessCmdResult::loop_next();
                                }
                            };
                            (vec![], None, akm_info)
                        }
                        Err(e) => {
                            errorln!(io, "{}: failed to get: {}", asset_name, e);
                            return ProcessCmdResult::loop_next();
                        }
                    };

                let asset_entry_ref = asset_entry
                    .as_ref()
                    .map(|entry| (entry.entry_id.clone(), entry.asset.rev_id.clone()));
                let _ = asset_editor::edit_with_editor_api(
                    &io.out,
                    &api_client,
                    &session.shell,
                    &editor.clone().unwrap_or(session.editor.clone()),
                    &decrypted_asset_contents,
                    &asset_name,
                    asset_entry_ref,
                    asset_entry
                        .and_then(|entry| entry.metadata)
                        .and_then(|md| md.content_type),
                    false,
                    update_asset_tx,
                    akm_info,
                )
                .await;
                ProcessCmdResult::loop_next()
            }
        }
        cmd::Cmd::AssetPush(cmd::AssetPushCmd {
            asset_name,
            contents,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                api_client.clone(),
                Some(&KeyRecipient::User(username.clone())),
                &asset_name,
                false,
            )
            .await
            {
                Ok(akm_info) => akm_info,
                Err(e) => {
                    match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            errorln!(io, "{}", msg);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };
            if let Some(contents) = contents {
                let _ = update_asset_tx
                    .send(asset_async_writer::WorkerAssetMsg::Update(
                        asset_async_writer::WorkerAssetUpdate {
                            asset_name,
                            asset_entry_ref: None,
                            new_contents: contents.clone().into_bytes(),
                            is_push: true,
                            put_conflict_policy: None,
                            replace_conflict_policy: None,
                            api_client: api_client.clone(),
                            one_shot: true,
                            akm_info,
                            reply_channel: None,
                        },
                    ))
                    .await;
            } else {
                let _ = asset_editor::edit_with_editor_api(
                    &io.out,
                    &api_client,
                    &session.shell,
                    &session.editor,
                    &[],
                    &asset_name,
                    None,
                    None,
                    true,
                    update_asset_tx,
                    akm_info,
                )
                .await;
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetList(cmd::AssetListCmd {
            prefix,
            desc,
            full,
            hidden,
        }) => {
            let prefix = resolve_asset_name(&io.out, &prefix, session).await;
            {
                let list_prefix = if asset_reader::is_glob_pattern(&prefix) {
                    asset_reader::parse_glob_pattern(&prefix).0
                } else {
                    prefix.clone()
                };
                if !session_check_asset_list_access(io, api_client, session, &list_prefix).await {
                    return ProcessCmdResult::loop_next();
                }
            }
            // A dot in the last segment is treated as an implicit request for
            // hidden asset folders (`ls .sys/`, `ls .*`)
            let explicit_dot = prefix
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .map_or(false, |seg| seg.starts_with('.'));
            let show_hidden = hidden || explicit_dot;

            let (prefix, pattern) = if asset_reader::is_glob_pattern(&prefix) {
                let (prefix, pattern) = asset_reader::parse_glob_pattern(&prefix);
                (prefix, Some(pattern))
            } else {
                (prefix, None)
            };
            use crate::api::types::asset::{
                AssetEntryListArg, AssetEntryListError, AssetEntryListNextArg, AssetKind,
                EntryListOrder,
            };
            let mut asset_list_res = match api_client
                .asset_entry_list(AssetEntryListArg {
                    prefix: Some(prefix.clone()),
                    limit: 200,
                    order: if desc {
                        EntryListOrder::Desc
                    } else {
                        EntryListOrder::Asc
                    },
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    match e {
                        api::client::RequestError::Route(AssetEntryListError::Empty) => {
                            outln!(io, "[empty]");
                        }
                        _ => {
                            errorln!(io, "{}", e);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };

            // NOTE(UX win): If there is one entry that matches exactly the
            // prefix, it's likely that the user is trying to list the
            // contents of the folder. In this case, automatically list the
            // contents of the folder to save the user from having to re-type
            // the command with a trailing slash.
            if asset_list_res.entries.len() == 1
                && matches!(asset_list_res.entries[0].asset.kind, AssetKind::Folder)
                && asset_list_res.entries[0].name == prefix
            {
                let desc_option = if desc { ".desc" } else { "" };
                let full_option = if full { ".full" } else { "" };
                let hidden_option = if hidden { ".hidden" } else { "" };
                session
                    .cmd_queue
                    .lock()
                    .await
                    .push_cmd(session::CmdInput::internal(
                        format!(
                            "/asset-list{}{}{} {}/",
                            desc_option, full_option, hidden_option, prefix
                        ),
                        cmd_input.who.clone(),
                    ));
                return ProcessCmdResult::loop_next();
            }

            // Collect all entries (folders are embedded in the correct sort order).
            let mut entries = vec![];
            if asset_list_res.has_more {
                outln!(
                    io,
                    "[Listing assets in lexicographic (byte-order) due to size]"
                );
                loop {
                    entries.extend_from_slice(&asset_list_res.entries);
                    if !asset_list_res.has_more {
                        break;
                    }
                    asset_list_res = match api_client
                        .asset_entry_list_next(AssetEntryListNextArg {
                            cursor: asset_list_res.cursor,
                            limit: 200,
                        })
                        .await
                    {
                        Ok(res) => res,
                        Err(e) => {
                            errorln!(io, "{}", e);
                            return ProcessCmdResult::loop_next();
                        }
                    };
                }
            } else {
                // If all entries are fetched in one-go, sort them.
                entries.extend_from_slice(&asset_list_res.entries);
                entries.sort_by(|a, b| numeric_sort::cmp(&a.name, &b.name));
                if desc {
                    entries.reverse();
                }
            }

            let digits = count_digits(entries.len() as u32);
            let mut new_quick_index_vars = vec![];
            let mut quick_index = 0;

            // First pass: collect the entries that match the pattern so we can
            // compute column widths for the full table.
            let mut hidden_count = 0;
            let matched: Vec<&AssetEntry> = entries
                .iter()
                .filter(|entry| pattern.as_ref().map_or(true, |p| p.matches(&entry.name)))
                .filter_map(|entry| {
                    let is_hidden = matches!(entry.asset.kind, AssetKind::Folder)
                        && is_hidden_folder(&entry.name, &prefix);
                    if is_hidden {
                        hidden_count += 1;
                        if !show_hidden {
                            return None;
                        }
                    }
                    Some(entry)
                })
                .collect();

            if full {
                struct Row {
                    idx: String,
                    name: String,
                    id: String,
                    size: String,
                    ctype: String,
                    ts: String,
                    enc: String,
                    md: String,
                    acl: String,
                }

                // Column widths (measured in display width).
                let mut idx_w = "#".width();
                let mut name_w = "NAME".width();
                let mut id_w = "ID".width();
                let mut size_w = "SIZE".width();
                let mut type_w = "CON TYPE".width();
                let mut ts_w = "AGE".width();
                let mut enc_w = "ENC".width();
                let mut md_w = "MD".width();
                let mut acl_w = "ACL".width();

                let mut rows = vec![];

                for entry in &matched {
                    let is_folder = matches!(entry.asset.kind, AssetKind::Folder);

                    let idx = format!("{}", quick_index);

                    // Append glyphs to the name, like folders/push.
                    let push_symbol = if matches!(entry.asset.kind, AssetKind::Log) {
                        "📥"
                    } else {
                        ""
                    };
                    let name = if is_folder {
                        format!("{}📁", entry.name)
                    } else {
                        format!("{}{}", entry.name, push_symbol)
                    };

                    let id = entry.entry_id.to_string();

                    let size = if is_folder {
                        "-".to_string()
                    } else {
                        format_size(entry.total_size)
                    };

                    let ctype = entry
                        .metadata
                        .as_ref()
                        .and_then(|md| md.content_type.clone())
                        .unwrap_or_else(|| "-".to_string());

                    let ts = format_time_delta(&entry.asset.ts);

                    let enc = if entry
                        .metadata
                        .as_ref()
                        .map_or(false, |md| md.content_encrypted.is_some())
                    {
                        "🔒".to_string()
                    } else {
                        "".to_string()
                    };

                    let md = if entry.metadata.is_some() {
                        "✓".to_string()
                    } else {
                        "".to_string()
                    };

                    let acl = if !entry.asset.acl.is_empty() {
                        "✓".to_string()
                    } else {
                        "".to_string()
                    };

                    idx_w = idx_w.max(idx.width());
                    name_w = name_w.max(name.width());
                    id_w = id_w.max(id.width());
                    size_w = size_w.max(size.width());
                    type_w = type_w.max(ctype.width());
                    ts_w = ts_w.max(ts.width());
                    enc_w = enc_w.max(enc.width());
                    md_w = md_w.max(md.width());
                    acl_w = acl_w.max(acl.width());

                    rows.push(Row {
                        idx,
                        name,
                        id,
                        size,
                        ctype,
                        ts,
                        enc,
                        md,
                        acl,
                    });

                    new_quick_index_vars.push(entry.name.clone());
                    quick_index += 1;
                }

                // Helper closures for display-width-aware padding.
                let pad_right = |s: &str, w: usize| -> String {
                    let pad = w.saturating_sub(s.width());
                    format!("{}{}", s, " ".repeat(pad))
                };
                let pad_left = |s: &str, w: usize| -> String {
                    let pad = w.saturating_sub(s.width());
                    format!("{}{}", " ".repeat(pad), s)
                };

                let make_line = |idx: &str,
                                 name: &str,
                                 id: &str,
                                 size: &str,
                                 ctype: &str,
                                 ts: &str,
                                 enc: &str,
                                 md: &str,
                                 acl: &str|
                 -> String {
                    format!(
                        "{}  {}  {}  {}  {}  {}  {}  {}  {}",
                        pad_left(idx, idx_w),
                        pad_right(name, name_w),
                        pad_right(id, id_w),
                        pad_left(size, size_w),
                        pad_right(ctype, type_w),
                        pad_left(ts, ts_w),
                        pad_right(enc, enc_w),
                        pad_right(md, md_w),
                        pad_right(acl, acl_w),
                    )
                };

                // Header
                let header = make_line(
                    "#", "NAME", "ID", "SIZE", "CON TYPE", "AGE", "ENC", "MD", "ACL",
                );
                outln!(io, "{}", header);

                // Separator.
                let sep = make_line(
                    &"-".repeat(idx_w),
                    &"-".repeat(name_w),
                    &"-".repeat(id_w),
                    &"-".repeat(size_w),
                    &"-".repeat(type_w),
                    &"-".repeat(ts_w),
                    &"-".repeat(enc_w),
                    &"-".repeat(md_w),
                    &"-".repeat(acl_w),
                );
                outln!(io, "{}", sep);

                for row in &rows {
                    let line = make_line(
                        &row.idx, &row.name, &row.id, &row.size, &row.ctype, &row.ts, &row.enc,
                        &row.md, &row.acl,
                    );
                    outln!(io, "{}", line);
                }
            } else {
                // Existing behavior.
                for entry in &matched {
                    let line = if matches!(entry.asset.kind, AssetKind::Folder) {
                        printable_folder_line(&entry.name, Some((quick_index, digits)))
                    } else {
                        printable_asset_entry_line(entry, Some((quick_index, digits)))
                    };
                    outln!(io, "{}", line);
                    new_quick_index_vars.push(entry.name.clone());
                    quick_index += 1;
                }
            }

            if matched.is_empty() && hidden_count > 0 {
                outln!(io, "[empty] ({} hidden: use .hidden to show)", hidden_count);
            }

            session.quick_index_vars = new_quick_index_vars;
            if quick_index > 0 {
                let was_recording = io.record_off();
                outln!(io, "");
                outln!(
                    io,
                    "Tip: /a /asset can refer to assets by index using $0, $1, etc. AI is blind to indices."
                );
                io.record_set(was_recording);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetSearch(cmd::AssetSearchCmd { q, prefix }) => {
            let prefix = prefix
                .as_ref()
                .map(|p| asset_helper::expand_pub_asset_name(p, &session.account));
            // Search results are names under the prefix, so require list access.
            if !session_check_asset_list_access(
                io,
                api_client,
                session,
                prefix.as_deref().unwrap_or(""),
            )
            .await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::AssetEntrySearchArg;
            let asset_search_res = match api_client
                .asset_entry_search(AssetEntrySearchArg {
                    q: q.into(),
                    asset_pool_path: None,
                    prefix,
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let mut quick_index = 0;
            let mut new_quick_index_vars = vec![];
            let digits = count_digits(asset_search_res.semantic_matches.len() as u32);
            for entry in &asset_search_res.semantic_matches {
                let line = printable_asset_entry_line(entry, Some((quick_index, digits)));
                outln!(io, "{}", line);
                new_quick_index_vars.push(entry.name.clone());
                quick_index += 1;
            }
            session.quick_index_vars = new_quick_index_vars;
            if quick_index > 0 {
                let was_recording = io.record_off();
                outln!(io, "");
                outln!(
                    io,
                    "Tip: /a /asset can refer to assets by index using $0, $1, etc. AI is blind to indices."
                );
                io.record_set(was_recording);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetRead(cmd::AssetReadCmd {
            asset_names,
            show_line_numbers,
            image_hq,
            reader_view,
        })
        | cmd::Cmd::AssetCat(cmd::AssetCatCmd {
            asset_names,
            show_line_numbers,
            image_hq,
            reader_view,
        }) => {
            // Shared across all assets in this batch so a format_doc is only
            // resolved once.
            let mut format_doc_cache = crate::reader_view::FormatDocCache::new();
            let access_perms = session
                .access
                .as_ref()
                .map(|v| v.iter().collect::<Vec<_>>());
            let asset_names = futures::future::join_all(
                asset_names
                    .iter()
                    .map(|name| resolve_asset_name_with_rev(&io.out, name, session)),
            )
            .await;

            let mut history_entries = vec![];
            match asset_reader::fetch_assets_from_names_in_memory_extended(
                asset_blob_cache.clone(),
                api_client,
                &asset_names,
                4,
                true,
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
            )
            .await
            {
                Ok(asset_reader::AssetFetchGroupResult {
                    fetched: asset_map,
                    skipped_content_restrictions: assets_skipped_content_restrictions,
                    skipped_folders: assets_skipped_folders,
                    access_denied,
                    ..
                }) => {
                    for asset_name in &access_denied {
                        errorln!(io, "error: asset '{}' skipped: access denied.", asset_name);
                    }
                    for asset_name in &assets_skipped_content_restrictions {
                        let err_msg = format!(
                            "error: asset '{}' skipped due to content restrictions.",
                            asset_name
                        );
                        errorln!(io, "{}", err_msg);
                    }
                    for asset_name in &assets_skipped_folders {
                        let err_msg = format!(
                            "error: asset '{}' skipped because it is a folder.",
                            asset_name
                        );
                        errorln!(io, "{}", err_msg);
                    }
                    for (asset_name, fetch_res) in &asset_map {
                        let asset_md_json: Option<serde_json::Value> = match fetch_res {
                            Ok(asset_reader::AssetFetchResult {
                                metadata: Some(md), ..
                            }) if reader_view => serde_json::from_slice(md).ok(),
                            _ => None,
                        };
                        let (decrypted_asset_contents, asset_entry) = match fetch_res {
                            Ok(asset_reader::AssetFetchResult {
                                data: asset_contents,
                                metadata: md_contents,
                                asset: asset_info,
                            }) => {
                                let (base_name, rev_id) = asset_helper::split_asset_rev(asset_name);
                                match asset_crypt::maybe_decrypt_asset_contents_with_latest_md_fallback(
                                    io,
                                    asset_blob_cache.clone(),
                                    session.asset_keyring.clone(),
                                    &api_client,
                                    session
                                        .account
                                        .as_ref()
                                        .map(|a| KeyRecipient::User(a.username.clone()))
                                        .as_ref(),
                                    base_name,
                                    asset_contents,
                                    md_contents.as_deref(),
                                    // Older revisions may need the latest
                                    // metadata to decrypt.
                                    rev_id.is_some(),
                                )
                                .await
                                {
                                    Ok(decrypted_asset_contents) => {
                                        (decrypted_asset_contents, asset_info)
                                    }
                                    Err(e) => {
                                        errorln!(
                                            io,
                                            "failed to decrypt asset '{}': {}",
                                            asset_name,
                                            e
                                        );
                                        return ProcessCmdResult::loop_next();
                                    }
                                }
                            }
                            Err(e) => {
                                match e {
                                    asset_reader::GetAssetError::AccessDenied => {
                                        errorln!(io, "{}: access denied", asset_name);
                                    }
                                    asset_reader::GetAssetError::BadName => {
                                        errorln!(io, "{}: asset not found", asset_name);
                                    }
                                    asset_reader::GetAssetError::DataFetchFailed(e) => {
                                        errorln!(io, "{}: fetch failed: {}", asset_name, e);
                                    }
                                };
                                return ProcessCmdResult::loop_next();
                            }
                        };

                        match String::from_utf8(decrypted_asset_contents.clone()) {
                            Ok(asset_contents_string) => {
                                let (view_notice, asset_contents_string) = if reader_view {
                                    // Try to use the reader view
                                    use crate::reader_view::{self, ReaderViewResolution};
                                    match reader_view::resolve(
                                        asset_md_json.as_ref(),
                                        &mut format_doc_cache,
                                        asset_blob_cache.clone(),
                                        api_client,
                                        access_perms.as_deref(),
                                    )
                                    .await
                                    {
                                        ReaderViewResolution::None => (None, asset_contents_string),
                                        ReaderViewResolution::Invalid(e, src) => {
                                            tracing::info!(
                                                "{}: invalid reader_view ({}): {}; loaded raw",
                                                asset_name,
                                                src,
                                                e
                                            );
                                            (None, asset_contents_string)
                                        }
                                        ReaderViewResolution::Steps(steps, src) => {
                                            match reader_view::apply(
                                                &steps,
                                                asset_contents_string.clone(),
                                            )
                                            .await
                                            {
                                                Ok(view) => (
                                                    Some(reader_view::mk_notice(
                                                        &steps,
                                                        &src,
                                                        asset_contents_string.len(),
                                                        view.len(),
                                                    )),
                                                    view,
                                                ),
                                                Err(e) => {
                                                    tracing::info!(
                                                        "{}: reader_view failed ({}): {}; loaded raw",
                                                        asset_name,
                                                        src,
                                                        e
                                                    );
                                                    (None, asset_contents_string)
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    (None, asset_contents_string)
                                };
                                let asset_contents_with_delimeters = add_content_delimiters(
                                    if view_notice.is_some() {
                                        "ASSET-READER-VIEW"
                                    } else {
                                        "ASSET"
                                    },
                                    &asset_contents_string,
                                    &asset_name,
                                    Some(&format!("rev_id={}", asset_entry.rev_id)),
                                    show_line_numbers,
                                );
                                let asset_contents_with_delimeters = match view_notice {
                                    Some(view_notice) => {
                                        format!(
                                            "{}\n{}",
                                            view_notice, asset_contents_with_delimeters
                                        )
                                    }
                                    None => asset_contents_with_delimeters,
                                };
                                let token_count = bpe_tokenizer
                                    .encode_with_special_tokens(&asset_contents_with_delimeters)
                                    .len() as u32;

                                let was_recording = io.record_off();
                                if matches!(cmd, cmd::Cmd::AssetRead(_)) {
                                    outln!(io, "Loaded: {} ({} tokens)", asset_name, token_count);
                                } else {
                                    outln!(
                                        io,
                                        "{}",
                                        if show_line_numbers {
                                            add_line_numbers(&asset_contents_string)
                                        } else {
                                            asset_contents_string.clone()
                                        }
                                    );
                                }
                                io.record_set(was_recording);
                                history_entries.push(HistoryEntry::UserText(
                                    asset_contents_with_delimeters.clone(),
                                ));
                            }
                            Err(_e) => {
                                let mut loaded = false;

                                // Not text, try opening as image
                                let image_capability =
                                    config::get_ai_model_capability(&session.ai).image;
                                let use_thumbnail = image_capability
                                    .as_ref()
                                    .map(|cap| !image_hq && !cap.auto_resize)
                                    .unwrap_or(false);

                                match loader::encode_image_bytes_to_png_base64(
                                    decrypted_asset_contents.clone().into(),
                                    use_thumbnail,
                                ) {
                                    Ok((img_png_b64, img_dim)) => {
                                        if image_capability.is_none() {
                                            errorln!(io, "model does not support images");
                                            return ProcessCmdResult::loop_next();
                                        }
                                        let token_count = session::calc_image_tokens(
                                            &session.ai,
                                            image_hq,
                                            img_dim,
                                        );
                                        history_entries.push(HistoryEntry::UserImage(
                                            img_png_b64.clone(),
                                            image_hq,
                                            img_dim,
                                        ));
                                        let was_recording = io.record_off();
                                        if matches!(cmd, cmd::Cmd::AssetCat(_)) {
                                            io.display("image/png", &img_png_b64);
                                        } else {
                                            outln!(
                                                io,
                                                "Loaded: {} ({} tokens)",
                                                asset_name,
                                                token_count.to_formatted_string(&Locale::en)
                                            );
                                        }
                                        io.record_set(was_recording);
                                        loaded = true;
                                    }
                                    Err(_e) => {}
                                }
                                if !loaded {
                                    use pdf_inspector::process_pdf_mem;
                                    if let Ok(result) = process_pdf_mem(&decrypted_asset_contents) {
                                        if let Some(pdf_as_markdown) = &result.markdown {
                                            let pdf_contents_with_delimeters =
                                                add_content_delimiters(
                                                    "ASSET-PDF-TEXT-EXTRACTED",
                                                    pdf_as_markdown,
                                                    &asset_name,
                                                    Some(&format!("rev_id={}", asset_entry.rev_id)),
                                                    false,
                                                );
                                            let token_count = bpe_tokenizer
                                                .encode_with_special_tokens(
                                                    &pdf_contents_with_delimeters,
                                                )
                                                .len()
                                                as u32;
                                            let was_recording = io.record_off();
                                            if matches!(cmd, cmd::Cmd::AssetCat(_)) {
                                                outln!(io, "{}", pdf_as_markdown);
                                            } else {
                                                outln!(
                                                    io,
                                                    "Loaded: {} ({} tokens)",
                                                    &asset_name,
                                                    token_count.to_formatted_string(&Locale::en)
                                                );
                                            }
                                            io.record_set(was_recording);
                                            history_entries.push(HistoryEntry::UserText(
                                                pdf_contents_with_delimeters,
                                            ));
                                            loaded = true;
                                        }
                                    }
                                }
                                if !loaded {
                                    errorln!(
                                        io,
                                        "failed to load as text, image, or PDF: {}",
                                        asset_name,
                                    );
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            }
            ProcessCmdResult::loop_next()
                .with_retention_policy(LogEntryRetentionPolicy::ConversationLoad)
                .with_history_entries(history_entries)
                .with_history_entries_visible(matches!(cmd, cmd::Cmd::AssetCat(_)))
        }
        cmd::Cmd::AssetWrite(cmd::AssetWriteCmd {
            asset_name,
            contents,
            encrypt,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            if !asset_helper::is_likely_valid_asset_name(&asset_name, true) {
                // A client-side check is performed because interactive editors
                // like vim sometimes swallow the error message which means a
                // user won't be aware that their new asset didn't save.
                errorln!(io, "invalid name");
                return ProcessCmdResult::loop_next();
            } else if encrypt && asset_name.starts_with("/") {
                errorln!(io, "cannot create encrypted asset in the public pool");
                return ProcessCmdResult::loop_next();
            }
            let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                api_client.clone(),
                Some(&KeyRecipient::User(username.clone())),
                &asset_name,
                encrypt,
            )
            .await
            {
                Ok(akm_info) => akm_info,
                Err(e) => {
                    match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            errorln!(io, "{}", msg);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };
            // WARN: The conversation history is updated before the write is
            // complete.
            let _ = update_asset_tx
                .send(asset_async_writer::WorkerAssetMsg::Update(
                    asset_async_writer::WorkerAssetUpdate {
                        asset_name: asset_name.clone(),
                        asset_entry_ref: None,
                        new_contents: contents.clone().unwrap_or("".to_string()).into_bytes(),
                        is_push: false,
                        put_conflict_policy: None,
                        replace_conflict_policy: None,
                        api_client: api_client.clone(),
                        one_shot: true,
                        akm_info: akm_info.clone(),
                        reply_channel: None,
                    },
                ))
                .await;
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetPatch(cmd::AssetPatchCmd {
            asset_name,
            search,
            replace,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            let (decrypted_asset_contents, asset_entry, akm_info) =
                match asset_reader::get_asset_and_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &asset_name,
                    true,
                    session
                        .access
                        .as_ref()
                        .map(|v| v.iter().collect::<Vec<_>>())
                        .as_deref(),
                )
                .await
                .map(|(ac, mc, ae)| (ac, mc, Some(ae)))
                {
                    Ok((asset_contents, md_contents, asset_entry)) => {
                        let akm_info = match asset_crypt::extract_akm_from_metadata(
                            io,
                            asset_blob_cache.clone(),
                            session.asset_keyring.clone(),
                            api_client.clone(),
                            Some(&KeyRecipient::User(username.clone())),
                            md_contents.as_deref(),
                        )
                        .await
                        {
                            Ok(akm_info) => akm_info,
                            Err(e) => {
                                match e {
                                    asset_crypt::AkmSelectionError::Abort(msg) => {
                                        errorln!(io, "{}", msg);
                                    }
                                }
                                return ProcessCmdResult::loop_next();
                            }
                        };
                        if let Some(akm_info) = &akm_info {
                            match akm_info.decrypt(&asset_contents) {
                                Ok(decrypted) => (decrypted, asset_entry, Some(akm_info.clone())),
                                Err(e) => {
                                    errorln!(io, "failed to decrypt asset '{}': {}", asset_name, e);
                                    return ProcessCmdResult::loop_next();
                                }
                            }
                        } else {
                            (asset_contents.to_vec(), asset_entry, None)
                        }
                    }
                    Err(asset_reader::GetAssetError::BadName) => {
                        errorln!(io, "asset does not exist: {}", asset_name);
                        return ProcessCmdResult::loop_next();
                    }
                    Err(e) => {
                        errorln!(io, "{}: failed to get: {}", asset_name, e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            let decrypted_asset_contents_str = match String::from_utf8(decrypted_asset_contents) {
                Ok(s) => s,
                Err(e) => {
                    errorln!(io, "asset contents are not valid UTF-8: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let asset_entry_ref = asset_entry
                .as_ref()
                .map(|entry| (entry.entry_id.clone(), entry.asset.rev_id.clone()));
            match search_and_replace(&decrypted_asset_contents_str, &search, &replace, 10) {
                ReplaceResult::Success(new_contents) => {
                    let _ = update_asset_tx
                        .send(asset_async_writer::WorkerAssetMsg::Update(
                            asset_async_writer::WorkerAssetUpdate {
                                asset_name: asset_name.clone(),
                                asset_entry_ref: asset_entry_ref,
                                new_contents: new_contents.into_bytes(),
                                is_push: false,
                                put_conflict_policy: None,
                                replace_conflict_policy: None,
                                api_client: api_client.clone(),
                                one_shot: true,
                                akm_info: akm_info.clone(),
                                reply_channel: None,
                            },
                        ))
                        .await;
                    outln!(io, "ok");
                }
                ReplaceResult::NoMatch => {
                    errorln!(io, "no matches found");
                }
                ReplaceResult::MultipleMatches(expanded_matches) => {
                    let mut msg = format!(
                        "search string isn't unique (found {} matches)",
                        expanded_matches.len()
                    );
                    for expanded_match in expanded_matches {
                        msg.push_str("<<<<<<< START EXPANDED MATCH\n");
                        msg.push_str(&expanded_match);
                        msg.push_str("\n>>>>>>> END EXPANDED MATCH\n");
                    }
                    errorln!(io, "{}", msg);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetRevisions(cmd::AssetRevisionsCmd {
            asset_name,
            count,
            full,
        }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }

            use crate::api::types::asset::{
                AssetRevisionIterArg, AssetRevisionIterNextArg, EntryRef, RevisionIterDirection,
            };

            let count = count.unwrap_or(10);

            const PAGE_SIZE: u32 = 100;
            let page_limit = |fetched: usize| -> u32 {
                (count as usize)
                    .saturating_sub(fetched)
                    .min(PAGE_SIZE as usize) as u32
            };

            // (revision, starts_fork): `starts_fork` marks the first revision
            // of a parent revision-chain that the asset was forked from.
            let mut revisions: Vec<(crate::api::types::asset::AssetRevision, bool)> = vec![];
            let mut iter_res = match api_client
                .asset_revision_iter(AssetRevisionIterArg {
                    entry_ref: EntryRef::Name(asset_name.clone()),
                    limit: page_limit(0),
                    direction: RevisionIterDirection::Older,
                    after_rev_id: None,
                })
                .await
            {
                Ok(res) => (res.revisions, res.next),
                Err(e) => {
                    errorln!(io, "failed to get revisions: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let mut next_is_fork = false;
            loop {
                let (page, next) = iter_res;
                for (i, rev) in page.into_iter().enumerate() {
                    revisions.push((rev, i == 0 && next_is_fork));
                }
                let Some(next) = next else { break };
                let limit = page_limit(revisions.len());
                if limit == 0 {
                    break;
                }
                next_is_fork = next.is_fork;
                iter_res = match api_client
                    .asset_revision_iter_next(AssetRevisionIterNextArg {
                        cursor: next.cursor,
                        limit,
                    })
                    .await
                {
                    Ok(res) => (res.revisions, res.next),
                    Err(e) => {
                        errorln!(io, "failed to get revisions: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            }

            if revisions.is_empty() {
                outln!(io, "[no revisions]");
                return ProcessCmdResult::loop_next();
            }

            let mut new_quick_index_vars = vec![];
            if full {
                // Full table rendering
                let headers = [
                    "#", "REV ID", "OP", "BY", "AGE", "SIZE", "HASH", "MD REV", "CON TYPE", "ENC",
                    "TITLE",
                ];
                // Columns that are right-aligned.
                let right_aligned = [0usize, 4, 5];
                let mut rows: Vec<Vec<String>> = vec![];
                for (i, (rev, starts_fork)) in revisions.iter().enumerate() {
                    let md = rev.metadata.as_ref();
                    let mut op = format_revision_op(&rev.op);
                    if rev.redacted {
                        op.push_str(" [redacted]");
                    }
                    if *starts_fork {
                        op.push_str(" [fork]");
                    }
                    rows.push(vec![
                        i.to_string(),
                        rev.asset.rev_id.clone(),
                        op,
                        format_created_by(&rev.asset.created_by),
                        format_time_delta(&rev.asset.ts),
                        format_size(rev.asset.size),
                        rev.asset
                            .hash
                            .as_deref()
                            .map(|h| h.chars().take(12).collect())
                            .unwrap_or_else(|| "-".to_string()),
                        md.map(|md| md.rev_id.clone())
                            .unwrap_or_else(|| "-".to_string()),
                        md.and_then(|md| md.content_type.clone())
                            .unwrap_or_else(|| "-".to_string()),
                        if md.map_or(false, |md| md.content_encrypted.is_some()) {
                            "🔒".to_string()
                        } else {
                            "".to_string()
                        },
                        md.and_then(|md| md.title.clone())
                            .unwrap_or_else(|| "".to_string()),
                    ]);
                    new_quick_index_vars.push(asset_helper::join_asset_rev(
                        &asset_name,
                        Some(&rev.asset.rev_id),
                    ));
                }
                let mut widths: Vec<usize> = headers.iter().map(|h| h.width()).collect();
                for row in &rows {
                    for (w, cell) in widths.iter_mut().zip(row) {
                        *w = (*w).max(cell.width());
                    }
                }
                let make_line = |cells: &[String]| -> String {
                    cells
                        .iter()
                        .enumerate()
                        .map(|(i, cell)| {
                            let pad = " ".repeat(widths[i].saturating_sub(cell.width()));
                            if right_aligned.contains(&i) {
                                format!("{}{}", pad, cell)
                            } else {
                                format!("{}{}", cell, pad)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("  ")
                        .trim_end()
                        .to_string()
                };
                let header_cells: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
                outln!(io, "{}", make_line(&header_cells));
                let sep_cells: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
                outln!(io, "{}", make_line(&sep_cells));
                for row in &rows {
                    outln!(io, "{}", make_line(row));
                }
            } else {
                // Simple rendering: one line per revision
                let digits = count_digits(revisions.len() as u32) as usize;
                let rev_w = revisions
                    .iter()
                    .map(|(r, _)| r.asset.rev_id.width())
                    .max()
                    .unwrap_or(0);
                let ops: Vec<String> = revisions
                    .iter()
                    .map(|(r, _)| format_revision_op(&r.op))
                    .collect();
                let op_w = ops.iter().map(|o| o.width()).max().unwrap_or(0);
                let bys: Vec<String> = revisions
                    .iter()
                    .map(|(r, _)| format_created_by(&r.asset.created_by))
                    .collect();
                let by_w = bys.iter().map(|b| b.width()).max().unwrap_or(0);
                for (i, (rev, starts_fork)) in revisions.iter().enumerate() {
                    if *starts_fork {
                        outln!(io, "{:>digits$}  -- forked from --", "", digits = digits);
                    }
                    let age = format_time_delta(&rev.asset.ts);
                    let redacted = if rev.redacted { "  [redacted]" } else { "" };
                    outln!(
                        io,
                        "{:>digits$}  {}  {:<op_w$}  {:<by_w$}  {:>4} ago{}",
                        i,
                        format!("{:<rev_w$}", rev.asset.rev_id, rev_w = rev_w).yellow(),
                        ops[i],
                        bys[i],
                        age,
                        redacted,
                        digits = digits,
                        op_w = op_w,
                        by_w = by_w,
                    );
                    new_quick_index_vars.push(asset_helper::join_asset_rev(
                        &asset_name,
                        Some(&rev.asset.rev_id),
                    ));
                }
            }
            if revisions.len() >= count as usize {
                outln!(io, "[limited to {} revisions]", revisions.len());
            }
            session.quick_index_vars = new_quick_index_vars;
            let was_recording = io.record_off();
            outln!(io, "");
            outln!(
                io,
                "Tip: view a revision with /asset-cat {}@<rev-id> (or $0, $1, etc.)",
                asset_name
            );
            io.record_set(was_recording);
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetRevisionRedact(cmd::AssetRevisionRedactCmd { asset_name, rev_id }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            let entry_id =
                match asset_reader::get_asset_entry(&api_client, &asset_name, false).await {
                    Ok(get_res) => get_res.entry.entry_id,
                    Err(e) => {
                        errorln!(io, "failed to get asset entry: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            use crate::api::types::asset::AssetRevisionRedactArg;
            match api_client
                .asset_revision_redact(AssetRevisionRedactArg { entry_id, rev_id })
                .await
            {
                Ok(_redact_res) => {
                    outln!(io, "ok");
                }
                Err(e) => {
                    errorln!(io, "failed to redact revisions: {}", e);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetFollow(cmd::AssetFollowCmd { asset_name }) => {
            outln!(io, "WARN: /asset-follow is for debugging.");
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::{
                AssetRevisionIterArg, AssetRevisionIterNextArg, EntryRef, RevisionIterDirection,
            };
            let mut cursor = match api_client
                .asset_revision_iter(AssetRevisionIterArg {
                    entry_ref: EntryRef::Name(asset_name),
                    limit: 1,
                    direction: RevisionIterDirection::Newer,
                    after_rev_id: None,
                })
                .await
            {
                Ok(iter_res) => iter_res.next.expect("missing cursor").cursor,
                Err(e) => {
                    errorln!(io, "failed to get revisions: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            use futures_util::{SinkExt, StreamExt};
            use tokio_tungstenite::connect_async;
            use tokio_tungstenite::tungstenite::Message;

            let listen_url = format!(
                "{}/notify/listen",
                session::get_api_base_url().replace("http", "ws")
            );
            let (mut ws_stream, _) = match connect_async(listen_url).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to connect: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            use crate::api::types::notify::{ListenAsset, NotifyListenArg};
            let arg = NotifyListenArg::Asset(ListenAsset {
                cursor: cursor.clone(),
            });
            ws_stream
                .send(Message::Text(serde_json::to_string(&arg).unwrap().into()))
                .await
                .unwrap();

            let (_interrupt_guard, interrupt) = ctrlc_handler.interrupt_notify();
            while let Some(msg) = {
                tokio::select! {
                    msg = ws_stream.next() => msg,
                    _ = interrupt.notified() => {
                        return ProcessCmdResult::loop_next();
                    }
                }
            } {
                outln!(io, "Received: {:?}", msg);
                match msg {
                    Ok(_msg) => {
                        // NOTE: `msg` isn't finalized so do not use contents.
                        cursor = match api_client
                            .asset_revision_iter_next(AssetRevisionIterNextArg {
                                cursor,
                                limit: 10,
                            })
                            .await
                        {
                            Ok(iter_res) => {
                                for revision in iter_res.revisions {
                                    if let Some(data_url) = revision.asset.url.as_ref()
                                        && let Ok(contents_bin) =
                                            asset_reader::download_with_new_client(data_url).await
                                    {
                                        let contents = String::from_utf8_lossy(&contents_bin);
                                        outln!(io, "{}", &contents);
                                    }
                                }
                                iter_res.next.expect("missing cursor").cursor
                            }
                            Err(e) => {
                                errorln!(io, "failed to get revisions: {}", e);
                                return ProcessCmdResult::loop_next();
                            }
                        };
                    }
                    Err(e) => {
                        errorln!(io, "websocket: {}", e);
                        break;
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetListen(cmd::AssetListenCmd { asset_name, cursor }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::{
                AssetCreatedBy, AssetRevisionIterArg, AssetRevisionIterNextArg, EntryRef,
                RevisionIterDirection,
            };
            let revision_start_cursor = if let Some(cursor) = cursor {
                cursor.clone()
            } else {
                match api_client
                    .asset_revision_iter(AssetRevisionIterArg {
                        entry_ref: EntryRef::Name(asset_name),
                        limit: 1,
                        direction: RevisionIterDirection::Newer,
                        after_rev_id: None,
                    })
                    .await
                {
                    Ok(iter_res) => iter_res.next.expect("missing cursor").cursor,
                    Err(e) => {
                        errorln!(io, "failed to get revisions: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                }
            };

            use futures_util::{SinkExt, StreamExt};
            use tokio_tungstenite::connect_async;
            use tokio_tungstenite::tungstenite::Message;

            let listen_url = format!(
                "{}/notify/listen",
                session::get_api_base_url().replace("http", "ws")
            );
            use crate::api::types::notify::{ListenAsset, NotifyListenArg};
            let arg = NotifyListenArg::Asset(ListenAsset {
                cursor: revision_start_cursor.clone(),
            });

            let mut attempt = 0;

            let (_interrupt_guard, interrupt) = ctrlc_handler.interrupt_notify();

            loop {
                let (mut ws_stream, _) = match connect_async(&listen_url).await {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "failed to connect: {}", e);
                        attempt += 1;
                        let backoff_duration =
                            std::time::Duration::from_secs(2_u64.pow(attempt).min(60)); // Cap backoff
                        outln!(io, "retrying in {} seconds...", backoff_duration.as_secs());
                        // For ergonomics, support ctrl+c to stop reconnecting
                        tokio::select! {
                            _ = interrupt.notified() => {
                                return ProcessCmdResult::loop_next();
                            }
                            _ = tokio::time::sleep(backoff_duration) => {
                            }
                        }
                        continue;
                    }
                };
                if attempt > 0 {
                    outln!(io, "connected");
                    attempt = 0;
                }
                ws_stream
                    .send(Message::Text(serde_json::to_string(&arg).unwrap().into()))
                    .await
                    .unwrap();

                if let Some(msg) = {
                    // For ergonomics, support ctrl+c to stop listening
                    tokio::select! {
                        msg = ws_stream.next() => msg,
                        _ = interrupt.notified() => {
                            return ProcessCmdResult::loop_next();
                        }
                    }
                } {
                    match msg {
                        Ok(_msg) => {
                            // NOTE: `msg` isn't finalized so do not use contents.
                            match api_client
                                .asset_revision_iter_next(AssetRevisionIterNextArg {
                                    cursor: revision_start_cursor.clone(),
                                    limit: 1,
                                })
                                .await
                            {
                                Ok(iter_res) => {
                                    if let Some(revision) = iter_res.revisions.first() {
                                        let mut output_lines = vec![];
                                        output_lines.push(format!(
                                            "data url: {}\n",
                                            revision
                                                .asset
                                                .url
                                                .as_ref()
                                                .unwrap_or(&"none".to_string())
                                        ));
                                        output_lines
                                            .push(format!("data size: {}\n", revision.asset.size));
                                        output_lines.push(format!(
                                            "data hash: {}\n",
                                            revision
                                                .asset
                                                .hash
                                                .as_ref()
                                                .unwrap_or(&"none".to_string())
                                        ));
                                        output_lines.push(format!("data op: {:?}\n", revision.op));
                                        if let AssetCreatedBy::User(ref created_by_user) =
                                            revision.asset.created_by
                                        {
                                            output_lines.push(format!(
                                                "by (user): {}\n",
                                                created_by_user.username
                                            ));
                                        }
                                        output_lines.push(format!(
                                            "data by: {:?}\n",
                                            revision.asset.created_by
                                        ));
                                        if let Some(md) = revision.metadata.as_ref() {
                                            output_lines.push(format!(
                                                "metadata url: {}\n",
                                                md.url.as_ref().unwrap_or(&"none".to_string())
                                            ));
                                            output_lines
                                                .push(format!("metadata size: {}\n", md.size));
                                            output_lines
                                                .push(format!("metadata hash: {:?}\n", md.hash));
                                        }
                                        output_lines.push(format!(
                                            "next cursor: {}\n",
                                            iter_res.next.expect("missing cursor").cursor
                                        ));
                                        let output = output_lines.join("");
                                        outln!(io, "{}", output);
                                    }
                                    break;
                                }
                                Err(e) => {
                                    errorln!(io, "failed to get revisions: {}", e);
                                    return ProcessCmdResult::loop_next();
                                }
                            };
                        }
                        Err(e) => {
                            // If the connection is reset, it's likely due to a timeout.
                            // In that case, ignore the error. If the server is not
                            // responding, we expect the reconnection attempt to fail
                            // and notify the user.
                            if !e
                                .to_string()
                                .contains("Connection reset without closing handshake")
                            {
                                errorln!(io, "websocket: {}", e);
                            }
                        }
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetLink(cmd::AssetLinkCmd { asset_name }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::AssetGetArg;
            let asset_data_url = match api_client
                .asset_get(AssetGetArg {
                    name: asset_name.clone(),
                })
                .await
            {
                Ok(res) => {
                    if res
                        .entry
                        .metadata
                        .as_ref()
                        .map_or(false, |md| md.content_encrypted.is_some())
                    {
                        errorln!(io, "encrypted assets cannot have links");
                        return ProcessCmdResult::loop_next();
                    } else if let Some(data_url) = res.entry.asset.url {
                        data_url
                    } else {
                        errorln!(io, "asset does not have link");
                        return ProcessCmdResult::loop_next();
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            outln!(io, "Expiring link (24 hours):");
            outln!(io, "{}", asset_data_url);
            if let Some(public_asset_url) = asset_helper::get_public_asset_url(&asset_name) {
                outln!(io);
                outln!(io, "Permalink:");
                outln!(io, "{}", public_asset_url);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetRemove(cmd::AssetRemoveCmd {
            asset_name,
            recursive,
        }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if asset_name == "*" {
                errorln!(io, "cannot use wildcard at root");
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::{AssetKind, AssetRemoveArg};
            let folder_policy = if recursive {
                asset_reader::FolderPolicy::IncludeAndRecurse
            } else {
                // Allows for removal of folder assets, but not their contents
                asset_reader::FolderPolicy::IncludeOnly
            };
            let asset_entries = match asset_reader::get_asset_entries_from_globs(
                &api_client,
                &[asset_name.clone()],
                folder_policy,
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
                true,
            )
            .await
            {
                Ok(asset_entries) => asset_entries,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            if asset_entries.is_empty() {
                errorln!(io, "no match: {}", asset_name);
            } else if asset_entries.len() == 1
                && !recursive
                && !asset_reader::is_glob_pattern(&asset_name)
            {
                // If the user specified a single asset name without a glob
                // pattern, we can remove it directly.
                let asset_entry = &asset_entries[0];
                if asset_entry.asset.kind == AssetKind::Folder {
                    warnln!(
                        io,
                        "{}: removing folder-asset only; use /asset-remove-recursive to remove contents",
                        asset_entry.name
                    );
                }
                match api_client
                    .asset_remove(AssetRemoveArg {
                        name: asset_entry.name.clone(),
                        rev_id: None,
                    })
                    .await
                {
                    Ok(_) => {}
                    Err(e) => {
                        errorln!(io, "{}: {}", asset_entry.name, e);
                    }
                }
            } else {
                for asset_entry in &asset_entries {
                    if !recursive && asset_entry.asset.kind == AssetKind::Folder {
                        outln!(
                            io,
                            "{} [folder-asset only, use /asset-remove-recursive to remove contents]",
                            asset_entry.name
                        );
                    } else {
                        outln!(io, "{}", asset_entry.name);
                    }
                }
                // Some glob was used, so ask user for confirmation
                let q = "Are you sure you want to remove the following assets? (y/N)";
                let Some(answer) = io.query(&crate::io::Query::confirm(q)).into_option() else {
                    return ProcessCmdResult::loop_next();
                };
                let answer = answer.trim().to_lowercase();
                if answer != "y" && answer != "yes" {
                    record_outln!(io, "{} {}", q, answer);
                    errorln!(io, "cancelled");
                    return ProcessCmdResult::loop_next();
                }

                for asset_entry in asset_entries {
                    match api_client
                        .asset_remove(AssetRemoveArg {
                            name: asset_entry.name.clone(),
                            rev_id: None,
                        })
                        .await
                    {
                        Ok(_) => {
                            outln!(io, "{}", asset_entry.name);
                        }
                        Err(e) => {
                            errorln!(io, "{}: {}", asset_entry.name, e);
                        }
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetMove(cmd::AssetMoveCmd {
            source_asset_name,
            dest_asset_name,
        }) => {
            let _username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let source_asset_name =
                asset_helper::expand_pub_asset_name(&source_asset_name, &session.account);
            let dest_asset_name =
                asset_helper::expand_pub_asset_name(&dest_asset_name, &session.account);
            if !session_check_asset_access(io, api_client, session, &source_asset_name, true, true)
                .await
            {
                return ProcessCmdResult::loop_next();
            }
            if !session_check_asset_access(io, api_client, session, &dest_asset_name, false, true)
                .await
            {
                return ProcessCmdResult::loop_next();
            }

            use crate::api::types::asset::AssetMoveArg;
            match api_client
                .asset_move(AssetMoveArg {
                    source_name: source_asset_name,
                    target_name: dest_asset_name,
                })
                .await
            {
                Ok(_) => {}
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCopy(cmd::AssetCopyCmd {
            source_asset_name,
            dest_asset_name,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let source_asset_name = resolve_asset_name(&io.out, &source_asset_name, session).await;
            let mut target_asset_name =
                resolve_asset_name(&io.out, &dest_asset_name, session).await;

            // If target ends with '/', append the filename from source
            if target_asset_name.ends_with('/') {
                let source_filename = source_asset_name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&source_asset_name);
                target_asset_name.push_str(source_filename);
            }

            let mut copy_tasks = vec![(source_asset_name, target_asset_name)];

            while let Some((source_asset_name, target_asset_name)) = copy_tasks.pop() {
                // Source read is enforced by get_asset_and_metadata(perms).
                if !session_check_asset_access(
                    io,
                    api_client,
                    session,
                    &target_asset_name,
                    false,
                    true,
                )
                .await
                {
                    return ProcessCmdResult::loop_next();
                }
                let (data_contents, source_md_contents, source_asset_entry) =
                    match asset_reader::get_asset_and_metadata(
                        asset_blob_cache.clone(),
                        &api_client,
                        &source_asset_name,
                        false,
                        session
                            .access
                            .as_ref()
                            .map(|v| v.iter().collect::<Vec<_>>())
                            .as_deref(),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(e) => {
                            errorln!(io, "{}: failed to get: {}", source_asset_name, e);
                            return ProcessCmdResult::loop_next();
                        }
                    };
                let decrypted_asset_contents = match asset_crypt::maybe_decrypt_asset_contents(
                    io,
                    asset_blob_cache.clone(),
                    session.asset_keyring.clone(),
                    &api_client,
                    Some(&KeyRecipient::User(username.clone())),
                    &data_contents,
                    source_md_contents.as_deref(),
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "failed to decrypt: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };

                let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                    io,
                    asset_blob_cache.clone(),
                    session.asset_keyring.clone(),
                    api_client.clone(),
                    Some(&KeyRecipient::User(username.clone())),
                    &target_asset_name,
                    false,
                )
                .await
                {
                    Ok(akm_info) => akm_info,
                    Err(e) => {
                        match e {
                            asset_crypt::AkmSelectionError::Abort(msg) => {
                                errorln!(io, "{}", msg);
                            }
                        }
                        return ProcessCmdResult::loop_next();
                    }
                };

                let _ = update_asset_tx
                    .send(asset_async_writer::WorkerAssetMsg::Update(
                        asset_async_writer::WorkerAssetUpdate {
                            asset_name: target_asset_name.clone(),
                            asset_entry_ref: None,
                            new_contents: decrypted_asset_contents.clone(),
                            is_push: false,
                            put_conflict_policy: None,
                            replace_conflict_policy: None,
                            api_client: api_client.clone(),
                            one_shot: true,
                            akm_info: akm_info.clone(),
                            reply_channel: None,
                        },
                    ))
                    .await;

                // Wait until copied asset is committed along with metadata if
                // encryption applicable. That way the subsequent metadata fetch
                // will have the up-to-date info.
                asset_async_writer::flush_asset_updates(&update_asset_tx).await;

                let (target_md_contents, target_asset_entry) =
                    match asset_reader::get_only_asset_metadata(
                        asset_blob_cache.clone(),
                        &api_client,
                        &target_asset_name,
                        false,
                        session
                            .access
                            .as_ref()
                            .map(|v| v.iter().collect::<Vec<_>>())
                            .as_deref(),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(e) => {
                            errorln!(io, "{}: failed to get: {}", target_asset_name, e);
                            return ProcessCmdResult::loop_next();
                        }
                    };

                let source_attachment_id = format!(":{}:", source_asset_entry.entry_id);
                let target_attachment_id = format!(":{}:", target_asset_entry.entry_id);

                let source_md = source_md_contents.as_ref().and_then(|md| {
                    let contents = String::from_utf8_lossy(md)
                        .replace(&source_attachment_id, &target_attachment_id);
                    serde_json::from_str::<serde_json::Value>(&contents).ok()
                });

                let target_md = target_md_contents.as_ref().and_then(|md| {
                    let contents = String::from_utf8_lossy(md);
                    serde_json::from_str::<serde_json::Value>(&contents).ok()
                });

                if source_md != target_md
                    && let Some(merged_md) =
                        asset_async_writer::metadata_merge(source_md, target_md)
                {
                    let md_contents =
                        serde_json::to_string(&merged_md).expect("failed to serialize metadata");

                    use crate::api::types::asset::{AssetMetadataPutArg, PutConflictPolicy};

                    match api_client
                        .asset_metadata_put(AssetMetadataPutArg {
                            name: target_asset_name.clone(),
                            data: md_contents,
                            conflict_policy: PutConflictPolicy::Override,
                        })
                        .await
                    {
                        Ok(_) => {}
                        Err(e) => {
                            errorln!(io, "{}", e);
                            return ProcessCmdResult::loop_next();
                        }
                    }
                }

                match asset_helper::list_all_asset_entries(&api_client, &source_attachment_id).await
                {
                    Ok(entries) => {
                        for entry in entries {
                            copy_tasks.push((
                                entry.name.clone(),
                                entry
                                    .name
                                    .replace(&source_attachment_id, &target_attachment_id),
                            ));
                        }
                    }
                    Err(_) => {
                        errorln!(
                            io,
                            "failed to list attachments for asset: {}",
                            source_asset_name
                        );
                        errorln!(io, "copy is incomplete");
                    }
                }

                // Final write of body rewriting the attachment references
                let _ = update_asset_tx
                    .send(asset_async_writer::WorkerAssetMsg::Update(
                        asset_async_writer::WorkerAssetUpdate {
                            asset_name: target_asset_name.clone(),
                            asset_entry_ref: None,
                            new_contents: decrypted_asset_contents
                                .replace(&source_attachment_id, &target_attachment_id),
                            is_push: false,
                            put_conflict_policy: None,
                            replace_conflict_policy: None,
                            api_client: api_client.clone(),
                            one_shot: true,
                            akm_info: akm_info.clone(),
                            reply_channel: None,
                        },
                    ))
                    .await;
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetImport(cmd::AssetImportCmd {
            target_asset_name,
            source_file_path,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let target_asset_name = resolve_asset_name(&io.out, &target_asset_name, &session).await;
            if !session_check_asset_access(io, api_client, session, &target_asset_name, false, true)
                .await
            {
                return ProcessCmdResult::loop_next();
            }
            let source_file_path = match shellexpand::full(&source_file_path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            let asset_contents = match fs::read(source_file_path) {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to read: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            // Support importing into an asset-log by checking if the target is
            // already a log.
            let is_push = asset_reader::get_asset_entry(api_client, &target_asset_name, true)
                .await
                .map(|e| e.entry.asset.kind == AssetKind::Log)
                .unwrap_or(false);

            let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                api_client.clone(),
                Some(&KeyRecipient::User(username.clone())),
                &target_asset_name,
                false,
            )
            .await
            {
                Ok(akm_info) => akm_info,
                Err(e) => {
                    match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            errorln!(io, "{}", msg);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };

            let _ = update_asset_tx
                .send(asset_async_writer::WorkerAssetMsg::Update(
                    asset_async_writer::WorkerAssetUpdate {
                        asset_name: target_asset_name.clone(),
                        asset_entry_ref: None,
                        new_contents: asset_contents,
                        is_push,
                        put_conflict_policy: None,
                        replace_conflict_policy: None,
                        api_client: api_client.clone(),
                        one_shot: true,
                        akm_info: akm_info.clone(),
                        reply_channel: None,
                    },
                ))
                .await;

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetExport(cmd::AssetExportCmd {
            source_asset_name,
            target_file_path,
        }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let source_asset_name = resolve_asset_name(&io.out, &source_asset_name, session).await;
            // Special case if target is `.`
            let target_file_path = if target_file_path == "." {
                match source_asset_name.rsplit('/').next() {
                    Some(filename) => filename.to_string(),
                    None => source_asset_name.clone(), // If no slashes
                }
            } else {
                target_file_path.to_owned()
            };
            let target_file_path = match shellexpand::full(&target_file_path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            let (data_contents, md_contents, _asset_entry) =
                match asset_reader::get_asset_and_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &source_asset_name,
                    false,
                    session
                        .access
                        .as_ref()
                        .map(|v| v.iter().collect::<Vec<_>>())
                        .as_deref(),
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "{}: failed to get: {}", source_asset_name, e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            let decrypted_asset_contents = match asset_crypt::maybe_decrypt_asset_contents(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                session
                    .account
                    .as_ref()
                    .map(|a| KeyRecipient::User(a.username.clone()))
                    .as_ref(),
                &data_contents,
                md_contents.as_deref(),
            )
            .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to decrypt: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            match fs::write(&target_file_path, decrypted_asset_contents) {
                Ok(_) => {}
                Err(e) => {
                    errorln!(io, "failed to save: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetSyncDown(cmd::AssetSyncDownCmd {
            prefix,
            target_path,
        }) => {
            let prefix = if prefix == "-" {
                None
            } else {
                Some(asset_helper::expand_pub_asset_name(
                    &prefix,
                    &session.account,
                ))
            };
            if !session_check_asset_prefix_access(
                io,
                api_client,
                session,
                prefix.as_deref().unwrap_or(""),
                true,
                false,
            )
            .await
            {
                return ProcessCmdResult::loop_next();
            }
            let target_path = match shellexpand::full(&target_path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            // Same local folder sync_down will write to
            let local_dir = match prefix.as_deref() {
                Some(p) => asset_sync::normalize_sync_down_args(p, &target_path).1,
                None => std::path::PathBuf::from(&target_path),
            };
            // Blocks concurrent bisync/manual syncs on this folder
            let _sync_lock = match crate::feature::asset_bisync::acquire_manual_sync_lock(
                "/asset-sync-down",
                &local_dir,
                &local_dir.to_string_lossy(),
            ) {
                Ok(lock) => lock,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            let _ = asset_sync::sync_down(
                &io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                session
                    .account
                    .as_ref()
                    .map(|a| KeyRecipient::User(a.username.clone())),
                prefix.as_deref(),
                &target_path,
                None,
                debug,
            )
            .await;
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetSyncUp(cmd::AssetSyncUpCmd {
            source_path,
            target_prefix,
            sync_new_files,
            sync_deletes,
            init_haisync,
            force,
            dry_run,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let source_path = match shellexpand::full(&source_path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            let target_prefix = if target_prefix == "-" {
                None
            } else {
                Some(asset_helper::expand_pub_asset_name(
                    &target_prefix,
                    &session.account,
                ))
            };
            if !session_check_asset_prefix_access(
                io,
                api_client,
                session,
                target_prefix.as_deref().unwrap_or(""),
                true,
                true,
            )
            .await
            {
                return ProcessCmdResult::loop_next();
            }
            // Blocks concurrent bisync/manual syncs on this folder. Taken
            // even for dry runs so the preview isn't of a folder in flux.
            let _sync_lock = match crate::feature::asset_bisync::acquire_manual_sync_lock(
                "/asset-sync-up",
                std::path::Path::new(&source_path),
                &source_path,
            ) {
                Ok(lock) => lock,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            match asset_sync::sync_up(
                &io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                update_asset_tx,
                &source_path,
                target_prefix.as_deref(),
                asset_sync::SyncUpOptions {
                    sync_new_files,
                    sync_deletes,
                    init_haisync,
                    force_deletes: force,
                    max_concurrent_uploads: 10,
                    debug,
                    dry_run,
                    rejected_names: None,
                },
            )
            .await
            {
                Ok(sync_results) => {
                    for res in &sync_results {
                        if matches!(res.action, asset_sync::SyncUpAction::Skipped) {
                            continue;
                        }
                        outln!(
                            io,
                            "sync: path={} -> name={}: action={}: {}",
                            res.file_path,
                            res.asset_name,
                            res.action,
                            if res.success {
                                "ok".to_string()
                            } else {
                                res.error.clone().unwrap_or_default()
                            },
                        )
                    }

                    // Print summary
                    let created = sync_results
                        .iter()
                        .filter(|r| {
                            matches!(r.action, asset_sync::SyncUpAction::Created) && r.success
                        })
                        .count();
                    let updated = sync_results
                        .iter()
                        .filter(|r| {
                            matches!(r.action, asset_sync::SyncUpAction::Updated) && r.success
                        })
                        .count();
                    let moved = sync_results
                        .iter()
                        .filter(|r| {
                            matches!(r.action, asset_sync::SyncUpAction::Moved) && r.success
                        })
                        .count();
                    let forked = sync_results
                        .iter()
                        .filter(|r| {
                            matches!(r.action, asset_sync::SyncUpAction::Forked { .. }) && r.success
                        })
                        .count();
                    let skipped = sync_results
                        .iter()
                        .filter(|r| matches!(r.action, asset_sync::SyncUpAction::Skipped))
                        .count();
                    let skipped_new = sync_results
                        .iter()
                        .filter(|r| matches!(r.action, asset_sync::SyncUpAction::SkippedNew))
                        .count();
                    let deleted = sync_results
                        .iter()
                        .filter(|r| {
                            matches!(r.action, asset_sync::SyncUpAction::Deleted) && r.success
                        })
                        .count();
                    let failed = sync_results.iter().filter(|r| !r.success).count();

                    outln!(
                        io,
                        "Sync up complete: {} created, {} updated, {} moved, {} forked, {} deleted, {} unchanged, {} skipped (new), {} failed",
                        created,
                        updated,
                        moved,
                        forked,
                        deleted,
                        skipped,
                        skipped_new,
                        failed
                    );
                }
                Err(e) => {
                    errorln!(io, "failed to sync up: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetSyncDiff(cmd::AssetSyncDiffCmd { path }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            if !session_check_unrestricted(io, session, "/asset-sync-diff") {
                return ProcessCmdResult::loop_next();
            }
            let path_style = detect_path_style(&path);
            let path = match shellexpand::full(&path) {
                Ok(s) => s.into_owned(),
                Err(e) => {
                    errorln!(io, "undefined path variable: {}", e.var_name);
                    return ProcessCmdResult::loop_next();
                }
            };
            match asset_sync::sync_up(
                &io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                update_asset_tx,
                &path,
                None,
                asset_sync::SyncUpOptions {
                    sync_new_files: true,
                    sync_deletes: true,
                    init_haisync: false,
                    force_deletes: false,
                    max_concurrent_uploads: 1,
                    debug,
                    dry_run: true,
                    rejected_names: None,
                },
            )
            .await
            {
                Ok(sync_results) => {
                    for result in &sync_results {
                        if !result.dry_run {
                            panic!("sync_up should be in dry_run mode for AssetSyncDiff");
                        }
                        if matches!(
                            result.action,
                            asset_sync::SyncUpAction::Skipped
                                | asset_sync::SyncUpAction::SkippedNew
                        ) {
                            continue;
                        }
                        outln!(
                            io,
                            "{:<10}: {}",
                            result.action,
                            simplify_path(&result.file_path, &path_style)
                        );
                    }
                }
                Err(e) => {
                    errorln!(io, "failed to sync diff: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetTemp(cmd::AssetTempCmd { asset_name, count }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }

            use crate::api::types::asset::{
                AssetRevisionIterArg, AssetRevisionIterNextArg, EntryRef, RevisionIterDirection,
            };

            let mut remaining = if let Some(count) = count {
                outln!(io, "(newest revisions first)");
                count
            } else {
                1
            };
            let iter_res = match api_client
                .asset_revision_iter(AssetRevisionIterArg {
                    entry_ref: EntryRef::Name(asset_name.clone()),
                    limit: std::cmp::min(10, remaining),
                    direction: RevisionIterDirection::Older,
                    after_rev_id: None,
                })
                .await
            {
                Ok(iter_res) => iter_res,
                Err(e) => {
                    errorln!(io, "failed to get revisions: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            remaining -= iter_res.revisions.len() as u32;
            let mut revision_cursor = iter_res.next.clone();

            let sync_res = asset_sync::sync_down_entries(
                &io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                session
                    .account
                    .as_ref()
                    .map(|a| KeyRecipient::User(a.username.clone())),
                asset_sync::AssetSyncSource::AssetRevision((
                    asset_name.clone(),
                    iter_res.revisions.clone(),
                )),
                None,
                None,
                true,
            )
            .await;
            let mut new_temp_files = vec![];
            for (source, data_temp_file, metadata_temp_file) in sync_res {
                if let Some(data_temp_file) = data_temp_file {
                    outln!(
                        io,
                        "Asset '{}' revision {} data copied to '{}'",
                        asset_name,
                        source.asset.rev_id,
                        data_temp_file.path().display()
                    );
                    new_temp_files.push(data_temp_file);
                }
                if let Some(metadata_temp_file) = metadata_temp_file
                    && let Some(metadata_info) = source.metadata.as_ref()
                {
                    outln!(
                        io,
                        "Asset '{}' revision {} metadata (revision {}) copied to '{}'",
                        asset_name,
                        source.asset.rev_id,
                        metadata_info.rev_id,
                        metadata_temp_file.path().display()
                    );
                    new_temp_files.push(metadata_temp_file);
                }
            }

            loop {
                if remaining == 0 {
                    break;
                }
                if let Some(next) = revision_cursor {
                    let iter_next_res = match api_client
                        .asset_revision_iter_next(AssetRevisionIterNextArg {
                            cursor: next.cursor,
                            limit: std::cmp::min(10, remaining),
                        })
                        .await
                    {
                        Ok(iter_next_res) => iter_next_res,
                        Err(e) => {
                            errorln!(io, "failed to get revisions: {}", e);
                            return ProcessCmdResult::loop_next();
                        }
                    };
                    remaining -= iter_next_res.revisions.len() as u32;
                    revision_cursor = iter_next_res.next;

                    let sync_res = asset_sync::sync_down_entries(
                        &io,
                        asset_blob_cache.clone(),
                        session.asset_keyring.clone(),
                        &api_client,
                        session
                            .account
                            .as_ref()
                            .map(|a| KeyRecipient::User(a.username.clone())),
                        asset_sync::AssetSyncSource::AssetRevision((
                            asset_name.clone(),
                            iter_next_res.revisions.clone(),
                        )),
                        None,
                        None,
                        true,
                    )
                    .await;
                    for (source, data_temp_file, metadata_temp_file) in sync_res {
                        if let Some(data_temp_file) = data_temp_file {
                            outln!(
                                io,
                                "Asset '{}' revision {} data copied to '{}'",
                                asset_name,
                                source.asset.rev_id,
                                data_temp_file.path().display()
                            );
                            new_temp_files.push(data_temp_file);
                        }
                        if let Some(metadata_temp_file) = metadata_temp_file
                            && let Some(metadata_info) = source.metadata.as_ref()
                        {
                            outln!(
                                io,
                                "Asset '{}' revision {} metadata (revision {}) copied to '{}'",
                                asset_name,
                                source.asset.rev_id,
                                metadata_info.rev_id,
                                metadata_temp_file.path().display()
                            );
                            new_temp_files.push(metadata_temp_file);
                        }
                    }
                } else {
                    break;
                }
            }
            ProcessCmdResult::loop_next().with_new_temp_files(new_temp_files)
        }
        cmd::Cmd::AssetRevisionTemp(cmd::AssetRevisionTempCmd { asset_name, rev_id }) => {
            let _username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }

            use api::types::asset::{AssetRevisionGetArg, EntryRef};
            let revision_get_res = match api_client
                .asset_revision_get(AssetRevisionGetArg {
                    entry_ref: EntryRef::Name(asset_name.to_string()),
                    rev_id: Some(rev_id.clone()),
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to get asset revision: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let sync_res = asset_sync::sync_down_entries(
                &io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                session
                    .account
                    .as_ref()
                    .map(|a| KeyRecipient::User(a.username.clone())),
                asset_sync::AssetSyncSource::AssetRevision((
                    asset_name.clone(),
                    vec![revision_get_res.revision.clone()],
                )),
                None,
                None,
                true,
            )
            .await;

            let mut new_temp_files = vec![];
            for (source, data_temp_file, metadata_temp_file) in sync_res {
                if let Some(data_temp_file) = data_temp_file {
                    outln!(
                        io,
                        "Asset '{}' revision {} data copied to '{}'",
                        asset_name,
                        source.asset.rev_id,
                        data_temp_file.path().display()
                    );
                    new_temp_files.push(data_temp_file);
                }
                if let Some(metadata_temp_file) = metadata_temp_file
                    && let Some(metadata_info) = source.metadata.as_ref()
                {
                    outln!(
                        io,
                        "Asset '{}' revision {} metadata (revision {}) copied to '{}'",
                        asset_name,
                        source.asset.rev_id,
                        metadata_info.rev_id,
                        metadata_temp_file.path().display()
                    );
                    new_temp_files.push(metadata_temp_file);
                }
            }
            let revision_header = mk_revision_header(&revision_get_res.revision);
            outln!(io, "\n{}", revision_header);
            ProcessCmdResult::loop_next().with_new_temp_files(new_temp_files)
        }
        cmd::Cmd::AssetAclGet(cmd::AssetAclGetCmd { asset_name }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use api::types::asset::AssetGetArg;
            match api_client
                .asset_get(AssetGetArg {
                    name: asset_name.to_owned(),
                })
                .await
            {
                Ok(res) => {
                    outln!(io, "{}", format_asset_acl(&res.entry.asset, None));
                }
                Err(err) => {
                    errorln!(io, "{}", err);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetAclGetEffective(cmd::AssetAclGetEffectiveCmd { asset_name }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use api::types::asset::{AssetEntryAclGetEffectiveArg, EntryRef};
            match api_client
                .asset_entry_acl_get_effective(AssetEntryAclGetEffectiveArg {
                    entry_ref: EntryRef::Name(asset_name.to_owned()),
                })
                .await
            {
                Ok(res) => {
                    let output = format!(
                        "read-data: {}\nread-revisions: {}\nwrite-data: {}\npush-data: {}",
                        if res.read_data { "true" } else { "false" },
                        if res.read_revisions { "true" } else { "false" },
                        if res.write_data { "true" } else { "false" },
                        if res.push_data { "true" } else { "false" },
                    );
                    outln!(io, "{}", output);
                }
                Err(err) => {
                    errorln!(io, "{}", err);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetAclSet(cmd::AssetAclSetCmd {
            asset_name,
            ace_principal,
            settings,
        }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next().with_error(true);
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            use api::types::asset::{
                AceEffectSet, AssetAcePrincipal, AssetEntryAclSetArg, EntryRef,
            };
            let api_ace_principal = match ace_principal {
                cmd::AssetAcePrincipal::User(ref username) => {
                    AssetAcePrincipal::User(username.clone())
                }
                cmd::AssetAcePrincipal::Everyone => AssetAcePrincipal::Everyone,
            };
            fn get_api_ace_effect(ace_effect: &cmd::AssetAceEffect) -> AceEffectSet {
                match ace_effect {
                    cmd::AssetAceEffect::Allow => AceEffectSet::Allow,
                    cmd::AssetAceEffect::Deny => AceEffectSet::Deny,
                    cmd::AssetAceEffect::Inherit => AceEffectSet::Inherit,
                }
            }
            match api_client
                .asset_entry_acl_set(AssetEntryAclSetArg {
                    entry_ref: EntryRef::Name(asset_name.to_owned()),
                    principal: api_ace_principal,
                    read_data: if let Some(ace_effect) =
                        settings.get(&cmd::AssetAcePermission::ReadData)
                    {
                        Some(get_api_ace_effect(ace_effect))
                    } else {
                        None
                    },
                    read_revisions: if let Some(ace_effect) =
                        settings.get(&cmd::AssetAcePermission::ReadRevisions)
                    {
                        Some(get_api_ace_effect(ace_effect))
                    } else {
                        None
                    },
                    write_data: if let Some(ace_effect) =
                        settings.get(&cmd::AssetAcePermission::WriteData)
                    {
                        Some(get_api_ace_effect(ace_effect))
                    } else {
                        None
                    },
                    push_data: if let Some(ace_effect) =
                        settings.get(&cmd::AssetAcePermission::PushData)
                    {
                        Some(get_api_ace_effect(ace_effect))
                    } else {
                        None
                    },
                })
                .await
            {
                Ok(_) => ProcessCmdResult::loop_next(),
                Err(e) => {
                    errorln!(io, "could not set acl: {}", e);
                    ProcessCmdResult::loop_next().with_error(true)
                }
            }
        }
        cmd::Cmd::AssetShare(cmd::AssetShareCmd {
            asset_name,
            recipient,
            write,
        }) => {
            let principal = if recipient.contains(":") {
                recipient.clone()
            } else {
                format!("user:{}", recipient)
            };
            let ace = if write {
                "allow:read-data allow:read-revisions allow:write-data allow:push-data"
            } else {
                "allow:read-data allow:read-revisions"
            };
            ProcessCmdResult::loop_next()
                .with_new_cmds(vec![
                    session::CmdInput::internal(
                        format!("/asset-crypt-grant '{}' {}", asset_name, recipient),
                        cmd_input.who.clone(),
                    ),
                    session::CmdInput::internal(
                        format!("/asset-acl-set '{}' {} {}", asset_name, principal, ace,),
                        cmd_input.who.clone(),
                    ),
                ])
                .with_new_cmds_cascade_error(true)
        }
        cmd::Cmd::AssetUnshare(cmd::AssetUnshareCmd {
            asset_name,
            recipient,
        }) => {
            let principal = if recipient.contains(":") {
                recipient.clone()
            } else {
                format!("user:{}", recipient)
            };
            ProcessCmdResult::loop_next().with_new_cmds(vec![
                session::CmdInput::internal(format!("/asset-crypt-revoke '{}' {}", asset_name, recipient), cmd_input.who.clone()),
                session::CmdInput::internal(format!(
                        "/asset-acl-set '{}' {} inherit:read-data inherit:read-revisions inherit:write-data inherit:push-data",
                        asset_name, principal
                    ), cmd_input.who.clone()),
            ]).with_new_cmds_cascade_error(true)
        }
        cmd::Cmd::AssetMdGet(cmd::AssetMdGetCmd { asset_name }) => {
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::{AssetGetArg, AssetMetadataInfo};
            match api_client.asset_get(AssetGetArg { name: asset_name }).await {
                Ok(res) => {
                    if let Some(AssetMetadataInfo {
                        url: Some(metadata_url),
                        ..
                    }) = res.entry.metadata.as_ref()
                    {
                        match asset_reader::download_with_new_client(metadata_url).await {
                            Ok(contents_bin) => {
                                let contents = String::from_utf8_lossy(&contents_bin);
                                let md_json = serde_json::from_str::<serde_json::Value>(&contents)
                                    .expect("failed to parse metadata");
                                let contents_pretty = serde_json::to_string_pretty(&md_json)
                                    .expect("failed to pretty-print md json");
                                outln!(io, "{}", &contents_pretty);
                            }
                            Err(e) => {
                                errorln!(io, "Failed to download metadata: {}", e);
                            }
                        }
                    } else {
                        outln!(io, "no metadata");
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetMdSet(cmd::AssetMdSetCmd {
            asset_name,
            metadata,
        }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::{AssetMetadataPutArg, PutConflictPolicy};
            match api_client
                .asset_metadata_put(AssetMetadataPutArg {
                    name: asset_name,
                    data: metadata.clone(),
                    conflict_policy: PutConflictPolicy::Override,
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "metadata put failed: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetMdSetKey(cmd::AssetMdSetKeyCmd {
            asset_name,
            key,
            value,
        }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            let value_json = match serde_json::from_str::<serde_json::Value>(&value) {
                Ok(value_json) => value_json,
                Err(e) => {
                    errorln!(io, "not a json value: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            match asset_async_writer::asset_metadata_set_key(
                &api_client,
                &asset_name,
                &key,
                Some(value_json),
            )
            .await
            {
                Ok(_) => {}
                Err(_) => {
                    errorln!(io, "metadata set key failed");
                    return ProcessCmdResult::loop_next();
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetMdJq(cmd::AssetMdJqCmd {
            asset_name,
            filter,
            write,
        }) => {
            let Some(filter) = filter else {
                errorln!(io, "jq filter is required");
                return ProcessCmdResult::loop_next();
            };
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            let md_json = match asset_reader::get_only_asset_metadata(
                asset_blob_cache.clone(),
                &api_client,
                &asset_name,
                false,
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
            )
            .await
            {
                Ok((None, _)) => {
                    errorln!(io, "asset has no metadata");
                    return ProcessCmdResult::loop_next();
                }
                Ok((Some(md), _)) => {
                    let contents = String::from_utf8_lossy(&md);
                    let md_json = serde_json::from_str::<serde_json::Value>(&contents)
                        .expect("failed to parse metadata");
                    md_json
                }
                Err(e) => {
                    errorln!(io, "failed to get metadata: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let metadata = match crate::jaq_helper::run_jaq(&filter, &md_json) {
                Ok(metadata) => metadata,
                Err(e) => {
                    errorln!(io, "failed to run jq filter: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            outln!(
                io,
                "{}",
                serde_json::to_string_pretty(&metadata).expect("failed to serialize metadata")
            );

            if write {
                let new_md_contents =
                    serde_json::to_string(&metadata).expect("failed to serialize metadata");

                use crate::api::types::asset::{AssetMetadataPutArg, PutConflictPolicy};
                match api_client
                    .asset_metadata_put(AssetMetadataPutArg {
                        name: asset_name,
                        data: new_md_contents,
                        conflict_policy: PutConflictPolicy::Override,
                    })
                    .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "metadata put failed: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetMdDelKey(cmd::AssetMdDelKeyCmd { asset_name, key }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            match asset_async_writer::asset_metadata_set_key(&api_client, &asset_name, &key, None)
                .await
            {
                Ok(_) => {}
                Err(_) => {
                    errorln!(io, "metadata del key failed");
                    return ProcessCmdResult::loop_next();
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetFolderNew(cmd::AssetFolderNewCmd { name }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let asset_name = resolve_asset_name(&io.out, &name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }

            use api::types::asset::AssetFolderCreateArg;
            // Determine AKM before creating the folder so that we don't use
            // its existence as evidence of the AKM choice.
            let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                api_client.clone(),
                Some(&KeyRecipient::User(username.to_string())),
                &asset_name,
                false,
            )
            .await
            {
                Ok(akm_info) => akm_info,
                Err(e) => {
                    match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            errorln!(io, "error: {}", msg);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };
            let folder_create_res = match api_client
                .asset_folder_create(AssetFolderCreateArg {
                    name: asset_name.clone(),
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "error: failed to create folder: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            if folder_create_res
                .entry
                .metadata
                .as_ref()
                .map(|md| md.content_encrypted.is_none())
                .unwrap_or(true)
                && let Some(akm_info) = akm_info.as_ref()
            {
                // If this is the first time putting the asset and it's
                // encrypted, store the encryption metadata.
                if let Err(e) = asset_crypt::put_asset_encryption_metadata(
                    &api_client,
                    &folder_create_res.entry.name,
                    &akm_info,
                )
                .await
                {
                    errorln!(io, "failed to put asset encryption metadata: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptGrant(cmd::AssetCryptGrantCmd {
            asset_name,
            recipient,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next().with_error(true);
            };

            let anchor_asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &anchor_asset_name, false, true)
                .await
            {
                return ProcessCmdResult::loop_next();
            }

            let mut grant_tasks = vec![anchor_asset_name];

            while let Some(asset_name) = grant_tasks.pop() {
                let (md_contents, asset_entry) = match asset_reader::get_only_asset_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &asset_name,
                    false,
                    session
                        .access
                        .as_ref()
                        .map(|v| v.iter().collect::<Vec<_>>())
                        .as_deref(),
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "{}", e);
                        return ProcessCmdResult::loop_next().with_error(true);
                    }
                };
                if let Some(md_contents) = md_contents.as_ref() {
                    match asset_crypt::akm_grant(
                        &io,
                        asset_blob_cache.clone(),
                        session.asset_keyring.clone(),
                        &api_client,
                        &username,
                        &KeyRecipient::User(recipient.clone()),
                        &md_contents,
                    )
                    .await
                    {
                        Ok(Some(updated_md)) => {
                            use crate::api::types::asset::{
                                AssetMetadataPutArg, PutConflictPolicy,
                            };
                            match api_client
                                .asset_metadata_put(AssetMetadataPutArg {
                                    name: asset_name.to_string(),
                                    data: updated_md,
                                    conflict_policy: PutConflictPolicy::Override,
                                })
                                .await
                            {
                                Ok(_put_res) => {}
                                Err(e) => {
                                    errorln!(io, "could not update metadata: {}", e);
                                    return ProcessCmdResult::loop_next().with_error(true);
                                }
                            };
                        }
                        Ok(None) => {
                            // No update needed
                        }
                        Err(e) => {
                            errorln!(io, "Failed to grant access: {:?}", e);
                            return ProcessCmdResult::loop_next().with_error(true);
                        }
                    };
                }
                let asset_entry_anchor_id = format!(":{}:", asset_entry.entry_id);
                match asset_helper::list_all_asset_entries(&api_client, &asset_entry_anchor_id)
                    .await
                {
                    Ok(entries) => {
                        for entry in entries {
                            grant_tasks.push(entry.name.clone());
                        }
                    }
                    Err(_) => {
                        errorln!(io, "failed to list attachments for asset: {}", asset_name);
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptRevoke(cmd::AssetCryptRevokeCmd {
            asset_name,
            recipient,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next().with_error(true);
            };

            let anchor_asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &anchor_asset_name, false, true)
                .await
            {
                return ProcessCmdResult::loop_next();
            }

            let mut revoke_tasks = vec![anchor_asset_name];

            while let Some(asset_name) = revoke_tasks.pop() {
                let (md_contents, asset_entry) = match asset_reader::get_only_asset_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &asset_name,
                    false,
                    session
                        .access
                        .as_ref()
                        .map(|v| v.iter().collect::<Vec<_>>())
                        .as_deref(),
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "{}", e);
                        return ProcessCmdResult::loop_next().with_error(true);
                    }
                };
                if let Some(md_contents) = md_contents.as_ref() {
                    match asset_crypt::akm_revoke(
                        &io,
                        asset_blob_cache.clone(),
                        session.asset_keyring.clone(),
                        &api_client,
                        &username,
                        &KeyRecipient::User(recipient.clone()),
                        &md_contents,
                    )
                    .await
                    {
                        Ok(Some(updated_md)) => {
                            use crate::api::types::asset::{
                                AssetMetadataPutArg, PutConflictPolicy,
                            };
                            match api_client
                                .asset_metadata_put(AssetMetadataPutArg {
                                    name: asset_name.to_string(),
                                    data: updated_md,
                                    conflict_policy: PutConflictPolicy::Override,
                                })
                                .await
                            {
                                Ok(_put_res) => {}
                                Err(e) => {
                                    errorln!(io, "could not update metadata: {}", e);
                                    return ProcessCmdResult::loop_next().with_error(true);
                                }
                            };
                        }
                        Ok(None) => {
                            // No update needed
                        }
                        Err(e) => {
                            errorln!(io, "Failed to revoke access: {:?}", e);
                            return ProcessCmdResult::loop_next().with_error(true);
                        }
                    };
                }
                let asset_entry_anchor_id = format!(":{}:", asset_entry.entry_id);
                match asset_helper::list_all_asset_entries(&api_client, &asset_entry_anchor_id)
                    .await
                {
                    Ok(entries) => {
                        for entry in entries {
                            revoke_tasks.push(entry.name.clone());
                        }
                    }
                    Err(_) => {
                        errorln!(io, "failed to list attachments for asset: {}", asset_name);
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptRecipients(cmd::AssetCryptRecipientsCmd { asset_name }) => {
            let _username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;

            let (md_contents, _asset_entry) = match asset_reader::get_only_asset_metadata(
                asset_blob_cache.clone(),
                &api_client,
                &asset_name,
                false,
                session
                    .access
                    .as_ref()
                    .map(|v| v.iter().collect::<Vec<_>>())
                    .as_deref(),
            )
            .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };
            if let Some(md_contents) = md_contents.as_ref() {
                match asset_crypt::AssetKeyMaterial::get_locked_akms_from_metadata_contents(
                    md_contents,
                ) {
                    Ok(Some(locked_akms)) => {
                        for locked_akm in locked_akms {
                            match locked_akm.recipient {
                                asset_crypt::KeyRecipient::User(username) => {
                                    outln!(io, "user: {}: {}", username, locked_akm.enc_key_id);
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        outln!(
                            io,
                            "asset not encrypted (or missing encrypted metadata key)"
                        );
                    }
                    Err(e) => {
                        errorln!(io, "{}", e);
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptSetup => {
            if !session_check_unrestricted(io, session, "/asset-crypt-setup") {
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            match crate::feature::asset_crypt::asset_crypt_setup(
                io,
                asset_blob_cache.clone(),
                api_client.clone(),
                &username,
            )
            .await
            {
                Ok((enc_key_id, sign_key_id, recovery_code)) => {
                    api_client
                        .asset_folder_create(api::types::asset::AssetFolderCreateArg {
                            name: ".keys".to_string(),
                        })
                        .await
                        .map_err(|e| {
                            errorln!(io, "failed to create keys folder: {}", e);
                        })
                        .ok();
                    api_client
                        .asset_folder_create(api::types::asset::AssetFolderCreateArg {
                            name: format!("/{}/.keys", username),
                        })
                        .await
                        .map_err(|e| {
                            errorln!(io, "failed to create public keys folder: {}", e);
                        })
                        .ok();
                    outln!(io);
                    outln!(
                        io,
                        "╔══════════════════════════════════════════════════════════════╗"
                    );
                    outln!(
                        io,
                        "║                   KEY SETUP COMPLETE                         ║"
                    );
                    outln!(
                        io,
                        "╠══════════════════════════════════════════════════════════════╣"
                    );
                    outln!(
                        io,
                        "║             ⚠  TAKE A PHOTO BEFORE CONTINUING  ⚠             ║"
                    );
                    outln!(
                        io,
                        "║               It is shown once and never again.              ║"
                    );
                    outln!(
                        io,
                        "║                                                              ║"
                    );
                    outln!(
                        io,
                        "║   RECOMMENDED   Take a photo with your phone                 ║"
                    );
                    outln!(
                        io,
                        "║   ADVANCED      Pen and paper, kept somewhere safe           ║"
                    );
                    outln!(
                        io,
                        "║                 Password manager                             ║"
                    );
                    outln!(
                        io,
                        "╠══════════════════════════════════════════════════════════════╣"
                    );
                    outln!(io, "║ Encryption Key ID: {:<41} ║", enc_key_id);
                    outln!(io, "║ Signing Key ID:    {:<41} ║", sign_key_id);
                    let was_recording = io.record_off();
                    outln!(io, "║ Recovery Code:     {:<41} ║", recovery_code);
                    io.record_set(was_recording);
                    outln!(
                        io,
                        "╠══════════════════════════════════════════════════════════════╣"
                    );
                    outln!(
                        io,
                        "║  • This code is the ONLY way to recover your keys if you     ║"
                    );
                    outln!(
                        io,
                        "║    forget your password. We cannot reset it for you.         ║"
                    );
                    outln!(
                        io,
                        "║  • Anyone with the recovery code can decrypt your data.      ║"
                    );
                    outln!(
                        io,
                        "╚══════════════════════════════════════════════════════════════╝"
                    );
                    outln!(io);
                    outln!(io, "New private assets will be encrypted.");
                }
                Err(crate::feature::asset_crypt::CryptSetupError::Abort) => {
                    errorln!(io, "aborting key setup");
                }
                Err(crate::feature::asset_crypt::CryptSetupError::InvalidPassword) => {
                    errorln!(io, "password cannot be empty");
                }
                Err(crate::feature::asset_crypt::CryptSetupError::PasswordMismatch) => {
                    errorln!(io, "passwords do not match");
                }
                Err(crate::feature::asset_crypt::CryptSetupError::ServerAbort(e)) => {
                    errorln!(io, "aborting key setup: {}", e);
                }
                Err(crate::feature::asset_crypt::CryptSetupError::Other(e)) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptUnlock(cmd::AssetCryptUnlockCmd { enc_key_id }) => {
            if !session_check_unrestricted(io, session, "/asset-crypt-unlock") {
                return ProcessCmdResult::loop_next().with_error(true);
            }
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next().with_error(true);
            };

            match asset_crypt::get_encryption_key(
                asset_blob_cache.clone(),
                &api_client,
                &asset_crypt::KeyRecipient::User(username),
                enc_key_id.as_deref(),
            )
            .await
            {
                Ok(Some(key)) => {
                    let mut asset_keyring_locked = session.asset_keyring.lock().await;
                    let rec_key_id_parts = asset_crypt::RecipientKeyIdParts {
                        recipient: key.recipient.clone(),
                        key_id: key.enc_key_id.clone(),
                        key_type: asset_crypt::KeyType::Encryption,
                    };
                    match asset_keyring_locked
                        .unlock_decrypt_key_with_prompt(
                            io,
                            asset_blob_cache.clone(),
                            &api_client,
                            &rec_key_id_parts,
                        )
                        .await
                    {
                        Ok(()) => {
                            outln!(io, "Key '{}' unlocked", key.enc_key_id);
                            ProcessCmdResult::loop_next()
                        }
                        Err(e) => {
                            errorln!(io, "failed to unlock key: {}", e);
                            ProcessCmdResult::loop_next().with_error(true)
                        }
                    }
                }
                Ok(None) => {
                    errorln!(io, "encryption key not found");
                    ProcessCmdResult::loop_next().with_error(true)
                }
                Err(e) => {
                    errorln!(io, "failed to get encryption key: {}", e);
                    ProcessCmdResult::loop_next().with_error(true)
                }
            }
        }
        cmd::Cmd::AssetCryptLock(cmd::AssetCryptLockCmd { enc_key_id }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let mut asset_keyring_locked = session.asset_keyring.lock().await;
            if let Some(enc_key_id) = enc_key_id {
                let rec_key_id = asset_crypt::RecipientKeyIdParts {
                    recipient: asset_crypt::KeyRecipient::User(username),
                    key_id: enc_key_id.to_string(),
                    key_type: asset_crypt::KeyType::Encryption,
                }
                .recipient_key_id();
                asset_keyring_locked.forget_decrypt_key(&rec_key_id);
            } else {
                asset_keyring_locked.forget_all();
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptMigrate(cmd::AssetCryptMigrateCmd {
            prefix,
            dry_run,
            redact,
            redact_logs,
        }) => {
            if !session_check_unrestricted(io, session, "/asset-crypt-migrate") {
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let options = crate::feature::asset_crypt_migrate::MigrateOptions {
                prefix: prefix
                    .as_deref()
                    .map(|prefix| asset_helper::expand_asset_name(prefix, &session.account)),
                dry_run,
                redact,
                redact_logs,
            };
            let (_interrupt_guard, interrupt) = ctrlc_handler.interrupt_notify();
            if let Err(e) = crate::feature::asset_crypt_migrate::migrate(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                &options,
                interrupt,
            )
            .await
            {
                errorln!(io, "{}", e);
                return ProcessCmdResult::loop_next().with_error(true);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetCryptRecover(cmd::AssetCryptRecoverCmd { enc_key_id }) => {
            if !session_check_unrestricted(io, session, "/asset-crypt-recover") {
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            // If no key ID provided, try to get it from the default key metadata
            let enc_key_id = match enc_key_id {
                Some(id) => id.to_string(),
                None => {
                    // Try to get key_id from `.keys/enc.key` metadata
                    match asset_reader::get_asset_and_metadata(
                        asset_blob_cache.clone(),
                        &api_client,
                        &format!("/{username}/.keys/enc.pub"),
                        true,
                        session
                            .access
                            .as_ref()
                            .map(|v| v.iter().collect::<Vec<_>>())
                            .as_deref(),
                    )
                    .await
                    {
                        Ok((_, Some(md_bytes), _)) => {
                            let md_str = String::from_utf8_lossy(&md_bytes).to_string();
                            if let Ok(md_json_parsed) =
                                serde_json::from_str::<serde_json::Value>(&md_str)
                            {
                                if let Some(s) =
                                    md_json_parsed.get("key_id").and_then(|v| v.as_str())
                                {
                                    s.to_string()
                                } else {
                                    errorln!(io, "fatal: metadata missing `key_id`");
                                    return ProcessCmdResult::loop_next();
                                }
                            } else {
                                errorln!(io, "fatal: failed to parse metadata");
                                return ProcessCmdResult::loop_next();
                            }
                        }
                        Ok((_, None, _)) => {
                            errorln!(io, "Key file has no metadata. Please specify --key-id");
                            return ProcessCmdResult::loop_next();
                        }
                        Err(e) => match e {
                            asset_reader::GetAssetError::AccessDenied => {
                                errorln!(io, "access denied to keys");
                                return ProcessCmdResult::loop_next();
                            }
                            asset_reader::GetAssetError::BadName => {
                                errorln!(io, "No keys found");
                                return ProcessCmdResult::loop_next();
                            }
                            asset_reader::GetAssetError::DataFetchFailed(e) => {
                                errorln!(io, "fatal: failed to fetch key metadata: {}", e);
                                return ProcessCmdResult::loop_next();
                            }
                        },
                    }
                }
            };

            outln!(io, "Recovering keys for key ID: {}", enc_key_id);
            outln!(io);

            outln!(
                io,
                "Can't find your recovery code? When you signed up, we recommended:"
            );

            use api::types::account::AccountWhoisArg;
            match api_client
                .account_whois(AccountWhoisArg {
                    username: username.clone(),
                })
                .await
            {
                Ok(res) => match chrono::DateTime::parse_from_rfc3339(&res.joined_on) {
                    Ok(dt) => outln!(
                        io,
                        "1. Taking a photo. Check your camera roll around {}.",
                        dt.format("%Y-%m-%d")
                    ),
                    Err(_) => outln!(io, "1. Taking a photo of it."),
                },
                Err(_) => {
                    outln!(io, "1. Taking a photo of it.");
                }
            }
            outln!(io, "2. Writing it down somewhere safe.");
            outln!(io, "3. Storing it in your password manager.");

            outln!(io);

            // Prompt for recovery code
            outln!(io, "⚠ Make sure no one can see your screen ⚠");
            let recovery_code_str = if let Some(code) = io
                .query(&crate::io::Query::line("Enter recovery code:"))
                .into_option()
            {
                // Remove any whitespace/dashes the user might have included
                code.trim().to_string()
            } else {
                errorln!(io, "aborted");
                return ProcessCmdResult::loop_next();
            };

            if recovery_code_str.is_empty() {
                errorln!(io, "recovery code cannot be empty");
                return ProcessCmdResult::loop_next();
            }

            // Prompt for new password
            let new_password = if let Some(password) = io
                .query(&crate::io::Query::secret_line(
                    "Enter new password to protect keys:",
                ))
                .into_option()
            {
                if password.is_empty() {
                    errorln!(io, "password cannot be empty");
                    return ProcessCmdResult::loop_next();
                }
                let password_verify = io
                    .query(&crate::io::Query::secret_line("Verify new password:"))
                    .into_option();
                if password_verify.as_deref() != Some(&password) {
                    errorln!(io, "passwords do not match");
                    return ProcessCmdResult::loop_next();
                }
                password.into_bytes()
            } else {
                errorln!(io, "password input cancelled");
                return ProcessCmdResult::loop_next();
            };

            outln!(io);
            outln!(io, "Attempting recovery...");

            let bundle = match asset_crypt::asset_crypt_recover(
                asset_blob_cache,
                api_client.clone(),
                &username,
                &enc_key_id,
                &recovery_code_str,
                &new_password,
            )
            .await
            {
                Ok(bundle) => bundle,
                Err(e) => {
                    errorln!(io, "key recovery failed: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let (recovered_enc_id, recovered_sign_id) = bundle.key_ids_hex();

            outln!(io);
            outln!(
                io,
                "╔══════════════════════════════════════════════════════════════╗"
            );
            outln!(
                io,
                "║                   KEY RECOVERY SUCCESSFUL                    ║"
            );
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(io, "║ Encryption Key ID: {:<41} ║", recovered_enc_id);
            outln!(io, "║ Signing Key ID:    {:<41} ║", recovered_sign_id);
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(
                io,
                "║ Your keys have been re-encrypted with your new password.     ║"
            );
            outln!(
                io,
                "║ Your recovery code remains valid for future recovery.        ║"
            );
            outln!(
                io,
                "╚══════════════════════════════════════════════════════════════╝"
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetApp(cmd::AssetAppCmd {
            asset_name,
            no_open,
            dev_mode,
        }) => {
            // Dangerous b/c dev-mode is effectively arbitrary execution. Must
            // check for execution permission.
            if dev_mode.is_some() && !session.cmd_registry.allows_exec(cmd_input.who) {
                errorln!(
                    io,
                    "access denied: /asset-app.dev_mode requires permission to execute commands"
                );
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                Some(account.username.clone())
            } else {
                None
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            let start_app_res = crate::feature::asset_app::start_app_and_launch_browser(
                &io,
                config_path_override,
                session,
                db.clone(),
                asset_blob_cache.clone(),
                &api_client,
                session.cmd_registry.get_filters(),
                username.as_deref(),
                update_asset_tx.clone(),
                is_task_mode_step,
                &asset_name,
                None,
                no_open,
                true,
                dev_mode.as_deref(),
            )
            .await;
            if let Some(reply_channel) = &cmd_input.reply_channel {
                let _ = reply_channel
                    .send(crate::session::CmdInputReply::Gateway(start_app_res))
                    .await;
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetAppPermsList(cmd::AssetAppPermsListCmd { asset_name }) => {
            let username = if let Some(account) = session.account.as_ref() {
                Some(account.username.clone())
            } else {
                None
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, true, false).await
            {
                return ProcessCmdResult::loop_next();
            }
            if let Some(username) = username {
                let perms =
                    crate::db::load_gateway_perms(&*db.lock().await, &username, &asset_name);
                outln!(io, "Permissions for asset app '{}':", asset_name);
                if perms.is_empty() {
                    outln!(io, "  [no permissions]");
                } else {
                    for perm in perms {
                        outln!(io, "  {:?}", perm);
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetAppPermsRevoke(cmd::AssetAppPermsRevokeCmd { asset_name }) => {
            let username = if let Some(account) = session.account.as_ref() {
                Some(account.username.clone())
            } else {
                None
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;
            if !session_check_asset_access(io, api_client, session, &asset_name, false, true).await
            {
                return ProcessCmdResult::loop_next();
            }
            if let Some(username) = username {
                let _ = crate::db::clear_gateway_perms(&*db.lock().await, &username, &asset_name);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetOpen(cmd::AssetOpenCmd { asset_name }) => {
            if !check_interactive_output(io) {
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = session.account.as_ref() {
                Some(account.username.clone())
            } else {
                None
            };
            let asset_name = resolve_asset_name(&io.out, &asset_name, session).await;

            let access_vec = session
                .access
                .as_ref()
                .map(|v| v.iter().collect::<Vec<_>>());
            let default_asset_app = match asset_reader::get_only_asset_metadata(
                asset_blob_cache.clone(),
                &api_client,
                &asset_name,
                false,
                access_vec.as_deref(),
            )
            .await
            {
                Ok((md_contents, _asset_entry)) => {
                    let json = md_contents
                        .as_deref()
                        .and_then(|md| serde_json::from_slice::<serde_json::Value>(md).ok());
                    match json {
                        Some(json) => crate::feature::asset_app::get_best_match_open_with_entry(
                            &json,
                            asset_blob_cache.clone(),
                            &api_client,
                            access_vec.as_deref(),
                        )
                        .await
                        .map(|entry| match entry.handler {
                            crate::feature::asset_app::OpenWithHandler::AssetApp {
                                asset_name: asset_app_name,
                            } => asset_app_name,
                        }),
                        None => None,
                    }
                }
                Err(e) => match e {
                    asset_reader::GetAssetError::AccessDenied => {
                        errorln!(io, "access denied to asset metadata");
                        return ProcessCmdResult::loop_next();
                    }
                    asset_reader::GetAssetError::BadName => None,
                    asset_reader::GetAssetError::DataFetchFailed(e) => {
                        errorln!(io, "failed to fetch asset metadata: {}", e);
                        return ProcessCmdResult::loop_next();
                    }
                },
            };

            if let Some(default_asset_app) = default_asset_app {
                crate::feature::asset_app::start_app_and_launch_browser(
                    &io,
                    config_path_override,
                    session,
                    db.clone(),
                    asset_blob_cache.clone(),
                    &api_client,
                    session.cmd_registry.get_filters(),
                    username.as_deref(),
                    update_asset_tx.clone(),
                    is_task_mode_step,
                    &default_asset_app,
                    Some(&asset_name),
                    false,
                    true,
                    None,
                )
                .await;
            } else {
                session
                    .cmd_queue
                    .lock()
                    .await
                    .push_cmd(session::CmdInput::internal(
                        format!("/asset.no_create {}", asset_name),
                        cmd_input.who.clone(),
                    ));
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetPoolNew(cmd::AssetPoolNewCmd { usernames }) => {
            if !session_check_unrestricted(io, session, "/asset-pool-new") {
                return ProcessCmdResult::loop_next();
            }
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            use crate::api::types::asset::AssetPoolCreateSharedArg;
            match api_client
                .asset_pool_create_shared(AssetPoolCreateSharedArg {
                    usernames: usernames.clone(),
                })
                .await
            {
                Ok(res) => {
                    outln!(io, "Asset pool mounted at {}", res.mount_point);
                }
                Err(e) => {
                    errorln!(io, "failed to create asset pool: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AssetPools => {
            if !session_check_unrestricted(io, session, "/asset-pools") {
                return ProcessCmdResult::loop_next();
            }
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            match api_client.asset_pool_list(()).await {
                Ok(res) => {
                    if res.pools.is_empty() {
                        outln!(io, "[no asset pools]");
                    } else {
                        for pool in res.pools {
                            if pool.mount_point.starts_with("/s/") {
                                outln!(io, "{}", pool.mount_point);
                            }
                        }
                    }
                }
                Err(_) => {
                    errorln!(io, "failed to list asset pools");
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Chats => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }

            use crate::api::types::asset::{
                AssetEntryListArg, AssetEntryListError, AssetEntryListNextArg, EntryListOrder,
            };
            let mut asset_list_res = match api_client
                .asset_entry_list(AssetEntryListArg {
                    prefix: Some("chat/".to_string()),
                    limit: 5,
                    order: EntryListOrder::Desc,
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    match e {
                        api::client::RequestError::Route(AssetEntryListError::Empty) => {
                            outln!(io, "[empty]");
                        }
                        _ => {
                            errorln!(io, "{}", e);
                        }
                    }
                    return ProcessCmdResult::loop_next();
                }
            };

            if asset_list_res.entries.is_empty() {
                outln!(io, "[no saved chats]");
                return ProcessCmdResult::loop_next();
            }

            loop {
                for (index, entry) in asset_list_res.entries.iter().enumerate() {
                    if let Some(title) = entry.metadata.as_ref().and_then(|md| md.title.clone()) {
                        outln!(io, "{}. {} ({})", index, title, entry.name);
                    } else {
                        outln!(io, "{}. {}", index, entry.name);
                    }
                }
                outln!(io);
                if let Some(answer) = io
                    .query(&crate::io::Query::line(
                        "Chat to resume (Press Enter to load more; CTRL+C to stop):",
                    ))
                    .into_option()
                {
                    match answer.trim().parse::<usize>() {
                        Ok(i) if i < asset_list_res.entries.len() => {
                            let asset_name = &asset_list_res.entries[i].name;
                            session
                                .cmd_queue
                                .lock()
                                .await
                                .push_cmd(session::CmdInput::internal(
                                    format!("/chat-resume {}", asset_name),
                                    cmd_input.who.clone(),
                                ));
                            break;
                        }
                        _ => {
                            // continue looping to load more entries
                        }
                    }
                } else {
                    // CTRL+C pressed, cancel input
                    break;
                }

                if !asset_list_res.has_more {
                    break;
                }
                asset_list_res = match api_client
                    .asset_entry_list_next(AssetEntryListNextArg {
                        cursor: asset_list_res.cursor,
                        limit: 10,
                    })
                    .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "{}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::ChatResume(cmd::ChatResumeCmd {
            chat_log_name,
            fork,
        }) => {
            chat_store::resume_chat_from_db_or_asset(
                &io,
                session,
                db,
                asset_blob_cache,
                &api_client,
                chat_log_name.as_deref(),
                fork,
            )
            .await;
            ProcessCmdResult::loop_next().discard_cmd_and_output()
        }
        cmd::Cmd::ChatSave(cmd::ChatSaveCmd {
            title,
            chat_log_prefix,
            fork,
        }) => {
            let username = if let Some(account) = session.account.as_ref() {
                account.username.clone()
            } else {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };
            let resolved_chat_log_name =
                if !fork && let Some(chat_log_name) = session.chat_log_asset_name.as_ref() {
                    Some(chat_log_name.clone())
                } else {
                    None
                };
            let chat_log_prefix = if let Some(chat_log_prefix) = chat_log_prefix {
                Some(resolve_asset_name(&io.out, &chat_log_prefix, session).await)
            } else {
                None
            }
            .unwrap_or("chat/".to_string());
            chat_store::save_chat_as_asset(
                &io,
                session,
                cfg,
                asset_blob_cache,
                update_asset_tx,
                ctrlc_handler,
                bpe_tokenizer,
                &api_client,
                &username,
                resolved_chat_log_name.as_deref(),
                &chat_log_prefix,
                title.as_deref(),
                debug,
            )
            .await;
            // Ensure the chat folder exists for better organization.
            // Not ideal that an attempt to create it is made each time even if
            // it's a no-op.
            api_client
                .asset_folder_create(api::types::asset::AssetFolderCreateArg {
                    name: "chat".to_string(),
                })
                .await
                .map_err(|e| {
                    errorln!(io, "failed to create chat folder: {}", e);
                })
                .ok();
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Email(cmd::EmailCmd { subject, body }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            use api::types::messaging::{EmailRecipientSendArg, EmailRecipientSendError};
            match api_client
                .messaging_email_recipient_send(EmailRecipientSendArg {
                    subject: subject.clone(),
                    email: None,
                    body: body.clone(),
                })
                .await
            {
                Ok(_) => {
                    outln!(io, "ok");
                }
                Err(e) => {
                    if let RequestError::Route(EmailRecipientSendError::NoDefaultRecipient) = e {
                        errorln!(io, "Use `/task hai/add-email` to add an email recipient");
                    } else {
                        errorln!(io, "failed to send email: {}", e);
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Notif(cmd::NotifCmd { title, body }) => {
            if session.account.is_none() {
                errorln!(io, "{}", ASSET_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            }
            use api::types::messaging::{PushNotifSendArg, PushNotifSendError};
            match api_client
                .messaging_push_notif_send(PushNotifSendArg { title, body })
                .await
            {
                Ok(_) => {
                    outln!(io, "ok");
                }
                Err(e) => {
                    let err_msg = match e {
                        RequestError::Route(PushNotifSendError::NoActiveDevices) => {
                            "no registered device; please set up the mobile app".to_string()
                        }
                        _ => format!("failed to send notification: {}", e),
                    };
                    errorln!(io, "{}", err_msg);
                }
            };
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::UserProfile(cmd::UserProfileCmd { username }) => {
            use api::types::account::AccountWhoisArg;
            match api_client
                .account_whois(AccountWhoisArg {
                    username: username.clone(),
                })
                .await
            {
                Ok(res) => {
                    let mut whois_lines = vec![];

                    whois_lines.push(format!("Username: {}", res.username));

                    let naive_datetime =
                        chrono::NaiveDateTime::parse_from_str(&res.joined_on, "%Y-%m-%dT%H:%M:%SZ")
                            .expect("Failed to parse datetime");
                    let date_only = naive_datetime.format("%Y-%m-%d").to_string();
                    whois_lines.push(format!("Joined: {}", date_only));

                    match asset_reader::get_asset_and_metadata(
                        asset_blob_cache.clone(),
                        &api_client,
                        &format!("/{}/profile.json", username),
                        true,
                        session
                            .access
                            .as_ref()
                            .map(|v| v.iter().collect::<Vec<_>>())
                            .as_deref(),
                    )
                    .await
                    {
                        Ok((contents, _md_contents, _entry)) => match parse_profile(&contents) {
                            Some(p) => {
                                if let Some(name) = &p.name {
                                    whois_lines.push(format!("Name: {}", name));
                                }
                                if let Some(bio) = &p.bio {
                                    whois_lines.push(format!("Bio: {}", bio));
                                }
                                if let Some(loc) = &p.location {
                                    whois_lines.push(format!("Location: {}", loc));
                                }
                                if !p.links.is_empty() {
                                    whois_lines.push("Links:".to_string());
                                    for (url, title) in &p.links {
                                        match title {
                                            Some(t) => {
                                                whois_lines.push(format!("  - {} ({})", t, url))
                                            }
                                            None => whois_lines.push(format!("  - {}", url)),
                                        }
                                    }
                                }
                            }
                            None => {}
                        },
                        Err(_e) => {}
                    };

                    whois_lines.push("".to_string());
                    whois_lines.push("Published Tasks:".to_string());

                    if res.tasks.is_empty() {
                        whois_lines.push("—".to_string());
                    } else {
                        for task in &res.tasks {
                            whois_lines.push(format!("  - {}", task.task_fqn.to_string()));
                        }
                        whois_lines.push("".to_string());
                        whois_lines.push("Use `/task-cat <task_name>` to learn more".to_string());
                    }
                    let whois_output = whois_lines.join("\n");
                    outln!(io, "{}", whois_output);
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::UserSearch(cmd::UserSearchCmd { q }) => {
            if q.len() >= 3 {
                use api::types::account::AccountSearchArg;
                match api_client
                    .account_search(AccountSearchArg { q: q.clone() })
                    .await
                {
                    Ok(res) => {
                        for user in &res.users {
                            if user.username == q {
                                outln!(io, "{}", q);
                                break;
                            }
                        }
                        for user in &res.users {
                            if user.username != q {
                                outln!(io, "{}", user.username);
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        errorln!(io, "{}", e);
                    }
                }
            } else {
                errorln!(io, "Query must be at least 3 characters")
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Fns => {
            if session.ai_defined_fns.is_empty() {
                outln!(io, "No AI-defined functions available.");
            } else {
                outln!(io, "Available AI-defined functions:");
                outln!(io);
                for (fn_name, ai_defined_fn) in &session.ai_defined_fns {
                    outln!(io, "- /{}", fn_name);
                    outln!(io, "{}", ai_defined_fn.0.fn_def);
                    outln!(io);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::FnJson(cmd::FnJsonCmd {
            fn_name,
            fn_description,
            schema,
        }) => {
            let Some(schema) = schema else {
                errorln!(io, "schema is required");
                return ProcessCmdResult::loop_next().with_error(true);
            };

            /// Checks that `schema` is a valid JSON Schema and that it compiles.
            fn validate_json_schema(schema: &serde_json::Value) -> Result<(), String> {
                jsonschema::meta::validate(schema)
                    .map_err(|e| format!("not a valid JSON Schema: {e}"))?;
                jsonschema::validator_for(schema)
                    .map_err(|e| format!("schema failed to compile: {e}"))?;
                Ok(())
            }

            // Parse one or more concatenated JSON blobs
            let blobs = match serde_json::Deserializer::from_str(&schema)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(blobs) => blobs,
                Err(e) => {
                    errorln!(io, "invalid JSON: {}", e);
                    return ProcessCmdResult::loop_next().with_error(true);
                }
            };

            // First blob: arg (required)
            // Second blob: result (optional)
            let (arg_schema, result_schema) = match blobs.len() {
                0 => {
                    errorln!(io, "schema is required");
                    return ProcessCmdResult::loop_next().with_error(true);
                }
                1 | 2 => {
                    let mut it = blobs.into_iter();
                    (it.next().unwrap(), it.next())
                }
                n => {
                    errorln!(
                        io,
                        "expected at most 2 JSON schemas (arg, result), got {}",
                        n
                    );
                    return ProcessCmdResult::loop_next().with_error(true);
                }
            };

            if let Err(e) = validate_json_schema(&arg_schema) {
                errorln!(io, "argument schema: {}", e);
                return ProcessCmdResult::loop_next().with_error(true);
            }

            // LLM APIs require an object at the top level of the argument schema
            if arg_schema.get("type").and_then(serde_json::Value::as_str) != Some("object") {
                errorln!(
                    io,
                    r#"argument schema must have "type": "object" at the top level"#
                );
                return ProcessCmdResult::loop_next().with_error(true);
            }

            if let Some(result_schema) = &result_schema {
                if let Err(e) = validate_json_schema(result_schema) {
                    errorln!(io, "return schema: {}", e);
                    return ProcessCmdResult::loop_next().with_error(true);
                }
            }

            let prefixed_fn_name = format!("f_{}", fn_name);
            if session.ai_defined_fns.contains_key(&prefixed_fn_name) {
                errorln!(
                    io,
                    "Function with name '{}' already exists",
                    prefixed_fn_name
                );
                return ProcessCmdResult::loop_next().with_error(true);
            }

            session.add_fn_json_def(
                &prefixed_fn_name,
                fn_description.as_deref(),
                arg_schema,
                result_schema,
                false,
            );

            outln!(io, "Stored as command: /{} <arg>", prefixed_fn_name);
            outln!(io, "Stored as tool: !{} <prompt>", prefixed_fn_name);

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Std(std_cmd) => {
            match std_cmd {
                cmd::StdCmd::Now => {
                    let now = chrono::Local::now();
                    let utc_now = chrono::Utc::now();
                    let local_tz = now.offset();
                    let output = format!(
                        "Local datetime ({}): {}\nUTC datetime: {}\n",
                        local_tz,
                        now.format("%Y-%m-%d %H:%M:%S"),
                        utc_now.format("%Y-%m-%d %H:%M:%S"),
                    );
                    outln!(io, "{}", output);
                }
                cmd::StdCmd::NewDayAlert => {
                    session.add_msg_on_new_day = true;
                }
                cmd::StdCmd::Which(prog) => {
                    if matches!(
                        session.cmd_registry.lookup(
                            cmd_input.who.clone(),
                            cmd_registry::Sigil::Slash,
                            "exec"
                        ),
                        cmd_registry::Lookup::Filtered(_)
                    ) {
                        errorln!(io, "`/std which` is disabled in this session");
                        return ProcessCmdResult::loop_next().with_error(true);
                    }
                    session.add_msg_on_new_day = true;
                    match which::which(&prog) {
                        Ok(path) => {
                            outln!(io, "{}", path.display().to_string());
                        }
                        Err(which::Error::CannotFindBinaryPath) => {
                            errorln!(io, "'{}' not found", prog);
                        }
                        Err(e) => {
                            errorln!(io, "could not find {}: {}", prog, e);
                        }
                    };
                }
                cmd::StdCmd::IoBackend => {
                    if io.is_terminal() {
                        outln!(io, "terminal");
                        if io.can_cursor() {
                            outln!(io, "(color, interactive)");
                        } else {
                            outln!(io, "(color, no cursor)")
                        }
                    } else if io.drives_repl() {
                        outln!(io, "websocket");
                    } else {
                        outln!(io, "pipe");
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::FnExec(cmd::FnExecCmd { fn_name, arg }) => {
            if let Some((ai_defined_fn, _)) = session.ai_defined_fns.get(&fn_name) {
                let arg_with_default = if arg.is_empty()
                    && matches!(
                        ai_defined_fn.fn_tool.kind,
                        tool::FnToolType::FnPy | tool::FnToolType::FnPyUv
                    ) {
                    "None".to_string()
                } else {
                    arg.clone()
                };

                // Execute AI-defined tool/function
                match tool::execute_ai_defined_tool(
                    &io.out,
                    &ai_defined_fn.fn_tool,
                    &ai_defined_fn.fn_def,
                    &arg_with_default,
                    Some(&session.get_shell_exec_env_vars()),
                )
                .await
                {
                    Ok(_output) => {
                        // Output is ignored since it prints via io.out already
                        // which goes into the recorded transcript.
                    }
                    Err(e) => {
                        errorln!(io, "failed to execute tool: {}", e);
                    }
                };
                ProcessCmdResult::loop_next()
            } else if let Some((fn_arg_schema, fn_result_schema, _, _)) =
                session.fn_json_defs.get(&fn_name)
            {
                // Validate input matches JSON schema
                match jsonschema::validator_for(fn_arg_schema) {
                    Ok(validator) => match serde_json::from_str::<serde_json::Value>(&arg) {
                        Ok(arg_json) => {
                            if let Some(error) = validator.iter_errors(&arg_json).next() {
                                let err_text =
                                    format!("Error at '{}': {}", error.instance_path(), error);
                                errorln!(io, "{}", err_text);
                            } else {
                                let fn_name = fn_name[2..].to_string();
                                let fn_arg = serde_json::to_string(&arg_json)
                                    .expect("failed to re-serialize");
                                // apply() prints and adds to transcript.
                                let _ = io.apply(&fn_name, &fn_arg, fn_result_schema.is_some());
                            }
                        }
                        Err(_) => {
                            let err_text = format!("invalid JSON: {}", arg);
                            errorln!(io, "{}", err_text);
                        }
                    },
                    Err(e) => {
                        let err_text = format!("Unexpected invalid schema: {}", e);
                        errorln!(io, "{}", err_text);
                    }
                }
                ProcessCmdResult::loop_next()
            } else {
                errorln!(io, "function '{}' is undefined", fn_name);
                ProcessCmdResult::loop_next().with_error(true)
            }
        }
        cmd::Cmd::McpAdd(cmd::McpAddCmd { name, cmd }) => {
            let (mcp_service, mcp_tools) = match crate::feature::mcp::init_mcp(&io.out, &cmd).await
            {
                Some(res) => res,
                None => {
                    errorln!(io, "failed to initialize MCP service");
                    return ProcessCmdResult::loop_next();
                }
            };
            let full_name = format!("mcp_{}", name);
            session.add_mcp(&full_name, mcp_service, is_task_mode_step);

            let tools_str =
                serde_json::to_string_pretty(&mcp_tools).expect("Failed to serialize tools");

            outln!(
                io,
                "{}\n\nMCP service '{}' added. Call with: \n\n    /{} <mcp_tool> <json_arg>\n",
                tools_str,
                name,
                full_name
            );

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::McpToolCall(cmd::McpToolCallCmd {
            name,
            tool_name,
            json_arg,
        }) => {
            let (mcp_service, _) = if let Some(res) = session.mcps.get(&name) {
                res
            } else {
                errorln!(io, "no MCP service named '{}'", name);
                return ProcessCmdResult::loop_next();
            };

            let arg = match serde_json::from_str(&json_arg) {
                Ok(arg) => arg,
                Err(e) => {
                    errorln!(io, "failed to parse JSON argument: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            use rmcp::model::CallToolRequestParams;

            let tool_call_res = match mcp_service
                .call_tool(CallToolRequestParams {
                    meta: None,
                    name: tool_name.clone().into(),
                    arguments: arg,
                    task: None,
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to call MCP tool: {}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let tool_call_res_content = tool_call_res
                .content
                .iter()
                .filter_map(|c| match &c.raw {
                    rmcp::model::RawContent::Text(t) => Some(t.text.as_str()),
                    rmcp::model::RawContent::Image(_) => None,
                    rmcp::model::RawContent::Audio(_) => None,
                    rmcp::model::RawContent::Resource(_) => None,
                    rmcp::model::RawContent::ResourceLink(_) => None,
                })
                .collect::<Vec<_>>()
                .join("\n");

            outln!(io, "{}", tool_call_res_content);
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::BotBoot(cmd::BotBootCmd { hai_version }) => {
            let username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            outln!(io, "Booting bot...");
            let (key_id, pub_key, _priv_key) = match asset_crypt::get_ssh_key(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                None,
            )
            .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "failed to unlock keyring: {:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            // Waiting for machine boot can exceed usual timeout
            let api_client_lax_timeout = api_client.lax_timeout();

            use crate::api::types::bot::BootArg;
            let boot_res = match api_client_lax_timeout
                .bot_boot(BootArg {
                    pub_key: pub_key.clone(),
                    pub_key_id: key_id.clone(),
                    hai_version,
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            outln!(io);
            outln!(
                io,
                "╔══════════════════════════════════════════════════════════════╗"
            );
            outln!(
                io,
                "║                        BOT BOOTED                            ║"
            );
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(io, "║ Bot ID:          {:<43} ║", boot_res.bot.bot_id);
            outln!(io, "║ Hostname:        {:<43} ║", boot_res.bot.hostname);
            outln!(
                io,
                "║ Vanity Hostname: {:<43} ║",
                boot_res.bot.vanity_hostname.unwrap_or("[none]".to_string())
            );
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(
                io,
                "║                        NEXT STEP                             ║"
            );
            outln!(
                io,
                "║  Setting up bot...                                           ║"
            );
            outln!(
                io,
                "╚══════════════════════════════════════════════════════════════╝"
            );
            outln!(io);

            ProcessCmdResult::loop_next().with_new_cmds(vec![session::CmdInput::internal(
                "/bot-setup".to_string(),
                cmd_input.who.clone(),
            )])
        }
        cmd::Cmd::BotGetActive => {
            let _username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let get_res = match api_client.bot_get_active(()).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            if let Some(bot) = get_res.bot {
                outln!(io, "Bot ID: {}", bot.bot_id);
                outln!(io, "Hostname: {}", bot.hostname);
                outln!(io, "Booted At: {}", bot.booted_at);
            } else {
                errorln!(io, "no active bots");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::BotProbe => {
            let username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let get_res = match api_client.bot_get_active(()).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let hostname = if let Some(bot) = get_res.bot {
                outln!(io, "Bot ID: {}", bot.bot_id);
                outln!(io, "Hostname: {}", bot.hostname);
                outln!(io, "Booted At: {}", bot.booted_at);
                bot.hostname
            } else {
                errorln!(io, "no active bots");
                return ProcessCmdResult::loop_next();
            };

            let mut client = match ssh::connect_to_bot(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                &hostname,
            )
            .await
            {
                Ok(client) => client,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let _ = client.call_streaming(io, "~/.local/bin/hai -V").await;
            let _ = client.close().await;

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::BotSetup => {
            let username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let get_res = match api_client.bot_get_active(()).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let hostname = if let Some(bot) = get_res.bot {
                outln!(io, "bot: id={}: ssh hai@{}", bot.bot_id, bot.hostname);
                bot.hostname
            } else {
                errorln!(io, "no active bots");
                return ProcessCmdResult::loop_next();
            };

            let mut client = match ssh::connect_to_bot(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                &hostname,
            )
            .await
            {
                Ok(client) => client,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            outln!(io);
            outln!(
                io,
                "╔══════════════════════════════════════════════════════════════╗"
            );
            outln!(
                io,
                "║                      CONNECTED TO BOT                        ║"
            );
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(
                io,
                "║                     UPCOMING BOT SETUP                       ║"
            );
            outln!(
                io,
                "║                                                              ║"
            );
            outln!(
                io,
                "║  1. Copy your hai.toml config to your bot                    ║"
            );
            outln!(
                io,
                "║  2. Login to your hai account                                ║"
            );
            outln!(
                io,
                "║  3. Unlock your asset encryption key                         ║"
            );
            outln!(
                io,
                "╚══════════════════════════════════════════════════════════════╝"
            );
            outln!(io);

            let _ = client.call("mkdir -p /home/hai/.hai").await;
            outln!(io, "Copying hai.toml config...");
            let _ = client
                .upload(config::get_default_config_path(), "/home/hai/.hai/hai.toml")
                .await;
            // Forwarded to the remote as ^C when there's no local terminal.
            let interrupted = Arc::new(AtomicBool::new(false));
            let interrupt_guard = ctrlc_handler.add_handler_guarded({
                let interrupted = interrupted.clone();
                move || interrupted.store(true, Ordering::SeqCst)
            });

            outln!(io, "Logging into your hai account ({})...", username);
            // No retry here b/c `hai login` handles OTP retries itself
            match client
                .call_interactive(
                    io,
                    &interrupted,
                    &format!("~/.local/bin/hai login {}", username),
                )
                .await
            {
                Ok(0) => {}
                Ok(code) => {
                    errorln!(io, "failed to login: exit code {}", code);
                    return ProcessCmdResult::loop_next()
                        .with_error(true)
                        .with_new_cmds(vec![session::CmdInput::internal(
                            "/bot-shutdown".to_string(),
                            cmd_input.who.clone(),
                        )]);
                }
                Err(e) => {
                    errorln!(io, "failed to login: {}", e);
                    return ProcessCmdResult::loop_next()
                        .with_error(true)
                        .with_new_cmds(vec![session::CmdInput::internal(
                            "/bot-shutdown".to_string(),
                            cmd_input.who.clone(),
                        )]);
                }
            }

            outln!(io, "Unlocking your asset encryption key...");
            // No retry here b/c `/asset-crypt-unlock` gives a few chances
            match client
                .call_interactive(io, &interrupted, "~/.local/bin/hai bye /asset-crypt-unlock")
                .await
            {
                Ok(0) => {}
                Ok(code) => {
                    errorln!(
                        io,
                        "failed to unlock asset encryption key: exit code {}",
                        code
                    );
                    return ProcessCmdResult::loop_next()
                        .with_error(true)
                        .with_new_cmds(vec![session::CmdInput::internal(
                            "/bot-shutdown".to_string(),
                            cmd_input.who.clone(),
                        )]);
                }
                Err(e) => {
                    errorln!(io, "failed to unlock asset encryption key: {}", e);
                    return ProcessCmdResult::loop_next()
                        .with_error(true)
                        .with_new_cmds(vec![session::CmdInput::internal(
                            "/bot-shutdown".to_string(),
                            cmd_input.who.clone(),
                        )]);
                }
            }
            drop(interrupt_guard);

            if matches!(
                session.use_hai_router,
                session::HaiRouterState::On | session::HaiRouterState::OffForModel
            ) {
                outln!(io, "Turning on hai-router...");
                let _ = client.call("~/.local/bin/hai bye '/hai-router on'").await;
            }
            outln!(io, "Running haibot...");
            let _ = client
                .call_streaming(io, "~/.local/bin/hai bot start -d")
                .await;
            let _ = client.close().await;

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::BotSsh => {
            if !io.can_cursor() {
                errorln!(io, "{}", "Interactive terminal unavailable");
                return ProcessCmdResult::loop_next();
            }
            let username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            let get_res = match api_client.bot_get_active(()).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            let hostname = if let Some(bot) = get_res.bot {
                outln!(io, "bot: id={}: ssh hai@{}", bot.bot_id, bot.hostname);
                bot.hostname
            } else {
                errorln!(io, "no active bots");
                return ProcessCmdResult::loop_next();
            };

            let mut client = match ssh::connect_to_bot(
                io,
                asset_blob_cache.clone(),
                session.asset_keyring.clone(),
                &api_client,
                &username,
                &hostname,
            )
            .await
            {
                Ok(client) => client,
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            // Forwarded to the remote as ^C when there's no local terminal.
            let interrupted = Arc::new(AtomicBool::new(false));
            let interrupt_handler_id = ctrlc_handler.add_handler({
                let interrupted = interrupted.clone();
                move || interrupted.store(true, Ordering::SeqCst)
            });
            let _ = client
                .call_interactive(io, &interrupted, "/usr/bin/bash")
                .await;
            ctrlc_handler.remove_handler(interrupt_handler_id);
            let _ = client.close().await;

            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::BotShutdown => {
            let _username = if let Some(account) = &session.account {
                account.username.clone()
            } else {
                errorln!(io, "{}", BOT_ACCOUNT_REQ_MSG);
                return ProcessCmdResult::loop_next();
            };

            use crate::api::types::bot::ShutdownArg;

            let get_res = match api_client.bot_get_active(()).await {
                Ok(res) => res,
                Err(e) => {
                    errorln!(io, "{:?}", e);
                    return ProcessCmdResult::loop_next();
                }
            };

            if let Some(bot) = get_res.bot {
                let _ = match api_client
                    .bot_shutdown(ShutdownArg { bot_id: bot.bot_id })
                    .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        errorln!(io, "{:?}", e);
                        return ProcessCmdResult::loop_next();
                    }
                };
            } else {
                errorln!(io, "no active bots");
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Account(cmd::AccountCmd { username }) => {
            if let Some(username) = username {
                if username == "_" {
                    session::account_nobody_setup_session(session, db).await;
                } else {
                    let account = match db::switch_account(&*db.lock().await, &username) {
                        Ok(Some(account)) => account,
                        Ok(None) => {
                            errorln!(io, "{} credentials not found; try /account-login", username);
                            return ProcessCmdResult::loop_next();
                        }
                        Err(_) => {
                            errorln!(io, "failed to read db");
                            return ProcessCmdResult::loop_next();
                        }
                    };
                    outln!(io, "ハイ {}!", account.username);
                    session::account_login_setup_session(
                        &io.out,
                        session,
                        db,
                        &account.user_id,
                        &account.username,
                        &account.token,
                    )
                    .await;
                }
            } else {
                if let Some(account) = &session.account {
                    outln!(io, "ハイ {}!", account.username);
                } else {
                    outln!(
                        io,
                        "You have not logged into an account. Try /account-login"
                    );
                };
                match db::list_accounts(&*db.lock().await) {
                    Ok(usernames) => {
                        if !usernames.is_empty() {
                            outln!(io);
                            outln!(io, "Available accounts (Try /account <username>):");
                            for username in usernames {
                                outln!(io, "- {}", username);
                            }
                        }
                    }
                    Err(_) => {
                        errorln!(io, "failed to read db");
                    }
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AccountNew => {
            let logged_out_api_client = mk_api_client(None);

            outln!(io);
            outln!(
                io,
                "Read our terms of service: `/cat /hai/terms-of-service`"
            );
            outln!(io);

            let terms_answer = match io
                .query(&crate::io::Query::confirm(
                    "Accept terms of service? (Type 'yes')",
                ))
                .into_option()
            {
                Some(terms_answer) => terms_answer,
                None => return ProcessCmdResult::loop_next(),
            };
            if terms_answer != "y" && terms_answer != "yes" {
                errorln!(io, "Awkward...");
                return ProcessCmdResult::loop_next();
            }

            outln!(io);
            outln!(io, "Choose a username for your account. 3+ characters.");
            outln!(io, "Choose wisely, it can't be changed later.");
            outln!(io);

            let username = loop {
                let username_answer =
                    match io.query(&crate::io::Query::line("Username?")).into_option() {
                        Some(username_answer) => username_answer,
                        None => return ProcessCmdResult::loop_next(),
                    };
                if username_answer.len() == 0 {
                    // Assume the user wants to cancel the account creation by
                    // pressing Enter without entering a username.
                    return ProcessCmdResult::loop_next();
                } else if username_answer.len() >= 3 {
                    use api::types::account::AccountSearchArg;
                    match logged_out_api_client
                        .account_search(AccountSearchArg {
                            q: username_answer.clone(),
                        })
                        .await
                    {
                        Ok(res) => {
                            let mut already_taken = false;
                            for user in res.users {
                                if user.username == username_answer {
                                    errorln!(io, "Username '{}' is already taken", username_answer);
                                    already_taken = true;
                                    break;
                                }
                            }
                            if already_taken {
                                continue;
                            } else {
                                break username_answer;
                            }
                        }
                        Err(e) => {
                            // If there's a problem, don't fail the
                            // process.
                            warnln!(
                                io,
                                "failed to check username availability: {} (proceeding anyway)",
                                e
                            );
                            break username_answer;
                        }
                    }
                } else {
                    outln!(io, "Username must be at least 3 characters")
                }
            };

            outln!(io);
            outln!(
                io,
                "Next, choose an email. We'll send you a code to verify it."
            );
            outln!(io);

            let email = loop {
                let email_answer = match io.query(&crate::io::Query::line("Email?")).into_option() {
                    Some(email_answer) => email_answer,
                    None => {
                        errorln!(io, "email required");
                        return ProcessCmdResult::loop_next();
                    }
                };
                let email = if email_answer.trim().is_empty() {
                    continue;
                } else {
                    email_answer.trim().to_string()
                };

                use api::types::account::AccountGetOtpToRegisterArg;
                match logged_out_api_client
                    .account_get_otp_to_register(AccountGetOtpToRegisterArg {
                        email: email.clone(),
                    })
                    .await
                {
                    Ok(_) => {
                        break email;
                    }
                    Err(e) => {
                        errorln!(io, "{}", e);
                        continue;
                    }
                }
            };

            outln!(io);

            let otp_code = loop {
                // Result text ("code sent") is the input prompt since some
                // rendering interfaces hide the result text in favor of the
                // input prompt, and without it, the user will be confused.
                match io
                    .query(&crate::io::Query::line("Code sent to your email:"))
                    .into_option()
                {
                    Some(otp_code_answer) => {
                        if otp_code_answer.trim().is_empty() {
                            continue;
                        } else {
                            break otp_code_answer.trim().to_string();
                        }
                    }
                    None => {
                        errorln!(io, "code required");
                        return ProcessCmdResult::loop_next().with_error(true);
                    }
                }
            };

            let mut new_cmds = vec![];

            use api::types::account::AccountRegisterOtpArg;
            match logged_out_api_client
                .account_register_otp(AccountRegisterOtpArg {
                    username,
                    email,
                    otp: otp_code,
                })
                .await
            {
                Ok(res) => {
                    outln!(io);
                    outln!(io, "ハイ {}!", res.username);
                    outln!(io);
                    db::login_account(&*db.lock().await, &res.user_id, &res.username, &res.token)
                        .expect("failed to write login info");
                    session.account = Some(db::Account {
                        user_id: res.user_id,
                        username: res.username,
                        token: res.token,
                    });
                    new_cmds.push(session::CmdInput::internal_printed(
                        "/prep.info Setting up your **inbox**".to_string(),
                        cmd_input.who.clone(),
                    ));
                    new_cmds.push(session::CmdInput::internal(
                        "/inbox-setup".to_string(),
                        cmd_input.who.clone(),
                    ));
                    new_cmds.push(session::CmdInput::internal_printed("/prep.info Setting up your data **encryption key**\nWe **CANNOT** help you if you forget this password.".to_string(), cmd_input.who.clone()));
                    new_cmds.push(session::CmdInput::internal(
                        "/asset-crypt-setup".to_string(),
                        cmd_input.who.clone(),
                    ));
                    // Do this silently. If it fails, that's okay.
                    new_cmds.push(session::CmdInput::internal(
                        "/asset-folder-new .sys".to_string(),
                        cmd_input.who.clone(),
                    ));
                    new_cmds.push(session::CmdInput::internal(
                        "/asset-folder-new .app".to_string(),
                        cmd_input.who.clone(),
                    ));
                }
                Err(e) => {
                    errorln!(io, "error: {}", e);
                }
            }
            ProcessCmdResult::loop_next()
                .with_new_cmds(new_cmds)
                .with_new_cmds_cascade_error(true)
        }
        cmd::Cmd::AccountLogin(cmd::AccountLoginCmd { login_id }) => {
            let login_id = if let Some(login_id) = login_id {
                login_id.to_owned()
            } else {
                match io
                    .query(&crate::io::Query::line("Username or email?"))
                    .into_option()
                {
                    Some(login_id) => login_id,
                    None => return ProcessCmdResult::loop_next().with_error(true),
                }
            };

            let logged_out_api_client = mk_api_client(None);

            use api::types::account::AccountGetOtpToLoginArg;
            match logged_out_api_client
                .account_get_otp_to_login(AccountGetOtpToLoginArg {
                    login_id: login_id.clone(),
                })
                .await
            {
                Ok(_) => {}
                Err(e) => {
                    errorln!(io, "{}", e);
                    return ProcessCmdResult::loop_next().with_error(true);
                }
            }

            outln!(io);

            let mut otp_attempts = 0;
            loop {
                otp_attempts += 1;
                if otp_attempts > 3 {
                    errorln!(io, "too many attempts");
                    return ProcessCmdResult::loop_next().with_error(true);
                }
                let otp_code = loop {
                    // Result text ("code sent") is the input prompt since some
                    // rendering interfaces hide the result text in favor of the
                    // input prompt, and without it, the user will be confused.
                    match io
                        .query(&crate::io::Query::line("Code sent to your email:"))
                        .into_option()
                    {
                        Some(otp_code_answer) => {
                            if otp_code_answer.trim().is_empty() {
                                continue;
                            } else {
                                break otp_code_answer.trim().to_string();
                            }
                        }
                        None => {
                            errorln!(io, "code required");
                            return ProcessCmdResult::loop_next().with_error(true);
                        }
                    }
                };

                use api::types::account::{AccountTokenFromOtpArg, AccountTokenFromOtpError};
                match logged_out_api_client
                    .account_token_from_otp(AccountTokenFromOtpArg {
                        login_id: login_id.clone(),
                        otp: otp_code,
                    })
                    .await
                {
                    Ok(res) => {
                        outln!(io, "ハイ {}!", res.username);
                        session::account_login_setup_session(
                            &io.out,
                            session,
                            db.clone(),
                            &res.user_id,
                            &res.username,
                            &res.token,
                        )
                        .await;
                        let new_api_client = mk_api_client(Some(session));
                        match new_api_client.account_get_balance(()).await {
                            Ok(balance_res) => {
                                if balance_res.remaining > 0 {
                                    hai_router_try_activate(session);
                                    db::set_misc_entry(
                                        &*db.lock().await,
                                        &res.username,
                                        "hai-router",
                                        "on",
                                    )
                                    .expect("failed to write to db");
                                }
                            }
                            Err(_) => {
                                errorln!(io, "could not fetch balance");
                            }
                        }
                        return ProcessCmdResult::loop_next();
                    }
                    Err(e) => match e {
                        RequestError::Route(AccountTokenFromOtpError::BadOtp) => {
                            errorln!(io, "bad code");
                        }
                        RequestError::Route(AccountTokenFromOtpError::TooManyAttempts) => {
                            errorln!(io, "too many attempts");
                            return ProcessCmdResult::loop_next().with_error(true);
                        }
                        _ => {
                            errorln!(io, "{}", e);
                            return ProcessCmdResult::loop_next().with_error(true);
                        }
                    },
                }
            }
        }
        cmd::Cmd::AccountLoginLegacy(cmd::AccountLoginLegacyCmd { username, password }) => {
            let username = if let Some(username) = username {
                username.to_owned()
            } else {
                match io.query(&crate::io::Query::line("Username?")).into_option() {
                    Some(username) => username,
                    None => return ProcessCmdResult::loop_next(),
                }
            };
            let password = if let Some(password) = password {
                password.to_owned()
            } else {
                match io
                    .query(&crate::io::Query::secret_line("Password?").with_record_answer(false))
                    .into_option()
                {
                    Some(password) => password,
                    None => return ProcessCmdResult::loop_next(),
                }
            };
            use api::types::account::AccountTokenFromLoginArg;
            let logged_out_api_client = mk_api_client(None);
            match logged_out_api_client
                .account_token_from_login(AccountTokenFromLoginArg { username, password })
                .await
            {
                Ok(res) => {
                    outln!(io, "ハイ {}!", res.username);
                    session::account_login_setup_session(
                        &io.out,
                        session,
                        db.clone(),
                        &res.user_id,
                        &res.username,
                        &res.token,
                    )
                    .await;
                    let new_api_client = mk_api_client(Some(session));
                    match new_api_client.account_get_balance(()).await {
                        Ok(balance_res) => {
                            if balance_res.remaining > 0 {
                                hai_router_try_activate(session);
                                db::set_misc_entry(
                                    &*db.lock().await,
                                    &res.username,
                                    "hai-router",
                                    "on",
                                )
                                .expect("failed to write to db");
                            }
                        }
                        Err(_) => {
                            errorln!(io, "could not fetch balance");
                        }
                    }
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AccountBalance => {
            match api_client.account_get_balance(()).await {
                Ok(res) => {
                    outln!(
                        io,
                        "Remaining balance: ${:.2}",
                        res.remaining as f64 / 100.0
                    );
                }
                Err(_) => {
                    errorln!(io, "could not fetch balance");
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::AccountSubscribe => {
            match &session.account {
                Some(account) => account,
                None => {
                    errorln!(
                        io,
                        "You must be logged-in to subscribe. Try /account-login or /account-new"
                    );
                    return ProcessCmdResult::loop_next();
                }
            };
            let subscribe_link = match api_client.account_get_subscribe_link(()).await {
                Ok(res) => res.subscribe_link,
                Err(_) => {
                    outln!(io, "You're already subscribed.");
                    outln!(
                        io,
                        "Need more credits? Email me at ken@elkabany.com for help (sorry for the manual process)"
                    );
                    return ProcessCmdResult::loop_next();
                }
            };
            outln!(io, "Subscribe to the hai basic plan ($6 USD / month):");
            outln!(
                io,
                "- $3 USD in AI credits that can be used across OpenAI, Anthropic, Google, Deepseek, xAI"
            );
            outln!(
                io,
                "  - Use `/ai <model>` without having to provide your own API keys"
            );
            outln!(io, "  - Unused credits expire after two months");
            outln!(io, "- 10 GB of asset storage and public link sharing");
            outln!(io, "- Send 1,000 emails per day with /email");
            outln!(
                io,
                "- An easy way to support the hai project and its ongoing experimentation"
            );
            outln!(io, "");
            outln!(io, "Subscribe with the Stripe link below:");
            outln!(io, "");
            outln!(io, "{}", subscribe_link);
            outln!(io, "");
            outln!(io, "- The business is \"Superego / Intertimes, Inc.\"");
            outln!(io, "  hai is a side project of the company");
            outln!(io, "");
            outln!(
                io,
                "After subscribing, run `/hai-router on`. The 🌐 icon means you're using credits instead of your personal API keys."
            );
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::InboxSetup => {
            match &session.account {
                Some(account) => account,
                None => {
                    errorln!(
                        io,
                        "You must be logged-in to setup your inbox. Try /account-login or /account-new"
                    );
                    return ProcessCmdResult::loop_next();
                }
            };
            ProcessCmdResult::loop_next().with_new_cmds(vec![
                session::CmdInput::internal(
                    "/asset-push //inbox\n{}".to_string(),
                    cmd_input.who.clone(),
                ),
                session::CmdInput::internal(
                    "/asset-acl-set //inbox everyone deny:read-data".to_string(),
                    cmd_input.who.clone(),
                ),
                session::CmdInput::internal(
                    "/asset-acl-set //inbox everyone allow:push-data".to_string(),
                    cmd_input.who.clone(),
                ),
                session::CmdInput::internal(
                    "/asset-md-set-key //inbox content_type \"application/json\"".to_string(),
                    cmd_input.who.clone(),
                ),
            ])
        }
        cmd::Cmd::AccountLogout(cmd::AccountLogoutCmd { username }) => {
            if let Some(cur_account) = &session.account {
                let target_username = username.as_ref().unwrap_or(&cur_account.username);
                session
                    .asset_keyring
                    .lock()
                    .await
                    .forget_user(target_username);
                let _ = db::remove_account(&*db.lock().await, target_username);
                if target_username == &cur_account.username {
                    session::account_nobody_setup_session(session, db).await;
                }
            } else {
                // no-op since not logged-in
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::WebSearch(cmd::WebSearchCmd {
            q,
            n,
            pd,
            pw,
            pm,
            py,
            range,
        }) => {
            use api::types::web::{BraveFreshness, BraveSearchArg};
            let freshness = if pd {
                Some(BraveFreshness::Pd)
            } else if pw {
                Some(BraveFreshness::Pw)
            } else if pm {
                Some(BraveFreshness::Pm)
            } else if py {
                Some(BraveFreshness::Py)
            } else if let Some(range) = range {
                Some(BraveFreshness::Custom(range.clone()))
            } else {
                None
            };
            match api_client
                .web_brave_search(BraveSearchArg {
                    q,
                    count: n,
                    freshness,
                })
                .await
            {
                Ok(res) => {
                    let mut output = String::new();
                    for (i, result) in res.grounding.generic.iter().enumerate() {
                        output.push_str(&format!("{}. {}\n", i + 1, result.title));
                        output.push_str(&format!("   {}\n", result.url));
                        for (j, snippet) in result.snippets.iter().enumerate() {
                            output.push_str(&format!("   {}. {}\n", j + 1, snippet));
                        }
                        output.push_str("\n");
                    }

                    outln!(io, "{}", output);
                }
                Err(e) => {
                    errorln!(io, "{}", e);
                }
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::Cost => {
            fn print_ai_model_prices(io: &Io, ai: &config::AiModel, active: bool) {
                if let Some(pricing) = model_pricing::get_ai_model_pricing(ai) {
                    let prices = pricing.prices_for(0, chrono::Utc::now());
                    let label = format!(
                        "{}{}",
                        config::get_ai_model_display_name(ai),
                        if active { " (active)" } else { "" }
                    );
                    outln!(
                        io,
                        "{:<24} {:<24} {}",
                        label,
                        model_pricing::mills_to_dollars(prices.input),
                        model_pricing::mills_to_dollars(prices.output)
                    )
                }
            }

            //
            // Print next-message context size
            //

            let cur_input_tokens: u64 = session.history.iter().map(|log| log.tokens as u64).sum();
            if let Some(pricing) = model_pricing::get_ai_model_pricing(&session.ai) {
                let prices = pricing.prices_for(cur_input_tokens as u64, chrono::Utc::now());
                let input_cost_in_mills_per_million = prices.input;
                let cur_input_context_cost = model_pricing::mills_to_dollars(
                    ((input_cost_in_mills_per_million as f64)
                        * (cur_input_tokens as f64 / 1_000_000.0)) as u32,
                );
                outln!(
                    io,
                    "Next message context (estimate): {} tok ({} if uncached)",
                    cur_input_tokens.to_formatted_string(&Locale::en),
                    cur_input_context_cost,
                );
            } else {
                outln!(
                    io,
                    "No pricing data for {}",
                    config::get_ai_model_display_name(&session.ai)
                );
                outln!(
                    io,
                    "Next message context (estimate): {} tok",
                    cur_input_tokens.to_formatted_string(&Locale::en),
                );
            }

            let (reported_usage, cost) = session.get_reported_usage_and_cost();
            if let Some(reported_usage) = reported_usage {
                outln!(io);
                outln!(io, "== Conversation Usage ==");

                let total_input_tokens = reported_usage.input_tokens
                    + reported_usage.cache_read_tokens
                    + reported_usage.cache_write_tokens;
                outln!(io);
                outln!(io, "Input tokens: {}", total_input_tokens);
                outln!(io, "  uncached: {}", reported_usage.input_tokens);
                outln!(
                    io,
                    "  cache read tokens: {}",
                    reported_usage.cache_read_tokens
                );
                outln!(
                    io,
                    "  cache write tokens: {}",
                    reported_usage.cache_write_tokens
                );

                let total_output_tokens =
                    reported_usage.output_tokens + reported_usage.reasoning_tokens;
                outln!(io);
                outln!(io, "Output tokens: {}", total_output_tokens);
                outln!(io, "  response: {}", reported_usage.output_tokens);
                outln!(
                    io,
                    "  reasoning tokens: {}",
                    reported_usage.reasoning_tokens
                );

                let cache_hit_rate = if total_input_tokens > 0 {
                    (reported_usage.cache_read_tokens as f64 / total_input_tokens as f64) * 100.0
                } else {
                    0.0
                };
                outln!(io);
                outln!(io, "Cache hit rate: {:.2}%", cache_hit_rate);
            }

            if let Some(cost) = cost {
                outln!(io);
                outln!(io, "Total cost: ${}", cost / 1000.0);
            }

            if !is_task_mode_step {
                // If a task is being initialized, don't include this extra
                // info since the task is probably just trying to make the user
                // aware of the cost of their first call with the current
                // model.
                let was_recording = io.record_off();
                outln!(io);
                outln!(io, "=== Model prices ===");
                outln!(
                    io,
                    "{:<24} {:<24} Per 1M output tokens",
                    "Model",
                    "Per 1M input tokens"
                );
                // Might reprint again below, that's okay.
                print_ai_model_prices(io, &session.ai, true);
                for ai in [
                    config::AiModel::OpenAi(config::OpenAiModel::Gpt63Astra(config::Gpt5Options {
                        reasoning_effort: None,
                        verbosity: None,
                    })),
                    config::AiModel::OpenAi(config::OpenAiModel::Gpt62Sol(config::Gpt5Options {
                        reasoning_effort: None,
                        verbosity: None,
                    })),
                    config::AiModel::OpenAi(config::OpenAiModel::Gpt6Luna(config::Gpt5Options {
                        reasoning_effort: None,
                        verbosity: None,
                    })),
                    config::AiModel::Google(config::GoogleModel::Gemini4Neon(
                        config::GeminiOptions {
                            thinking_level: None,
                        },
                    )),
                    config::AiModel::Google(config::GoogleModel::Gemini4Helium(
                        config::GeminiOptions {
                            thinking_level: None,
                        },
                    )),
                    config::AiModel::Anthropic(config::AnthropicModel::Opus56(
                        config::Anthropic46Options {
                            effort: None,
                            thinking: None,
                            thinking_display: None,
                        },
                    )),
                    config::AiModel::Anthropic(config::AnthropicModel::Sonnet56(
                        config::Anthropic46Options {
                            effort: None,
                            thinking: None,
                            thinking_display: None,
                        },
                    )),
                    config::AiModel::Anthropic(config::AnthropicModel::Haiku55(
                        config::Anthropic46Options {
                            effort: None,
                            thinking: None,
                            thinking_display: None,
                        },
                    )),
                    config::AiModel::DeepSeek(config::DeepSeekModel::DeepSeekV41Flash(
                        config::DeepSeekV4Options {
                            reasoning_effort: None,
                            visible_reasoning: None,
                        },
                    )),
                    config::AiModel::Xai(config::XaiModel::Grok46),
                ] {
                    print_ai_model_prices(io, &ai, false);
                }
                io.record_set(was_recording);
            }
            ProcessCmdResult::loop_next()
        }
        cmd::Cmd::ToolboxAdd(toolbox_add_cmd) => {
            let tool_stem_cmd = tool::tool_to_stem_cmd(&toolbox_add_cmd.tool);
            let tool_bang_cmd =
                tool::tool_to_bang_cmd(&toolbox_add_cmd.tool, toolbox_add_cmd.user_confirmation);
            if let Some(existing_tool) = session.toolbox.get_tool(&toolbox_add_cmd.tool) {
                if existing_tool.user_confirmation == toolbox_add_cmd.user_confirmation {
                    // Tool already exists with the same user confirmation setting
                    warnln!(
                        io,
                        "Tool {} already in toolbox. Use `!-{}` or `!clear` to remove.",
                        tool_bang_cmd,
                        tool_stem_cmd,
                    );
                } else {
                    // Tool exists but with a different user confirmation setting
                    outln!(
                        io,
                        "Updating {} in toolbox. Use `!-{}` or `!clear` to remove.",
                        tool_bang_cmd,
                        tool_stem_cmd,
                    );
                }
            } else {
                // Tool does not exist in the toolbox, will be added
                outln!(
                    io,
                    "Adding {} to toolbox. Use `!-{}` or `!clear` to remove.",
                    tool_bang_cmd,
                    tool_stem_cmd,
                );
            }

            let twp = tool::ToolWithPolicy {
                tool: toolbox_add_cmd.tool.clone(),
                user_confirmation: toolbox_add_cmd.user_confirmation,
            };
            ProcessCmdResult::loop_next().with_toolbox_add(vec![twp])
        }
        cmd::Cmd::ToolboxRemove(toolbox_remove_cmd) => {
            if let Some(existing_tool) = session.toolbox.get_tool(&toolbox_remove_cmd.tool) {
                let tool_bang_cmd =
                    tool::tool_to_bang_cmd(&existing_tool.tool, existing_tool.user_confirmation);
                outln!(io, "Removing {} from toolbox.", tool_bang_cmd,);
                ProcessCmdResult::loop_next().with_toolbox_remove(vec![toolbox_remove_cmd.tool])
            } else {
                let tool_bang_cmd = tool::tool_to_bang_cmd(&toolbox_remove_cmd.tool, false);
                outln!(io, "Tool {} not in toolbox.", tool_bang_cmd,);
                ProcessCmdResult::loop_next()
            }
        }
        cmd::Cmd::ToolboxClear => ProcessCmdResult::loop_next().with_toolbox_clear(),
        cmd::Cmd::Prompt(cmd::PromptCmd { prompt, cache })
        | cmd::Cmd::Tool(cmd::ToolCmd { prompt, cache, .. }) => {
            ProcessCmdResult::prompt_ai(prompt.to_owned(), cache)
        }
    }
}

// --

pub enum ReplaceResult {
    /// New content with replacement
    Success(String),
    /// No matches found
    NoMatch,
    /// Multiple matches found
    MultipleMatches(Vec<String>),
}

pub fn search_and_replace(
    content: &str,
    search: &str,
    replace: &str,
    context_lines: usize,
) -> ReplaceResult {
    if search.is_empty() {
        return ReplaceResult::NoMatch;
    }

    // Find all match positions where the match spans entire line(s):
    // - the match must start at the start of a line (col 0, including indentation)
    // - the match must end at the end of a line (at a newline or end of content)
    let matches: Vec<usize> = content
        .match_indices(search)
        .filter(|&(idx, _)| {
            // Check start: must be at start of content or right after a newline
            let starts_at_line = idx == 0 || content.as_bytes()[idx - 1] == b'\n';

            // Check end: must be at end of content or right before a newline
            let end = idx + search.len();
            let ends_at_line = end == content.len() || content.as_bytes()[end] == b'\n';

            starts_at_line && ends_at_line
        })
        .map(|(idx, _)| idx)
        .collect();

    match matches.len() {
        0 => ReplaceResult::NoMatch,
        1 => {
            let idx = matches[0];
            let mut new_content =
                String::with_capacity(content.len() - search.len() + replace.len());
            new_content.push_str(&content[..idx]);
            new_content.push_str(replace);
            new_content.push_str(&content[idx + search.len()..]);
            ReplaceResult::Success(new_content)
        }
        // More than one match found
        _ => {
            let lines: Vec<&str> = content.lines().collect();

            // Build byte offset -> line number mapping
            let mut line_starts: Vec<usize> = vec![0];
            for (i, line) in lines.iter().enumerate() {
                if i < lines.len() - 1 {
                    line_starts.push(line_starts.last().unwrap() + line.len() + 1);
                }
            }

            let contexts: Vec<String> = matches
                .iter()
                .map(|&byte_offset| {
                    let match_line = line_starts
                        .iter()
                        .position(|&start| start > byte_offset)
                        .map(|p| p - 1)
                        .unwrap_or(lines.len() - 1);

                    let start_line = match_line.saturating_sub(context_lines);
                    let end_line = (match_line + context_lines + 1).min(lines.len());

                    lines[start_line..end_line].join("\n")
                })
                .collect();

            ReplaceResult::MultipleMatches(contexts)
        }
    }
}

// --

#[allow(dead_code)]
fn detect_style_and_simplify_path(stylist: &str, path: &str) -> String {
    let style = detect_path_style(stylist);
    simplify_path(path, &style)
}

enum PathStyle {
    Relative, // user typed "src/ab" or "./src/ab" or "../ab"
    Tilde,    // user typed "~/src/ab"
    Absolute, // user typed "/Users/ken/src/ab"
}

fn detect_path_style(input: &str) -> PathStyle {
    if input.starts_with('~') {
        PathStyle::Tilde
    } else if input.starts_with('/') {
        PathStyle::Absolute
    } else {
        PathStyle::Relative
    }
}

fn simplify_path(abs_path: &str, style: &PathStyle) -> String {
    let p = std::path::Path::new(abs_path);

    match style {
        PathStyle::Relative => {
            if let Ok(cwd) = std::env::current_dir() {
                if let Ok(rel) = p.strip_prefix(&cwd) {
                    if rel.as_os_str().is_empty() {
                        return ".".to_string();
                    }
                    return rel.to_string_lossy().into_owned();
                }
            }
            // Not under cwd — leave it absolute rather than forcing it.
            abs_path.to_string()
        }
        PathStyle::Tilde => {
            if let Ok(home) = std::env::var("HOME") {
                if let Ok(rest) = p.strip_prefix(&home) {
                    if rest.as_os_str().is_empty() {
                        return "~".to_string();
                    }
                    return format!("~/{}", rest.to_string_lossy());
                }
            }
            abs_path.to_string()
        }
        PathStyle::Absolute => abs_path.to_string(),
    }
}

// --

pub async fn shell_exec_with_asset_substitution(
    io: &Io,
    session: &mut SessionState,
    asset_blob_cache: Arc<AssetBlobCache>,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    api_client: &HaiClient,
    username: Option<&str>,
    cmd: &str,
    interactive: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let shell = &session.shell;
    let shell_exec_env_vars = &session.get_shell_exec_env_vars();
    // NOTE: Increasing concurrent downloads triggers 502 Gateway Timeouts.
    match asset_reader::prepare_assets_from_cmd_as_temp_files(
        &io,
        asset_blob_cache.clone(),
        session.asset_keyring.clone(),
        &session.account,
        api_client,
        username.map(|u| KeyRecipient::User(u.to_string())),
        cmd,
        4,
        session
            .access
            .as_ref()
            .map(|v| v.iter().collect::<Vec<_>>())
            .as_deref(),
    )
    .await
    {
        Ok((updated_cmd, asset_map, output_assets)) => {
            for (asset_name, temp_res) in &asset_map {
                if let Err(e) = temp_res {
                    let err_msg = match e {
                        asset_reader::GetAssetError::AccessDenied => {
                            format!("access denied: {}", asset_name)
                        }
                        asset_reader::GetAssetError::BadName => {
                            format!("bad name: {}", asset_name)
                        }
                        asset_reader::GetAssetError::DataFetchFailed(e) => {
                            format!("fetch failed: {}: {}", asset_name, e)
                        }
                    };
                    return Err(err_msg.into());
                }
            }
            if username.is_none() && !output_assets.is_empty() {
                return Err(ASSET_ACCOUNT_REQ_MSG.into());
            }
            let res = if interactive {
                shell_exec_interactive(shell, &updated_cmd, Some(shell_exec_env_vars))
                    .await
                    .and_then(|_| Ok("".to_string()))
            } else {
                shell_exec(&io.out, shell, &updated_cmd, Some(shell_exec_env_vars)).await
            };
            for output_asset in output_assets {
                let username = username.unwrap(); // Checked before execution
                let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                    io,
                    asset_blob_cache.clone(),
                    session.asset_keyring.clone(),
                    api_client.clone(),
                    Some(&KeyRecipient::User(username.to_string())),
                    &output_asset,
                    false,
                )
                .await
                {
                    Ok(akm_info) => akm_info,
                    Err(e) => match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            return Err(msg.into());
                        }
                    },
                };
                let temp_file = match asset_map.get(&output_asset) {
                    Some(Ok(temp_file)) => temp_file,
                    Some(Err(e)) => {
                        let err_msg = match e {
                            asset_reader::GetAssetError::AccessDenied => {
                                format!("access denied: {}", output_asset)
                            }
                            asset_reader::GetAssetError::BadName => {
                                format!("bad name: {}", output_asset)
                            }
                            asset_reader::GetAssetError::DataFetchFailed(e) => {
                                format!("fetch failed: {}: {}", output_asset, e)
                            }
                        };
                        return Err(err_msg.into());
                    }
                    None => {
                        let err_msg = format!("missing output asset mapping: {}", output_asset);
                        return Err(err_msg.into());
                    }
                };
                let asset_contents = match fs::read(temp_file) {
                    Ok(res) => res,
                    Err(e) => {
                        let err_msg = format!("failed to read output file: {}", e);
                        return Err(err_msg.into());
                    }
                };
                let _ = update_asset_tx
                    .send(asset_async_writer::WorkerAssetMsg::Update(
                        asset_async_writer::WorkerAssetUpdate {
                            asset_name: output_asset,
                            asset_entry_ref: None,
                            new_contents: asset_contents,
                            is_push: false,
                            put_conflict_policy: None,
                            replace_conflict_policy: None,
                            api_client: api_client.clone(),
                            one_shot: true,
                            akm_info: akm_info.clone(),
                            reply_channel: None,
                        },
                    ))
                    .await;
            }
            res
        }
        Err(e) => {
            let err_msg = format!("failed to prepare assets: {}", e);
            Err(err_msg.into())
        }
    }
}

// --

/// If None returned, it will have also printed an error message to stderr.
async fn get_haitask_from_task_ref(
    io: &Io,
    api_client: &HaiClient,
    username: Option<&str>,
    task_ref: &str,
) -> Option<(String, config::HaiTask)> {
    if let Some((_publisher_username, _task_name, task_fqn_versionless, version)) =
        config::is_valid_task_fqn(task_ref)
    {
        // If a version is specified, check if a cached version is available
        if let Some(username) = username
            && let Some(version) = version.as_deref()
        {
            if let Some(task_cache_path) = config::get_task_cache_path_candidate(
                username,
                &task_fqn_versionless,
                Some(version),
            ) {
                // Task in cache, so use it.
                let (config, haitask) =
                    config::read_haitask(&task_cache_path.to_string_lossy()).unwrap();
                outln!(
                    io,
                    "Using cached version {}@{}",
                    task_fqn_versionless,
                    haitask.version,
                );
                return Some((config, haitask));
            }
        }

        use api::types::task::TaskGetArg;
        match api_client
            .task_get(TaskGetArg {
                task_fqn: task_ref.to_owned(),
            })
            .await
        {
            Ok(res) => {
                outln!(io, "Fetched {}@{}", res.task_fqn, res.task_version);
                let haitask = match config::parse_haitask_config(&res.config) {
                    Ok(haitask) => haitask,
                    Err(e) => {
                        errorln!(io, "failed to parse haitask config: {}", e);
                        return None;
                    }
                };
                if let Err(e) = config::write_task_to_cache_path(
                    username,
                    &res.task_fqn,
                    &res.task_version,
                    &res.config,
                ) {
                    warnln!(io, "failed to write haitask config: {}", e);
                }
                Some((res.config, haitask))
            }
            Err(RequestError::Http(e)) => {
                warnln!(io, "could not fetch: {}", e);
                // If failed, check cache
                if let Some(username) = username
                    && let Some(task_cache_path) = config::get_task_cache_path_candidate(
                        username,
                        &task_fqn_versionless,
                        version.as_deref(),
                    )
                {
                    // Task in cache, so use it.
                    let (config, haitask) =
                        config::read_haitask(&task_cache_path.to_string_lossy()).unwrap();
                    outln!(
                        io,
                        "Using cached version {}@{}",
                        task_fqn_versionless,
                        haitask.version,
                    );
                    Some((config, haitask))
                } else {
                    None
                }
            }
            Err(e) => {
                errorln!(io, "failed to fetch: {}", e);
                None
            }
        }
    } else if task_ref.starts_with(".") || task_ref.starts_with("/") || task_ref.starts_with("~") {
        let task_path = match shellexpand::full(&task_ref) {
            Ok(s) => s.into_owned(),
            Err(e) => {
                errorln!(io, "undefined path variable: {}", e.var_name);
                return None;
            }
        };
        match config::read_haitask(&task_path) {
            Ok(read_res) => Some(read_res),
            Err(e) => {
                errorln!(io, "failed to load task: {}", e);
                None
            }
        }
    } else {
        errorln!(io, "unknown task: Try:");
        errorln!(io, "  1. Fully-qualified name (username/task-name)");
        errorln!(
            io,
            "  2. Path on your system using ./ for relative path and / for absolute path"
        );
        None
    }
}

// --

/// Written by AI
fn abbreviate_number(num: u64) -> String {
    let suffixes = ["", "k", "M", "B"];
    let mut value = num as f64;
    let mut index = 0;

    while value >= 1000.0 && index < suffixes.len() - 1 {
        value /= 1000.0;
        index += 1;
    }

    if value.fract() == 0.0 {
        format!("{}{}", value as u64, suffixes[index])
    } else {
        format!("{:.1}{}", value, suffixes[index])
    }
}

// --

use crate::api::types::asset::{AssetEntry, AssetEntryOp, AssetKind};

fn printable_asset_entry_line(entry: &AssetEntry, index: Option<(u32, u32)>) -> String {
    let index_str = index
        .map(|(i, digits)| format!("{:>width$}. ", i, width = digits as usize))
        .unwrap_or("".to_string());
    let push_symbol = if matches!(entry.asset.kind, AssetKind::Log) {
        "📥"
    } else {
        ""
    };
    let encrypted_symbol = if entry
        .metadata
        .as_ref()
        .map_or(false, |md| md.content_encrypted.is_some())
    {
        "🔒"
    } else {
        ""
    };
    let title = entry
        .metadata
        .as_ref()
        .and_then(|md| md.title.clone())
        .map(|md_title| format!(" [{}]", md_title))
        .unwrap_or("".to_string());
    let line = format!("{}{}{}{}", entry.name, encrypted_symbol, push_symbol, title);
    format!("{}{}", index_str, line)
}

fn printable_folder_line(folder: &str, index: Option<(u32, u32)>) -> String {
    let index_str = index
        .map(|(i, digits)| format!("{:>width$}. ", i, width = digits as usize))
        .unwrap_or_else(|| "".to_string());
    let line = format!("{}📁", folder);
    format!("{}{}", index_str, line)
}

/// A folder is hidden if its last path segment starts with `.`.
///
/// Only asset folders can be hidden.
///
/// # Arguments
///
/// - `name` is the asset name
/// - `prefix` is what the user explicitly typed
fn is_hidden_folder(name: &str, prefix: &str) -> bool {
    let rest = name.strip_prefix(prefix).unwrap_or(name);
    let rest = rest.trim_matches('/');

    rest.rsplit('/')
        .next()
        .is_some_and(|seg| seg.starts_with('.'))
}

fn count_digits(n: u32) -> u32 {
    if n == 0 {
        return 1;
    }
    ((n as f64).log10().floor() as u32) + 1
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{:.1} {}", size, UNITS[unit])
    }
}

/// Parse an RFC3339 / ISO8601 timestamp string and render a compact
/// "time ago" delta like "5m", "3d", "2mo", "1y".
fn format_time_delta(ts: &str) -> String {
    let parsed = DateTime::parse_from_rfc3339(ts).map(|dt| dt.with_timezone(&Utc));

    let dt = match parsed {
        Ok(dt) => dt,
        Err(_) => return "-".to_string(),
    };

    let now = Utc::now();
    let secs = (now - dt).num_seconds();

    // Handle future timestamps gracefully.
    let (secs, suffix) = if secs < 0 {
        (-secs, "") // could add "+" for future if you want
    } else {
        (secs, "")
    };
    let _ = suffix;

    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else if secs < 86_400 * 30 {
        format!("{}d", secs / 86_400)
    } else if secs < 86_400 * 365 {
        format!("{}mo", secs / (86_400 * 30))
    } else {
        format!("{}y", secs / (86_400 * 365))
    }
}

// --

/// Executes the given command in the shell and returns the combined stdout and
/// stderr output as a string.
pub async fn shell_exec(
    out: &Out,
    shell: &str,
    cmd: &str,
    env_vars: Option<&HashMap<String, String>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut command = Command::new(shell);
    command
        .arg("-c")
        .arg(cmd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(vars) = env_vars {
        command.envs(vars);
    }
    let (mut child, _child_guard) = crate::ctrlc_handler::spawn_interruptible(&mut command)?;
    tool::collect_and_output_command(out, &mut child).await
}

/// Executes the given command in the shell allowing it to inherit stdin,
/// stdio, and stderr for full interactivity.
pub async fn shell_exec_interactive(
    shell: &str,
    cmd: &str,
    env_vars: Option<&HashMap<String, String>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut command = Command::new(shell);
    command
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(vars) = env_vars {
        command.envs(vars);
    }
    let (mut child, _child_guard) = crate::ctrlc_handler::spawn_interruptible(&mut command)?;
    child.wait().await?;
    Ok(())
}

// --

//
// Access check helpers for `/asset*` cmds.
//

fn session_access_perms(session: &SessionState) -> Option<Vec<&access::Perm>> {
    session.access.as_ref().map(|v| v.iter().collect())
}

fn session_is_unrestricted(session: &SessionState) -> bool {
    access::is_unrestricted(session.access.as_ref())
}

/// For cmds that aren't scoped to an asset (keyring, pools, ...). Prints an
/// error and returns false unless the session is unrestricted.
fn session_check_unrestricted(io: &Io, session: &SessionState, what: &str) -> bool {
    if session_is_unrestricted(session) {
        true
    } else {
        errorln!(io, "access denied: {} requires unrestricted access", what);
        false
    }
}

/// Checks access rights for a single asset (complicated by attachment
/// anchors).
///
/// Prints an error and returns false if denied or if the check couldn't
/// complete.
async fn session_check_asset_access(
    io: &Io,
    api_client: &HaiClient,
    session: &SessionState,
    asset_name: &str,
    read: bool,
    write: bool,
) -> bool {
    let Some(perms) = session_access_perms(session) else {
        return true;
    };
    for (needed, is_write) in [(read, false), (write, true)] {
        if !needed {
            continue;
        }
        match access::access_perm_for_asset_access_request(api_client, asset_name, &perms, is_write)
            .await
        {
            Ok(true) => {}
            // API errors (e.g. missing) is reported as denied to avoid leaking
            // existence.
            Ok(false) | Err((_, api::client::RequestError::Route(_))) => {
                errorln!(
                    io,
                    "access denied: {} ({})",
                    asset_name,
                    if is_write { "write" } else { "read" }
                );
                return false;
            }
            Err((name, e)) => {
                errorln!(
                    io,
                    "cannot check access for {}: {}: {}",
                    asset_name,
                    name,
                    e
                );
                return false;
            }
        }
    }
    true
}

/// Checks session access rights for listing a prefix.
///
/// Prints an error and returns false if denied.
async fn session_check_asset_list_access(
    io: &Io,
    api_client: &HaiClient,
    session: &SessionState,
    prefix: &str,
) -> bool {
    check_asset_list_access(io, api_client, session.access.as_ref(), prefix).await
}

async fn check_asset_list_access(
    io: &Io,
    api_client: &HaiClient,
    perms_opt: Option<&Vec<access::Perm>>,
    prefix: &str,
) -> bool {
    let Some(perms) = perms_opt.map(|v| v.iter().collect::<Vec<_>>()) else {
        return true;
    };
    match access::access_perm_for_asset_list_prefix_request(api_client, prefix, &perms).await {
        Ok(true) => true,
        Ok(false) | Err((_, api::client::RequestError::Route(_))) => {
            errorln!(io, "access denied: {} (list)", display_prefix(prefix));
            false
        }
        Err((name, e)) => {
            errorln!(
                io,
                "cannot check access for {}: {}: {}",
                display_prefix(prefix),
                name,
                e
            );
            false
        }
    }
}

/// Checks session access rights for bulk ops under a prefix.
///
/// Requires list access, plus read/write access that covers the whole prefix.
async fn session_check_asset_prefix_access(
    io: &Io,
    api_client: &HaiClient,
    session: &SessionState,
    prefix: &str,
    read: bool,
    write: bool,
) -> bool {
    check_asset_prefix_access(io, api_client, session.access.as_ref(), prefix, read, write).await
}

/// Session-independent `session_check_asset_prefix_access` (for non-REPL
/// modes like `hai bisync`). `perms_opt=None` means unrestricted.
pub async fn check_asset_prefix_access(
    io: &Io,
    api_client: &HaiClient,
    perms_opt: Option<&Vec<access::Perm>>,
    prefix: &str,
    read: bool,
    write: bool,
) -> bool {
    let Some(perms) = perms_opt.map(|v| v.iter().collect::<Vec<_>>()) else {
        return true;
    };
    if perms.iter().any(|p| matches!(p, access::Perm::Everything)) {
        return true;
    }
    if access::ASSET_PREFIX_PERM_EXCLUDED_PATHS
        .iter()
        .any(|excluded| excluded.starts_with(prefix))
    {
        errorln!(
            io,
            "access denied: {} includes protected paths",
            display_prefix(prefix)
        );
        return false;
    }
    if !check_asset_list_access(io, api_client, perms_opt, prefix).await {
        return false;
    }
    for (needed, req, label) in [
        (
            read,
            access::AccessRequest::ReadByName { name: prefix },
            "read",
        ),
        (
            write,
            access::AccessRequest::WriteByName { name: prefix },
            "write",
        ),
    ] {
        if needed && access::check_access(&perms, &req).is_err() {
            errorln!(io, "access denied: {} ({})", display_prefix(prefix), label);
            return false;
        }
    }
    true
}

fn display_prefix(prefix: &str) -> &str {
    if prefix.is_empty() { "[root]" } else { prefix }
}

// --

/// Resolves asset names in a few ways:
///
/// 1. Expands public asset names (//) to explicitly include the username.
/// 2. Resolves quick variables ($) to their values in the session.
/// 3. Resolves the chain of parent asset names in attachment references
///    `grandparent_asset_name:parent_attachment_relname:attachment_relname`
///    to their entry_ids, one query per level of attachment depth.
///    - Passes through the attachment API format:
///      `:<entry_id>/<attachment_relname>`
pub async fn resolve_asset_name(out: &Out, asset_name: &str, session: &SessionState) -> String {
    let expanded = asset_helper::expand_asset_name(asset_name, &session.account);
    let resolved = resolve_quick_var(&expanded, session).unwrap_or(expanded);
    match asset_helper::resolve_attachment_asset_name(&resolved, &mk_api_client(Some(session)))
        .await
    {
        Ok(resolved_name) => resolved_name,
        Err((asset_name_failing, e)) => {
            errorln!(
                out,
                "failed to fetch asset name '{}' to get entry_id: {}",
                asset_name_failing,
                e
            );
            resolved
        }
    }
}

/// Like `resolve_asset_name`, but supports an optional `@<rev_id>` suffix.
pub async fn resolve_asset_name_with_rev(
    out: &Out,
    asset_ref: &str,
    session: &SessionState,
) -> String {
    // Quick vars may themselves resolve to `name@rev`
    let asset_ref = resolve_quick_var(asset_ref, session).unwrap_or(asset_ref.to_string());
    let (name, rev_id) = asset_helper::split_asset_rev(&asset_ref);
    let resolved = resolve_asset_name(out, name, session).await;
    asset_helper::join_asset_rev(&resolved, rev_id)
}

pub fn resolve_quick_var(asset_name: &str, session: &SessionState) -> Option<String> {
    if asset_name.starts_with('$') {
        let index = asset_name[1..].parse::<usize>().ok()?;
        session.quick_index_vars.get(index).cloned()
    } else {
        None
    }
}

// --

/// Adds line numbers for better diffing/patching by LLMs.
///
/// Line numbers are right-aligned based on the total number of lines to ensure
/// consistent formatting and separated by a vertical bar.
fn add_line_numbers(file_contents: &str) -> String {
    let lines: Vec<&str> = file_contents.lines().collect();
    let width = lines.len().to_string().len();

    lines
        .iter()
        .enumerate()
        .map(|(i, line)| format!("{:>width$} | {}", i + 1, line))
        .collect::<Vec<_>>()
        .join("\n")
}

// --

/// Adds delimiters around content to clearly indicate the source and
/// boundaries of the content to LLMs.
fn add_content_delimiters(
    source_type: &str,
    contents: &str,
    path: &str,
    more_info: Option<&str>,
    show_line_numbers: bool,
) -> String {
    format!(
        "<<<<<< BEGIN_{}: {}{}{} >>>>>>\n{}\n<<<<<< END_{}: {} >>>>>>",
        source_type.to_uppercase(),
        path,
        more_info
            .map(|s| format!(" ({})", s))
            .unwrap_or("".to_string()),
        if show_line_numbers {
            " (with line numbers)"
        } else {
            ""
        },
        if show_line_numbers {
            add_line_numbers(contents)
        } else {
            contents.to_string()
        },
        source_type.to_uppercase(),
        path,
    )
}

// --

fn format_revision_op(op: &AssetEntryOp) -> String {
    match op {
        AssetEntryOp::Add => "add".to_string(),
        AssetEntryOp::Push => "push".to_string(),
        AssetEntryOp::Delete => "delete".to_string(),
        AssetEntryOp::Edit => "edit".to_string(),
        AssetEntryOp::Fork => "fork".to_string(),
        AssetEntryOp::Metadata => "metadata".to_string(),
        AssetEntryOp::Move => "move".to_string(),
        AssetEntryOp::Acl => "acl".to_string(),
        AssetEntryOp::Redact(redact_op) => format!("redact: {}", redact_op.redacted_rev_id),
        AssetEntryOp::Other => "other".to_string(),
    }
}

fn format_created_by(created_by: &crate::api::types::asset::AssetCreatedBy) -> String {
    use crate::api::types::asset::AssetCreatedBy;
    match created_by {
        AssetCreatedBy::User(u) => u.username.clone(),
        AssetCreatedBy::Redacted => "[redacted]".to_string(),
        AssetCreatedBy::Other => "?".to_string(),
    }
}

fn mk_revision_header(revision: &crate::api::types::asset::AssetRevision) -> String {
    let mut output = vec![format!("Revision ID: {}", revision.asset.rev_id)];
    output.push(format!("Operation: {}", format_revision_op(&revision.op)));

    // Asset info
    output.push("\nAsset info:".to_string());
    output.push(format!("  Rev ID:     {}", revision.asset.rev_id));
    output.push(format!("  Created By: {:?}", revision.asset.created_by));
    output.push(format!("  Size:       {} bytes", revision.asset.size));
    if revision.redacted {
        output.push("  Redacted:   true".to_string());
    }
    if let Some(hash) = &revision.asset.hash {
        output.push(format!("  Hash:       {}", hash));
    }

    output.push(format_asset_acl(&revision.asset, Some("  ACL:        ")));

    // Metadata info (if present)
    if let Some(metadata) = &revision.metadata {
        output.push("\nMetadata info:".to_string());
        output.push(format!("  Rev ID:     {}", metadata.rev_id));
        output.push(format!("  Created By: {:?}", metadata.created_by));
        output.push(format!("  Size:       {} bytes", metadata.size));
        if let Some(hash) = &metadata.hash {
            output.push(format!("  Hash:       {}", hash));
        }
        if let Some(title) = &metadata.title {
            output.push(format!("  Title:      {}", title));
        }
        if let Some(content_type) = &metadata.content_type {
            output.push(format!("  Content Type: {}", content_type));
        }
        if let Some(encrypted) = &metadata.content_encrypted {
            output.push(format!("  Encrypted:  {:?}", encrypted));
        }
    }
    output.join("\n")
}

fn format_asset_acl(asset: &crate::api::types::asset::AssetInfo, prefix: Option<&str>) -> String {
    let mut output_lines = Vec::new();
    asset.acl.iter().for_each(|ace| {
        let line = format!(
            "{}Principal: {}, read-data: {}, read-revisions: {}, write-data: {}, push-data: {}",
            prefix.unwrap_or(""),
            match ace.principal {
                api::types::asset::AssetAcePrincipal::User(ref username) =>
                    format!("User:{}", username.clone()),
                api::types::asset::AssetAcePrincipal::Everyone => "Everyone".to_string(),
                _ => return,
            },
            ace.read_data
                .as_ref()
                .map_or("Inherit".to_string(), |effect| format!("{:?}", effect)),
            ace.read_revisions
                .as_ref()
                .map_or("Inherit".to_string(), |effect| format!("{:?}", effect)),
            ace.write_data
                .as_ref()
                .map_or("Inherit".to_string(), |effect| format!("{:?}", effect)),
            ace.push_data
                .as_ref()
                .map_or("Inherit".to_string(), |effect| format!("{:?}", effect)),
        );
        output_lines.push(line);
    });
    output_lines.join("\n")
}

/// Use this to gate commands that require an interactive terminal.
///
/// - Checks whether terminal supports cursoring
/// - Checks whether i/o is muted, if so, then interactive is considered off.
///
/// If muted, unmutes temporarily to print error message.
fn check_interactive_output(io: &Io) -> bool {
    if !io.can_cursor() || io.muted() {
        let was_muted = if io.muted() {
            io.mute_set(false);
            true
        } else {
            false
        };
        errorln!(io, "{}", "Interactive terminal unavailable");
        if was_muted {
            io.mute_set(true);
        }
        false
    } else {
        true
    }
}

// --

pub struct UserProfile {
    pub name: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub links: Vec<(String, Option<String>)>, // (url, title)
}

/// Trimmed string field, cut to `max` chars.
///
/// Missing, empty or non-string gives None.
fn get_str(v: &serde_json::Value, key: &str, max: usize) -> Option<String> {
    let s = v.get(key)?.as_str()?.trim();
    (!s.is_empty()).then(|| s.chars().take(max).collect())
}

pub fn parse_profile(bytes: &[u8]) -> Option<UserProfile> {
    if bytes.len() > 16 * 1024 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let links = v
        .get("links")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|l| {
                    let url = get_str(l, "url", 128).filter(|u| u.starts_with("https://"))?;
                    Some((url, get_str(l, "title", 64)))
                })
                .take(10)
                .collect()
        })
        .unwrap_or_default();

    Some(UserProfile {
        name: get_str(&v, "name", 48),
        bio: get_str(&v, "bio", 192),
        location: get_str(&v, "location", 64),
        links,
    })
}
