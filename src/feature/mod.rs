pub mod access;
pub mod asset_app;
pub mod asset_bisync;
pub mod asset_crypt;
pub mod asset_crypt_migrate;
pub mod asset_keyring;
pub mod chat_store;
pub mod cmd_completer;
pub mod config_sync;
pub mod daemon;
pub mod gateway;
pub mod gateway_origin;
pub mod haibot;
pub mod haivar;
pub mod html_tool;
pub mod kernel;
#[cfg(all(target_os = "macos", hai_se))]
pub mod macos_se;
pub mod mcp;
pub mod model_pricing;
pub mod net_guard;
pub mod opengraph;
pub mod ssh;

/// Returns the command and args needed to re-invoke this program.
///
/// - Re-invokes using `cargo run` if it was running under cargo.
/// - Re-invokes with the debug flag if it was present in the current
///   invocation.
/// - Adds the `--user` flag to ensure the same account is used.
///
/// # Returns
///
/// (command, args, using cargo?)
///
/// The `using cargo?` boolean is useful for adjusting usage in development
/// mode, e.g. longer timeout when waiting for invocation due to compilation
/// time.
fn self_invocation(
    account_user: Option<&str>,
    filters: &[&crate::cmd_registry::Filter],
    access: Option<&[&crate::feature::access::Perm]>,
) -> (String, Vec<String>, bool) {
    // For dev: check if running under `cargo`, which sets the `CARGO` env var.
    // Beware that `CARGO` may have been inherited from a parent process and
    // the current binary may not actually be from `cargo run`.

    let user_flag = if let Some(user) = account_user {
        vec!["--user".to_string(), user.to_string()]
    } else {
        vec!["--user".to_string(), "_".to_string()]
    };

    let access_flag = if let Some(access) = access {
        vec![
            "--access".to_string(),
            crate::feature::access::access_to_json(access),
        ]
    } else {
        vec![]
    };

    let mut cmd_allow_flags = Vec::new();
    let mut cmd_deny_flags = Vec::new();

    for filter in filters {
        match filter {
            crate::cmd_registry::Filter::Include(cmds) => {
                for cmd in cmds {
                    cmd_allow_flags.push(cmd.clone());
                }
            }
            crate::cmd_registry::Filter::Exclude(cmds) => {
                for cmd in cmds {
                    cmd_deny_flags.push(cmd.clone());
                }
            }
            crate::cmd_registry::Filter::Deny(deny_traits) => {
                if deny_traits.fs {
                    cmd_deny_flags.push("fs".to_string());
                }
                if deny_traits.fs_write {
                    cmd_deny_flags.push("fs_write".to_string());
                }
                if deny_traits.assets {
                    cmd_deny_flags.push("assets".to_string());
                }
                if deny_traits.assets_write {
                    cmd_deny_flags.push("assets_write".to_string());
                }
                if deny_traits.tasks {
                    cmd_deny_flags.push("tasks".to_string());
                }
                if deny_traits.messaging {
                    cmd_deny_flags.push("messaging".to_string());
                }
                if deny_traits.bot {
                    cmd_deny_flags.push("bot".to_string());
                }
                if deny_traits.executes {
                    cmd_deny_flags.push("exec".to_string());
                }
                if deny_traits.account {
                    cmd_deny_flags.push("account".to_string());
                }
            }
        }
    }

    let mut cmd_filter_flags = vec![];
    if !cmd_allow_flags.is_empty() {
        cmd_filter_flags.push("--cmd-allow".to_string());
        cmd_filter_flags.push(cmd_allow_flags.join(" "));
    }
    if !cmd_deny_flags.is_empty() {
        cmd_filter_flags.push("--cmd-deny".to_string());
        cmd_filter_flags.push(cmd_deny_flags.join(" "));
    }

    // Path of Cargo.toml
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // Check if current-exe is from target/ of project
    let is_cargo_build_output =
        std::env::current_exe().is_ok_and(|exe| exe.starts_with(manifest_dir.join("target")));
    if let Ok(cargo) = std::env::var("CARGO")
        && is_cargo_build_output
    {
        // Silence build output.
        let mut args = vec![
            "run".to_string(),
            "-q".to_string(),
            // Explicit manifest to be independent of cwd.
            "--manifest-path".to_string(),
            manifest_dir
                .join("Cargo.toml")
                .to_string_lossy()
                .to_string(),
        ];

        // Preserve package name if in a workspace
        if let Ok(pkg) = std::env::var("CARGO_PKG_NAME") {
            args.push("-p".to_string());
            args.push(pkg);
        }

        // Everything after `--` is passed to our binary
        args.push("--".to_string());

        // Propagate the debug flag if present
        if let Some(flag) = debug_flag() {
            args.push(flag);
        }

        (
            cargo,
            args.into_iter()
                .chain(cmd_filter_flags.into_iter())
                .chain(access_flag.into_iter())
                .chain(user_flag.into_iter())
                .collect(),
            true,
        )
    } else {
        // Production/non-dev: use the current executable
        let exe = std::env::current_exe()
            .expect("Failed to determine current executable path")
            .to_string_lossy()
            .to_string();

        (
            exe,
            debug_flag()
                .into_iter()
                .chain(cmd_filter_flags.into_iter())
                .chain(access_flag.into_iter())
                .chain(user_flag.into_iter())
                .collect(),
            false,
        )
    }
}

/// Returns the `-d` / `--debug` flag if this process was invoked with it.
fn debug_flag() -> Option<String> {
    std::env::args().find(|a| a == "-d" || a == "--debug")
}
