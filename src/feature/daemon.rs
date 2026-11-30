use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::api::client::HaiClient;
use crate::asset_cache::AssetBlobCache;
use crate::feature::asset_crypt::{self, KeyRecipient};
use crate::feature::asset_keyring::AssetKeyring;
use crate::{io::Io, warnln};

pub async fn is_process_running(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH"])
            .output()
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
            .unwrap_or(false)
    }
}

pub async fn kill_process(pid: u32, force: bool) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        let signal = if force { "-9" } else { "-TERM" };
        let output = Command::new("kill")
            .args([signal, &pid.to_string()])
            .output()
            .await?;

        if !output.status.success() {
            return Err(format!(
                "Failed to kill process: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
    }

    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        let mut args = vec!["/PID", pid_str.as_str()];
        if force {
            args.push("/F");
        }

        let output = Command::new("taskkill").args(&args).output().await?; // <-- added .await

        // If graceful failed, try forceful on Windows
        if !output.status.success() && !force {
            return Box::pin(kill_process(pid, true)).await; // <-- added .await
        }

        if !output.status.success() {
            return Err(format!(
                "Failed to kill process: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
    }

    Ok(())
}

/// Verify that the user's primary decryption key can be unlocked without a
/// password prompt (i.e. via the OS keyring / Secure Enclave). The key is left
/// unlocked in `asset_keyring` on success.
pub async fn ensure_primary_decrypt_key_unlocked(
    io: &Io,
    api_client: &HaiClient,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    username: Option<&str>,
) -> Result<(), String> {
    let Some(username) = username else {
        warnln!(
            io,
            "No account active: encrypted job configs will not be readable"
        );
        return Ok(());
    };
    let recipient = KeyRecipient::User(username.to_string());
    let enc_key_info = match asset_crypt::get_encryption_key(
        asset_blob_cache.clone(),
        api_client,
        &recipient,
        None,
    )
    .await
    {
        Ok(Some(info)) => info,
        Ok(None) => {
            warnln!(
                io,
                "No encryption key set up for {}: job configs and cursors will be unencrypted",
                username
            );
            return Ok(());
        }
        Err(e) => {
            return Err(format!("failed to fetch primary encryption key: {}", e));
        }
    };
    let rec_key_id_parts = enc_key_info.recipient_key_id_parts();
    if asset_keyring
        .lock()
        .await
        .can_unlock_decrypt_key(asset_blob_cache, api_client, &rec_key_id_parts)
        .await
    {
        Ok(())
    } else {
        Err(format!(
            "primary decryption key {} is locked; unlock it in the REPL with a persistent \
             password store (OS keyring) enabled, then retry",
            rec_key_id_parts.recipient_key_id()
        ))
    }
}
