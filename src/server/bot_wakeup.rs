use super::audit_mirror::{build_ssrf_safe_http_client, validate_mirror_webhook_url};
use super::AppState;
use crate::db::bot::BotKind;
use crate::policy::validate_agent_id;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use tokio::sync::{broadcast, watch};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    url: String,
    key: String,
}

pub(super) struct Wakeup {
    kind: BotKind,
    agent_id: String,
    url: url::Url,
    key: String,
}

pub(super) fn load(db_path: &str) -> Result<Vec<Wakeup>> {
    let mut wakeups = load_for(db_path, BotKind::Grok)?;
    wakeups.extend(load_for(db_path, BotKind::Bot)?);
    Ok(wakeups)
}

fn load_for(db_path: &str, kind: BotKind) -> Result<Vec<Wakeup>> {
    let filename = format!("{}-webhooks.toml", kind.runtime());
    let path = Path::new(db_path).with_file_name(&filename);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(err) => return Err(err).with_context(|| format!("open {filename}")),
    };
    use std::os::unix::fs::PermissionsExt;
    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        bail!("{filename} must be private (chmod 600)");
    }
    let raw = std::io::read_to_string(file)?;
    // TOML parse errors include the input line, which can contain the bearer key.
    let configs: BTreeMap<String, Config> =
        toml::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid {filename}"))?;
    configs
        .into_iter()
        .map(|(agent_id, config)| {
            validate_agent_id(&agent_id)?;
            if config.key.is_empty() || !config.key.bytes().all(|b| b.is_ascii_graphic()) {
                bail!("invalid bot webhook key for {agent_id}");
            }
            let url = validate_mirror_webhook_url(&config.url)
                .map_err(|_| anyhow::anyhow!("invalid bot webhook URL for {agent_id}"))?;
            Ok(Wakeup {
                kind,
                agent_id,
                url,
                key: config.key,
            })
        })
        .collect()
}

impl Wakeup {
    async fn deliver(&self, app: &AppState) -> Result<reqwest::StatusCode> {
        let client = build_ssrf_safe_http_client(
            &self.url,
            false,
            Duration::from_secs(5),
            Some(&app.webhook_http),
        )
        .await
        .map_err(|_| anyhow::anyhow!("webhook destination unavailable"))?;
        let result = client
            .post(self.url.clone())
            .bearer_auth(&self.key)
            .json(&serde_json::json!({"event":"message.deliverable","agent_id":self.agent_id}))
            .send()
            .await?;
        Ok(result.status())
    }

    pub(super) async fn run(self, app: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
        tokio::select! {
            _ = shutdown.changed() => (),
            _ = self.listen(&app) => (),
        }
    }

    async fn listen(&self, app: &AppState) {
        let mut events = app.events_tx.subscribe();
        let mut delivered = None;
        let mut delay = 2;
        loop {
            // A restart may repeat a wake, but only check_inbox leases mail.
            let seq = app
                .db
                .bot_wakeup_seq(self.kind, self.agent_id.clone(), app.config.owner.clone())
                .await;
            match seq {
                Ok(Some(seq)) if delivered != Some(seq) => {
                    // Transport errors can contain the private webhook URL.
                    let status = self.deliver(app).await.ok();
                    let accepted = status.is_some_and(|code| match self.kind {
                        BotKind::Grok => code == reqwest::StatusCode::OK,
                        BotKind::Bot => code.is_success(),
                    });
                    if !accepted {
                        tracing::warn!(
                            agent_id = %self.agent_id,
                            http_status = status.map(|code| code.as_u16()),
                            "Bot webhook failed, retrying in {delay}s"
                        );
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        delay = (delay * 2).min(300);
                        continue;
                    }
                    delivered = Some(seq);
                }
                Err(_) => tracing::warn!(agent_id=%self.agent_id,"Bot inbox check failed"),
                _ => (),
            }
            delay = 2;
            let resync = tokio::time::sleep(Duration::from_secs(60));
            tokio::pin!(resync);
            loop {
                tokio::select! {
                    _ = &mut resync => break,
                    event = events.recv() => match event {
                        Ok(e) if e.event_type=="message.deliverable" && e.target_agent_id.as_deref()==Some(&self.agent_id) => break,
                        Ok(_) => (),
                        Err(broadcast::error::RecvError::Lagged(_)) => break,
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}
