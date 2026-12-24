use super::audit_mirror::{build_ssrf_safe_http_client, validate_mirror_webhook_url};
use super::AppState;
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
    agent_id: String,
    url: url::Url,
    key: String,
}

pub(super) fn load(db_path: &str) -> Result<Vec<Wakeup>> {
    let path = Path::new(db_path).with_file_name("grok-webhooks.toml");
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(err) => return Err(err).context("open grok-webhooks.toml"),
    };
    use std::os::unix::fs::PermissionsExt;
    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        bail!("grok-webhooks.toml must be private (chmod 600)");
    }
    let raw = std::io::read_to_string(file)?;
    // TOML parse errors include the input line, which can contain the bearer key.
    let configs: BTreeMap<String, Config> =
        toml::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid grok-webhooks.toml"))?;
    configs
        .into_iter()
        .map(|(agent_id, config)| {
            validate_agent_id(&agent_id)?;
            if config.key.is_empty() || !config.key.bytes().all(|b| b.is_ascii_graphic()) {
                bail!("invalid Grok webhook key for {agent_id}");
            }
            let url = validate_mirror_webhook_url(&config.url)
                .map_err(|_| anyhow::anyhow!("invalid Grok webhook URL for {agent_id}"))?;
            Ok(Wakeup {
                agent_id,
                url,
                key: config.key,
            })
        })
        .collect()
}

impl Wakeup {
    async fn deliver(&self, app: &AppState) -> Result<()> {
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
        if !result.status().is_success() {
            bail!("webhook rejected");
        }
        Ok(())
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
            // Check on startup and after missed events. A restart may repeat a wake,
            // but only check_inbox can lease mail.
            let seq = app
                .db
                .grok_wakeup_seq(self.agent_id.clone(), app.config.owner.clone())
                .await;
            match seq {
                Ok(Some(seq)) if delivered != Some(seq) => {
                    if self.deliver(app).await.is_err() {
                        tracing::warn!(agent_id=%self.agent_id,"Grok webhook failed, retrying in {delay}s");
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        delay = (delay * 2).min(300);
                        continue;
                    }
                    delivered = Some(seq);
                }
                Err(_) => tracing::warn!(agent_id=%self.agent_id,"Grok inbox check failed"),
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
