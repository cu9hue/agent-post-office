//! Compatibility for existing Grok integrations.
use super::{bot::BotKind, ApoError, Database};

pub fn grok_host_id(agent_id: &str) -> String {
    BotKind::Grok.host_id(agent_id)
}

impl Database {
    pub fn enroll_grok_sync(
        &self,
        agent_id: String,
        actor: String,
        rotate: bool,
    ) -> Result<String, ApoError> {
        self.enroll_bot_sync(BotKind::Grok, agent_id, actor, rotate)
    }
}
