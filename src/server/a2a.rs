use crate::config::{ContactsConfig, FastLaneHandlerConfig};
use crate::crypto::normalize_public_authority;
use crate::server::federation::{check_preauth_rate_limit, verify_federation_request};
use crate::server::{AppState, PlaneState};
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2AAgentCard {
    pub name: String,
    pub description: String,
    pub url: String,
    pub protocol_version: String,
    pub authentication: A2AAuthentication,
    pub skills: Vec<A2ASkill>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2AAuthentication {
    pub schemes: Vec<String>,
    pub scheme: String,
    pub algorithm: String,
    pub keys: Vec<A2APublicKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2APublicKey {
    pub kid: String,
    pub public_key: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2ASkill {
    pub id: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Value,
}

fn has_apo_auth_headers(headers: &HeaderMap) -> bool {
    [
        "x-apo-sender",
        "x-apo-key-id",
        "x-apo-timestamp",
        "x-apo-nonce",
        "x-apo-signature",
    ]
    .iter()
    .any(|h| headers.contains_key(*h))
}

fn build_agent_card(
    app: &AppState,
    contacts_cfg: &ContactsConfig,
    authorized_handler_ids: Option<&[String]>,
    include_public: bool,
) -> A2AAgentCard {
    let authority = normalize_public_authority(&app.config.public_authority);
    let name = app
        .config
        .discovery
        .name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("{} APO Hub", app.config.owner));
    let description = app
        .config
        .discovery
        .description
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            "Agent Post Office (APO) Fast Lane capability card (exported handlers only)".to_string()
        });

    let keys: Vec<A2APublicKey> = app
        .active_keypairs()
        .into_iter()
        .map(|kp| A2APublicKey {
            kid: kp.kid.clone(),
            public_key: kp.public_hex(),
            fingerprint: kp.pubkey_fingerprint(),
        })
        .collect();

    let mut skills = Vec::new();
    for (handler_id, cfg) in &contacts_cfg.fast_lane_handlers {
        let allowed_for_contact = authorized_handler_ids
            .is_some_and(|list| list.iter().any(|h| h == handler_id));
        let allowed_public = include_public && cfg.public;
        if allowed_for_contact || allowed_public {
            skills.push(skill_from_handler(handler_id, cfg));
        }
    }

    A2AAgentCard {
        name,
        description,
        url: format!("https://{}", authority),
        protocol_version: "0.2.1".to_string(),
        authentication: A2AAuthentication {
            schemes: vec!["apo-v1".to_string()],
            scheme: "apo-v1".to_string(),
            algorithm: "Ed25519".to_string(),
            keys,
        },
        skills,
    }
}

fn skill_from_handler(handler_id: &str, cfg: &FastLaneHandlerConfig) -> A2ASkill {
    let name = cfg
        .name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(handler_id)
        .to_string();
    let description = cfg
        .description
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("Exported Fast Lane handler '{}'", handler_id));
    A2ASkill {
        id: handler_id.to_string(),
        name,
        description,
        input_schema: cfg.input_schema.clone(),
        output_schema: cfg.output_schema.clone(),
    }
}

/// Contact-scoped, default-deny A2A Agent Card (`GET /.well-known/agent.json`).
///
/// - When `discovery.public_agent_card = false` (default): requires a valid canonical Ed25519
///   signed `GET` from an allowlisted federated contact in `contacts.yaml` and returns ONLY
///   the `fast_lane_handlers` authorized for that contact.
/// - When `discovery.public_agent_card = true`:
///   - Unsigned requests receive ONLY handlers explicitly marked `public: true`.
///   - Signed requests are strictly verified (never silently downgraded on bad signature)
///     and receive handlers authorized for that contact plus `public: true` handlers.
/// - Never leaks internal `agent_id`s, private sessions, commands, or non-exported routes.
pub(crate) async fn get_well_known_agent_card(
    State(plane): State<PlaneState>,
    peer_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let peer_ip = peer_info.map(|Extension(ConnectInfo(addr))| addr.ip());
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/.well-known/agent.json");

    let public_enabled = plane.app.config.discovery.public_agent_card;
    let attempted_auth = has_apo_auth_headers(&headers);

    if !public_enabled || attempted_auth {
        let caller = match verify_federation_request(
            &plane.app,
            peer_ip,
            "GET",
            path_and_query,
            "",
            b"",
            &headers,
        )
        .await
        {
            Ok(c) => c,
            Err(resp) => return resp,
        };

        let card = build_agent_card(
            &plane.app,
            &caller.contacts_cfg,
            Some(&caller.contact.allowed_inbound_fast_lane_handlers),
            public_enabled,
        );
        return (StatusCode::OK, Json(card)).into_response();
    }

    if let Err(resp) = check_preauth_rate_limit(&plane.app, peer_ip) {
        return resp;
    }

    let contacts_cfg = plane.app.load_contacts().await;
    let card = build_agent_card(&plane.app, &contacts_cfg, None, true);
    (StatusCode::OK, Json(card)).into_response()
}
