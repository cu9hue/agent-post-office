use apo::db::models::ApoError;
use apo::db::Database;
use apo::policy::Tier;
use chrono::{Duration, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

#[tokio::test]
async fn dual_cas_normal_and_expiry_plus_lease_fencing_and_idempotency() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let db = Database::open(&db_path).unwrap();

    let (host, _) = db
        .enroll_host_sync("box-1", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (sess_a, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "sa".into(),
            None,
            None,
            Some("agent-a".into()),
            false,
        )
        .await
        .unwrap();
    let (sess_b, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "sb".into(),
            None,
            None,
            Some("agent-b".into()),
            false,
        )
        .await
        .unwrap();

    // 1. Idempotency via client_msg_id
    let first = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "agent-b".into(),
            "payload 1".into(),
            None,
            "message".into(),
            None,
            Some("idem-key-1".into()),
            None,
            3600,
        )
        .await
        .unwrap();
    assert!(!first.was_duplicate);

    let dup = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "agent-b".into(),
            "payload 1 retry".into(),
            None,
            "message".into(),
            None,
            Some("idem-key-1".into()),
            None,
            3600,
        )
        .await
        .unwrap();
    assert!(dup.was_duplicate);
    assert_eq!(dup.message.id, first.message.id);

    // 2. Lease claim + fence token rotation after lease expiry
    let inbox1 = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    assert_eq!(inbox1.messages.len(), 1);
    let fence_1 = inbox1.messages[0].state.fence_token.clone().unwrap();
    assert_eq!(inbox1.messages[0].state.state, "in_progress");

    // Stale CAS version on normal transition fails
    let now = Utc::now().to_rfc3339();
    assert!(
        !db.transition_message_state_cas_sync(
            &first.message.id,
            "in_progress",
            999, // wrong version
            "completed",
            &now,
            "agent-b"
        )
        .unwrap()
    );

    // Expire the lease (set lease_until into the past), then claim again to get fence_2
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = (Utc::now() - Duration::seconds(10)).to_rfc3339();
        conn.execute(
            "UPDATE message_state SET lease_until = ?1 WHERE message_id = ?2",
            [&past, &first.message.id],
        )
        .unwrap();
    }

    let inbox2 = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    assert_eq!(inbox2.messages.len(), 1);
    let fence_2 = inbox2.messages[0].state.fence_token.clone().unwrap();
    assert_ne!(fence_1, fence_2);

    // Old fence_1 MUST be rejected on ack_message!
    let stale_ack = db
        .ack_message_leased(
            "alice".into(),
            sess_b.clone(),
            first.message.id.clone(),
            fence_1,
        )
        .await;
    assert!(matches!(stale_ack, Err(ApoError::Conflict(_))));

    // Current fence_2 succeeds!
    let good_ack = db
        .ack_message_leased(
            "alice".into(),
            sess_b.clone(),
            first.message.id.clone(),
            fence_2,
        )
        .await
        .unwrap();
    assert_eq!(good_ack.state.state, "completed");

    // Dedicated expiry CAS MUST NOT expire an already completed message
    let future = (Utc::now() + Duration::hours(48)).to_rfc3339();
    assert!(
        !db.expire_message_cas_sync(&first.message.id, &future, "broker")
            .unwrap()
    );

    // 3. Dual-CAS expiry: send a second message, advance clock past expires_at
    let second = db
        .send_internal_message(
            "alice".into(),
            sess_a,
            host,
            "agent-b".into(),
            "ephemeral payload".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(second.state.state, "delivered");

    // Normal CAS MUST reject transition when now >= expires_at
    let after_ttl = (Utc::now() + Duration::seconds(30)).to_rfc3339();
    assert!(
        !db.transition_message_state_cas_sync(
            &second.message.id,
            "delivered",
            second.state.version,
            "in_progress",
            &after_ttl,
            "agent-b"
        )
        .unwrap(),
        "normal CAS must refuse overdue message"
    );

    // Dedicated Expiry CAS transitions overdue message -> 'expired'
    assert!(
        db.expire_message_cas_sync(&second.message.id, &after_ttl, "broker")
            .unwrap(),
        "expiry CAS must expire overdue message"
    );
    // Second expiry CAS call is a no-op (already expired)
    assert!(
        !db.expire_message_cas_sync(&second.message.id, &after_ttl, "broker")
            .unwrap()
    );
}
