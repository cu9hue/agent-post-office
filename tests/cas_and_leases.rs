use apo::config::BrokerLimits;
use apo::crypto::{format_utc_rfc3339, utc_now_rfc3339};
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
    let limits = BrokerLimits::default();

    let (host, _) = db
        .enroll_host_sync("box-1", Tier::UntrustedDev, None, "alice")
        .unwrap();

    // Item 20: Invalid preferred_agent_id rejected; anti-squatting rejects duplicate preferred_agent_id
    assert!(matches!(
        db.upsert_session(
            host.clone(),
            "claude".into(),
            "bad-1".into(),
            None,
            None,
            Some("bad/agent name".into()),
            false,
        )
        .await,
        Err(ApoError::BadRequest(_))
    ));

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

    // Squatting attempt on existing `agent-a` from another session MUST fail with Conflict
    assert!(matches!(
        db.upsert_session(
            host.clone(),
            "claude".into(),
            "squatter".into(),
            None,
            None,
            Some("agent-a".into()),
            false,
        )
        .await,
        Err(ApoError::Conflict(_))
    ));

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

    // Item 8: Non-positive ttl_secs rejected
    assert!(matches!(
        db.send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "agent-b".into(),
            "zero ttl".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            0,
            limits,
        )
        .await,
        Err(ApoError::BadRequest(_))
    ));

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
            limits,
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
            limits,
        )
        .await
        .unwrap();
    assert!(dup.was_duplicate);
    assert_eq!(dup.message.id, first.message.id);

    // 2. Lease claim + fence token rotation + reply_message missing fence_token rejection (Item 7)
    let inbox1 = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    assert_eq!(inbox1.messages.len(), 1);
    let fence_1 = inbox1.messages[0].state.fence_token.clone().unwrap();
    assert_eq!(inbox1.messages[0].state.state, "in_progress");

    // Item 7: reply_message WITHOUT fence_token on leased message MUST fail with Conflict!
    let missing_fence_reply = db
        .reply_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            first.message.id.clone(),
            "reply without fence".into(),
            None,
            None,
            3600,
            limits,
        )
        .await;
    assert!(
        matches!(missing_fence_reply, Err(ApoError::Conflict(_))),
        "reply_message missing fence_token must be rejected"
    );

    // Stale CAS version on normal transition fails
    let now = utc_now_rfc3339();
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

    // Expire the lease (set lease_until into the past), sweep expired leases -> redelivers
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(10));
        conn.execute(
            "UPDATE message_state SET lease_until = ?1 WHERE message_id = ?2",
            [&past, &first.message.id],
        )
        .unwrap();
    }
    let swept = db.sweep_expired_leases("alice".into()).await.unwrap();
    assert_eq!(swept, 1, "expired lease sweeper should redeliver message");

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

    // Item 8: Absorbing terminal state — completed CANNOT transition back via normal CAS!
    assert!(
        !db.transition_message_state_cas_sync(
            &first.message.id,
            "completed",
            good_ack.state.version,
            "delivered",
            &utc_now_rfc3339(),
            "attacker"
        )
        .unwrap(),
        "completed is an absorbing terminal state"
    );

    // Dedicated expiry CAS MUST NOT expire an already completed message
    let future = format_utc_rfc3339(Utc::now() + Duration::hours(48));
    assert!(
        !db.expire_message_cas_sync(&first.message.id, &future, "broker")
            .unwrap()
    );

    // 3. Item 8: ack_message_leased on an expired message MUST commit 'expired' state & audit!
    let exp_msg = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "agent-b".into(),
            "will expire during lease".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            limits,
        )
        .await
        .unwrap();
    let claimed_exp = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    let exp_fence = claimed_exp.messages[0].state.fence_token.clone().unwrap();
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(5));
        conn.execute(
            "UPDATE message_state SET expires_at = ?1 WHERE message_id = ?2",
            [&past, &exp_msg.message.id],
        )
        .unwrap();
    }
    let ack_exp_res = db
        .ack_message_leased(
            "alice".into(),
            sess_b.clone(),
            exp_msg.message.id.clone(),
            exp_fence,
        )
        .await;
    assert!(matches!(ack_exp_res, Err(ApoError::Conflict(_))));
    // Verify expiry WAS committed (not rolled back!) and recorded in trace/audit!
    let trace_exp = db.get_trace(exp_msg.message.id.clone()).await.unwrap().unwrap();
    assert_eq!(
        trace_exp.state.state, "expired",
        "expiry during ack_message must persist in DB"
    );
    assert!(trace_exp
        .audit_events
        .iter()
        .any(|a| a.event_type == "message.expired"));

    // 4. Dual-CAS expiry on overdue delivered message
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
            limits,
        )
        .await
        .unwrap();
    assert_eq!(second.state.state, "delivered");

    let after_ttl = format_utc_rfc3339(Utc::now() + Duration::seconds(30));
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
    assert!(
        db.expire_message_cas_sync(&second.message.id, &after_ttl, "broker")
            .unwrap(),
        "expiry CAS must expire overdue message"
    );
    assert!(
        !db.expire_message_cas_sync(&second.message.id, &after_ttl, "broker")
            .unwrap()
    );
}

#[tokio::test]
async fn hop_count_turn_count_and_mailbox_queue_ceilings() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let db = Database::open(&db_path).unwrap();

    let (host, _) = db
        .enroll_host_sync("box-ceilings", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (sess_a, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "sa".into(),
            None,
            None,
            Some("a".into()),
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
            Some("b".into()),
            false,
        )
        .await
        .unwrap();

    // Tight hop_count ceiling = 1: initial send hop=0, first reply hop=1 ok, second send/reply hop=2 rejected!
    let tight_hops = BrokerLimits {
        max_hop_count: 1,
        max_turn_count: 30,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 100,
    };
    let m0 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "hop 0".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            tight_hops,
        )
        .await
        .unwrap();
    assert_eq!(m0.message.hop_count, 0);

    // Sending another message on existing thread MUST increment hop_count (not reset to 0!)
    let m1 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "hop 1".into(),
            None,
            "message".into(),
            Some(m0.message.thread_id.clone()),
            None,
            None,
            3600,
            tight_hops,
        )
        .await
        .unwrap();
    assert_eq!(m1.message.hop_count, 1);

    let m2_err = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "hop 2 exceeds ceiling".into(),
            None,
            "message".into(),
            Some(m0.message.thread_id.clone()),
            None,
            None,
            3600,
            tight_hops,
        )
        .await;
    assert!(
        matches!(m2_err, Err(ApoError::Forbidden(ref s)) if s.contains("hop_count ceiling")),
        "expected hop_count ceiling error, got {:?}",
        m2_err
    );

    // Tight turn_count ceiling = 2 on a fresh thread
    let tight_turns = BrokerLimits {
        max_hop_count: 10,
        max_turn_count: 2,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 100,
    };
    let t0 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "turn 1".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            tight_turns,
        )
        .await
        .unwrap();
    let _t1 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "turn 2".into(),
            None,
            "message".into(),
            Some(t0.message.thread_id.clone()),
            None,
            None,
            3600,
            tight_turns,
        )
        .await
        .unwrap();
    let t2_err = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "turn 3 exceeds ceiling".into(),
            None,
            "message".into(),
            Some(t0.message.thread_id.clone()),
            None,
            None,
            3600,
            tight_turns,
        )
        .await;
    assert!(
        matches!(t2_err, Err(ApoError::Forbidden(ref s)) if s.contains("turn_count ceiling")),
        "expected turn_count ceiling error, got {:?}",
        t2_err
    );

    // Bounded mailbox queue depth = 1 -> second message to `a` rejected with ServiceUnavailable (503)
    let tight_queue = BrokerLimits {
        max_hop_count: 10,
        max_turn_count: 30,
        max_mailbox_queue_depth: 1,
        rate_limit_per_min: 100,
    };
    let _q1 = db
        .send_internal_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            "a".into(),
            "fill queue".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            tight_queue,
        )
        .await
        .unwrap();
    let q2_err = db
        .send_internal_message(
            "alice".into(),
            sess_b,
            host,
            "a".into(),
            "overflow queue".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            tight_queue,
        )
        .await;
    assert!(
        matches!(q2_err, Err(ApoError::ServiceUnavailable(_))),
        "expected ServiceUnavailable (503) on full mailbox queue, got {:?}",
        q2_err
    );
}
