use apo::config::BrokerLimits;
use apo::crypto::{format_utc_rfc3339, utc_now_rfc3339};
use apo::db::models::ApoError;
use apo::db::Database;
use apo::policy::Tier;
use chrono::{Duration, Utc};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::broadcast;

#[tokio::test]
async fn dual_cas_normal_and_expiry_plus_lease_fencing_and_idempotency() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let db = Database::open(&db_path).unwrap();
    let (ev_tx, mut ev_rx) = broadcast::channel(64);
    db.attach_broadcaster(ev_tx);
    let limits = BrokerLimits::default();

    let (host, _) = db
        .enroll_host_sync("box-1", Tier::UntrustedDev, None, "alice")
        .unwrap();

    // Item 1: Invalid runtime rejected (strictly claude | antigravity | headless)
    assert!(matches!(
        db.upsert_session(
            host.clone(),
            "evil\nruntime".into(),
            "bad-rt".into(),
            None,
            None,
            None,
            false,
        )
        .await,
        Err(ApoError::BadRequest(_))
    ));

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

    // Non-positive ttl_secs rejected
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

    // Item 10: Normal CAS MUST refuse transitioning directly to `"expired"`!
    assert!(
        !db.transition_message_state_cas_sync(
            &first.message.id,
            "delivered",
            first.state.version,
            "expired",
            &utc_now_rfc3339(),
            "broker"
        )
        .unwrap(),
        "normal CAS must never allow 'expired' target state"
    );

    // 2. Lease claim + fence token rotation + reply_message missing fence_token rejection
    let inbox1 = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    assert_eq!(inbox1.messages.len(), 1);
    let fence_1 = inbox1.messages[0].state.fence_token.clone().unwrap();
    assert_eq!(inbox1.messages[0].state.state, "in_progress");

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
    assert!(matches!(missing_fence_reply, Err(ApoError::Conflict(_))));

    let now = utc_now_rfc3339();
    assert!(
        !db.transition_message_state_cas_sync(
            &first.message.id,
            "in_progress",
            999,
            "completed",
            &now,
            "agent-b"
        )
        .unwrap()
    );

    // Expire the lease, sweep expired leases -> redelivers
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
    assert_eq!(swept, 1);

    let inbox2 = db
        .claim_inbox_messages("alice".into(), sess_b.clone(), host.clone(), 60, 10)
        .await
        .unwrap();
    assert_eq!(inbox2.messages.len(), 1);
    let fence_2 = inbox2.messages[0].state.fence_token.clone().unwrap();
    assert_ne!(fence_1, fence_2);

    assert!(matches!(
        db.ack_message_leased(
            "alice".into(),
            sess_b.clone(),
            first.message.id.clone(),
            fence_1,
        )
        .await,
        Err(ApoError::Conflict(_))
    ));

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

    assert!(
        !db.transition_message_state_cas_sync(
            &first.message.id,
            "completed",
            good_ack.state.version,
            "delivered",
            &utc_now_rfc3339(),
            "attacker"
        )
        .unwrap()
    );

    let future = format_utc_rfc3339(Utc::now() + Duration::hours(48));
    assert!(
        !db.expire_message_cas_sync(&first.message.id, &future, "broker")
            .unwrap()
    );

    // 3. Item 10 + Item 9: ack_message_leased checks `expires_at` BEFORE `lease_until`,
    // commits 'expired' + emits `message.expired` StreamEvent!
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
        // Set BOTH lease_until AND expires_at in the past -> expires_at check MUST run first!
        conn.execute(
            "UPDATE message_state SET expires_at = ?1, lease_until = ?1 WHERE message_id = ?2",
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
    assert!(matches!(ack_exp_res, Err(ApoError::Conflict(ref s)) if s.contains("expired")));
    let trace_exp = db.get_trace(exp_msg.message.id.clone()).await.unwrap().unwrap();
    assert_eq!(trace_exp.state.state, "expired");
    assert!(trace_exp
        .audit_events
        .iter()
        .any(|a| a.event_type == "message.expired"));

    // 4. Item 10: reply_message on overdue parent commits 'expired' state + audit!
    let reply_exp_parent = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "agent-b".into(),
            "overdue parent for reply".into(),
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
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(5));
        conn.execute(
            "UPDATE message_state SET expires_at = ?1 WHERE message_id = ?2",
            [&past, &reply_exp_parent.message.id],
        )
        .unwrap();
    }
    let reply_overdue = db
        .reply_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            reply_exp_parent.message.id.clone(),
            "late reply".into(),
            None,
            None,
            3600,
            limits,
        )
        .await;
    assert!(matches!(reply_overdue, Err(ApoError::Conflict(ref s)) if s.contains("expired")));
    let trace_rep_exp = db
        .get_trace(reply_exp_parent.message.id.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(trace_rep_exp.state.state, "expired");

    // 5. Item 9: expire_overdue_messages broadcasts `message.expired` StreamEvent!
    let bg_exp = db
        .send_internal_message(
            "alice".into(),
            sess_a,
            host,
            "agent-b".into(),
            "bg sweep expiry".into(),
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
    while ev_rx.try_recv().is_ok() {}
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(5));
        conn.execute(
            "UPDATE message_state SET expires_at = ?1 WHERE message_id = ?2",
            [&past, &bg_exp.message.id],
        )
        .unwrap();
    }
    let swept_exp = db.expire_overdue_messages("alice".into()).await.unwrap();
    assert_eq!(swept_exp, 1);
    let emitted_ev = ev_rx.try_recv().expect("expected message.expired StreamEvent");
    assert_eq!(emitted_ev.event_type, "message.expired");
    assert_eq!(emitted_ev.target_agent_id.as_deref(), Some("agent-b"));
}

#[tokio::test]
async fn hop_count_relay_chain_vs_two_agent_turn_count_and_partial_seen_cursor() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let db = Database::open(&db_path).unwrap();

    let (host, _) = db
        .enroll_host_sync("box-ceilings", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let mut sessions = Vec::new();
    for name in ["a", "b", "c", "d", "e"] {
        let (s, _) = db
            .upsert_session(
                host.clone(),
                "claude".into(),
                format!("s-{}", name),
                None,
                None,
                Some(name.into()),
                false,
            )
            .await
            .unwrap();
        sessions.push(s);
    }
    let (sess_a, sess_b, sess_c, sess_d, _sess_e) = (
        sessions[0].clone(),
        sessions[1].clone(),
        sessions[2].clone(),
        sessions[3].clone(),
        sessions[4].clone(),
    );

    // Item 3 part A: Two-agent thread (a <-> b) with max_hop_count=1 and max_turn_count=4:
    // Must allow 4 turns at hop_count=0, then trip turn_count ceiling on turn 5!
    let two_agent_limits = BrokerLimits {
        max_hop_count: 1,
        max_turn_count: 4,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 100,
    };
    let m0 = db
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
            two_agent_limits,
        )
        .await
        .unwrap();
    assert_eq!(m0.message.hop_count, 0);

    let r1 = db
        .reply_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            m0.message.id.clone(),
            "turn 2".into(),
            None,
            None,
            3600,
            two_agent_limits,
        )
        .await
        .unwrap();
    assert_eq!(r1.message.hop_count, 0);

    let r2 = db
        .reply_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            r1.message.id.clone(),
            "turn 3".into(),
            None,
            None,
            3600,
            two_agent_limits,
        )
        .await
        .unwrap();
    assert_eq!(r2.message.hop_count, 0);

    let r3 = db
        .reply_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            r2.message.id.clone(),
            "turn 4".into(),
            None,
            None,
            3600,
            two_agent_limits,
        )
        .await
        .unwrap();
    assert_eq!(r3.message.hop_count, 0);

    // Turn 5 trips max_turn_count = 4
    let turn5_err = db
        .reply_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            r3.message.id.clone(),
            "turn 5".into(),
            None,
            None,
            3600,
            two_agent_limits,
        )
        .await;
    assert!(
        matches!(turn5_err, Err(ApoError::Forbidden(ref s)) if s.contains("turn_count ceiling")),
        "expected turn_count ceiling error, got {:?}",
        turn5_err
    );

    // Item 3 part B: Multi-agent relay chain A -> B (hop 0) -> C (hop 1) -> D (hop 2) -> E (hop 3 denied when max_hop_count=2)!
    let relay_limits = BrokerLimits {
        max_hop_count: 2,
        max_turn_count: 30,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 100,
    };
    let h0 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "b".into(),
            "a->b".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            relay_limits,
        )
        .await
        .unwrap();
    assert_eq!(h0.message.hop_count, 0);
    let tid = h0.message.thread_id.clone();

    let h1 = db
        .send_internal_message(
            "alice".into(),
            sess_b.clone(),
            host.clone(),
            "c".into(),
            "b->c".into(),
            None,
            "message".into(),
            Some(tid.clone()),
            None,
            None,
            3600,
            relay_limits,
        )
        .await
        .unwrap();
    assert_eq!(h1.message.hop_count, 1);

    let h2 = db
        .send_internal_message(
            "alice".into(),
            sess_c.clone(),
            host.clone(),
            "d".into(),
            "c->d".into(),
            None,
            "message".into(),
            Some(tid.clone()),
            None,
            None,
            3600,
            relay_limits,
        )
        .await
        .unwrap();
    assert_eq!(h2.message.hop_count, 2);

    let h3_err = db
        .send_internal_message(
            "alice".into(),
            sess_d,
            host.clone(),
            "e".into(),
            "d->e exceeds max_hop_count=2".into(),
            None,
            "message".into(),
            Some(tid),
            None,
            None,
            3600,
            relay_limits,
        )
        .await;
    assert!(
        matches!(h3_err, Err(ApoError::Forbidden(ref s)) if s.contains("hop_count ceiling")),
        "expected hop_count ceiling on relay chain, got {:?}",
        h3_err
    );

    // Bounded mailbox queue depth = 1 -> second message to `c` rejected with ServiceUnavailable (503)
    let tight_queue = BrokerLimits {
        max_hop_count: 10,
        max_turn_count: 30,
        max_mailbox_queue_depth: 1,
        rate_limit_per_min: 100,
    };
    let q_overflow = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "c".into(),
            "overflow c".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            tight_queue,
        )
        .await;
    assert!(matches!(q_overflow, Err(ApoError::ServiceUnavailable(_))));

    // Item 11: Partial check_inbox seen_cursor cap!
    // Send two messages to `e` (`e1` at seq1, `e2` at seq2); claim `e1` with limit=1;
    // expire & redeliver `e1` (creating a higher deliverable event_seq > seq2);
    // claim `e1` again with limit=1 -> `seen_cursor` MUST stay strictly < seq2!
    let sess_e = sessions[4].clone();
    let e1 = db
        .send_internal_message(
            "alice".into(),
            sess_a.clone(),
            host.clone(),
            "e".into(),
            "msg 1".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            relay_limits,
        )
        .await
        .unwrap();
    let e2 = db
        .send_internal_message(
            "alice".into(),
            sess_a,
            host.clone(),
            "e".into(),
            "msg 2".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            relay_limits,
        )
        .await
        .unwrap();
    let e2_seq = e2.committed_event_seq;

    let _ = db
        .claim_inbox_messages("alice".into(), sess_e.clone(), host.clone(), 60, 1)
        .await
        .unwrap();
    {
        let conn = Connection::open(&db_path).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(5));
        conn.execute(
            "UPDATE message_state SET lease_until = ?1 WHERE message_id = ?2",
            [&past, &e1.message.id],
        )
        .unwrap();
    }
    let _ = db.sweep_expired_leases("alice".into()).await.unwrap();
    let _ = db
        .claim_inbox_messages("alice".into(), sess_e.clone(), host, 60, 1)
        .await
        .unwrap();

    let all_sessions = db.list_all_sessions().await.unwrap();
    let e_state = all_sessions.into_iter().find(|s| s.agent_id == "e").unwrap();
    assert!(
        e_state.seen_cursor < e2_seq,
        "partial check_inbox seen_cursor ({}) must remain strictly below unclaimed e2 seq ({})",
        e_state.seen_cursor,
        e2_seq
    );
}
