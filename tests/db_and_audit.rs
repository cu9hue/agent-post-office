use apo::crypto::{generate_id, KeyPair};
use apo::db::Database;
use apo::policy::Tier;
use rusqlite::Connection;
use tempfile::TempDir;

#[test]
fn schema_has_all_16_tables_7_indexes_and_wal_mode() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let _db = Database::open(&db_path).unwrap();

    let conn = Connection::open(&db_path).unwrap();
    let journal: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal.to_lowercase(), "wal");

    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    let expected_tables = [
        "hosts",
        "sessions",
        "threads",
        "thread_participants",
        "messages",
        "message_state",
        "message_transitions",
        "outbox",
        "approvals",
        "nonces",
        "reply_tokens",
        "circuit_breakers",
        "audit_events",
        "stream_events",
        "stream_meta",
        "halts",
    ];
    for t in expected_tables {
        assert!(tables.contains(&t.to_string()), "missing table: {}", t);
    }
    assert_eq!(tables.len(), 16, "expected exactly 16 tables, got {:?}", tables);

    let mut idx_stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'")
        .unwrap();
    let indexes: Vec<String> = idx_stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    let expected_indexes = [
        "idx_outbox_due",
        "idx_messages_inbox",
        "idx_msg_state_lease",
        "idx_msg_state_expires",
        "idx_stream_host_seq",
        "idx_approvals_pending",
        "idx_nonces_expires",
    ];
    for idx in expected_indexes {
        assert!(indexes.contains(&idx.to_string()), "missing index: {}", idx);
    }
    assert_eq!(indexes.len(), 7);
}

#[tokio::test]
async fn immutability_triggers_and_hash_chain_tamper_detection() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let cp_path = tmp.path().join("audit-checkpoints.jsonl");
    let db = Database::open(&db_path).unwrap();
    let kp = KeyPair::generate();

    // Enroll host, upsert two sessions, send one message so messages + message_transitions + audit_events have rows
    let (host, _) = db
        .enroll_host_sync("mbp-test", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (sess_a, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "s-a".into(),
            None,
            None,
            Some("agent-a".into()),
            false,
        )
        .await
        .unwrap();
    let (_sess_b, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "s-b".into(),
            None,
            None,
            Some("agent-b".into()),
            false,
        )
        .await
        .unwrap();

    let sent = db
        .send_internal_message(
            "alice".into(),
            sess_a,
            host,
            "agent-b".into(),
            "hello immutable world".into(),
            None,
            "message".into(),
            None,
            Some("cid-1".into()),
            None,
            3600,
        )
        .await
        .unwrap();

    // Write concurrent audit events across multiple tasks to test single-writer BEGIN IMMEDIATE serialization
    let mut handles = Vec::new();
    for i in 0..10 {
        let db_clone = db.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            db_clone
                .append_audit_sync(
                    &generate_id("trc"),
                    "test.concurrent",
                    "tester",
                    &format!(r#"{{"i":{}}}"#, i),
                )
                .unwrap()
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Write Ed25519-signed drop-copy checkpoint and verify chain
    let cp = db.write_checkpoint_sync(&kp, &cp_path).unwrap().unwrap();
    assert!(cp.verify().unwrap());
    let report = db.verify_audit_sync(Some(&cp_path)).unwrap();
    assert!(report.valid, "expected valid audit chain: {:?}", report.errors);
    assert_eq!(report.checkpoints_verified, 1);
    assert!(report.total_events >= 14);

    // Verify BEFORE UPDATE and BEFORE DELETE ABORT triggers on messages, message_transitions, audit_events
    let conn = Connection::open(&db_path).unwrap();
    assert!(
        conn.execute(
            "UPDATE messages SET body = 'hacked' WHERE id = ?1",
            [&sent.message.id]
        )
        .is_err(),
        "messages UPDATE must abort"
    );
    assert!(
        conn.execute("DELETE FROM messages WHERE id = ?1", [&sent.message.id])
            .is_err(),
        "messages DELETE must abort"
    );
    assert!(
        conn.execute("UPDATE message_transitions SET to_state = 'hacked'", [])
            .is_err(),
        "message_transitions UPDATE must abort"
    );
    assert!(
        conn.execute("DELETE FROM message_transitions", []).is_err(),
        "message_transitions DELETE must abort"
    );
    assert!(
        conn.execute("UPDATE audit_events SET details_json = '{}' WHERE seq = 1", [])
            .is_err(),
        "audit_events UPDATE must abort"
    );
    assert!(
        conn.execute("DELETE FROM audit_events WHERE seq = 1", [])
            .is_err(),
        "audit_events DELETE must abort"
    );

    // Verify UNIQUE(prev_hash) rejects a fork attempt in audit_events
    let first_prev: String = conn
        .query_row("SELECT prev_hash FROM audit_events WHERE seq = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO audit_events (seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash)
             VALUES (9999, '2026-01-01T00:00:00Z', 'trc_fork', 'fork', 'eve', '{}', ?1, 'deadbeef')",
            [&first_prev]
        )
        .is_err(),
        "UNIQUE(prev_hash) must reject forked audit row"
    );

    // Simulate offline disk tamper: drop trigger, alter row, confirm verify_audit detects tampering!
    conn.execute_batch("DROP TRIGGER trg_audit_events_no_update;")
        .unwrap();
    conn.execute(
        "UPDATE audit_events SET details_json = '{\"tampered\":true}' WHERE seq = 2",
        [],
    )
    .unwrap();

    let tampered_report = db.verify_audit_sync(Some(&cp_path)).unwrap();
    assert!(
        !tampered_report.valid,
        "audit verify MUST fail after payload tamper"
    );
    assert!(
        tampered_report
            .errors
            .iter()
            .any(|e| e.contains("tampered payload") && e.contains("seq 2")),
        "expected tamper error at seq 2, got {:?}",
        tampered_report.errors
    );
}
