//! Listing tests: row order, statuses, filtering and the realistic demotion shape.

use super::*;
use crate::allowances::{ProjectView, SessionAllowancesSnapshot, WireAllowance};
use crate::egress_policy::Allowance;
use crate::refusal::SessionId;

const DEST: &str = "tcp://[203.0.113.10/32]:443";

fn allowance() -> Allowance {
    Allowance::parse(DEST).unwrap()
}

#[test]
fn rows_keep_record_order_status_and_filter() {
    let view = ProjectView::for_tests(&[DEST], 1_000, None);
    let live_id = SessionId::parse("aaaaaaaa").unwrap();
    let silent_id = SessionId::parse("bbbbbbbb").unwrap();
    let snapshot = SessionAllowancesSnapshot {
        project: vec![WireAllowance {
            destination: allowance(),
            granted_ms: 2_000,
            revision: Some(2),
            not_recorded_error: None,
        }],
        session: Vec::new(),
    };
    let answered = [SessionAnswer {
        id: &live_id,
        snapshot: &snapshot,
    }];
    let silent = [SilentSession {
        id: &silent_id,
        reason: SilentReason::NotResponding,
    }];
    let rows = view.allowance_rows(&answered, &silent, None);
    assert_eq!(rows.len(), 2, "record x live and record x silent");
    assert!(matches!(rows[0].status, AllowanceStatus::Live(_)));
    assert!(matches!(
        rows[1].status,
        AllowanceStatus::NotShown(SilentReason::NotResponding)
    ));
    let only_live = view.allowance_rows(&answered, &silent, Some(&live_id));
    assert_eq!(only_live.len(), 1);
    let only_silent = view.allowance_rows(&answered, &silent, Some(&silent_id));
    assert_eq!(only_silent.len(), 1);
    assert!(matches!(
        only_silent[0].status,
        AllowanceStatus::NotShown(_)
    ));
}

#[test]
fn no_answered_and_no_silent_is_not_in_force_without_a_session() {
    let view = ProjectView::for_tests(&[DEST], 1_000, None);
    let rows = view.allowance_rows(&[], &[], None);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].session.is_none());
    assert!(matches!(rows[0].status, AllowanceStatus::NotInForce));
}

#[test]
fn demoted_project_grant_lives_in_the_session_table() {
    let view = ProjectView::for_tests(&[DEST], 1_000, None);
    let id = SessionId::parse("0000000c").unwrap();
    let snapshot = SessionAllowancesSnapshot {
        project: Vec::new(),
        session: vec![WireAllowance {
            destination: allowance(),
            granted_ms: 2_000,
            revision: Some(2),
            not_recorded_error: Some("the store is not trusted".to_owned()),
        }],
    };
    let answered = [SessionAnswer {
        id: &id,
        snapshot: &snapshot,
    }];
    let rows = view.allowance_rows(&answered, &[], None);
    let demoted = rows
        .iter()
        .find(|row| matches!(row.status, AllowanceStatus::Live(_)))
        .expect("live session row");
    assert_eq!(demoted.scope, AllowanceScope::Session);
    let AllowanceStatus::Live(item) = demoted.status else {
        unreachable!()
    };
    assert_eq!(
        item.not_recorded_error.as_deref(),
        Some("the store is not trusted")
    );
}
