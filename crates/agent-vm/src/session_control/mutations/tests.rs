//! Raw connect classification tests through the production classifier.

use super::*;

#[test]
fn raw_connect_classifier_keeps_record() {
    let not_found = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(
        matches!(classify_connect_error(&not_found), ConnectFailure::NoPeer),
        "only NotFound is NoPeer"
    );
    for kind in [
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::WouldBlock,
        std::io::ErrorKind::TimedOut,
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::Other,
    ] {
        let error = std::io::Error::from(kind);
        assert!(
            matches!(classify_connect_error(&error), ConnectFailure::Unavailable),
            "row:revoke-record-busy-connect-deletes {kind:?} must be Unavailable, not NoPeer"
        );
    }

    let root = tempfile::tempdir().unwrap();
    let project_dir = root.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(&project_dir).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let record = crate::allowances::ProjectRecord::new(store.clone(), &project);
    record
        .record_blocking(&destination, 1_000)
        .expect("record seeded");
    let missing = root.path().join("missing.sock");
    let expected = crate::refusal::SessionId::parse("aaaaaaaa").unwrap();
    let answer = revoke_record(
        &missing,
        &expected,
        store.identity().as_ref(),
        &destination,
        crate::allowances::RevokeRecordScope::Project,
    );
    assert!(
        matches!(answer, RevokeRecordAnswer::NoPeer(_)),
        "{answer:?}"
    );
    assert!(
        !crate::allowances::ProjectView::at_dir_for_tests(
            &root.path().join("store"),
            &crate::image_pin::ProjectId::of(&project),
        )
        .allowances()
        .entries()
        .is_empty(),
        "row:revoke-record-busy-connect-deletes a failed connect deletes nothing"
    );
}

use std::io::{BufRead as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, Instant};

fn raw_reply_server(socket: &Path, reply: Vec<u8>) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket).expect("bind the fake peer");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        {
            let mut reader = std::io::BufReader::new(&stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        }
        let _ = stream.write_all(&reply);
        let _ = stream.flush();
    })
}

fn expected_destination() -> crate::egress_policy::Allowance {
    crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap()
}

fn completed_absent_reply() -> Vec<u8> {
    b"{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"Completed\":{\"removed\":\"Absent\",\"result\":{\"NotInSession\":{\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"Project\",\"revision\":null,\"still_effective\":false}}}}}"
        .to_vec()
}

#[test]
fn v5_reply_frames_accept_eof_and_ignore_trailing_bytes() {
    let destination = expected_destination();
    let expected = crate::refusal::SessionId::parse("0000abcd").unwrap();
    for (name, reply, accepted) in [
        (
            "lf",
            {
                let mut r = completed_absent_reply();
                r.push(b'\n');
                r
            },
            true,
        ),
        ("eof", completed_absent_reply(), true),
        (
            "trailing",
            {
                let mut r = completed_absent_reply();
                r.extend_from_slice(b"\nGARBAGE-TRAILING-FRAME\n");
                r
            },
            true,
        ),
        (
            "truncated",
            {
                let mut r = completed_absent_reply();
                r.truncate(r.len() - 20);
                r
            },
            false,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("0000abcd.sock");
        let served = raw_reply_server(&socket, reply);
        let answer = revoke_record(
            &socket,
            &expected,
            None,
            &destination,
            crate::allowances::RevokeRecordScope::Project,
        );
        match (name, accepted) {
            (_, true) => assert!(
                matches!(
                    answer,
                    RevokeRecordAnswer::Outcome(
                        crate::allowances::RevokeRecordOutcome::Completed { .. }
                    )
                ),
                "{name}: {answer:?}"
            ),
            (_, false) => assert!(
                matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
                "{name}: {answer:?}"
            ),
        }
        served.join().unwrap();
    }
}

#[test]
fn v5_reply_oversized_and_timeout_are_indeterminate() {
    let destination = expected_destination();
    let expected = crate::refusal::SessionId::parse("0000abcd").unwrap();
    let prefix = "{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"Stopped\":{\"message\":\"";
    let suffix = "\"}}}";
    let overhead = prefix.len() + suffix.len() + 1;
    let below_fill = crate::session_control::MAX_REPLY_BYTES - overhead;
    let mut just_below = Vec::new();
    just_below.extend_from_slice(prefix.as_bytes());
    just_below.extend(std::iter::repeat_n(b'a', below_fill));
    just_below.extend_from_slice(suffix.as_bytes());
    just_below.push(b'\n');
    assert_eq!(
        just_below.len(),
        crate::session_control::MAX_REPLY_BYTES,
        "the valid JSON line is exactly the bound"
    );
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let served = raw_reply_server(&socket, just_below);
    let answer = revoke_record(
        &socket,
        &expected,
        None,
        &destination,
        crate::allowances::RevokeRecordScope::Project,
    );
    assert!(
        matches!(
            answer,
            RevokeRecordAnswer::Outcome(crate::allowances::RevokeRecordOutcome::Stopped { .. })
        ),
        "a valid line at the bound is accepted and sanitized: {answer:?}"
    );
    served.join().unwrap();

    let mut just_above = Vec::new();
    just_above.extend_from_slice(prefix.as_bytes());
    just_above.extend(std::iter::repeat_n(b'a', below_fill + 1));
    just_above.extend_from_slice(suffix.as_bytes());
    just_above.push(b'\n');
    assert_eq!(
        just_above.len(),
        crate::session_control::MAX_REPLY_BYTES + 1
    );
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let served = raw_reply_server(&socket, just_above);
    let answer = revoke_record(
        &socket,
        &expected,
        None,
        &destination,
        crate::allowances::RevokeRecordScope::Project,
    );
    assert!(
        matches!(
            answer,
            RevokeRecordAnswer::Indeterminate(ref message)
                if message.contains("larger than")
        ),
        "an oversized valid frame names the size cause: {answer:?}"
    );
    served.join().unwrap();

    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (read_tx, read_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = std::io::BufReader::new(&stream);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        drop(reader);
        let _ = read_tx.send(());
        let _ = release_rx.recv();
    });
    let request = serde_json::json!({"v":5,"op":"revoke-record"});
    let path = socket.clone();
    let started = Instant::now();
    let exchange = std::thread::spawn(move || {
        exchange_classified(&path, &request, Duration::from_millis(200))
    });
    read_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the peer read the request before the timeout");
    let answer = exchange
        .join()
        .expect("the client exchange thread finishes");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the client timeout returned within its bound"
    );
    assert!(
        matches!(
            answer,
            Err(ConnectClassification::Indeterminate(ref message))
                if message.contains("did not answer in time")
        ),
        "{answer:?}"
    );
    let _ = release_tx.send(());
    server.join().unwrap();
}

#[test]
fn v2_client_paths_preserve_success_refusal_and_loss_classification() {
    let destination = expected_destination();
    let scope = crate::allowances::AllowanceScope::Session;
    let ok = b"{\"reply\":\"revoke\",\"v\":2,\"result\":{\"Revoked\":{\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"Session\",\"revision\":2,\"still_effective\":false}}}\n";
    let cases: Vec<(&str, Vec<u8>, RevokeAnswer)> = vec![
        ("success", ok.to_vec(), RevokeAnswer::Outcome(crate::allowances::RevokeResult::Revoked {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            scope,
            revision: Some(2),
            still_effective: false,
        })),
        ("bad-request", b"{\"reply\":\"error\",\"v\":2,\"code\":\"bad-request\"}\n".to_vec(), RevokeAnswer::Refused(RevokeRefusal::BadRequest)),
        ("v1-too-old", b"{\"reply\":\"error\",\"v\":1,\"code\":\"unsupported-version\",\"supported\":[1]}\n".to_vec(), RevokeAnswer::Refused(RevokeRefusal::UnsupportedVersion)),
        ("v2-newer", b"{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,3,4,6]}\n".to_vec(), RevokeAnswer::Refused(RevokeRefusal::NewerLauncher)),
        ("v2-contradictory", b"{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2]}\n".to_vec(), RevokeAnswer::Indeterminate(String::new())),
        ("v2-missing-list", b"{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\"}\n".to_vec(), RevokeAnswer::Indeterminate(String::new())),
        ("empty-eof", Vec::new(), RevokeAnswer::Indeterminate(String::new())),
    ];
    for (name, reply, expected) in cases {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("0000abcd.sock");
        let served = raw_reply_server(&socket, reply);
        let answer = revoke_classified(&socket, &destination, scope);
        match (expected, answer) {
            (RevokeAnswer::Indeterminate(_), RevokeAnswer::Indeterminate(_)) => {}
            (expected, answer) => assert_eq!(answer, expected, "{name}"),
        }
        served.join().unwrap();
    }
}

#[test]
fn sanitize_v5_answer_bounds_multibyte_and_control_diagnostics() {
    use crate::allowances::{RevokeRecordOutcome, RevokeResult, UnconfirmedReason};
    let huge_multibyte = format!("{}{}", "a".repeat(2_047), "é".repeat(100));
    let stopped = sanitize_v5_answer(RevokeRecordOutcome::Stopped {
        message: format!("head\u{1b}[31m{huge_multibyte}TAIL"),
    });
    let crate::allowances::RevokeRecordOutcome::Stopped { message } = stopped else {
        panic!("still stopped")
    };
    assert!(
        message.len() <= MAX_PEER_MESSAGE_BYTES + 3,
        "{}",
        message.len()
    );
    assert!(message.ends_with("..."));
    assert!(!message.contains("TAIL"));
    assert!(std::str::from_utf8(message.as_bytes()).is_ok());

    let refused = sanitize_v5_answer(RevokeRecordOutcome::RecordRefused {
        message: "|".repeat(4_096),
    });
    let crate::allowances::RevokeRecordOutcome::RecordRefused { message } = refused else {
        panic!("still refused")
    };
    assert_eq!(message.len(), MAX_PEER_MESSAGE_BYTES + 3);

    for reason in [
        UnconfirmedReason::RuntimeFailed {
            message: format!("bad\u{1b}{}", "é".repeat(300)),
        },
        UnconfirmedReason::RuntimeUnsupported {
            message: "x".repeat(1_000),
        },
        UnconfirmedReason::PolicyNotDerivable {
            clause: format!("{}\u{07}", "é".repeat(300)),
        },
    ] {
        let outcome = sanitize_v5_answer(RevokeRecordOutcome::Completed {
            removed: crate::allowances::RemovedRecord::Removed,
            result: RevokeResult::Unconfirmed {
                destination: "tcp://[203.0.113.10/32]:443".to_owned(),
                scope: crate::allowances::AllowanceScope::Project,
                reason,
            },
        });
        let crate::allowances::RevokeRecordOutcome::Completed {
            result: RevokeResult::Unconfirmed { reason, .. },
            ..
        } = outcome
        else {
            panic!("still unconfirmed")
        };
        let text = match reason {
            UnconfirmedReason::RuntimeFailed { message } => message,
            UnconfirmedReason::RuntimeUnsupported { message } => message,
            UnconfirmedReason::PolicyNotDerivable { clause } => clause,
            other => panic!("{other:?}"),
        };
        assert!(text.len() <= MAX_CAUSE_BYTES + 3, "{}", text.len());
        assert!(text.ends_with("..."), "{text:?}");
        assert!(std::str::from_utf8(text.as_bytes()).is_ok());
    }
}

#[cfg(target_vendor = "apple")]
#[test]
fn darwin_saturated_live_listener_dials_connection_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::time::{Duration, Instant};

    struct CloseFd(libc::c_int);
    impl Drop for CloseFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("s.sock");
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < 104, "the test socket path fits");
    let deadline = Instant::now() + Duration::from_secs(10);
    unsafe {
        let listener = CloseFd(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0));
        assert!(listener.0 >= 0, "socket");
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (index, byte) in bytes.iter().enumerate() {
            addr.sun_path[index] = *byte as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        assert_eq!(
            libc::bind(
                listener.0,
                &addr as *const _ as *const libc::sockaddr,
                len as libc::socklen_t,
            ),
            0,
            "bind"
        );
        assert_eq!(libc::listen(listener.0, -1), 0, "listen(-1)");

        let mut held: Vec<CloseFd> = Vec::new();
        let mut refused = false;
        for _ in 0..10_000 {
            assert!(
                Instant::now() < deadline,
                "the saturated listener fixture exceeded its bounded deadline"
            );
            let client = CloseFd(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0));
            assert!(client.0 >= 0, "client socket");
            let flags = libc::fcntl(client.0, libc::F_GETFL, 0);
            assert!(flags >= 0, "getfl");
            assert!(
                libc::fcntl(client.0, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0,
                "setfl"
            );
            let status = libc::connect(
                client.0,
                &addr as *const _ as *const libc::sockaddr,
                len as libc::socklen_t,
            );
            let error = if status == 0 {
                held.push(client);
                continue;
            } else {
                let errno = std::io::Error::last_os_error();
                let raw = errno.raw_os_error().unwrap_or(0);
                if raw == libc::EINPROGRESS || raw == libc::EWOULDBLOCK || raw == libc::EAGAIN {
                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(100));
                    assert!(
                        !remaining.is_zero(),
                        "the saturated listener dial exceeded its deadline"
                    );
                    let mut poll_fd = libc::pollfd {
                        fd: client.0,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ready = libc::poll(&mut poll_fd, 1, remaining.as_millis() as libc::c_int);
                    assert!(
                        ready >= 0,
                        "poll failed: {}",
                        std::io::Error::last_os_error()
                    );
                    if ready == 0 {
                        // The dial remained pending past the bounded slice; retry
                        // only until the overall deadline, then fail with a bound.
                        assert!(
                            Instant::now() < deadline,
                            "a nonblocking dial stayed pending past the fixture deadline"
                        );
                        continue;
                    }
                    let mut so_error: libc::c_int = 0;
                    let mut so_len = std::mem::size_of_val(&so_error) as libc::socklen_t;
                    assert_eq!(
                        libc::getsockopt(
                            client.0,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut so_error as *mut _ as *mut libc::c_void,
                            &mut so_len,
                        ),
                        0,
                        "getsockopt SO_ERROR"
                    );
                    if so_error == 0 {
                        held.push(client);
                        continue;
                    }
                    std::io::Error::from_raw_os_error(so_error)
                } else {
                    errno
                }
            };
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused,
                "a saturated live Darwin listener answers ConnectionRefused: {error:?}"
            );
            assert!(
                matches!(classify_connect_error(&error), ConnectFailure::Unavailable),
                "a saturated listener is never NoPeer"
            );
            refused = true;
            break;
        }
        assert!(
            refused,
            "the listen(-1) backlog saturated before the deadline"
        );
        assert!(path.exists(), "the listener pathname is still present");
        drop(held);
        drop(listener);
    }
}
