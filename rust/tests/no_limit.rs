//! RULING-2026-12-22-call-budget.md decision 3: a FrameTransport built with
//! a zero timeout adds no limit. Its call ends at the caller's cancellation
//! or at the connection's close.
#![cfg(target_os = "linux")]

use abstraction_ipc::{Cancellation, FrameTransport, CANCELLED, DISCONNECTED, IO_ERROR};
use std::{
    io::Read,
    os::unix::net::UnixListener,
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// A receiver that reads one single-exchange request, reports its arrival,
/// and drops the connection unanswered when `close` fires.
struct Held {
    endpoint: String,
    arrived: mpsc::Receiver<()>,
    close: mpsc::Sender<()>,
    worker: thread::JoinHandle<()>,
}

fn held() -> Held {
    let path = std::env::temp_dir().join(format!("oa-no-limit-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
    let listener = UnixListener::bind(&path).unwrap();
    let (arrived_tx, arrived) = mpsc::channel();
    let (close, close_rx) = mpsc::channel::<()>();
    let endpoint = path.to_str().unwrap().to_owned();
    let worker = thread::spawn(move || {
        let (mut peer, _) = listener.accept().expect("fixture accept");
        let mut header = [0; 4];
        peer.read_exact(&mut header).unwrap();
        let mut body = vec![0; (u32::from_be_bytes(header) & 0x3FFF_FFFF) as usize];
        peer.read_exact(&mut body).unwrap();
        arrived_tx.send(()).unwrap();
        let _ = close_rx.recv();
        drop(peer);
        let _ = std::fs::remove_file(&path);
    });
    Held { endpoint, arrived, close, worker }
}

#[test]
fn a_call_without_a_limit_ends_at_the_callers_cancellation() {
    let fixture = held();
    let stop = Cancellation::new().unwrap();
    let transport = FrameTransport::new(&fixture.endpoint, Duration::ZERO).unwrap()
        .with_sessions(false).with_cancellation(stop.clone());
    let caller = thread::spawn(move || transport.exchange_frame(b"held"));
    fixture.arrived.recv().unwrap();
    stop.signal();
    let outcome = caller.join().unwrap();
    fixture.close.send(()).unwrap();
    fixture.worker.join().unwrap();
    assert_eq!(outcome.unwrap_err().status, CANCELLED);
}

#[test]
fn a_call_without_a_limit_ends_when_the_connection_closes() {
    let fixture = held();
    let transport = FrameTransport::new(&fixture.endpoint, Duration::ZERO).unwrap().with_sessions(false);
    let caller = thread::spawn(move || transport.exchange_frame(b"closed"));
    fixture.arrived.recv().unwrap();
    fixture.close.send(()).unwrap();
    let status = caller.join().unwrap().unwrap_err().status;
    fixture.worker.join().unwrap();
    assert!(status == DISCONNECTED || status == IO_ERROR, "status {status}");
}
