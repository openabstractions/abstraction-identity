//! A request larger than one frame travels as parts on its call (ipc IPC-S13),
//! against the Go fixture listen/testdata/partsecho, which answers each call
//! with the length and SHA-256 of the request it joined. Needs Go on PATH.
#![cfg(any(windows, target_os = "linux"))]

use abstraction_ipc::{Cancellation, FrameTransport, CANCELLED, INVALID_ARGUMENT, TOO_LARGE};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{mpsc, Mutex, MutexGuard, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FRAME: usize = 1 << 20;

/// The tests run one at a time: the memory test reads the whole process's peak.
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What remains of the invoking runner's deadline (OA_CHECK_TEST_DEADLINE,
/// seconds since the epoch), or ten minutes without one.
fn caller_wait() -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    std::env::var("OA_CHECK_TEST_DEADLINE").ok().and_then(|v| v.parse::<f64>().ok())
        .map_or(Duration::from_secs(600), |end| Duration::from_secs_f64((end - now).max(0.0)))
}

fn program() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let identity = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let out = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(if cfg!(windows) { "partsecho.exe" } else { "partsecho" });
        let status = Command::new("go").args(["build", "-o"]).arg(&out).arg("./listen/testdata/partsecho")
            .current_dir(identity).status().expect("go on PATH");
        assert!(status.success(), "building partsecho failed");
        out
    })
}

struct Fixture {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    endpoint: String,
}

impl Fixture {
    fn start(flags: &[&str]) -> Self {
        let unique = format!("{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos());
        let endpoint = if cfg!(windows) {
            format!(r"\\.\pipe\oa-rs-parts-{unique}")
        } else {
            std::env::temp_dir().join(format!("oa-rs-parts-{unique}")).to_str().unwrap().to_owned()
        };
        let mut child = Command::new(program()).arg(&endpoint).args(flags)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("partsecho starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line.trim().to_owned()).is_err() {
                    return;
                }
            }
        });
        let fixture = Self { child, stdin, lines, endpoint };
        assert_eq!(fixture.line(), "ready");
        fixture
    }
    fn line(&self) -> String {
        self.lines.recv_timeout(caller_wait()).expect("a line from partsecho")
    }
    /// Lets a held handler read on.
    fn resume(&mut self) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(b"resume\n").unwrap();
        stdin.flush().unwrap();
    }
    fn transport(&self) -> FrameTransport {
        FrameTransport::new(&self.endpoint, Duration::ZERO).unwrap()
            .with_deadline(Instant::now() + caller_wait())
    }
    /// Closes the fixture's input; it prints its accepted connections and ends.
    fn accepted(mut self) -> String {
        drop(self.stdin.take());
        let mut last = String::new();
        while let Ok(line) = self.lines.recv_timeout(caller_wait()) {
            last = line;
        }
        self.child.wait().unwrap();
        last
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn answer(request: &[u8]) -> Vec<u8> {
    format!("{} {}", request.len(), sha256_hex(request)).into_bytes()
}

/// SHA-256 (FIPS 180-4), for the fixture's answer.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut tail = data[data.len() - data.len() % 64..].to_vec();
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in data[..data.len() - data.len() % 64].chunks(64).chain(tail.chunks(64)) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// The shared cases' request: byte i is i % 251, and byte 0 is never 'h'.
fn pattern(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

/// The process's peak resident memory in bytes.
#[cfg(windows)]
fn peak_bytes() -> usize {
    #[repr(C)]
    #[derive(Default)]
    struct Counters {
        cb: u32,
        faults: u32,
        peak_working_set: usize,
        rest: [usize; 7],
    }
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32GetProcessMemoryInfo(process: *mut std::ffi::c_void, counters: *mut Counters, cb: u32) -> i32;
    }
    let mut counters = Counters { cb: std::mem::size_of::<Counters>() as u32, ..Default::default() };
    assert!(unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) } != 0);
    counters.peak_working_set
}

#[cfg(target_os = "linux")]
fn peak_bytes() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 1024
}

#[test]
fn requests_of_one_frame_and_longer_arrive_whole() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let transport = fixture.transport().with_sessions(true);
    for size in [FRAME, FRAME + 1, 3 * FRAME] {
        let request = pattern(size);
        assert_eq!(transport.exchange_frame(&request).unwrap(), answer(&request), "{size}");
    }
    assert_eq!(fixture.accepted(), "1");
}

#[test]
fn a_connector_with_sessions_off_sends_in_parts() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let request = pattern(FRAME + 1);
    let transport = fixture.transport().with_sessions(false);
    assert_eq!(transport.exchange_frame(&request).unwrap(), answer(&request));
}

#[test]
fn a_long_request_holds_no_second_copy() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let transport = fixture.transport().with_sessions(true);
    transport.exchange_frame(b"warm").unwrap();
    let request = vec![0x5a; 64 << 20];
    let before = peak_bytes();
    assert_eq!(transport.exchange_frame(&request).unwrap(), answer(&request));
    let grown = peak_bytes().saturating_sub(before);
    // A copy of the request would add 64 MiB; parts add about one frame.
    assert!(grown < 16 << 20, "peak grew by {grown} bytes");
}

#[test]
fn a_receiver_without_the_bit_gets_nothing() {
    let _serial = serial();
    let fixture = Fixture::start(&["--no-parts"]);
    for sessions in [true, false] {
        let transport = fixture.transport().with_sessions(sessions);
        let refused = transport.exchange_frame(&pattern(FRAME + 1)).unwrap_err();
        assert_eq!((refused.status, refused.transferred), (TOO_LARGE, 0), "sessions {sessions}");
    }
    let transport = fixture.transport().with_sessions(true);
    assert_eq!(transport.exchange_frame(b"short").unwrap(), answer(b"short"));
}

#[test]
fn a_limit_the_caller_set_keeps_its_refusal() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let transport = fixture.transport().with_limit(FRAME + 1).unwrap();
    let refused = transport.exchange_frame(&pattern(FRAME + 2)).unwrap_err();
    assert_eq!((refused.status, refused.transferred), (INVALID_ARGUMENT, 0));
}

#[test]
fn many_long_calls_beside_short_ones_all_end() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let sizes = (0..8).map(|i| 3 * FRAME + i).chain((0..16).map(|i| 100 + i));
    let callers: Vec<_> = sizes.map(|size| {
        let transport = fixture.transport().with_sessions(true);
        thread::spawn(move || {
            let request = pattern(size);
            (transport.exchange_frame(&request).unwrap(), answer(&request))
        })
    }).collect();
    for caller in callers {
        let (reply, want) = caller.join().unwrap();
        assert_eq!(reply, want);
    }
    assert_eq!(fixture.accepted(), "1");
}

#[test]
fn a_cancel_between_two_parts_ends_the_call() {
    let _serial = serial();
    let mut fixture = Fixture::start(&[]);
    let stop = Cancellation::new().unwrap();
    let held = FrameTransport::new(&fixture.endpoint, Duration::ZERO).unwrap()
        .with_sessions(true).with_cancellation(stop.clone());
    let caller = thread::spawn(move || {
        let mut request = pattern(64 * FRAME);
        request[0] = b'h';
        held.exchange_frame(&request)
    });
    assert_eq!(fixture.line(), "held");
    stop.signal();
    assert_eq!(caller.join().unwrap().unwrap_err().status, CANCELLED);
    fixture.resume();
    assert_eq!(fixture.line(), "cancelled");
    let after = fixture.transport().with_sessions(true);
    assert_eq!(after.exchange_frame(b"after").unwrap(), answer(b"after"));
}

#[test]
fn calls_side_by_side_share_one_connection() {
    let _serial = serial();
    let fixture = Fixture::start(&[]);
    let callers: Vec<_> = [3 * FRAME, 3 * FRAME + 5, 100].into_iter().map(|size| {
        let transport = fixture.transport().with_sessions(true);
        thread::spawn(move || {
            let request = pattern(size);
            (transport.exchange_frame(&request).unwrap(), answer(&request))
        })
    }).collect();
    for caller in callers {
        let (reply, want) = caller.join().unwrap();
        assert_eq!(reply, want);
    }
    assert_eq!(fixture.accepted(), "1");
}
