"""A request larger than one frame travels as parts on its call (ipc IPC-S13).

Runs on Windows and Linux when ABSTRACTION_IPC_LIBRARY or ABSTRACTION_IPC_PREFIX names
a built shared library and Go is on PATH. The receiver is the Go fixture
listen/testdata/partsecho, which answers each call with the length and SHA-256
of the request it joined.
"""
import atexit
import ctypes as C
import hashlib
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

from abstraction.ipc import (CANCELLED, IPC_DEFAULT_MAX_FRAME, TOO_LARGE, FrameError,
                             FrameTransport, Library)

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"))
from personfolders import setUpModule, tearDownModule  # noqa: E402,F401 (per-user folders in a stand-in)

CONFIGURED = bool(os.environ.get("ABSTRACTION_IPC_LIBRARY") or os.environ.get("ABSTRACTION_IPC_PREFIX"))
IDENTITY = Path(__file__).resolve().parents[1]
FRAME = IPC_DEFAULT_MAX_FRAME


def caller_wait():
    """Seconds left of the invoking runner's deadline (OA_CHECK_TEST_DEADLINE),
    or ten minutes without one."""
    deadline = os.environ.get("OA_CHECK_TEST_DEADLINE")
    return 600.0 if deadline is None else max(float(deadline) - time.time(), 0.0)


def pattern(size):
    """The shared cases' request: byte i is i % 251, and byte 0 is never 'h'."""
    return (bytes(range(251)) * (size // 251 + 1))[:size]


def answer(request):
    return f"{len(request)} {hashlib.sha256(request).hexdigest()}".encode()


def peak_bytes():
    """The process's peak resident memory in bytes."""
    if sys.platform == "win32":
        class Counters(C.Structure):
            _fields_ = [("cb", C.c_uint32), ("PageFaultCount", C.c_uint32),
                        ("PeakWorkingSetSize", C.c_size_t), ("WorkingSetSize", C.c_size_t),
                        ("QuotaPeakPagedPoolUsage", C.c_size_t), ("QuotaPagedPoolUsage", C.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", C.c_size_t), ("QuotaNonPagedPoolUsage", C.c_size_t),
                        ("PagefileUsage", C.c_size_t), ("PeakPagefileUsage", C.c_size_t)]
        counters = Counters(C.sizeof(Counters))
        process = C.windll.kernel32.GetCurrentProcess
        process.restype = C.c_void_p
        info = C.windll.psapi.GetProcessMemoryInfo
        info.argtypes = [C.c_void_p, C.POINTER(Counters), C.c_uint32]
        if not info(process(), C.byref(counters), counters.cb):
            raise OSError("GetProcessMemoryInfo failed")
        return counters.PeakWorkingSetSize
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


_built = {}


def fixture_program():
    """Build partsecho once per run into a folder removed at exit."""
    if "program" not in _built:
        folder = tempfile.mkdtemp(prefix="oa-partsecho-")
        atexit.register(shutil.rmtree, folder, True)
        program = Path(folder) / ("partsecho.exe" if sys.platform == "win32" else "partsecho")
        subprocess.run(["go", "build", "-o", str(program), "./listen/testdata/partsecho"],
                       cwd=IDENTITY, check=True, timeout=caller_wait())
        _built["program"], _built["folder"] = program, folder
    return _built["program"]


class Fixture:
    def __init__(self, process):
        self.process, self.lines = process, queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line.strip())
        self.lines.put(None)

    def line(self):
        return self.lines.get(timeout=caller_wait())

    def resume(self):
        """Let a held handler read on."""
        self.process.stdin.write("resume\n")
        self.process.stdin.flush()

    def accepted(self):
        """Close the fixture's input; it prints its accepted connections and ends."""
        self.process.stdin.close()
        rest = []
        while (line := self.line()) is not None:
            rest.append(line)
        self.process.wait(caller_wait())
        return rest[-1]


@contextmanager
def partsecho(*flags):
    with tempfile.TemporaryDirectory() as folder:
        endpoint = (rf"\\.\pipe\oa-py-parts-{os.getpid()}-{time.monotonic_ns()}"
                    if sys.platform == "win32" else str(Path(folder) / "endpoint"))
        process = subprocess.Popen([str(fixture_program()), endpoint, *flags], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, text=True)
        try:
            fixture = Fixture(process)
            if fixture.line() != "ready":
                raise AssertionError("partsecho did not start")
            yield fixture, endpoint
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


# On macOS the runtime's endpoint is XPC; a Unix socket there has no channel,
# and the library sends it no parts.
@unittest.skipUnless(sys.platform in ("win32", "linux") and CONFIGURED and shutil.which("go"),
                     "needs Windows or Linux, a built shared library and Go")
class ContinuedTest(unittest.TestCase):
    def transport(self, endpoint, **options):
        return FrameTransport(Library(), endpoint, deadline=time.monotonic() + caller_wait(), **options)

    def test_requests_of_one_frame_and_longer_arrive_whole(self):
        with partsecho() as (fixture, endpoint):
            transport = self.transport(endpoint)
            for size in (FRAME, FRAME + 1, 3 * FRAME):
                request = pattern(size)
                self.assertEqual(transport.exchange_frame(request), answer(request), size)
            self.assertEqual(fixture.accepted(), "1")

    def test_a_long_request_holds_no_second_copy(self):
        with partsecho() as (_, endpoint):
            transport = self.transport(endpoint)
            transport.exchange_frame(b"warm")
            request = b"\x5a" * (64 << 20)
            before = peak_bytes()
            self.assertEqual(transport.exchange_frame(request), answer(request))
            grown = peak_bytes() - before
            # A copy of the request would add 64 MiB; parts add about one frame.
            self.assertLess(grown, 16 << 20, f"peak grew by {grown} bytes")

    def test_a_receiver_without_the_bit_gets_nothing(self):
        with partsecho("--no-parts") as (fixture, endpoint):
            transport = self.transport(endpoint)
            for sessions in (True, False):
                with self.assertRaises(FrameError) as caught:
                    self.transport(endpoint, sessions=sessions).exchange_frame(pattern(FRAME + 1))
                self.assertEqual((caught.exception.status, caught.exception.transferred), (TOO_LARGE, 0))
            self.assertEqual(transport.exchange_frame(b"short"), answer(b"short"))
            self.assertEqual(fixture.accepted(), "1")

    def test_a_cancel_between_two_parts_ends_the_call(self):
        library = Library()
        with partsecho() as (fixture, endpoint), library.cancellation() as stop:
            held = FrameTransport(library, endpoint, cancellation=stop)
            failures = []

            def call():
                try:
                    held.exchange_frame(b"h" + pattern(64 * FRAME)[1:])
                except FrameError as error:
                    failures.append(error.status)

            caller = threading.Thread(target=call)
            caller.start()
            self.assertEqual(fixture.line(), "held")
            stop.signal()
            caller.join(caller_wait())
            self.assertFalse(caller.is_alive())
            self.assertEqual(failures, [CANCELLED])
            fixture.resume()
            self.assertEqual(fixture.line(), "cancelled")
            after = self.transport(endpoint)
            self.assertEqual(after.exchange_frame(b"after"), answer(b"after"))

    def test_many_long_calls_beside_short_ones_all_end(self):
        with partsecho() as (fixture, endpoint):
            transport = self.transport(endpoint)
            requests = [pattern(3 * FRAME + i) for i in range(8)] + [pattern(100 + i) for i in range(16)]
            replies = [None] * len(requests)

            def call(i):
                try:
                    replies[i] = transport.exchange_frame(requests[i])
                except FrameError as error:
                    replies[i] = f"status {error.status}, {error.transferred} sent: {error}"

            callers = [threading.Thread(target=call, args=(i,)) for i in range(len(requests))]
            for caller in callers:
                caller.start()
            for caller in callers:
                caller.join(caller_wait())
            self.assertEqual(replies, [answer(r) for r in requests])
            self.assertEqual(fixture.accepted(), "1")

    def test_sessions_off_send_in_parts_on_the_channel(self):
        with partsecho() as (_, endpoint):
            request = pattern(FRAME + 1)
            self.assertEqual(self.transport(endpoint, sessions=False).exchange_frame(request), answer(request))

    def test_calls_side_by_side_share_one_connection(self):
        with partsecho() as (fixture, endpoint):
            transport = self.transport(endpoint)
            requests = [pattern(3 * FRAME), pattern(3 * FRAME + 5), pattern(100)]
            replies = [None] * len(requests)

            def call(i):
                try:
                    replies[i] = transport.exchange_frame(requests[i])
                except FrameError as error:
                    replies[i] = f"status {error.status}, {error.transferred} sent: {error}"

            callers = [threading.Thread(target=call, args=(i,)) for i in range(len(requests))]
            for caller in callers:
                caller.start()
            for caller in callers:
                caller.join(caller_wait())
            self.assertEqual(replies, [answer(r) for r in requests])
            self.assertEqual(fixture.accepted(), "1")


if __name__ == "__main__":
    unittest.main()
