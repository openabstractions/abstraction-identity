"""Calls from one process share one channel to an OA receiver (ipc IPC-S10).

Runs on Windows and Linux when ABSTRACTION_IPC_LIBRARY or ABSTRACTION_IPC_PREFIX names
a built shared library and Go is on PATH. The receiver is the Go fixture
listen/testdata/channelecho, which reports the connections it accepted.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from abstraction.ipc import FrameTransport, Library

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"))
from personfolders import setUpModule, tearDownModule  # noqa: E402,F401 (per-user folders in a stand-in)

CONFIGURED = bool(os.environ.get("ABSTRACTION_IPC_LIBRARY") or os.environ.get("ABSTRACTION_IPC_PREFIX"))
IDENTITY = Path(__file__).resolve().parents[1]
# Building the fixture takes seconds with a warm Go cache; this bounds a cold one.
FIXTURE_BUILD_SECONDS = 600
# One echo call takes well under a millisecond; this bounds a stuck fixture.
CALL_SECONDS = 10


@unittest.skipUnless(sys.platform in ("win32", "linux") and CONFIGURED and shutil.which("go"),
                     "needs Windows or Linux, a built shared library and Go")
class ChannelTest(unittest.TestCase):
    def test_calls_share_one_channel(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / ("channelecho.exe" if sys.platform == "win32" else "channelecho")
            subprocess.run(["go", "build", "-o", str(fixture), "./listen/testdata/channelecho"],
                           cwd=IDENTITY, check=True, timeout=FIXTURE_BUILD_SECONDS)
            endpoint = (rf"\\.\pipe\oa-py-channel-{os.getpid()}-{time.monotonic_ns()}"
                        if sys.platform == "win32" else str(Path(folder) / "endpoint"))
            server = subprocess.Popen([str(fixture), endpoint], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(server.stdout.readline().strip(), "ready")
                transport = FrameTransport(Library(), endpoint, timeout=CALL_SECONDS)
                frames = [f"call {i}".encode() for i in range(32)]
                with ThreadPoolExecutor(8) as pool:
                    replies = list(pool.map(transport.exchange_frame, frames))
                self.assertEqual(replies, frames)
                accepted, _ = server.communicate(input="", timeout=CALL_SECONDS)
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
            self.assertEqual(accepted.split()[-1], "1", "32 calls from one process, want one connection")


if __name__ == "__main__":
    unittest.main()
