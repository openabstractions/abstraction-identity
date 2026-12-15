import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import ANY, Mock, call

from abstraction.ipc import receiver as receiver_module
from abstraction.ipc.receiver import Receiver, ReceiverError, serve_provider

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"))
from personfolders import setUpModule, tearDownModule  # noqa: E402,F401 (per-user folders in a stand-in)


class EndpointTests(unittest.TestCase):
    def test_only_canonical_oa_endpoint_is_accepted(self):
        for argument in ("oa-endpoint:", "oa-endpoint:007", "oa-endpoint:12x", "endpoint:12", "oa-endpoint:-1",
                         "oa-endpoint:+1", "oa-endpoint: 1", "oa-endpoint:99999999999999999999999", None):
            with self.assertRaises(ReceiverError, msg=argument):
                Receiver(argument)

    def test_a_handle_that_is_no_listening_socket_is_refused(self):
        with tempfile.TemporaryFile() as f:
            with self.assertRaises(ReceiverError):
                Receiver("oa-endpoint:%d" % (f.fileno() if sys.platform != "win32" else 4))

    def test_serve_provider_needs_an_endpoint_and_generated_handlers(self):
        with self.assertRaises(NotImplementedError):
            serve_provider([object()], None)
        with self.assertRaises(TypeError):
            serve_provider([object()], None, endpoint="oa-endpoint:3")


class SingleExchangeProofTests(unittest.TestCase):
    def test_unavailable_launcher_is_refused_before_read_or_dispatch(self):
        ipc = receiver_module
        cases = (
            ("plain", [13], b""),
            ("declined hello", [ipc._HELLO, 13], struct.pack("!I", ipc._HELLO_ANSWERED)),
            ("declined one-way", [ipc._SESSION | ipc._ONE_WAY | 13], struct.pack("!I", 0)),
        )
        for name, words, opening in cases:
            with self.subTest(name=name):
                # Enter the already admitted path with an inert launcher whose
                # presence check now fails. No request body is supplied.
                receiver = object.__new__(Receiver)
                receiver._launcher = Mock(pid=11)
                receiver._launcher.present.return_value = False
                receiver._admit = Mock(return_value=False)
                receiver._io_idle = receiver._max_age = 1
                receiver._capabilities, receiver._max_frame = 0, 1024
                receiver._log = None
                conn = Mock()
                headers = [struct.pack("!I", word) for word in words]
                conn.recv.side_effect = headers + [b""]
                sent = bytearray()

                def send(data):
                    sent.extend(data)
                    return len(data)

                conn.send.side_effect = send
                exchange, one_way = Mock(), Mock()
                receiver._connection(conn, exchange, one_way)

                # The refusal's closing drain follows the control and is
                # distinct from reading the advertised 13-byte request body.
                reads = [call.recv(4)]
                if opening:
                    reads.append(call.send(ANY))
                if len(words) == 2:
                    reads.append(call.recv(4))
                self.assertEqual(conn.method_calls, reads + [call.send(ANY), call.shutdown(socket.SHUT_WR),
                                                            call.recv(4096), call.close()])
                self.assertEqual(sent, opening + b"\xff\xff\xff\xfe\x00\x00")
                receiver._launcher.present.assert_called_once_with()
                exchange.assert_not_called()
                one_way.assert_not_called()


class StalledIoTests(unittest.TestCase):
    """IPC-D6: the receiver ends a read only after ipc_io_idle_ms without a
    byte; a request that keeps moving outlives that limit."""

    def receiver(self, idle):
        receiver = object.__new__(Receiver)
        receiver._io_idle, receiver._stopping = idle, False
        return receiver

    def test_a_slow_request_that_progresses_is_read_and_a_stalled_one_ends(self):
        idle = receiver_module.IPC_IO_IDLE_MS / 1000 / 10
        receiver = self.receiver(idle)
        ours, theirs = socket.socketpair()
        ours.setblocking(False)
        body = b"slow request"
        stop = threading.Event()

        def trickle():
            # One byte per third of the idle limit: the whole body takes
            # four times the limit, and no gap reaches it.
            for byte in body:
                theirs.send(bytes([byte]))
                stop.wait(idle / 3)
        sender = threading.Thread(target=trickle)
        started = receiver_module.time.monotonic()
        sender.start()
        status, data = receiver._read(ours, len(body), idle)
        sender.join()
        self.assertEqual((status, data), (receiver_module._OK, body))
        self.assertGreater(receiver_module.time.monotonic() - started, idle)
        theirs.send(b"ab")
        status, data = receiver._read(ours, 4, idle)
        self.assertEqual((status, data), (receiver_module._TIMEOUT, b"ab"))
        ours.close()
        theirs.close()


@unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "POSIX AF_UNIX")
class InProcessTests(unittest.TestCase):
    """This process is no launcher of its own: each connection it makes is a
    stranger's and is refused with the IPC-P3 control before the body."""

    def test_a_stranger_is_refused_before_the_handler(self):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "e.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(4)
        receiver = Receiver("oa-endpoint:%d" % listener.detach())
        self.assertEqual(receiver.launcher, os.getppid())
        calls = []
        serving = threading.Thread(target=receiver.serve, args=(lambda frame: calls.append(frame) or b"x",))
        serving.start()
        try:
            for request in (struct.pack("!I", 5) + b"hello", struct.pack("!I", 0x80000005)):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.settimeout(10)
                    c.connect(path)
                    c.sendall(request)
                    answer = b""
                    while True:
                        part = c.recv(64)
                        if not part:
                            break
                        answer += part
                self.assertEqual(answer, b"\xff\xff\xff\xfe\x00\x00")
            self.assertEqual(calls, [])
        finally:
            receiver.stop()
            serving.join(10)
            receiver.close()
            os.unlink(path)
            os.rmdir(folder)

@unittest.skipUnless(sys.platform == "win32", "the launcher handle is Windows'")
class LauncherHandleTests(unittest.TestCase):
    """Ruling 2026-11-28, amendment "the contained engine's launcher": the
    receiver names its launcher by the handle ABSTRACTION_LAUNCHER names."""

    def setUp(self):
        import ctypes
        from abstraction.ipc import receiver
        self.receiver, self.kernel = receiver, receiver._kernel
        self.saved = os.environ.get("ABSTRACTION_LAUNCHER")
        process = ctypes.c_void_p()
        current = self.kernel.GetCurrentProcess()
        # A handle to this process stands for the launcher's: this process's
        # parent is not it, so each case below sets the parent's id it reads.
        self.kernel.DuplicateHandle.restype = ctypes.c_int
        self.kernel.DuplicateHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.c_int,
                                                ctypes.c_ulong]
        self.assertTrue(self.kernel.DuplicateHandle(current, current, current, ctypes.byref(process),
                                                    0x00100000 | 0x1000, False, 0))
        self.handle = process.value
        os.environ["ABSTRACTION_LAUNCHER"] = "oa-launcher:%d" % self.handle

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("ABSTRACTION_LAUNCHER", None)
        else:
            os.environ["ABSTRACTION_LAUNCHER"] = self.saved

    def launcher_with_parent(self, pid, times=None):
        """_Launcher with the snapshot's parent id pid and, when given, the
        creation times (launcher, this process) GetProcessTimes reads."""
        original_entry = self.receiver._kernel.Process32FirstW

        def first(snap, entry):
            entry._obj.th32ProcessID, entry._obj.th32ParentProcessID = os.getpid(), pid
            return True

        def process_times(handle, created, *rest):
            if times is None:
                return original_times(handle, created, *rest)
            created._obj.value = times[0] if handle == self.handle else times[1]
            return True

        class Kernel:
            def __getattr__(_, name):
                return {"Process32FirstW": first, "GetProcessTimes": process_times}.get(name, getattr(self.kernel, name))

        from abstraction.ipc import _creation_order
        original_order = _creation_order._kernel
        original_times = original_order.GetProcessTimes
        self.receiver._kernel = _creation_order._kernel = Kernel()
        try:
            return self.receiver._Launcher()
        finally:
            self.receiver._kernel = self.kernel
            _creation_order._kernel = original_order

    def test_the_handed_launcher_is_held(self):
        launcher = self.launcher_with_parent(os.getpid())
        self.assertEqual(launcher.pid, os.getpid())
        self.assertTrue(launcher.present())

    def test_an_absent_variable_is_refused(self):
        os.environ.pop("ABSTRACTION_LAUNCHER")
        with self.assertRaisesRegex(ReceiverError, "no launcher handle"):
            self.launcher_with_parent(os.getpid())

    def test_a_handle_naming_another_process_is_refused(self):
        with self.assertRaisesRegex(ReceiverError, "another process"):
            self.launcher_with_parent(os.getpid() + 4)

    def test_a_younger_process_is_refused(self):
        with self.assertRaisesRegex(ReceiverError, "younger"):
            self.launcher_with_parent(os.getpid(), times=(200, 100))

if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(sys.platform == "win32", "Windows creation order")
class CreationOrderTest(unittest.TestCase):
    """The order of two creations is read on a clock that does not jump."""

    def test_a_child_orders_after_its_parent_across_clock_steps(self):
        import subprocess
        from abstraction.ipc._creation_order import created_after, creation
        child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        try:
            mine = creation(receiver_module._kernel.GetCurrentProcess())
            theirs = creation(int(child._handle))
        finally:
            child.stdin.close()
            child.wait()
        self.assertTrue(mine[1] and theirs[1], "the kernel gave no interrupt creation time")
        step = 15 * 10_000_000
        for shift in (0, -step, step):
            parent = (theirs[0] + step, mine[1])
            moved = (theirs[0] + shift, theirs[1])
            self.assertTrue(created_after(moved, parent))
            self.assertFalse(created_after(parent, moved))
        self.assertTrue(created_after((2, 0), (1, 5)))
