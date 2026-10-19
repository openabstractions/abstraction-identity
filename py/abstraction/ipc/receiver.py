"""The receiving side of OA IPC inside an engine (decisions/RULINGS-2026-11-24-
backlog-batch.md, 44.13, 47.15 and 47.16; designs/0.9.0/engine-adoption.md 3.2).

It is admitted only in the engine profile: it serves one kernel-proved peer,
the launcher, on one listening AF_UNIX socket the launcher created and passed
as the argument oa-endpoint:<N>. It opens no socket of its own.

The wire is abstraction-ipc IPC-F1..F4 and IPC-S1..S4 as Go's
abstraction-identity/listen serves it (FRAMING.md), the same as the C++
receiver, abstraction/ipc/receiver.hpp. The launcher's process id is read once
at start from the parent. Each connection's peer id comes from the kernel
(SIO_AF_UNIX_GETPEERPID, SO_PEERCRED, LOCAL_PEERPID) at accept. Any other peer
takes none of the launcher's connection slots: at most four are refused at a
time, each within a second of its header, with the IPC-P3 refusal control
before the body, and none reaches a handler. A program started through a venv
python.exe redirector or py.exe has the redirector as its parent and refuses
every call; an engine package's program is the real interpreter.

Frames go to the caller's callables, one thread per connection; they must be
safe to call from several threads at once. serve_provider serves generated
dispatchers (44.13) on the same listener.
"""
import ctypes as C
import os
import select
import socket
import struct
import sys
import threading
import time

from .constants import IPC_DEFAULT_MAX_FRAME, IPC_WIRE_MAX_FRAME, IPC_DEFAULT_CALL_BUDGET_MS

__all__ = ["Receiver", "ReceiverError", "serve_provider", "CAPABILITY_TIMEOUT"]

_SESSION, _ONE_WAY, _CLOSING = 0x80000000, 0x40000000, 0xFFFFFFFF
_LENGTH = _ONE_WAY - 1
# The session hello (IPC-S6) and the bit that marks an answer to it; the bits
# below that bit carry the capabilities.
_HELLO, _HELLO_ANSWERED = _SESSION | _LENGTH, 1 << 29
_CAPABILITY_BITS = _HELLO_ANSWERED - 1
# The capability of dispatchers that read the envelope's timeout_ms.
CAPABILITY_TIMEOUT = 1
_SLICE = 0.1
_STRANGERS, _STRANGER_WAIT = 4, 1.0  # concurrent refusals; seconds for a stranger's header
_REFUSAL = b"\xff\xff\xff\xfe\x00\x00"  # IPC-P3: unavailable, unavailable
_OK, _CLOSED, _TIMEOUT, _FAILED = range(4)
_WINDOWS = sys.platform == "win32"


class ReceiverError(OSError):
    """The endpoint cannot be served: a malformed argument, a handle that is no
    listening AF_UNIX stream socket, an absent launcher or a failed listener."""


if _WINDOWS:
    from ctypes import wintypes as W

    _ws2 = C.WinDLL("ws2_32")
    _kernel = C.WinDLL("kernel32", use_last_error=True)
    _INVALID_SOCKET = C.c_size_t(-1).value
    _ws2.accept.restype, _ws2.accept.argtypes = C.c_size_t, [C.c_size_t, C.c_void_p, C.c_void_p]
    _ws2.WSAGetLastError.restype, _ws2.WSAGetLastError.argtypes = C.c_int, []
    _ws2.closesocket.restype, _ws2.closesocket.argtypes = C.c_int, [C.c_size_t]
    _ws2.WSAIoctl.restype = C.c_int
    _ws2.WSAIoctl.argtypes = [C.c_size_t, W.DWORD, C.c_void_p, W.DWORD, C.c_void_p, W.DWORD,
                              C.POINTER(W.DWORD), C.c_void_p, C.c_void_p]
    _SIO_AF_UNIX_GETPEERPID = 0x58000100  # _WSAIOR(IOC_VENDOR, 256)
    _WSAEWOULDBLOCK, _WSAEINTR, _WSAECONNRESET, _WSAEMFILE, _WSAENOBUFS = 10035, 10004, 10054, 10024, 10055

    class _ProcessEntry(C.Structure):
        _fields_ = [("dwSize", W.DWORD), ("cntUsage", W.DWORD), ("th32ProcessID", W.DWORD),
                    ("th32DefaultHeapID", C.c_size_t), ("th32ModuleID", W.DWORD), ("cntThreads", W.DWORD),
                    ("th32ParentProcessID", W.DWORD), ("pcPriClassBase", C.c_long), ("dwFlags", W.DWORD),
                    ("szExeFile", C.c_wchar * 260)]

    _kernel.CreateToolhelp32Snapshot.restype = C.c_void_p
    _kernel.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
    for _name in ("Process32FirstW", "Process32NextW"):
        getattr(_kernel, _name).restype = W.BOOL
        getattr(_kernel, _name).argtypes = [C.c_void_p, C.POINTER(_ProcessEntry)]
    _kernel.CloseHandle.restype, _kernel.CloseHandle.argtypes = W.BOOL, [C.c_void_p]
    _kernel.GetProcessId.restype, _kernel.GetProcessId.argtypes = W.DWORD, [C.c_void_p]
    _kernel.SetHandleInformation.restype = W.BOOL
    _kernel.SetHandleInformation.argtypes = [C.c_void_p, W.DWORD, W.DWORD]
    _kernel.GetCurrentProcess.restype, _kernel.GetCurrentProcess.argtypes = C.c_void_p, []
    _kernel.GetProcessTimes.restype = W.BOOL
    _kernel.GetProcessTimes.argtypes = [C.c_void_p] + [C.POINTER(C.c_uint64)] * 4
    _kernel.WaitForSingleObject.restype, _kernel.WaitForSingleObject.argtypes = W.DWORD, [C.c_void_p, W.DWORD]
    del _name


def _peer_pid(conn):
    """The process id the kernel recorded for the peer of an accepted connection, or 0."""
    try:
        if _WINDOWS:
            pid, returned = W.ULONG(0), W.DWORD(0)
            if _ws2.WSAIoctl(conn.fileno(), _SIO_AF_UNIX_GETPEERPID, None, 0, C.byref(pid), C.sizeof(pid),
                             C.byref(returned), None, None) != 0:
                return 0
            return pid.value
        if sys.platform.startswith("linux"):
            pid, _, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            return max(pid, 0)
        if sys.platform == "darwin":
            (pid,) = struct.unpack("i", conn.getsockopt(0, 0x002, 4))  # SOL_LOCAL, LOCAL_PEERPID
            return max(pid, 0)
    except OSError:
        pass
    return 0


def _handed_launcher():
    """The handle ABSTRACTION_LAUNCHER names, oa-launcher:<H> with H in canonical
    decimal, made not inheritable by this process's children."""
    prefix = "oa-launcher:"
    value = os.environ.get("ABSTRACTION_LAUNCHER", "")
    if not value:
        raise ReceiverError("receiver: no launcher handle is named (ABSTRACTION_LAUNCHER)")
    digits = value[len(prefix):] if value.startswith(prefix) else ""
    if (not digits or len(digits) > 20 or (len(digits) > 1 and digits[0] == "0")
            or not all("0" <= c <= "9" for c in digits)):
        raise ReceiverError("receiver: ABSTRACTION_LAUNCHER is not oa-launcher:<H>")
    handle = int(digits)
    if handle == 0 or handle >= 1 << (8 * C.sizeof(C.c_void_p)) or not _kernel.SetHandleInformation(handle, 1, 0):
        raise ReceiverError("receiver: ABSTRACTION_LAUNCHER names no handle of this process")
    return handle


class _Launcher:
    """This process's parent at start (ruling 47.16). On Windows the launcher
    hands this process a handle to itself, named by
    ABSTRACTION_LAUNCHER=oa-launcher:<H> (ruling 2026-11-28, amendment "the
    contained engine's launcher"; provider kit KIT-PK4). The handle must name the
    parent the process snapshot gives, a process older than this one; it is held
    for this process's lifetime, which keeps the id from reuse, and no other
    process is opened by id. An absent variable, a handle naming another process
    or a younger one is refused. Elsewhere the parent must still be the parent: a
    launcher that exited leaves this process reparented."""

    def __init__(self):
        self.pid, self._process = 0, None
        if not _WINDOWS:
            parent = os.getppid()
            if parent <= 1:
                raise ReceiverError("receiver: the launcher has exited")
            self.pid = parent
            return
        own = os.getpid()
        snap = _kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
        if snap is not None and snap != C.c_void_p(-1).value:
            entry = _ProcessEntry()
            entry.dwSize = C.sizeof(entry)
            ok = _kernel.Process32FirstW(snap, C.byref(entry))
            while ok:
                if entry.th32ProcessID == own:
                    self.pid = entry.th32ParentProcessID
                    break
                ok = _kernel.Process32NextW(snap, C.byref(entry))
            _kernel.CloseHandle(snap)
        if self.pid == 0:
            raise ReceiverError("receiver: the launcher's process id cannot be read")
        self._process = _handed_launcher()
        if _kernel.GetProcessId(self._process) != self.pid:
            self.close()
            raise ReceiverError("receiver: the launcher handle names another process than this process's parent")
        parent, mine, unused = C.c_uint64(), C.c_uint64(), C.c_uint64()
        if not (_kernel.GetProcessTimes(self._process, C.byref(parent), C.byref(unused), C.byref(unused),
                                        C.byref(unused)) and
                _kernel.GetProcessTimes(_kernel.GetCurrentProcess(), C.byref(mine), C.byref(unused), C.byref(unused),
                                        C.byref(unused))):
            self.close()
            raise ReceiverError("receiver: the launcher's start time cannot be read")
        if parent.value > mine.value:
            self.close()
            raise ReceiverError("receiver: the launcher handle names a process younger than this one")

    def present(self):
        if not _WINDOWS:
            return os.getppid() == self.pid
        process = self._process
        return process is not None and _kernel.WaitForSingleObject(process, 0) == 0x102  # WAIT_TIMEOUT

    def close(self):
        if self._process:
            _kernel.CloseHandle(self._process)
            self._process = None


def _parse_endpoint(argument):
    """oa-endpoint:<N>, N in canonical decimal: the inherited listener."""
    prefix = "oa-endpoint:"
    digits = argument[len(prefix):] if isinstance(argument, str) and argument.startswith(prefix) else ""
    if (not digits or len(digits) > 20 or (len(digits) > 1 and digits[0] == "0")
            or not all("0" <= c <= "9" for c in digits)):
        raise ReceiverError("receiver: the endpoint is not oa-endpoint:<N>")
    value = int(digits)
    if value >= (_INVALID_SOCKET if _WINDOWS else 1 << 31):
        raise ReceiverError("receiver: the endpoint is not oa-endpoint:<N>")
    return value


def _listener(handle):
    """The inherited handle as a listening AF_UNIX stream socket."""
    try:
        sock = socket.socket(fileno=handle)
    except (OSError, ValueError) as error:
        raise ReceiverError("receiver: the inherited endpoint is not a socket") from error
    try:
        if sock.family != 1:  # AF_UNIX; CPython on Windows names no AF_UNIX
            raise ReceiverError("receiver: the inherited endpoint is not an AF_UNIX socket")
        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
            raise ReceiverError("receiver: the inherited endpoint is not a stream socket")
        if not sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_ACCEPTCONN", 2)):
            raise ReceiverError("receiver: the inherited endpoint is not listening")
        # The engine's own children inherit none of its sockets.
        sock.set_inheritable(False)
        sock.setblocking(False)
    except OSError as error:
        sock.detach()
        if isinstance(error, ReceiverError):
            raise
        raise ReceiverError("receiver: the inherited endpoint cannot be configured") from error
    return sock


def _accept(listener):
    """One accepted connection, None when none is waiting, or raises OSError."""
    if not _WINDOWS:
        try:
            conn, _ = listener.accept()
        except (BlockingIOError, InterruptedError):
            return None
        return conn
    # CPython on Windows has no AF_UNIX addresses, so accept() through it fails.
    handle = _ws2.accept(listener.fileno(), None, None)
    if handle == _INVALID_SOCKET:
        code = _ws2.WSAGetLastError()
        if code in (_WSAEWOULDBLOCK, _WSAEINTR):
            return None
        raise OSError(code, "accept failed", None, code)
    try:
        return socket.socket(fileno=handle)
    except OSError:
        _ws2.closesocket(handle)
        raise


def _transient(error):
    code = getattr(error, "winerror", None) or error.errno
    if _WINDOWS:
        return code in (_WSAECONNRESET, _WSAEMFILE, _WSAENOBUFS)
    import errno
    return code in (errno.ECONNABORTED, errno.EPROTO, errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM)


def _ready(sock, write, seconds):
    """Whether sock is readable (or writable) within seconds; raises OSError."""
    if hasattr(select, "poll"):
        poller = select.poll()
        poller.register(sock, select.POLLOUT if write else select.POLLIN)
        return bool(poller.poll(max(0, int(seconds * 1000))))
    r, w, x = select.select([] if write else [sock], [sock] if write else [], [sock], max(0.0, seconds))
    return bool(r or w or x)


class _Session:
    def __init__(self, expires):
        self.lock = threading.Lock()
        self.idle = False
        self.retiring = False
        # A session a hello opened, still waiting for its first request, is
        # kept, as a session busy with its first request is (IPC-S6).
        self.fresh = False
        self.expires = expires

    def expired(self):
        return time.monotonic() >= self.expires

    def retire(self):
        """Asks the session to end; True when it was idle and ends with the marker."""
        with self.lock:
            if self.retiring or self.fresh:
                return False
            self.retiring = True
            return self.idle


class Receiver:
    """Serves the inherited listener oa-endpoint:<N> to its launcher alone.

    Bounds are in bytes and seconds; zero or None selects the default. Raises
    ReceiverError when the endpoint is malformed, names no listening AF_UNIX
    socket, or the launcher is gone. log, when given, takes one line per
    refusal or handler failure. capabilities are what the exchange callable's
    dispatchers read beyond the base envelope, answered to a session hello
    (IPC-S6): CAPABILITY_TIMEOUT when every exchange goes to a generated
    dispatcher that reads timeout_ms.
    """

    def __init__(self, endpoint, *, max_frame=None, call_budget=None, idle=None, max_age=None,
                 max_sessions=None, max_connections=None, log=None, capabilities=0):
        self._max_frame = min(max_frame or IPC_DEFAULT_MAX_FRAME, IPC_WIRE_MAX_FRAME)  # IPC-F1, each direction
        self._budget = call_budget if call_budget and call_budget > 0 else IPC_DEFAULT_CALL_BUDGET_MS / 1000  # IPC-D1
        self._idle = idle if idle and idle > 0 else 30.0  # IPC-S4
        self._max_age = min(max_age, 300.0) if max_age and max_age > 0 else 300.0
        self._max_sessions = max_sessions or 64
        self._max_connections = max_connections or 2 * self._max_sessions
        self._log = log
        self._capabilities = capabilities & _CAPABILITY_BITS
        self._launcher = _Launcher()
        try:
            self._listener = _listener(_parse_endpoint(endpoint))
        except BaseException:
            self._launcher.close()
            raise
        self._stopping = False
        self._lock = threading.Condition()
        self._connections = 0
        self._strangers = 0
        self._sessions = set()

    @property
    def launcher(self):
        """The launcher's process id, read at start."""
        return self._launcher.pid

    def stop(self):
        """Ends serving: idle sessions end with the closing marker, and serve()
        returns once every handler call in progress has returned."""
        self._stopping = True

    def close(self):
        """Releases the listener and the launcher's handle; call after serve()."""
        self._stopping = True
        self._listener.close()
        self._launcher.close()

    def serve(self, exchange, one_way=None):
        """Serves until stop(), then waits for every connection to end.

        exchange takes a request frame and returns the response frame, bytes;
        one_way takes a one-way frame. An exchange with a keyword parameter
        closed is also given a threading.Event the receiver sets when the
        caller's connection closes while it runs. A callable that raises ends
        its connection without a reply. A listener that fails ends serving and
        raises ReceiverError.
        """
        if not callable(exchange):
            raise ReceiverError("receiver: no exchange handler")
        failure = None
        while not self._stopping:
            try:
                if not _ready(self._listener, False, _SLICE):
                    continue
                conn = _accept(self._listener)
            except OSError as error:
                if isinstance(error, InterruptedError):
                    continue
                if _transient(error):
                    time.sleep(_SLICE)
                    continue
                failure = "receiver: accept failed, %s" % error
                break
            if conn is None:
                continue
            try:
                conn.set_inheritable(False)
                conn.setblocking(False)
            except OSError:
                conn.close()
                continue
            # The peer is read at accept: only the launcher's connections take
            # a slot, and a stranger's is refused under its own small bound.
            peer = _peer_pid(conn)
            admitted = peer != 0 and peer == self._launcher.pid and self._launcher.present()
            with self._lock:
                if admitted and self._connections >= self._max_connections:
                    conn.close()
                    self._note("receiver: connection refused at the bound")
                    continue
                if not admitted and self._strangers >= _STRANGERS:
                    conn.close()
                    self._note("receiver: refused peer %d at the bound, launcher %d" % (peer, self._launcher.pid))
                    continue
                if admitted:
                    self._connections += 1
                else:
                    self._strangers += 1
            target, args = (self._run, (conn, exchange, one_way)) if admitted else (self._stranger, (conn, peer))
            try:
                threading.Thread(target=target, args=args, daemon=True).start()
            except RuntimeError:
                conn.close()
                self._ended(admitted)
        self._stopping = True
        with self._lock:
            self._lock.wait_for(lambda: self._connections == 0 and self._strangers == 0)
        if failure:
            raise ReceiverError(failure)

    def _note(self, line):
        if self._log is not None:
            try:
                self._log(line)
            except Exception:
                pass

    def _ended(self, admitted=True):
        with self._lock:
            if admitted:
                self._connections -= 1
            else:
                self._strangers -= 1
            self._lock.notify_all()

    def _run(self, conn, exchange, one_way):
        try:
            self._connection(conn, exchange, one_way)
        except Exception as error:
            self._note("receiver: connection failed: %s" % error)
            conn.close()
        finally:
            self._ended()

    def _stranger(self, conn, peer):
        """Any peer but the launcher: its header within one second, then the
        IPC-P3 refusal before any body byte."""
        try:
            header = self._read_word(conn, time.monotonic() + _STRANGER_WAIT)
            if header is None or header == _CLOSING or (not header & _SESSION and header > self._max_frame):
                conn.close()
            else:
                self._refuse(conn, 0 if header & _SESSION else header, peer)
        except Exception as error:
            self._note("receiver: connection failed: %s" % error)
            conn.close()
        finally:
            self._ended(False)

    def _wait(self, sock, write, deadline, interrupted=None):
        while True:
            if self._stopping or (interrupted is not None and interrupted()):
                return _CLOSED
            left = deadline - time.monotonic()
            if left <= 0:
                return _TIMEOUT
            try:
                if _ready(sock, write, min(left, _SLICE)):
                    return _OK
            except InterruptedError:
                continue
            except OSError:
                return _FAILED

    def _read(self, sock, n, deadline):
        """(status, bytes): exactly n bytes, or why not."""
        held = bytearray()
        while len(held) < n:
            try:
                part = sock.recv(n - len(held))
            except (BlockingIOError, InterruptedError):
                status = self._wait(sock, False, deadline)
                if status != _OK:
                    return status, bytes(held)
                continue
            except OSError:
                return _FAILED, bytes(held)
            if not part:
                return _CLOSED, bytes(held)
            held += part
        return _OK, bytes(held)

    def _read_word(self, sock, deadline):
        status, data = self._read(sock, 4, deadline)
        return struct.unpack("!I", data)[0] if status == _OK else None

    def _write(self, sock, data):
        deadline = time.monotonic() + self._budget
        view = memoryview(data)
        while view:
            try:
                sent = sock.send(view)
            except (BlockingIOError, InterruptedError):
                if self._wait(sock, True, deadline) != _OK:
                    return False
                continue
            except OSError:
                return False
            view = view[sent:]
        return True

    def _finish(self, sock, discard, within):
        """Ends the connection gracefully: no more output, then wait for the
        peer's end, discarding at most discard bytes it still sends."""
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        deadline, seen = time.monotonic() + within, 0
        while True:
            try:
                part = sock.recv(4096)
            except (BlockingIOError, InterruptedError):
                if self._wait(sock, False, deadline) != _OK:
                    break
                continue
            except OSError:
                break
            if not part:
                break
            seen += len(part)
            if seen > discard:
                self._note("receiver: bytes after the exchange")
                break
        sock.close()

    def _refuse(self, sock, declared, peer):
        """IPC-P3: the control word, attribute 0 and level 0, then close. The
        request body is never read; up to its declared length is discarded so
        that closing does not reset the control on its way."""
        self._note("receiver: refused peer %d, launcher %d" % (peer, self._launcher.pid))
        if self._write(sock, _REFUSAL):
            self._finish(sock, declared, 1.0)
        else:
            sock.close()

    def _call(self, fn, frame):
        """(True, result) or (False, None) when the callable raised."""
        try:
            return True, fn(frame)
        except Exception as error:
            self._note("receiver: handler failed: %s" % error)
            return False, None

    def _answer(self, conn, exchange, frame):
        """(True, reply) or (False, None), as _call. An exchange that takes
        closed is watched: the caller's connection becoming readable, its close
        or bytes sent before the response (IPC-S2), sets closed."""
        try:
            import inspect
            watched = "closed" in inspect.signature(exchange).parameters
        except (TypeError, ValueError):
            watched = False
        if not watched:
            return self._call(exchange, frame)
        closed, finished = threading.Event(), threading.Event()

        def watch():
            if self._wait(conn, False, float("inf"), finished.is_set) != _CLOSED or not finished.is_set():
                closed.set()

        # The watcher is not joined: it ends within one slice of finished, and
        # the reply does not wait for it.
        threading.Thread(target=watch, daemon=True).start()
        try:
            return self._call(lambda body: exchange(body, closed=closed), frame)
        finally:
            finished.set()

    def _connection(self, conn, exchange, one_way):
        """The launcher's connection, its peer proved at accept."""
        header = self._read_word(conn, time.monotonic() + self._budget)
        if header is None or header == _CLOSING:
            conn.close()
            return
        if not header & _SESSION:
            self._single(conn, header, False, exchange, one_way)
            return
        hello = header == _HELLO
        session = _Session(time.monotonic() + self._max_age)
        if not self._admit(session):
            # Declined for now: this one request is a single exchange (IPC-S1).
            # After a hello its plain header follows (IPC-S6).
            if not self._write(conn, struct.pack("!I", _HELLO_ANSWERED | self._capabilities if hello else 0)):
                conn.close()
                return
            if hello:
                header = self._read_word(conn, time.monotonic() + self._budget)
                if header is None or header & _SESSION:
                    conn.close()
                    return
                self._single(conn, header, False, exchange, one_way)
                return
            self._single(conn, header & _LENGTH, bool(header & _ONE_WAY), exchange, one_way)
            return
        try:
            still_open = self._serve_session(conn, session, header, exchange, one_way, hello)
        finally:
            with self._lock:
                self._sessions.discard(session)
        if still_open:
            self._finish(conn, 0, 1.0)

    def _single(self, conn, length, is_one_way, exchange, one_way):
        """A single exchange (IPC-F3): one request, at most one response, then
        the client's close."""
        if length > self._max_frame:  # IPC-F2: before allocation
            conn.close()
            return
        if not self._launcher.present():  # IPC-P1: recheck the peer before the body.
            self._refuse(conn, length, self._launcher.pid)
            return
        status, body = self._read(conn, length, time.monotonic() + self._budget)
        if status != _OK:
            conn.close()
            return
        if is_one_way:
            if one_way is not None:
                self._call(one_way, body)
            self._finish(conn, 0, self._budget)
            return
        ok, reply = self._answer(conn, exchange, body)
        if (not ok or not isinstance(reply, (bytes, bytearray)) or len(reply) > self._max_frame
                or not self._write(conn, struct.pack("!I", len(reply)) + bytes(reply))):
            conn.close()
            return
        self._finish(conn, 0, self._budget)

    def _admit(self, session):
        with self._lock:
            if self._stopping:
                return False
            if len(self._sessions) >= self._max_sessions:
                if not any(other.retire() for other in list(self._sessions)):
                    return False
            self._sessions.add(session)
            return True

    def _serve_session(self, conn, session, header, exchange, one_way, hello=False):
        """Sequential exchanges on one connection (IPC-S1..S4). The first
        request's header is already read, or after a hello (IPC-S6) follows as
        on an idle session. Answers whether the caller still has the
        connection to close; a refusal has closed it."""
        answer = _SESSION | _HELLO_ANSWERED | self._capabilities if hello else _SESSION
        if not self._write(conn, struct.pack("!I", answer)):
            return True
        if hello:
            with session.lock:
                session.fresh = True
            header = self._next_header(conn, session)
            with session.lock:
                session.fresh = False
            if header is None or header == _CLOSING or not header & _SESSION:
                return True
        while True:
            length, is_one_way = header & _LENGTH, bool(header & _ONE_WAY)
            if length > self._max_frame:
                return True
            # IPC-P1: the peer is rechecked before every body.
            if not self._launcher.present():
                self._refuse(conn, length, self._launcher.pid)
                return False
            status, body = self._read(conn, length, time.monotonic() + self._budget)
            if status != _OK or session.expired():
                return True
            if is_one_way:
                if one_way is None or not self._call(one_way, body)[0]:
                    return True
                keep = not (session.retiring or session.expired() or self._stopping)
                if not self._write(conn, struct.pack("!I", _SESSION if keep else 0)):
                    return True
            else:
                ok, reply = self._answer(conn, exchange, body)
                if not ok or not isinstance(reply, (bytes, bytearray)) or len(reply) > self._max_frame:
                    return True
                # Bytes sent before the response break the session (IPC-S2).
                try:
                    if _ready(conn, False, 0):
                        return True
                except OSError:
                    return True
                keep = not (session.retiring or session.expired() or self._stopping)
                if not self._write(conn, struct.pack("!I", len(reply) | (_SESSION if keep else 0)) + bytes(reply)):
                    return True
            if not keep:
                return True
            header = self._next_header(conn, session)
            if header is None or header == _CLOSING or not header & _SESSION:
                return True

    def _next_header(self, conn, session):
        """An idle session's next header, or None. A session retired, expired,
        stopped or idle too long before any byte of it arrived ends with the
        closing marker (IPC-S4)."""
        with session.lock:
            session.idle = True
        until = min(time.monotonic() + self._idle, session.expires)
        status = self._wait(conn, False, until, lambda: session.retiring)
        with session.lock:
            session.idle = False
            retiring = session.retiring or session.expired() or self._stopping
            if retiring:
                session.retiring = True
        if status == _FAILED:
            return None
        if retiring or status != _OK:
            self._write(conn, struct.pack("!I", _CLOSING))
            return None
        header = self._read_word(conn, time.monotonic() + self._budget)
        return None if session.expired() else header


def _dispatchers(handlers):
    """Generated dispatchers for handlers: each is a generated <Service>Dispatcher,
    or a handler whose class derives from generated service classes, which
    gets one dispatcher per service."""
    if not isinstance(handlers, (list, tuple)):
        handlers = [handlers]
    out = []
    for handler in handlers:
        if callable(getattr(handler, "service_contract", None)):
            out.append(handler)
            continue
        found = False
        for base in type(handler).__mro__:
            module = sys.modules.get(base.__module__)
            dispatcher = getattr(module, base.__name__ + "Dispatcher", None)
            if isinstance(dispatcher, type) and callable(getattr(dispatcher, "service_contract", None)):
                out.append(dispatcher(handler))
                found = True
        if not found:
            raise TypeError("serve_provider: %s derives from no generated service class" % type(handler).__name__)
    if not out:
        raise TypeError("serve_provider: no handlers")
    return out


def serve_provider(handlers, manifest, *, machine=None, endpoint=None, log=None):
    """Serves handlers on the inherited endpoint until the process ends (44.13).

    handlers is one handler or a list: a generated <Service>Dispatcher, or an
    object whose class derives from generated service classes. manifest names
    the program and version endpoint@1 Describe shows, as an EngineManifest's
    name and version; they are display facts, never authority.

    In the engine profile, endpoint is the argument oa-endpoint:<N> and the
    launcher alone is served (Receiver). Announcing through registry@3 on
    machine is the provider package's path and is not built here.
    """
    if endpoint is None:
        raise NotImplementedError("serve_provider: announcing through registry@3 is not built; an engine passes endpoint")
    if machine is not None:
        raise ValueError("serve_provider: an engine is served on its endpoint, not through machine")
    dispatchers = _dispatchers(handlers)
    route = getattr(sys.modules.get(type(dispatchers[0]).__module__), "serve_endpoint", None)
    if route is None:
        raise TypeError("serve_provider: the dispatchers' package has no serve_endpoint")
    program = getattr(manifest, "name", "") or ""
    version = getattr(manifest, "version", "") or ""
    # Dispatchers generated with CallContext read timeout_ms and the caller's
    # close (IPC-S6); older ones read neither.
    timed = all(callable(getattr(sys.modules.get(type(d).__module__), "call_context", None)) for d in dispatchers)

    def exchange(frame):
        return route(frame, program, version, *dispatchers)

    def watched_exchange(frame, closed):
        return route(frame, program, version, *dispatchers, closed=closed)

    def one_way(frame):
        for dispatcher in dispatchers:
            write = getattr(dispatcher, "write_frame", None)
            if write is None:
                continue
            try:
                return write(frame)
            except Exception as error:
                if getattr(error, "code", None) != "unknown_service":
                    raise
        raise ValueError("receiver: a one-way frame for no served service")

    receiver = Receiver(endpoint, log=log, capabilities=CAPABILITY_TIMEOUT if timed else 0)
    try:
        receiver.serve(watched_exchange if timed else exchange, one_way)
    finally:
        receiver.close()
