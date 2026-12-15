"""Shared native client transport. The operator supplies an installed ABI library."""
from dataclasses import dataclass
import ctypes as C
import logging
import math
import os
import sys
from pathlib import Path
import threading
import time

# The status codes, frame bounds and call budget come from identity.thrift
# (abstraction-ipc CONTRACT.md IPC-E1, IPC-F1, IPC-D1), generated beside this file.
from .constants import (
    IPC_OK as OK, IPC_TIMEOUT as TIMEOUT, IPC_DISCONNECTED as DISCONNECTED,
    IPC_IO_ERROR as IO_ERROR, IPC_INVALID_ARGUMENT as INVALID_ARGUMENT,
    IPC_NO_MEMORY as NO_MEMORY, IPC_INTERNAL_ERROR as INTERNAL_ERROR,
    IPC_CANCELLED as CANCELLED, IPC_UNTRUSTED as UNTRUSTED,
    IPC_PROOF_UNAVAILABLE as PROOF_UNAVAILABLE, IPC_TOO_LARGE as TOO_LARGE,
    IPC_DEFAULT_MAX_FRAME, IPC_CLIENT_MAX_FRAME,
    IPC_DEFAULT_CALL_BUDGET_MS as IPC_DEFAULT_CALL_BUDGET_MS)

ACTIVATION_NONE = 0
ACTIVATION_REQUEST_COMPLETED = 1
ACTIVATION_ENDPOINT_PRESENT = 2
ACTIVATION_UPGRADE_IN_PROGRESS = 3
ACTIVATION_REFUSED = 4
# Optional ABI-1 native status; generated service/wire statuses are unchanged.
OPEN_IO_ERROR = 10


class FrameError(OSError):
    def __init__(self, status, message, transferred=0):
        super().__init__(message)
        self.status = status
        self.transferred = transferred


@dataclass(frozen=True)
class ServerExpectation:
    """Independent server evidence; principal_kind is 1 SID or 2 POSIX uid."""
    principal_kind: int
    principal: str
    program: str
    runtime_signed: bool = False

    def __post_init__(self):
        if self.principal_kind not in (1, 2) or any(
                not isinstance(v, str) or not v or "\0" in v for v in (self.principal, self.program)):
            raise ValueError("invalid server expectation")

    @classmethod
    def current_account(cls, program, *, library=None):
        """Pair an absolute program with this process's native principal.

        This supplies no connection or authority. The default native loader
        accepts only this client's bundle or explicit configuration, without
        reading an installation registration.
        """
        try:
            program = os.fspath(program)
        except TypeError as error:
            raise ValueError("server program must be an absolute path") from error
        if not isinstance(program, str) or not os.path.isabs(program) or "\0" in program:
            raise ValueError("server program must be an absolute path")
        if library is None:
            library = Library(allow_installed=False)
        kind, principal = library.current_principal()
        return cls(kind, principal, os.path.normpath(program))


class _Expectation(C.Structure):
    _fields_ = [("struct_size", C.c_uint32), ("version", C.c_uint32),
                ("principal_kind", C.c_uint32), ("reserved", C.c_uint32),
                ("principal", C.c_char_p), ("principal_length", C.c_size_t),
                ("program", C.c_char_p), ("program_length", C.c_size_t)]


class _Expectation2(_Expectation):
    _fields_ = [("require_runtime_signer", C.c_uint32), ("reserved2", C.c_uint32)]


_FEATURE_RUNTIME_SIGNER = 64
_unchecked_publisher_noted = threading.Event()


def _native_expectation(server, available):
    """The native expectation for server. A runtime_signed expectation asks
    the library for the publisher check when it reports that it reads it;
    an older library gets version 1, and the process logs that once."""
    principal, program = server.principal.encode("utf-8"), server.program.encode("utf-8")
    if server.runtime_signed and available & _FEATURE_RUNTIME_SIGNER:
        return _Expectation2(C.sizeof(_Expectation2), 2, server.principal_kind, 0,
                             principal, len(principal), program, len(program), 1, 0)
    if server.runtime_signed and not _unchecked_publisher_noted.is_set():
        _unchecked_publisher_noted.set()
        logging.getLogger("abstraction.ipc").warning(
            "this library cannot check the runtime's publisher; connecting as before")
    return _Expectation(C.sizeof(_Expectation), 1, server.principal_kind, 0,
                        principal, len(principal), program, len(program))


_FEATURE_TIMED_CALL = 16
_FEATURE_CALLER_BUDGET = 32
_NO_BUDGET = (1 << 32) - 1
_RETIME = C.CFUNCTYPE(C.c_int32, C.c_void_p, C.c_uint32, C.POINTER(C.c_void_p), C.POINTER(C.c_size_t))


def _call_deadline(timeout, deadline):
    return deadline if deadline is not None else (time.monotonic() + timeout if timeout else None)


def _remaining_millis(deadline, message):
    if deadline is None:
        return _NO_BUDGET
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise FrameError(TIMEOUT, message)
    largest = _NO_BUDGET - 1
    if seconds >= largest / 1000:
        return largest
    return max(1, math.ceil(seconds * 1000))


class Library:
    """Load one explicitly installed native library; no PATH or cwd search.
    Without arguments: the wheel's bundled library, ABSTRACTION_IPC_LIBRARY,
    ABSTRACTION_IPC_PREFIX, then the installed runtime's recorded ipc_library."""
    def __init__(self, path=None, *, prefix=None, allow_installed=True):
        if path is None and prefix is None:
            from . import _native
            path = _native.bundled_library_path()
            if path is None:
                path = os.environ.get("ABSTRACTION_IPC_LIBRARY")
                if not path:
                    prefix = os.environ.get("ABSTRACTION_IPC_PREFIX") or None
                    if prefix is not None:
                        path = None
                    elif allow_installed:
                        path = _native.installed_library_path()
        if path is None and prefix is not None:
            prefix = Path(prefix)
            if not prefix.is_absolute():
                raise ValueError("IPC prefix must be absolute")
            relative = ("bin/abstraction_ipc.dll" if sys.platform == "win32" else
                        "lib/libabstraction_ipc.dylib" if sys.platform == "darwin" else
                        "lib/libabstraction_ipc.so")
            path = prefix / relative
        if path is None:
            if not allow_installed:
                raise ValueError("supply a bundled native client or configure ABSTRACTION_IPC_LIBRARY or ABSTRACTION_IPC_PREFIX")
            raise ValueError("install OpenAbstractions or configure ABSTRACTION_IPC_LIBRARY or ABSTRACTION_IPC_PREFIX")
        path = Path(path)
        if not path.is_absolute():
            raise ValueError("IPC library path must be absolute")
        self._dll = C.CDLL(str(path.resolve(strict=True)))
        specs = {
            "version": (C.c_uint32, []),
            "runtime_endpoint": (C.c_int32, [C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]),
            "cancellation_create": (C.c_int32, [C.POINTER(C.c_void_p)]),
            "cancellation_signal": (None, [C.c_void_p]),
            "cancellation_release": (None, [C.c_void_p]),
            "open_cancelable": (C.c_int32, [C.c_char_p, C.c_size_t, C.c_uint32, C.c_void_p, C.POINTER(C.c_void_p)]),
            "write": (C.c_int32, [C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]),
            "read": (C.c_int32, [C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]),
            "close": (None, [C.c_void_p]),
            "open_verified": (C.c_int32, [C.c_char_p, C.c_size_t, C.c_uint32, C.c_void_p,
                                          C.POINTER(_Expectation), C.POINTER(C.c_void_p)]),
            "current_principal": (C.c_int32, [C.POINTER(C.c_uint32), C.c_void_p,
                                              C.c_size_t, C.POINTER(C.c_size_t)]),
            "session_call": (C.c_int32, [C.c_char_p, C.c_size_t, C.c_uint32, C.c_void_p,
                                         C.POINTER(_Expectation), C.c_char_p, C.c_size_t, C.c_uint32,
                                         C.c_uint32, C.POINTER(C.c_void_p), C.POINTER(C.c_size_t)]),
            "features": (C.c_uint32, []),
        }
        # Old ABI-1 libraries may omit the verified and session extensions.
        optional = {"open_verified", "current_principal", "session_call", "features"}
        for name, (result, args) in specs.items():
            symbol = "oa_ipc_" + name
            fn = getattr(self._dll, symbol, None) if name in optional else getattr(self._dll, symbol)
            if fn is not None:
                fn.restype, fn.argtypes = result, args
            setattr(self, "_" + name, fn)
        self._session_call_timed = getattr(self._dll, "oa_ipc_session_call_timed", None)
        if self._session_call is not None:
            if self._session_call_timed is not None:
                args = self._session_call.argtypes
                self._session_call_timed.restype = C.c_int32
                self._session_call_timed.argtypes = args[:-2] + [_RETIME, C.c_void_p] + args[-2:]
            self._reply_data = self._dll.oa_ipc_reply_data
            self._reply_data.restype, self._reply_data.argtypes = C.c_void_p, [C.c_void_p, C.POINTER(C.c_size_t)]
            self._reply_release = self._dll.oa_ipc_reply_release
            self._reply_release.restype, self._reply_release.argtypes = None, [C.c_void_p]
        if self._version() != 1:
            raise RuntimeError("unsupported IPC ABI version")

    def cancellation(self):
        return Cancellation(self)

    def current_principal(self):
        """Read this process's principal through the optional shared ABI-1 query."""
        query = getattr(self, "_current_principal", None)
        if query is None:
            raise FrameError(PROOF_UNAVAILABLE, "native current-principal query unavailable")
        kind, required = C.c_uint32(), C.c_size_t()
        status = query(C.byref(kind), None, 0, C.byref(required))
        if status != OK:
            raise FrameError(status, "current process principal unavailable")
        expected_kind = kind.value
        if expected_kind not in (1, 2):
            raise FrameError(INTERNAL_ERROR, "invalid native principal kind")
        for _ in range(3):
            if not 1 < required.value <= 65536:
                raise FrameError(INTERNAL_ERROR, "invalid native principal size")
            buffer = C.create_string_buffer(required.value)
            status = query(C.byref(kind), buffer, len(buffer), C.byref(required))
            if status == INVALID_ARGUMENT and required.value > len(buffer):
                continue
            if status != OK:
                raise FrameError(status, "current process principal query failed")
            if (kind.value != expected_kind or not 1 < required.value <= len(buffer)
                    or buffer.raw[required.value-1] != 0
                    or b"\0" in buffer.raw[:required.value-1]):
                raise FrameError(INTERNAL_ERROR, "invalid native principal result")
            try:
                principal = buffer.raw[:required.value-1].decode("utf-8", errors="strict")
            except UnicodeError as error:
                raise FrameError(INTERNAL_ERROR, "invalid native principal encoding") from error
            return kind.value, principal
        raise FrameError(INVALID_ARGUMENT, "current process principal changed repeatedly")

    def select_runtime(self, *, timeout=0, deadline=None, cancellation=None):
        """Select independent installed-runtime trust through the shared C ABI."""
        from .runtime import select_runtime
        return select_runtime(self, timeout=timeout, deadline=deadline, cancellation=cancellation)

    def activate_runtime(self, expected, *, timeout=0, deadline=None, cancellation=None):
        """Request the selected runtime under the caller's existing budget."""
        from .runtime import activate_runtime
        return activate_runtime(self, expected, timeout=timeout, deadline=deadline, cancellation=cancellation)

    def runtime_endpoint(self):
        required = C.c_size_t()
        status = self._runtime_endpoint(None, 0, C.byref(required))
        for _ in range(3):
            if status != OK or not 1 < required.value <= 65536:
                raise FrameError(status if status != OK else INVALID_ARGUMENT, "runtime bootstrap unavailable or oversized")
            buffer = C.create_string_buffer(required.value)
            status = self._runtime_endpoint(buffer, len(buffer), C.byref(required))
            if status == INVALID_ARGUMENT and required.value > len(buffer):
                status = OK
                continue
            if status != OK:
                raise FrameError(status, "runtime bootstrap failed")
            if not 1 < required.value <= len(buffer) or buffer.raw[required.value-1] != 0:
                raise FrameError(INTERNAL_ERROR, "invalid native bootstrap length")
            return buffer.raw[:required.value-1].decode("utf-8", errors="strict")
        raise FrameError(INVALID_ARGUMENT, "runtime bootstrap changed repeatedly")


class Cancellation:
    """Monotonic native signal. close may wait for an in-progress open to finish."""
    def __init__(self, library):
        self._library = library
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._opening = 0
        self._closing = False
        self._signaled = False
        self._children = set()
        self._parent = None
        self._handle = C.c_void_p()
        status = library._cancellation_create(C.byref(self._handle))
        if status != OK:
            raise FrameError(status, "cannot create cancellation signal")

    def signal(self):
        with self._lock:
            self._signaled = True
            if self._handle.value:
                self._library._cancellation_signal(self._handle)
            for child in tuple(self._children):
                child.signal()

    def child(self):
        """A one-way linked signal: parent cancellation reaches this child.

        The child can cancel its own calls without changing the caller's token.
        Close the child when its scoped calls have drained.
        """
        child = Cancellation(self._library)
        with self._lock:
            if self._signaled or self._closing or not self._handle.value:
                child.signal()
            else:
                child._parent = self
                self._children.add(child)
        return child

    def close(self):
        parent = self._parent
        if parent is not None:
            with parent._lock:
                parent._children.discard(self)
                self._parent = None
        with self._condition:
            self._closing = True
            if parent is not None and self._handle.value:
                self._signaled = True
                self._library._cancellation_signal(self._handle)
            for child in tuple(self._children):
                child.signal()
            self._children.clear()
            while self._opening:
                self._condition.wait()
            if self._handle.value:
                self._library._cancellation_release(self._handle)
                self._handle = C.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class FrameTransport:
    """Framed calls on a fixed endpoint with bounded frames.

    deadline is an absolute time.monotonic() value shared across calls. Without
    it, a positive timeout configures each call's budget. Zero leaves calls
    unbudgeted and a negative timeout expires immediately. Cancellation stops
    waiting only.
    With sessions (the default) the shared library places every call of this
    process to the endpoint on one channel, opened at the first call and bound
    once (listen/FRAMING.md "Channels"), and uses its session pool for a
    receiver that predates channels. sessions=False opens a connection per
    call, for a peer that neither answers nor closes an oversized header.
    Explicit xpc: endpoints always use the shared framed ABI and currently
    establish a fresh authenticated session for each call.
    """
    def __init__(self, library, endpoint, *, timeout=0, deadline=None,
                 cancellation=None, max_frame=IPC_DEFAULT_MAX_FRAME, server=None, sessions=True):
        if not isinstance(endpoint, str) or not endpoint or "\0" in endpoint:
            raise ValueError("nonempty endpoint without NUL required")
        if not isinstance(max_frame, int) or not 1 <= max_frame <= IPC_CLIENT_MAX_FRAME:
            raise ValueError(f"frame limit must be 1..{IPC_CLIENT_MAX_FRAME}")
        if not math.isfinite(timeout) or timeout > 4294967:
            raise ValueError("invalid timeout")
        if deadline is not None and not math.isfinite(deadline):
            raise ValueError("invalid deadline")
        if cancellation is not None and cancellation._library is not library:
            raise ValueError("cancellation belongs to another library")
        if server is not None and not isinstance(server, ServerExpectation):
            raise ValueError("server must be a ServerExpectation")
        self.server, self.sessions = server, bool(sessions)
        self.library, self.endpoint = library, endpoint.encode("utf-8")
        self.timeout, self.deadline = timeout, deadline
        self.cancellation, self.max_frame = cancellation, max_frame

    def with_waiting(self, *, deadline=None, cancellation=None):
        """Replace waiting policy on this endpoint; omitted cancellation clears it.

        Without an explicit absolute deadline, each call receives timeout.
        The original transport, native library and frame limit are preserved.
        """
        return FrameTransport(
            self.library, self.endpoint.decode("utf-8"), timeout=self.timeout,
            deadline=deadline,
            cancellation=cancellation, max_frame=self.max_frame, server=self.server, sessions=self.sessions)

    def with_call_wait(self, wait_ms):
        """Return this endpoint with each call's timeout widened by wait_ms.

        wait_ms is the time the receiver may hold one call's reply, as a
        generated call's wait_ms argument declares it. An absolute deadline, no
        timeout or a wait of zero leaves the transport as it is.
        """
        if self.deadline is not None or not self.timeout or self.timeout < 0 or type(wait_ms) is not int or wait_ms <= 0:
            return self
        import copy
        widened = copy.copy(self)
        widened.timeout = min(self.timeout + wait_ms / 1000, 4294967)
        return widened

    def call_scope(self):
        """Return an independent transport sharing one composite-call deadline.

        Existing absolute deadlines and cancellation are retained. Custom frame
        transports used by composite clients implement this same method and
        enforce their waiting budget across all exchanges on the returned view.
        """
        deadline = _call_deadline(self.timeout, self.deadline)
        return FrameTransport.with_waiting(self, deadline=deadline, cancellation=self.cancellation)

    def _expectation(self):
        features = getattr(self.library, "_features", None)
        return _native_expectation(self.server, features() if features is not None else 0)

    def _session(self, frame, reply, single, flags, timed, deadline):
        retime = self._retime(*timed) if timed is not None else None
        from .runtime import _borrow_signal
        answer, sent = C.c_void_p(), C.c_size_t()
        with _borrow_signal(self.cancellation) as signal:
            expected = self._expectation() if self.server is not None else None
            millis = _remaining_millis(deadline, "call deadline expired")
            args = (
                self.endpoint, len(self.endpoint), millis, signal, C.byref(expected) if expected is not None else None,
                frame, len(frame), self.max_frame,
                (0 if reply else 1) | (2 if single else 0) | flags)
            if retime is None:
                status = self.library._session_call(*args, C.byref(answer), C.byref(sent))
            else:
                # The native call invokes retime synchronously on this thread.
                status = self.library._session_call_timed(*args, retime, None, C.byref(answer), C.byref(sent))
        try:
            if status != OK:
                raise FrameError(status, "IPC open failed" if status == OPEN_IO_ERROR else
                                 "frame exchange failed; acceptance may be unknown",
                                 sent.value)
            if not reply:
                return None
            length = C.c_size_t()
            data = self.library._reply_data(answer, C.byref(length))
            return C.string_at(data, length.value) if length.value else b""
        finally:
            if answer.value:
                self.library._reply_release(answer)

    @staticmethod
    def _retime(head, tail):
        try:
            buffer = C.create_string_buffer(len(head) + 10 + len(tail))
        except MemoryError:
            raise FrameError(NO_MEMORY, "timed frame buffer unavailable") from None
        @_RETIME
        def retime(_context, remaining, data, size):
            try:
                digits = str(remaining).encode("ascii")
                address = C.addressof(buffer)
                C.memmove(address, head, len(head))
                C.memmove(address + len(head), digits, len(digits))
                C.memmove(address + len(head) + len(digits), tail, len(tail))
                data[0] = address
                size[0] = len(head) + len(digits) + len(tail)
                return OK
            except MemoryError:
                return NO_MEMORY
            except BaseException:
                return INTERNAL_ERROR

        # The closure retains this buffer for the full native call and repeats.
        return retime

    def _call(self, frame, reply, timed=None):
        if not isinstance(frame, bytes) or (len(frame) > self.max_frame and self.max_frame != IPC_DEFAULT_MAX_FRAME):
            raise FrameError(INVALID_ARGUMENT, "frame must be bounded bytes")
        features = getattr(self.library, "_features", None)
        available = features() if features is not None else 0
        # A request past the default frame travels in parts on the endpoint's
        # channel whatever the sessions setting (IPC-S13): call flag 8 to a
        # library with feature 128. Otherwise nothing is sent.
        parts = 8 if len(frame) > self.max_frame else 0
        if parts and not available & 128:
            raise FrameError(TOO_LARGE, "request larger than one frame; nothing was sent")
        deadline = _call_deadline(self.timeout, self.deadline)
        message_endpoint = self.endpoint.startswith(b"xpc:")
        if message_endpoint and not available & 1:
            raise FrameError(PROOF_UNAVAILABLE, "native message transport unavailable")
        single = not self.sessions and not message_endpoint and not parts
        if (getattr(self.library, "_session_call", None) is None or
                (single and not available & 4)):
            raise FrameError(PROOF_UNAVAILABLE, "native framed transport unavailable")
        if timed is not None and (not reply or single or message_endpoint or not available & _FEATURE_TIMED_CALL or
                                  (deadline is None and not available & _FEATURE_CALLER_BUDGET) or
                                  getattr(self.library, "_session_call_timed", None) is None or
                                  len(timed[0]) + 10 + len(timed[1]) > self.max_frame):
            timed = None
        return self._session(frame, reply, single, parts | (4 if not message_endpoint and available & 8 else 0), timed, deadline)

    def exchange_frame(self, frame):
        return self._call(frame, True)

    def _exchange_frame_timed(self, frame, timed_head, timed_tail):
        # A legacy subclass may own the public exchange without opting into timing.
        if type(self)._exchange_frame_timed is FrameTransport._exchange_frame_timed:
            exchange = self.exchange_frame
            if getattr(exchange, "__func__", None) is not FrameTransport.exchange_frame:
                return exchange(frame)
        if type(timed_head) is not bytes or type(timed_tail) is not bytes:
            raise FrameError(INVALID_ARGUMENT, "timed frame parts must be bytes")
        return self._call(frame, True, (timed_head, timed_tail))

    def write_frame(self, frame):
        self._call(frame, False)
