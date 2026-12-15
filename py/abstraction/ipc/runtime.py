"""Installed runtime identity selected by the shared native implementation."""
from contextlib import contextmanager
import ctypes as C
import math

from . import (ServerExpectation, _Expectation, FrameError, OK,
              CANCELLED, PROOF_UNAVAILABLE, INTERNAL_ERROR, _call_deadline, _remaining_millis)


@contextmanager
def _borrow_signal(token):
    if token is None:
        yield None
        return
    with token._lock:
        if token._closing or not token._handle.value:
            raise FrameError(CANCELLED, "cancellation signal closed")
        token._opening += 1
        signal = token._handle
    try:
        yield signal
    finally:
        with token._lock:
            token._opening -= 1
            token._condition.notify_all()


def activate_runtime(library, expected, *, timeout=0,
                     deadline=None, cancellation=None):
    """Use the optional native activation entry with independent server evidence."""
    if not isinstance(expected, ServerExpectation):
        raise ValueError("invalid server expectation")
    if not math.isfinite(timeout) or timeout > 4294967:
        raise ValueError("invalid timeout")
    if deadline is not None and not math.isfinite(deadline):
        raise ValueError("invalid deadline")
    if cancellation is not None and cancellation._library is not library:
        raise ValueError("cancellation belongs to another library")
    end = _call_deadline(timeout, deadline)
    expired = "runtime activation deadline expired"
    _remaining_millis(end, expired)
    try:
        features = library._dll.oa_ipc_features
        activate = library._dll.oa_ipc_activate_runtime
    except AttributeError:
        raise FrameError(PROOF_UNAVAILABLE, "native runtime activation unavailable") from None
    features.restype, features.argtypes = C.c_uint32, []
    if not features() & 2:
        raise FrameError(PROOF_UNAVAILABLE, "native runtime activation unavailable")
    activate.restype, activate.argtypes = C.c_int32, [C.POINTER(_Expectation), C.c_uint32,
                                                   C.c_void_p, C.POINTER(C.c_int32)]
    principal, program = expected.principal.encode("utf-8"), expected.program.encode("utf-8")
    value = _Expectation(C.sizeof(_Expectation), 1, expected.principal_kind, 0,
                         principal, len(principal), program, len(program))
    with _borrow_signal(cancellation) as signal:
        outcome = C.c_int32()
        status = activate(C.byref(value), _remaining_millis(end, expired), signal, C.byref(outcome))
        if status != OK:
            raise FrameError(status, "installed runtime activation failed")
        if outcome.value not in (1, 2, 3, 4):
            raise FrameError(INTERNAL_ERROR, "invalid native activation outcome")
        _remaining_millis(end, expired)
        return outcome.value

def select_runtime(library, *, timeout=0, deadline=None, cancellation=None):
    """Copy an installed identity under one budget, then release native storage."""
    if not math.isfinite(timeout) or timeout > 4294967:
        raise ValueError("invalid timeout")
    if deadline is not None and not math.isfinite(deadline):
        raise ValueError("invalid deadline")
    if cancellation is not None and cancellation._library is not library:
        raise ValueError("cancellation belongs to another library")
    end = _call_deadline(timeout, deadline)
    expired = "runtime selection deadline expired"
    _remaining_millis(end, expired)
    try:
        select = library._dll.oa_ipc_select_runtime
        selected = library._dll.oa_ipc_selected_server
        release = library._dll.oa_ipc_runtime_selection_release
    except AttributeError:
        raise FrameError(PROOF_UNAVAILABLE, "native runtime selection unavailable") from None
    select.restype, select.argtypes = C.c_int32, [C.c_uint32, C.c_void_p, C.POINTER(C.c_void_p)]
    selected.restype, selected.argtypes = C.POINTER(_Expectation), [C.c_void_p]
    release.restype, release.argtypes = None, [C.c_void_p]
    with _borrow_signal(cancellation) as signal:
        handle = C.c_void_p()
        try:
            status = select(_remaining_millis(end, expired), signal, C.byref(handle))
            if status != OK:
                raise FrameError(status, "installed runtime selection failed")
            if not handle.value:
                raise FrameError(INTERNAL_ERROR, "native runtime selection absent")
            pointer = selected(handle)
            if not pointer:
                raise FrameError(INTERNAL_ERROR, "native runtime identity absent")
            value = pointer.contents
            if (value.struct_size != C.sizeof(_Expectation) or value.version != 1 or value.reserved
                    or not value.principal or not value.program
                    or not 0 < value.principal_length <= 65536 or not 0 < value.program_length <= 65536
                    or len(value.principal) != value.principal_length or len(value.program) != value.program_length):
                raise FrameError(INTERNAL_ERROR, "invalid native runtime identity")
            result = ServerExpectation(value.principal_kind,
                                       value.principal.decode("utf-8"), value.program.decode("utf-8"),
                                       runtime_signed=True)
            _remaining_millis(end, expired)
            return result
        finally:
            if handle.value:
                release(handle)
