import ctypes as C
import threading
import time
import unittest
from unittest.mock import patch
from abstraction.ipc import Library, Cancellation, FrameTransport, FrameError, CANCELLED, DISCONNECTED, INVALID_ARGUMENT, IO_ERROR, OPEN_IO_ERROR, ServerExpectation, TIMEOUT, TOO_LARGE, UNTRUSTED, PROOF_UNAVAILABLE


def caller_wait():
    """Seconds a wait for an event this test caused may take.

    The bound is what remains of the invoking runner's deadline
    (OA_CHECK_TEST_DEADLINE), or five minutes without one. A loaded machine
    delays the event, and the wait ends when the event arrives.
    """
    import os
    import time
    deadline = os.environ.get("OA_CHECK_TEST_DEADLINE")
    if deadline is None:
        return 300.0
    return max(float(deadline) - time.time(), 0.0)


class Native:
    def __init__(self):
        self.opened = threading.Event()
        self.signalled = threading.Event()
        self.release_count = 0
        self.in_open = False

    def _cancellation_create(self, out):
        out._obj.value = 7
        return 0

    def _cancellation_signal(self, handle):
        self.signalled.set()

    def _cancellation_release(self, handle):
        assert not self.in_open
        self.release_count += 1

    def _features(self):
        return 4

    def _session_call(self, endpoint, length, millis, token, expected, frame, size, limit, flags, out, sent):
        self.in_open = True
        self.opened.set()
        assert self.signalled.wait(caller_wait())
        self.in_open = False
        return CANCELLED


class LinkedNative:
    def __init__(self):
        self.next_handle = 1
        self.signalled = []
        self.released = []

    def _cancellation_create(self, out):
        out._obj.value = self.next_handle
        self.next_handle += 1
        return 0

    def _cancellation_signal(self, handle):
        self.signalled.append(handle.value)

    def _cancellation_release(self, handle):
        self.released.append(handle.value)


class TransportTests(unittest.TestCase):
    def test_linked_cancellation_is_one_way_and_inherits_prior_signal(self):
        native = LinkedNative()
        parent = Cancellation(native)
        child = parent.child()
        self.assertEqual((parent._handle.value, child._handle.value), (1, 2))
        child.signal()
        self.assertEqual(native.signalled, [2])
        parent.signal()
        self.assertEqual(native.signalled[-2:], [1, 2])
        late = parent.child()
        self.assertEqual(native.signalled[-1], 3)
        child.close()
        late.close()
        parent.close()
        self.assertEqual(sorted(native.released), [1, 2, 3])
        self.assertEqual(len(native.released), 3)

    def test_parent_close_cancels_linked_child_without_releasing_it(self):
        native = LinkedNative()
        parent = Cancellation(native)
        child = parent.child()
        parent.close()
        self.assertIn(2, native.signalled)
        self.assertEqual(native.released, [1])
        child.close()
        self.assertEqual(native.released, [1, 2])
        late = parent.child()
        self.assertIn(3, native.signalled)
        late.close()
        self.assertEqual(native.released, [1, 2, 3])

    def test_linked_signal_close_races_do_not_deadlock_or_leak(self):
        for _ in range(100):
            native = LinkedNative()
            parent = Cancellation(native)
            child = parent.child()
            start = threading.Barrier(3)
            signal = threading.Thread(target=lambda: (start.wait(), parent.signal()))
            close = threading.Thread(target=lambda: (start.wait(), child.close()))
            signal.start()
            close.start()
            start.wait()
            signal.join(caller_wait())
            close.join(caller_wait())
            self.assertFalse(signal.is_alive() or close.is_alive())
            parent.close()
            self.assertEqual(sorted(native.released), [1, 2])

    def test_parent_signal_reaches_in_flight_child_native_call(self):
        native = Native()
        parent = Cancellation(native)
        child = parent.child()
        outcomes = []
        def read():
            try:
                FrameTransport(native, "endpoint", cancellation=child).exchange_frame(b"x")
            except FrameError as error:
                outcomes.append(error.status)
        worker = threading.Thread(target=read)
        worker.start()
        self.assertTrue(native.opened.wait(caller_wait()))
        parent.signal()
        worker.join(caller_wait())
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes, [CANCELLED])
        child.close()
        parent.close()
        self.assertEqual(native.release_count, 2)

    def test_parent_close_and_child_creation_race_signals_child(self):
        for _ in range(100):
            native = LinkedNative()
            parent = Cancellation(native)
            children = []
            start = threading.Barrier(3)
            closer = threading.Thread(target=lambda: (start.wait(), parent.close()))
            creator = threading.Thread(target=lambda: (start.wait(), children.append(parent.child())))
            closer.start()
            creator.start()
            start.wait()
            closer.join(caller_wait())
            creator.join(caller_wait())
            self.assertFalse(closer.is_alive() or creator.is_alive())
            self.assertEqual(len(children), 1)
            self.assertIn(2, native.signalled)
            children[0].close()
            self.assertEqual(sorted(native.released), [1, 2])

    def test_message_endpoint_uses_framed_native_boundary(self):
        calls = []
        class FramedNative:
            def _features(self):
                return 1
            def _session_call(self, endpoint, length, millis, signal, expected,
                              frame, size, limit, flags, answer, sent):
                calls.append((endpoint, frame, flags))
                return UNTRUSTED
            def _open_cancelable(self, *args):
                raise AssertionError("message endpoint reached raw stream")
        transport = FrameTransport(FramedNative(), "xpc:org.openabstractions.test")
        for operation in (transport.exchange_frame, transport.write_frame):
            with self.assertRaises(FrameError) as caught:
                operation(b"private")
            self.assertEqual(caught.exception.status, UNTRUSTED)
        self.assertEqual(calls, [(transport.endpoint, b"private", 0),
                                 (transport.endpoint, b"private", 1)])
        with self.assertRaises(FrameError) as caught:
            FrameTransport(object(), "xpc:org.openabstractions.test").exchange_frame(b"private")
        self.assertEqual(caught.exception.status, PROOF_UNAVAILABLE)

    def test_old_framed_library_cannot_receive_xpc_payload(self):
        class OldFramedNative:
            def _session_call(self, *args):
                raise AssertionError("XPC payload reached an older socket implementation")
        for feature_query in (None, lambda: 0):
            native = OldFramedNative()
            native._features = feature_query
            with self.assertRaises(FrameError) as caught:
                FrameTransport(native, "xpc:org.openabstractions.test").exchange_frame(b"private")
            self.assertEqual(caught.exception.status, PROOF_UNAVAILABLE)

    def test_verified_expectation_is_owned_and_preserved(self):
        server=ServerExpectation(2,"123","/installed/runtime")
        seen=[]
        class Verified:
            def _features(self): return 4
            def _session_call(self, endpoint,length,millis,signal,expected,frame,size,limit,flags,out,sent):
                value=expected._obj
                seen.append((value.version,value.principal_kind,value.principal,value.program))
                return UNTRUSTED
            def _open_cancelable(self,*args):
                raise AssertionError("trust was dropped")
        original=FrameTransport(Verified(),"endpoint",server=server)
        for transport in (original,original.call_scope(),original.with_waiting()):
            self.assertIs(transport.server,server)
            with self.assertRaises(FrameError) as caught:transport.exchange_frame(b"private")
            self.assertEqual(caught.exception.status,UNTRUSTED)
        self.assertEqual(seen,[(1,2,b"123",b"/installed/runtime")]*3)
        with self.assertRaises(FrameError) as caught:
            FrameTransport(object(),"endpoint",server=server).exchange_frame(b"private")
        self.assertEqual(caught.exception.status,PROOF_UNAVAILABLE)

    def test_call_scope_preserves_explicit_deadline_and_cancellation(self):
        library = Native()
        token = Cancellation(library)
        with token, patch("abstraction.ipc.time.monotonic", return_value=100):
            original = FrameTransport(library, "endpoint", timeout=5, deadline=102,
                                      cancellation=token, max_frame=123)
            scoped = original.call_scope()
            self.assertIsNot(scoped, original)
            self.assertEqual(scoped.deadline, 102)
            self.assertEqual(scoped.endpoint, original.endpoint)
            self.assertEqual(scoped.max_frame, 123)
            self.assertIs(scoped.cancellation, token)
            token.signal()
            with self.assertRaises(FrameError) as caught: scoped.exchange_frame(b"x")
            self.assertEqual(caught.exception.status, CANCELLED)
            self.assertEqual(original.deadline, 102)

    def test_unbudgeted_scope_and_negative_configured_timeout(self):
        native = Native()
        unbudgeted = FrameTransport(native, "endpoint").call_scope()
        self.assertIsNone(unbudgeted.deadline)
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint", timeout=-1).exchange_frame(b"expired")
        self.assertEqual(caught.exception.status, TIMEOUT)
        self.assertFalse(native.opened.is_set())
        native.signalled.set()
        deadline = time.monotonic() + caller_wait()
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint", timeout=-1, deadline=deadline).exchange_frame(b"caller wins")
        self.assertEqual(caught.exception.status, CANCELLED)

    def test_a_call_without_a_limit_ends_only_at_cancel_or_close(self):
        # RULING-2026-12-22-call-budget.md decision 3: the library fills no
        # limit; the native call receives OA_IPC_NO_BUDGET, and the
        # connection's close ends the call.
        seen = []

        class Closing(Native):
            def _session_call(self, endpoint, length, millis, token, expected, frame, size, limit, flags, out, sent):
                seen.append(millis)
                return DISCONNECTED

        with self.assertRaises(FrameError) as caught:
            FrameTransport(Closing(), "endpoint").exchange_frame(b"x")
        self.assertEqual(caught.exception.status, DISCONNECTED)
        self.assertEqual(seen, [(1 << 32) - 1])
        native = Native()
        stop = Cancellation(native)
        outcomes = []

        def call():
            try:
                FrameTransport(native, "endpoint", cancellation=stop).exchange_frame(b"x")
            except FrameError as error:
                outcomes.append(error.status)
        worker = threading.Thread(target=call)
        worker.start()
        self.assertTrue(native.opened.wait(caller_wait()))
        stop.signal()
        worker.join(caller_wait())
        self.assertEqual(outcomes, [CANCELLED])
        stop.close()

    def test_bootstrap_size_change_retries_with_bound(self):
        library = Library.__new__(Library)
        calls = []
        def endpoint(buffer, capacity, required):
            calls.append(capacity)
            required._obj.value = 2 if buffer is None else 9
            if buffer is None: return 0
            if capacity < 9: return INVALID_ARGUMENT
            C.memmove(buffer, b"endpoint\0", 9)
            return 0
        library._runtime_endpoint = endpoint
        self.assertEqual(library.runtime_endpoint(), "endpoint")
        self.assertEqual(calls, [0, 2, 9])
        def oversized(buffer, capacity, required):
            required._obj.value = 65537
            return 0
        library._runtime_endpoint = oversized
        with self.assertRaises(FrameError) as caught:
            library.runtime_endpoint()
        self.assertEqual(caught.exception.status, INVALID_ARGUMENT)

    def test_library_configuration_rejects_relative_search(self):
        with self.assertRaises(ValueError): Library("abstraction_ipc.dll")
        with self.assertRaises(ValueError): Library(prefix=".")

    def test_release_during_open_retains_signal_until_native_return(self):
        native = Native()
        token = Cancellation(native)
        failures = []
        def opening():
            try:
                FrameTransport(native, "endpoint", cancellation=token).exchange_frame(b"x")
            except FrameError as error:
                failures.append(error.status)
        worker = threading.Thread(target=opening)
        worker.start()
        self.assertTrue(native.opened.wait(caller_wait()))
        closer = threading.Thread(target=token.close)
        closer.start()
        token.signal()
        worker.join(caller_wait()); closer.join(caller_wait())
        self.assertFalse(worker.is_alive() or closer.is_alive())
        self.assertEqual(failures, [CANCELLED])
        self.assertEqual(native.release_count, 1)
        token.close()
        self.assertEqual(native.release_count, 1)

    def test_invalid_outbound_size_does_not_open(self):
        native = Native()
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint", max_frame=2).exchange_frame(b"abc")
        self.assertEqual(caught.exception.status, INVALID_ARGUMENT)
        self.assertFalse(native.opened.is_set())

    def test_continued_request_goes_whole_to_a_library_that_sends_parts(self):
        from abstraction.ipc import IPC_DEFAULT_MAX_FRAME
        class Parts:
            features = 4 | 128
            def __init__(self): self.calls = []
            def _features(self): return self.features
            def _session_call(self, ep, n, ms, token, expected, frame, size, limit, flags, out, sent):
                self.calls.append((size, limit, flags))
                out._obj.value = 5
                return 0
            buffer = C.create_string_buffer(b"ok")
            def _reply_data(self, reply, length):
                length._obj.value = 2
                return C.addressof(self.buffer)
            def _reply_release(self, reply): pass
        native = Parts()
        long = b"x" * (IPC_DEFAULT_MAX_FRAME + 1)
        self.assertEqual(FrameTransport(native, "endpoint").exchange_frame(long), b"ok")
        self.assertEqual(FrameTransport(native, "endpoint").exchange_frame(long[:-1]), b"ok")
        # Sessions off: the request still goes on the channel, never as a single exchange.
        self.assertEqual(FrameTransport(native, "endpoint", sessions=False).exchange_frame(long), b"ok")
        self.assertEqual(native.calls, [(len(long), IPC_DEFAULT_MAX_FRAME, 8),
                                        (len(long) - 1, IPC_DEFAULT_MAX_FRAME, 0),
                                        (len(long), IPC_DEFAULT_MAX_FRAME, 8)])
        # A limit the caller raised keeps 0.9.0's refusal; a library without
        # the feature gets nothing.
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint", max_frame=IPC_DEFAULT_MAX_FRAME + 1).exchange_frame(long + b"x")
        self.assertEqual((caught.exception.status, caught.exception.transferred), (INVALID_ARGUMENT, 0))
        native.features = 4
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint").exchange_frame(long)
        self.assertEqual((caught.exception.status, caught.exception.transferred), (TOO_LARGE, 0))
        self.assertEqual(len(native.calls), 3)

    def test_native_failure_preserves_payload_count_and_releases_reply_once(self):
        class Partial:
            def __init__(self): self.closes = 0
            def _features(self): return 4
            def _session_call(self, ep,n,ms,token,expected,frame,size,limit,flags,out,sent):
                self.flags = flags
                out._obj.value = 9
                sent._obj.value = 2
                return IO_ERROR
            def _reply_release(self, h): self.closes += 1
        native = Partial()
        with self.assertRaises(FrameError) as caught:
            FrameTransport(native, "endpoint", sessions=False).exchange_frame(b"abc")
        self.assertEqual(caught.exception.transferred, 2)
        self.assertEqual(caught.exception.status, IO_ERROR)
        self.assertEqual(native.closes, 1)
        self.assertEqual(native.flags, 2)

    def test_ordinary_calls_require_feature_before_native_io(self):
        class Old:
            def _session_call(self, *args): raise AssertionError("old library received payload")
            def _open_cancelable(self, *args): raise AssertionError("raw stream reached")
        for feature in (None, lambda: 0, lambda: 1):
            native = Old()
            native._features = feature
            for operation in ("exchange_frame", "write_frame"):
                with self.assertRaises(FrameError) as caught:
                    getattr(FrameTransport(native, "endpoint", sessions=False), operation)(b"")
                self.assertEqual(caught.exception.status, PROOF_UNAVAILABLE)

    def test_open_phase_opt_in_and_typed_status_are_projected_without_count_inference(self):
        calls = []
        class Native:
            def _features(self): return features
            def _session_call(self, ep,n,ms,token,expected,frame,size,limit,flags,out,sent):
                calls.append(flags)
                sent._obj.value = 0
                return status
        for features in (4, 12):
            for sessions in (False, True):
                for status in ((IO_ERROR, OPEN_IO_ERROR) if features & 8 else (IO_ERROR,)):
                    with self.subTest(features=features, sessions=sessions, status=status):
                        with self.assertRaises(FrameError) as caught:
                            FrameTransport(Native(), "endpoint", sessions=sessions).exchange_frame(b"")
                        self.assertEqual(caught.exception.status, status)
                        self.assertEqual(caught.exception.transferred, 0)
                        self.assertEqual(calls[-1], (0 if sessions else 2) | (4 if features & 8 else 0))

    def test_single_exchange_flags_empty_binary_and_unknown_empty_failure(self):
        class Framed:
            calls = []
            status = 0
            buffer = C.create_string_buffer(b"\0\xff")
            def _features(self): return 4
            def _session_call(self, ep,n,ms,token,expected,frame,size,limit,flags,out,sent):
                self.calls.append((frame,size,flags,limit))
                if self.status: return self.status
                if flags == 2: out._obj.value = 9
                return 0
            def _reply_data(self, reply, length):
                length._obj.value = 2
                return C.addressof(self.buffer)
            def _reply_release(self, reply): pass
        native = Framed()
        transport = FrameTransport(native, "endpoint", max_frame=16, sessions=False)
        self.assertEqual(transport.exchange_frame(b""), b"\0\xff")
        transport.write_frame(b"\0\xff")
        self.assertEqual(native.calls[:2], [(b"",0,2,16),(b"\0\xff",2,3,16)])
        native.status = IO_ERROR
        with self.assertRaises(FrameError) as caught: transport.exchange_frame(b"")
        self.assertEqual(caught.exception.transferred, 0)
        self.assertIn("acceptance may be unknown", str(caught.exception))
        self.assertNotIn("IPC open failed", str(caught.exception))

    def test_sessions_use_the_shared_session_call_with_trust_and_flags(self):
        server = ServerExpectation(2, "123", "/installed/runtime")
        seen = []
        class Sessions:
            def _session_call(self, endpoint, length, millis, signal, expected, frame, frame_length, limit, flags, reply, sent):
                value = expected._obj
                seen.append((endpoint, value.principal, value.program, frame, limit, flags))
                if flags == 0:
                    reply._obj.value = 99
                return 0
            buffer = C.create_string_buffer(b"reply")
            def _reply_data(self, reply, length):
                length._obj.value = 5
                return C.addressof(self.buffer)
            def _reply_release(self, reply):
                seen.append(("released", reply.value))
            def _open_cancelable(self, *args):
                raise AssertionError("a session transport opened a connection itself")
            _open_verified = _open_cancelable
        native = Sessions()
        original = FrameTransport(native, "endpoint", server=server, sessions=True, max_frame=64)
        for transport in (original, original.call_scope(), original.with_waiting()):
            self.assertTrue(transport.sessions)
            self.assertEqual(transport.exchange_frame(b"ask"), b"reply")
        original.write_frame(b"tell")
        self.assertEqual(seen, [(b"endpoint", b"123", b"/installed/runtime", b"ask", 64, 0), ("released", 99)] * 3 +
                         [(b"endpoint", b"123", b"/installed/runtime", b"tell", 64, 1)])

    def test_timed_session_callback_and_exact_plain_fallback(self):
        plain, head, tail = b"plain", b"head:", b":tail"

        class TimedNative:
            features = 1 | 4 | 8 | 16
            copied = C.create_string_buffer(b"reply")

            def __init__(self):
                self.calls = []
                self.callback_addresses = []

            def _features(self):
                return self.features

            def _session_call(self, endpoint, length, millis, signal, expected, frame, size, limit, flags, answer, sent):
                self.calls.append(("plain", endpoint, frame, size, flags))
                if not flags & 1:
                    answer._obj.value = 99
                return 0

            def _session_call_timed(self, endpoint, length, millis, signal, expected, frame, size, limit, flags,
                                    retime, context, answer, sent):
                self.calls.append(("timed", endpoint, frame, size, flags))
                for remaining in (4294967295, 7, 0):
                    data, count = C.c_void_p(), C.c_size_t()
                    status = retime(context, remaining, C.byref(data), C.byref(count))
                    if status:
                        return status
                    self.calls.append(C.string_at(data, count.value))
                    self.callback_addresses.append(data.value)
                answer._obj.value = 99
                return 0

            def _reply_data(self, answer, size):
                size._obj.value = 5
                return C.addressof(self.copied)

            def _reply_release(self, answer):
                self.calls.append(("release", answer.value))

        class InheritedTransport(FrameTransport):
            pass

        class LegacyTransport(FrameTransport):
            def exchange_frame(self, frame):
                self.library.calls.append(("custom", frame))
                return b"custom reply"

        class OptedInTransport(LegacyTransport):
            def _exchange_frame_timed(self, frame, timed_head, timed_tail):
                return super()._exchange_frame_timed(frame, timed_head, timed_tail)

        limit = len(head) + 10 + len(tail)
        native = TimedNative()
        legacy = LegacyTransport(native, "endpoint", sessions=True, max_frame=limit)
        self.assertEqual(legacy._exchange_frame_timed(plain, head, tail), b"custom reply")
        self.assertEqual(native.calls, [("custom", plain)])

        caller = threading.get_ident()
        callbacks = []
        memmove = C.memmove

        def copy(*args):
            callbacks.append(threading.get_ident())
            return memmove(*args)

        # A supplied budget selects retiming on an ABI-1 library that still
        # interprets the no-budget sentinel as a long local limit.
        callback_budget = 1
        for transport_type in (InheritedTransport, OptedInTransport):
            with self.subTest(transport=transport_type.__name__):
                native = TimedNative()
                transport = transport_type(native, "endpoint", sessions=True, max_frame=limit, timeout=callback_budget)
                callbacks.clear()
                with patch.object(C, "memmove", side_effect=copy):
                    self.assertEqual(transport._exchange_frame_timed(plain, head, tail), b"reply")
                self.assertEqual(callbacks, [caller] * 9)
                self.assertEqual(len(native.callback_addresses), 3)
                self.assertEqual(len(set(native.callback_addresses)), 1)
                self.assertTrue(native.callback_addresses[0])
                self.assertEqual(native.calls, [("timed", b"endpoint", plain, len(plain), 4), b"head:4294967295:tail",
                                                b"head:7:tail", b"head:0:tail", ("release", 99)])

        for case in ("feature missing", "symbol missing", "frame limit", "single", "xpc", "raw", "oneway", "unbudgeted"):
            with self.subTest(case=case):
                native = TimedNative()
                if case == "feature missing":
                    native.features &= ~16
                if case == "symbol missing":
                    native._session_call_timed = None
                size = len(head) + 10 + len(tail) - (case == "frame limit")
                endpoint = "xpc:fixture" if case == "xpc" else "endpoint"
                budget = 0 if case == "unbudgeted" else callback_budget
                transport = FrameTransport(native, endpoint, sessions=case != "single", max_frame=size,
                                           timeout=budget)
                flags = 0 if case == "xpc" else 4
                if case == "single":
                    flags |= 2
                if case == "oneway":
                    transport.write_frame(plain)
                    self.assertEqual(native.calls, [("plain", transport.endpoint, plain, len(plain), flags | 1)])
                    continue
                if case == "raw":
                    self.assertEqual(transport.exchange_frame(plain), b"reply")
                else:
                    self.assertEqual(transport._exchange_frame_timed(plain, head, tail), b"reply")
                self.assertEqual(native.calls, [("plain", transport.endpoint, plain, len(plain), flags), ("release", 99)])

    def test_missing_framed_entrypoint_refuses_without_raw_stream_fallback(self):
        with self.assertRaises(FrameError) as caught:
            FrameTransport(object(), "endpoint", sessions=True).exchange_frame(b"x")
        self.assertEqual(caught.exception.status, PROOF_UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
