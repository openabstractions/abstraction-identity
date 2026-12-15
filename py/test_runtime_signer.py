import ctypes as C
import unittest

from abstraction.ipc import ServerExpectation, _Expectation, _Expectation2, _native_expectation
import abstraction.ipc as ipc

FEATURE_RUNTIME_SIGNER = 64


class PreviousExpectation(C.Structure):
    """The expectation layout bindings of the previous version check."""
    _fields_ = [("struct_size", C.c_uint32), ("version", C.c_uint32),
                ("principal_kind", C.c_uint32), ("reserved", C.c_uint32),
                ("principal", C.c_char_p), ("principal_length", C.c_size_t),
                ("program", C.c_char_p), ("program_length", C.c_size_t)]


class RuntimeSignerTest(unittest.TestCase):
    def setUp(self):
        ipc._unchecked_publisher_noted.clear()
        self.server = ServerExpectation(2, "1000", "/home/u/.local/bin/openabstractions", runtime_signed=True)

    def test_lookup_asks_the_library_for_the_publisher_check(self):
        # A library that reads the publisher check gets version 2 with the check asked for.
        value = _native_expectation(self.server, FEATURE_RUNTIME_SIGNER)
        self.assertEqual((value.struct_size, value.version, value.require_runtime_signer),
                         (C.sizeof(_Expectation2), 2, 1))

    def test_new_binding_with_earlier_library_sends_version_one_and_logs_once(self):
        with self.assertLogs("abstraction.ipc", "WARNING") as logs:
            first = _native_expectation(self.server, 0)
            second = _native_expectation(self.server, 0)
        self.assertEqual(len(logs.records), 1)
        for value in (first, second):
            self.assertEqual((value.struct_size, value.version), (C.sizeof(PreviousExpectation), 1))

    def test_previous_binding_measure_holds_for_version_one(self):
        # The previous binding accepts a selection only at its own size and version 1.
        self.assertEqual(C.sizeof(_Expectation), C.sizeof(PreviousExpectation))
        explicit = ServerExpectation(2, "1000", "/opt/runtime")
        value = _native_expectation(explicit, FEATURE_RUNTIME_SIGNER)
        self.assertEqual((value.struct_size, value.version), (C.sizeof(PreviousExpectation), 1))


if __name__ == "__main__":
    unittest.main()
