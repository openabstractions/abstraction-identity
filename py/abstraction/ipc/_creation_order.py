"""The order of two process creations on Windows, private to this library."""
import ctypes as C

_kernel = C.WinDLL("kernel32", use_last_error=True)
_kernel.GetProcessTimes.restype = C.c_int
_kernel.GetProcessTimes.argtypes = [C.c_void_p] + [C.POINTER(C.c_uint64)] * 4
_ntdll = C.WinDLL("ntdll")
_ntdll.NtQueryInformationProcess.restype = C.c_long
_ntdll.NtQueryInformationProcess.argtypes = [C.c_void_p, C.c_ulong, C.c_void_p, C.c_ulong, C.POINTER(C.c_ulong)]


def creation(handle):
    """The creation of a process as (FILETIME, interrupt time), or None.

    The order of two creations is read on a clock that does not jump: the
    kernel stamps each process with the interrupt time of its creation, in
    100 ns units since boot. The kernel's telemetry record counts only when
    it repeats the creation FILETIME exactly; otherwise the interrupt time is
    0 and the FILETIMEs decide."""
    created, unused = C.c_uint64(), C.c_uint64()
    if not _kernel.GetProcessTimes(handle, C.byref(created), C.byref(unused), C.byref(unused), C.byref(unused)):
        return None
    size = 1024
    while size <= 1 << 20:
        buffer, needed = C.create_string_buffer(size), C.c_ulong(0)
        status = _ntdll.NtQueryInformationProcess(handle, 64, buffer, size, C.byref(needed))
        if status >= 0:
            raw = buffer.raw
            header = int.from_bytes(raw[0:4], "little")
            if header >= 40 and int.from_bytes(raw[16:24], "little") == created.value:
                return created.value, int.from_bytes(raw[24:32], "little")
            break
        if needed.value <= size:
            break
        size = needed.value
    return created.value, 0


def created_after(a, b):
    """True when creation a is later than creation b."""
    if a[1] and b[1]:
        return a[1] > b[1]
    return a[0] > b[0]
