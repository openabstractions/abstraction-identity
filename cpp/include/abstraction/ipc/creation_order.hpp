#pragma once
// The order of a process's creation and its connection, or of two processes'
// creations, is read on a clock that does not jump. The kernel stamps each
// process with the interrupt time of its creation; QueryInterruptTimePrecise
// reads the same clock at a connection. The creation FILETIMEs decide only
// when an interrupt reading is missing.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

namespace abstraction { namespace ipc { namespace detail { namespace creation_order {

// A process's creation on the wall clock and on the interrupt clock, in
// 100 ns units since boot. interrupt is zero when the kernel gave none.
struct Creation {
    FILETIME wall{};
    std::uint64_t interrupt = 0;
};

// The interrupt time now, in 100 ns units since boot; zero when the system
// has no QueryInterruptTimePrecise.
inline std::uint64_t interrupt_now() {
    using Query = VOID(WINAPI*)(PULONGLONG);
    static const Query query = [] {
        HMODULE kernelbase = ::GetModuleHandleW(L"kernelbase.dll");
        return kernelbase ? reinterpret_cast<Query>(reinterpret_cast<void*>(::GetProcAddress(kernelbase, "QueryInterruptTimePrecise"))) : nullptr;
    }();
    if (!query) return 0;
    ULONGLONG now = 0;
    query(&now);
    return now;
}

// Reads process's creation. The kernel's telemetry record counts only when
// it repeats the creation FILETIME exactly. False when GetProcessTimes fails.
inline bool read(HANDLE process, Creation& out) {
    FILETIME exit{}, kernel{}, user{};
    if (!::GetProcessTimes(process, &out.wall, &exit, &kernel, &user)) return false;
    out.interrupt = 0;
    using Query = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const Query query = [] {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<Query>(reinterpret_cast<void*>(::GetProcAddress(ntdll, "NtQueryInformationProcess"))) : nullptr;
    }();
    if (!query) return true;
    // PROCESS_TELEMETRY_ID_INFORMATION: HeaderSize at 0, CreateTime at 16,
    // CreateInterruptTime at 24.
    constexpr ULONG telemetry_class = 64, head = 40, create_time_at = 16, interrupt_at = 24, limit = 1u << 20;
    std::vector<unsigned char> buffer(1024);
    for (;;) {
        ULONG needed = 0;
        const LONG status = query(process, telemetry_class, buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
        if (status >= 0) break;
        if (needed <= buffer.size() || needed > limit) return true;
        buffer.resize(needed);
    }
    std::uint32_t header = 0;
    std::uint64_t create_time = 0, interrupt = 0;
    std::memcpy(&header, buffer.data(), sizeof header);
    if (header < head) return true;
    std::memcpy(&create_time, buffer.data() + create_time_at, sizeof create_time);
    std::memcpy(&interrupt, buffer.data() + interrupt_at, sizeof interrupt);
    const std::uint64_t wall = (static_cast<std::uint64_t>(out.wall.dwHighDateTime) << 32) | out.wall.dwLowDateTime;
    if (create_time == wall) out.interrupt = interrupt;
    return true;
}

// True when a was created after b.
inline bool after(const Creation& a, const Creation& b) {
    if (a.interrupt && b.interrupt) return a.interrupt > b.interrupt;
    return ::CompareFileTime(&a.wall, &b.wall) > 0;
}

// True when c was created after a connection made at wall time connected and
// interrupt time connected_interrupt (zero when unknown).
inline bool after_connection(const Creation& c, const FILETIME& connected, std::uint64_t connected_interrupt) {
    if (c.interrupt && connected_interrupt) return c.interrupt > connected_interrupt;
    return ::CompareFileTime(&c.wall, &connected) > 0;
}

}}}}
#endif
