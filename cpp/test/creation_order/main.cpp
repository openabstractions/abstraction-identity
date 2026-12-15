// The order of a process's creation and its connection is read on a clock
// that does not jump: a child started between two connection stamps orders
// between them, and keeps that order when its wall-clock creation reads 15 s
// off in either direction, as after a clock correction.
#include <cstdio>
#ifdef _WIN32
#include <abstraction/ipc/creation_order.hpp>
#include <string>

namespace order = abstraction::ipc::detail::creation_order;

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

static FILETIME shifted(FILETIME t, long long seconds) {
    ULARGE_INTEGER v;
    v.LowPart = t.dwLowDateTime;
    v.HighPart = t.dwHighDateTime;
    v.QuadPart += seconds * 10000000LL;
    return FILETIME{v.LowPart, v.HighPart};
}

int main(int argc, char**) {
    if (argc > 1) return 0;
    wchar_t program[MAX_PATH * 4];
    const DWORD length = ::GetModuleFileNameW(nullptr, program, MAX_PATH * 4);
    CHECK(length > 0 && length < MAX_PATH * 4);
    std::wstring command = L"\"" + std::wstring(program, length) + L"\" child";

    FILETIME before{};
    ::GetSystemTimeAsFileTime(&before);
    const auto before_interrupt = order::interrupt_now();
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION child{};
    CHECK(::CreateProcessW(nullptr, &command[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &startup, &child));
    FILETIME after{};
    ::GetSystemTimeAsFileTime(&after);
    const auto after_interrupt = order::interrupt_now();

    order::Creation created{}, self{};
    const bool read = order::read(child.hProcess, created) && order::read(::GetCurrentProcess(), self);
    ::TerminateProcess(child.hProcess, 0);
    ::WaitForSingleObject(child.hProcess, INFINITE);
    ::CloseHandle(child.hThread);
    ::CloseHandle(child.hProcess);
    CHECK(read);
    CHECK(created.interrupt != 0 && self.interrupt != 0);
    CHECK(before_interrupt != 0 && after_interrupt != 0);
    for (long long step : {0LL, -15LL, 15LL}) {
        order::Creation moved = created;
        moved.wall = shifted(created.wall, step);
        CHECK(order::after_connection(moved, before, before_interrupt));
        CHECK(!order::after_connection(moved, after, after_interrupt));
        order::Creation parent = self;
        parent.wall = shifted(moved.wall, 15);
        CHECK(order::after(moved, parent) && !order::after(parent, moved));
    }
    std::puts("PASS: creation order read on the interrupt clock across wall-clock steps");
    return 0;
}
#else
int main() {
    std::puts("SKIP: Windows creation order");
    return 0;
}
#endif
