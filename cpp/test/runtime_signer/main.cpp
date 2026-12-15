// The Windows runtime publisher rule, given each signature verdict and the
// machine facts it reads. The installed preview on a developer's PC carries
// a development signature under a root the machine does not trust; with
// Developer Mode on and an administrator-owned install folder it connects.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include "../../src/runtime_signer.h"
#include "../../src/fileid_private.h"
int note_per_instance();
#ifdef _WIN32
int install_folder_identity();
int long_folder_entry();

using abstraction::ipc_internal::runtime_signer::Facts;
using abstraction::ipc_internal::runtime_signer::decide;

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

int main() {
    const Facts developer{true, true, {}, true};
    const Facts user_folder{true, false, "another account may change it", true};
    const Facts mode_off{false, true, {}, true};
    const Facts outside{true, true, {}, false};
    // a development signature outside the install folder, even machine-owned
    const auto elsewhere = decide(CERT_E_UNTRUSTEDROOT, false, outside);
    CHECK(!elsewhere.admitted && elsewhere.reason.find("install folder") != std::string::npos);
    // a signature under a test root stands nowhere
    CHECK(!decide(CERT_E_UNTRUSTEDTESTROOT, false, developer).admitted);
    // installed preview with the development key, Developer Mode on
    CHECK(decide(CERT_E_UNTRUSTEDROOT, false, developer).admitted);
    // the same preview with Developer Mode off says how to connect
    const auto off = decide(CERT_E_UNTRUSTEDROOT, false, mode_off);
    CHECK(!off.admitted && off.reason.find("turn Developer Mode on") != std::string::npos);
    // a development build where other accounts can change it
    const auto writable = decide(CERT_E_UNTRUSTEDROOT, false, user_folder);
    CHECK(!writable.admitted && writable.reason.find("only administrators can change") != std::string::npos);
    // the release signature, any machine
    CHECK(decide(ERROR_SUCCESS, true, Facts{}).admitted);
    // another publisher's accepted signature
    CHECK(!decide(ERROR_SUCCESS, false, developer).admitted);
    // an unsigned image: only from an administrator-owned folder
    CHECK(decide(TRUST_E_NOSIGNATURE, false, Facts{false, true, {}}).admitted);
    CHECK(!decide(TRUST_E_NOSIGNATURE, false, user_folder).admitted);
    // tampered and revoked images stand nowhere
    CHECK(!decide(TRUST_E_BAD_DIGEST, false, developer).admitted);
    CHECK(!decide(CERT_E_REVOKED, false, developer).admitted);
    // a file or trust service that could not be read is no verdict
    CHECK(!decide(HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION), false, developer).read);
    CHECK(!decide(HRESULT_FROM_WIN32(RPC_S_SERVER_TOO_BUSY), false, developer).read);
    CHECK(decide(TRUST_E_BAD_DIGEST, false, developer).read);
    CHECK(decide(TRUST_E_NOSIGNATURE, false, user_folder).read);
    std::puts("PASS: runtime publisher rule");
    if (install_folder_identity() != 0) return 1;
    if (long_folder_entry() != 0) return 1;
    return note_per_instance();
}

using abstraction::ipc_internal::runtime_signer::inside_folder;

static bool make_file(const std::wstring& path) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    ::CloseHandle(h);
    return true;
}

static bool held_inside(const std::wstring& image, const std::wstring& folder) {
    HANDLE h = ::CreateFileW(image.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { std::fprintf(stderr, "open failed: %lu\n", ::GetLastError()); return false; }
    const bool inside = inside_folder(h, folder);
    ::CloseHandle(h);
    return inside;
}

// The install-folder check, through native folder identity: a program inside,
// one beside it whose name starts with the folder's letters, a junction in
// each direction, the folder's 8.3 name and another case, and a folder that
// is gone.
int install_folder_identity() {
    wchar_t temp[MAX_PATH]{};
    CHECK(::GetTempPathW(MAX_PATH, temp) != 0);
    const std::wstring base = std::wstring(temp) + L"oa-signer-" + std::to_wstring(::GetCurrentProcessId());
    const std::wstring root = base + L"\\OpenAbstractionsInstall", beside = root + L"Old",
        outside = base + L"\\elsewhere", into = base + L"\\into", out_of = root + L"\\out";
    CHECK(::CreateDirectoryW(base.c_str(), nullptr) && ::CreateDirectoryW(root.c_str(), nullptr));
    CHECK(::CreateDirectoryW(beside.c_str(), nullptr) && ::CreateDirectoryW(outside.c_str(), nullptr));
    CHECK(make_file(root + L"\\runtime.exe") && make_file(beside + L"\\runtime.exe") && make_file(outside + L"\\runtime.exe"));
    CHECK(held_inside(root + L"\\runtime.exe", root));
    CHECK(!held_inside(beside + L"\\runtime.exe", root));
    CHECK(!held_inside(outside + L"\\runtime.exe", root));
    CHECK(held_inside(root + L"\\runtime.exe", base + L"\\OPENABSTRACTIONSINSTALL"));
    WIN32_FIND_DATAW entry{};
    HANDLE search = ::FindFirstFileW(root.c_str(), &entry);
    CHECK(search != INVALID_HANDLE_VALUE);
    ::FindClose(search);
    if (entry.cAlternateFileName[0] == 0) std::puts("SKIP: this volume keeps no 8.3 names");
    else CHECK(held_inside(root + L"\\runtime.exe", base + L"\\" + entry.cAlternateFileName));
    const std::wstring junction_into = L"cmd /c mklink /J \"" + into + L"\" \"" + root + L"\" >nul";
    const std::wstring junction_out = L"cmd /c mklink /J \"" + out_of + L"\" \"" + outside + L"\" >nul";
    CHECK(::_wsystem(junction_into.c_str()) == 0 && ::_wsystem(junction_out.c_str()) == 0);
    CHECK(held_inside(into + L"\\runtime.exe", root));
    CHECK(!held_inside(out_of + L"\\runtime.exe", root));
    CHECK(held_inside(root + L"\\runtime.exe", into));
    CHECK(!held_inside(root + L"\\runtime.exe", base + L"\\gone"));
    using abstraction::ipc_internal::runtime_signer::inside_path;
    CHECK(!inside_path(L"UNC\\server\\share\\OpenAbstractionsInstall\\runtime.exe", L"UNC\\server\\share\\OpenAbstractionsInstall"));
    CHECK(!inside_path(L"UNC\\server\\share\\runtime.exe", root));
    // A folder whose locality is not known yet is no answer, and says so.
    abstraction::fileid::testing::before_open = [](const std::filesystem::path&) { throw abstraction::fileid::LocalityUnknown("not known yet"); };
    bool unknown = false;
    const bool inside = inside_path(root + L"\\runtime.exe", root, &unknown);
    abstraction::fileid::testing::before_open = nullptr;
    CHECK(!inside && unknown);
    ::RemoveDirectoryW(into.c_str());
    ::RemoveDirectoryW(out_of.c_str());
    for (const auto& folder : {root, beside, outside}) {
        ::DeleteFileW((folder + L"\\runtime.exe").c_str());
        ::RemoveDirectoryW(folder.c_str());
    }
    ::RemoveDirectoryW(base.c_str());
    std::puts("PASS: install folder by native folder identity");
    return 0;
}

// A folder past MAX_PATH opens for the machine-owned walk. The chain is made
// with one-letter names, each renamed long from the deepest up, so every call
// that builds it stays under MAX_PATH; it is undone the same way.
int long_folder_entry() {
    using abstraction::ipc_internal::runtime_signer::open_folder_entry;
    const std::wstring base = (std::filesystem::temp_directory_path() / (L"oa-signer-long-" + std::to_wstring(::GetCurrentProcessId()))).wstring();
    const std::wstring name(60, L'f');
    const int depth = static_cast<int>((MAX_PATH + 20 - base.size()) / (name.size() + 1)) + 1;
    std::wstring short_path = base, long_path = base;
    CHECK(::CreateDirectoryW(base.c_str(), nullptr));
    for (int i = 0; i < depth; ++i) { short_path += L"\\d"; long_path += L"\\" + name; CHECK(::CreateDirectoryW(short_path.c_str(), nullptr)); }
    const auto rename_level = [&](int level, bool to_long) {
        std::wstring parent = base;
        for (int i = 0; i < level; ++i) parent += L"\\d";
        const std::wstring a = parent + L"\\d", b = parent + L"\\" + name;
        return to_long ? ::MoveFileW(a.c_str(), b.c_str()) : ::MoveFileW(b.c_str(), a.c_str());
    };
    for (int level = depth - 1; level >= 0; --level) CHECK(rename_level(level, true));
    HANDLE folder = open_folder_entry(long_path);
    const bool opened = folder != INVALID_HANDLE_VALUE;
    if (opened) ::CloseHandle(folder);
    for (int level = 0; level < depth; ++level) rename_level(level, false);
    for (int i = depth; i >= 0; --i) { std::wstring at = base; for (int k = 0; k < i; ++k) at += L"\\d"; ::RemoveDirectoryW(at.c_str()); }
    CHECK(long_path.size() > MAX_PATH && opened);
    std::puts("PASS: a folder past MAX_PATH opens");
    return 0;
}
#endif

#define CHECK_NOTE(condition) do { if (!(condition)) { std::fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

// A server process instance is its pid and start time: a reused pid gets
// its own log line.
int note_per_instance() {
    using abstraction::ipc_internal::runtime_signer::first_note;
    using abstraction::ipc_internal::runtime_signer::proc_start_time;
    const std::string stat = "4242 (open (abstr) ions) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
    CHECK_NOTE(proc_start_time(stat) == 987654);
    CHECK_NOTE(proc_start_time("garbage") == 0);
    CHECK_NOTE(first_note(4242, 987654, "/opt/oa/openabstractions"));
    CHECK_NOTE(!first_note(4242, 987654, "/opt/oa/openabstractions"));
    CHECK_NOTE(first_note(4242, 987700, "/opt/oa/openabstractions"));
    std::puts("PASS: one runtime log line per process instance");
    return 0;
}

#ifndef _WIN32
int main() { std::puts("SKIP: the Windows runtime publisher rule"); return note_per_instance(); }
#endif
