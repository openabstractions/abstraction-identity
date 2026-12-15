#pragma once

// The runtime publisher check behind require_runtime_signer: the image of a
// proven server process stands as this account's OpenAbstractions runtime by
// the rule runtime activation applies. The signer facts come from
// runtime_signer_gen.h, which scripts/ownpublisher_gen.py writes from
// release/facts.py.
#include "runtime_signer_gen.h"
#include <abstraction/ipc/client.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <tuple>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <abstraction/fileid.h>
#endif

namespace abstraction { namespace ipc_internal { namespace runtime_signer {

#ifdef _WIN32
// The verdict on one held image file.
// read is false when the image or the trust service could not be read; the
// answer is then no verdict on the image.
struct Verdict {
    bool admitted = false;
    std::string reason;
    bool read = true;
};

// A WinVerifyTrust result that reports a failure to read the file or reach
// the trust service, such as a sharing violation or a busy RPC service.
inline bool read_failure(LONG result) {
    return (result > 0 && result <= 0xFFFF) || HRESULT_FACILITY(result) == FACILITY_WIN32 || HRESULT_FACILITY(result) == FACILITY_RPC ||
           result == CRYPT_E_FILE_ERROR;
}

// wintrust and crypt32 are loaded from System32 on first use, so a consumer
// links no new system library.
struct TrustApi {
    decltype(&::WinVerifyTrust) verify = nullptr;
    decltype(&::WTHelperProvDataFromStateData) provider_data = nullptr;
    decltype(&::WTHelperGetProvSignerFromChain) signer = nullptr;
    decltype(&::CertGetNameStringW) name = nullptr;
    static const TrustApi& get() {
        static const TrustApi api = [] {
            TrustApi a;
            const HMODULE trust = ::LoadLibraryExW(L"wintrust.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            const HMODULE crypt = ::LoadLibraryExW(L"crypt32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!trust || !crypt) return a;
            a.verify = reinterpret_cast<decltype(a.verify)>(::GetProcAddress(trust, "WinVerifyTrust"));
            a.provider_data = reinterpret_cast<decltype(a.provider_data)>(::GetProcAddress(trust, "WTHelperProvDataFromStateData"));
            a.signer = reinterpret_cast<decltype(a.signer)>(::GetProcAddress(trust, "WTHelperGetProvSignerFromChain"));
            a.name = reinterpret_cast<decltype(a.name)>(::GetProcAddress(crypt, "CertGetNameStringW"));
            return a;
        }();
        return api;
    }
    bool ready() const { return verify && provider_data && signer && name; }
};

inline std::string utf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int size = ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size > 0 ? size : 0, '\0');
    if (size > 0) ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}

inline std::string subject_attribute(const TrustApi& api, PCCERT_CONTEXT cert, const char* oid) {
    const DWORD size = api.name(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(oid), nullptr, 0);
    if (size <= 1) return {};
    std::wstring value(size, L'\0');
    api.name(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(oid), value.data(), size);
    value.resize(size - 1);
    return utf8(value);
}

// One WinVerifyTrust pass over the embedded signature of the held file.
// revocation false skips revocation; true reads it from the machine's URL
// cache only, so the pass never waits on the network. own reports whether
// an accepted signature's leaf is OA's release signer.
inline LONG verify_once(const TrustApi& api, HANDLE file, const std::wstring& path, bool revocation, bool& own) {
    own = false;
    WINTRUST_FILE_INFO info{};
    info.cbStruct = sizeof(info);
    info.pcwszFilePath = path.c_str();
    info.hFile = file;
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = revocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | (revocation ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : WTD_REVOCATION_CHECK_NONE);
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG result = api.verify(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    if (result == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA* provider = api.provider_data(data.hWVTStateData);
        CRYPT_PROVIDER_SGNR* signer = provider ? api.signer(provider, 0, FALSE, 0) : nullptr;
        if (signer && signer->csCertChain > 0 && signer->pasCertChain && signer->pasCertChain[0].pCert) {
            PCCERT_CONTEXT leaf = signer->pasCertChain[0].pCert;
            own = subject_attribute(api, leaf, szOID_ORGANIZATION_NAME) == windows_organization &&
                  subject_attribute(api, leaf, szOID_COMMON_NAME) == windows_common_name &&
                  subject_attribute(api, leaf, szOID_COUNTRY_NAME) == windows_country;
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    api.verify(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    return result;
}

// The well-known principals that may own and change a machine install:
// SYSTEM, Administrators and TrustedInstaller.
inline bool machine_principal(PSID sid) {
    static const char* const names[] = {"S-1-5-18", "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"};
    for (const char* name : names) {
        PSID known = nullptr;
        if (!::ConvertStringSidToSidA(name, &known)) continue;
        const bool same = ::EqualSid(sid, known) != FALSE;
        ::LocalFree(known);
        if (same) return true;
    }
    return false;
}

// Rights that change or remove a file, and rights on a folder that delete,
// rename or re-permission what it holds; the program's own folder also
// refuses another principal adding a file there.
constexpr DWORD file_change = 0x2 | 0x4 | 0x10 | 0x100 | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;
constexpr DWORD folder_change = 0x40 | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
constexpr DWORD program_folder_change = folder_change | 0x2 | 0x4 | GENERIC_WRITE;

// Owner and DACL of one object: a machine principal owns it and no other
// principal holds a right in mask on the object itself.
inline bool machine_descriptor(HANDLE object, DWORD mask, std::string& why) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (::GetSecurityInfo(object, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) {
        why = "its security descriptor could not be read";
        return false;
    }
    std::unique_ptr<void, decltype(&::LocalFree)> owned(sd, ::LocalFree);
    if (!owner || !machine_principal(owner)) { why = "it is owned by another account"; return false; }
    if (!dacl) { why = "it has no DACL, which admits everyone"; return false; }
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        ACE_HEADER* header = nullptr;
        if (!::GetAce(dacl, i, reinterpret_cast<void**>(&header))) { why = "its DACL could not be read"; return false; }
        if (header->AceFlags & INHERIT_ONLY_ACE) continue;
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) { why = "its DACL holds an entry of another type"; return false; }
        auto* ace = reinterpret_cast<ACCESS_ALLOWED_ACE*>(header);
        if ((ace->Mask & mask) && !machine_principal(reinterpret_cast<PSID>(&ace->SidStart))) {
            why = "another account may change it";
            return false;
        }
    }
    return true;
}

// The final path of the object a handle names, without the \\?\ prefix; empty when it cannot be read.
inline std::wstring final_path(HANDLE object) {
    std::vector<wchar_t> buffer(32768);
    const DWORD size = ::GetFinalPathNameByHandleW(object, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED);
    if (size == 0 || size >= buffer.size()) return {};
    std::wstring path(buffer.data(), size);
    return path.compare(0, 4, L"\\\\?\\") == 0 ? path.substr(4) : path;
}
// The folder a path names, not a link's target; the long-path spelling reaches past MAX_PATH.
inline HANDLE open_folder_entry(const std::wstring& path) {
    return ::CreateFileW((L"\\\\?\\" + path).c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}
// The held image and every folder above it, read through handles opened
// without following links, are owned and changed only by machine
// principals, as in a machine install. A volume root's own DELETE grant
// is ignored: a root cannot be deleted through it.
inline bool machine_owned(HANDLE file, std::string& why) {
    if (!machine_descriptor(file, file_change, why)) { why = "the program: " + why; return false; }
    std::wstring path = final_path(file);
    if (path.empty()) { why = "the program's final path could not be read"; return false; }
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\') { why = "the program is not on a local drive"; return false; }
    for (bool first = true;; first = false) {
        const auto slash = path.find_last_of(L'\\');
        const bool root = slash == 2;
        path.resize(root ? 3 : slash);
        const HANDLE folder = open_folder_entry(path); if (folder == INVALID_HANDLE_VALUE) { why = "folder " + utf8(path) + " could not be opened"; return false; }
        std::unique_ptr<void, decltype(&::CloseHandle)> held(folder, ::CloseHandle);
        FILE_BASIC_INFO basic{};
        if (!::GetFileInformationByHandleEx(folder, FileBasicInfo, &basic, sizeof(basic)) ||
            (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !(basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            why = "folder " + utf8(path) + " is a link or no folder";
            return false;
        }
        const DWORD mask = (first ? program_folder_change : folder_change) & (root ? ~static_cast<DWORD>(DELETE) : ~0u);
        if (!machine_descriptor(folder, mask, why)) { why = "folder " + utf8(path) + ": " + why; return false; }
        if (root) break;
    }
    return true;
}

inline bool developer_mode() {
    DWORD value = 0, size = sizeof(value);
    return ::RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock",
               L"AllowDevelopmentWithoutDevLicense", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &value, &size) == ERROR_SUCCESS &&
           value == 1;
}

// Whether the image path's folder is Program Files\OpenAbstractions or beneath it, by native folder identity. A path off a local drive, a gone folder and a failed walk hold nothing. A folder whose locality is not known yet sets unknown.
inline bool inside_path(const std::wstring& image, const std::wstring& folder, bool* unknown = nullptr) {
    if (image.size() < 3 || image[1] != L':' || image[2] != L'\\') return false;
    try { return abstraction::fileid::within(std::filesystem::path(image).parent_path(), folder).has_value(); }
    catch (const abstraction::fileid::LocalityUnknown&) { if (unknown) *unknown = true; }
    catch (const std::exception& error) { if (std::strcmp(error.what(), "identity: containment root is missing")) std::fprintf(stderr,
        "abstraction_ipc: the runtime's folder could not be compared with the install folder: %s\n", error.what()); }
    return false;
}
inline bool inside_folder(HANDLE file, const std::wstring& folder, bool* unknown = nullptr) { return inside_path(final_path(file), folder, unknown); }
inline bool in_install_folder(HANDLE file, bool* unknown = nullptr) {
    wchar_t programs[MAX_PATH]{};
    DWORD size = sizeof(programs);
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, programs, &size) != ERROR_SUCCESS) return false;
    return inside_folder(file, std::wstring(programs) + L"\\OpenAbstractions", unknown);
}

// The machine facts the rule reads beside the signature verdict.
struct Facts {
    bool developer_mode = false;
    bool machine_owned = false;
    std::string why_not_owned;
    bool in_install_folder = false;
};

// The rule runtime activation applies, given the WinVerifyTrust result of
// the held image: OA's release signature that Windows accepts; an image with
// no signature in a machine-owned folder; an intact signature under a root
// this machine does not trust, as a development key gives, with Developer
// Mode on, inside OpenAbstractions' per-machine install folder, in a
// machine-owned folder. A signature under a test root never stands. This
// library reads no development trust list. A tampered, revoked, foreign-signed or unreadable image does
// not stand. A refusal names what would let the runtime connect.
inline Verdict decide(LONG result, bool own, const Facts& facts) {
    const std::string owned_fix = " (" + facts.why_not_owned + "); install it in a folder only administrators can change";
    switch (result) {
    case ERROR_SUCCESS:
        if (own) return {true, {}};
        return {false, "it is signed, not by OpenAbstractions"};
    case TRUST_E_NOSIGNATURE:
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
    case TRUST_E_PROVIDER_UNKNOWN:
    case CRYPT_E_NOT_FOUND:
        if (facts.machine_owned) return {true, {}};
        return {false, "it carries no signature and sits where other accounts can change it" + owned_fix};
    case CERT_E_UNTRUSTEDTESTROOT:
        return {false, "it carries a signature under a test root"};
    case CERT_E_UNTRUSTEDROOT:
        if (!facts.developer_mode)
            return {false, "it carries a development signature and Windows Developer Mode is off; turn Developer Mode on to connect to a development build"};
        if (!facts.in_install_folder)
            return {false, "it carries a development signature and lies outside OpenAbstractions' install folder; development builds start only from there"};
        if (facts.machine_owned) return {true, {}};
        return {false, "it carries a development signature and sits where other accounts can change it" + owned_fix};
    case CERT_E_REVOKED:
        return {false, "it is signed by a revoked certificate"};
    case TRUST_E_BAD_DIGEST:
        return {false, "it was modified after it was signed"};
    }
    char text[64];
    if (read_failure(result)) {
        std::snprintf(text, sizeof(text), "its signature could not be read (0x%08lx)", static_cast<unsigned long>(result));
        return {false, text, false};
    }
    std::snprintf(text, sizeof(text), "its signature is not trusted (0x%08lx)", static_cast<unsigned long>(result));
    return {false, text};
}

// decide for a held image file: one WinVerifyTrust pass with revocation from
// the machine's cache, a second without revocation when the cache has no
// answer, and the machine facts read only where the verdict needs them.
inline Verdict judge_held(HANDLE file, const std::wstring& path) {
    const TrustApi& api = TrustApi::get();
    if (!api.ready()) return {false, "the Windows signature check could not be loaded", false};
    bool own = false;
    LONG result = verify_once(api, file, path, true, own);
    if (result == CRYPT_E_REVOCATION_OFFLINE || result == CRYPT_E_NO_REVOCATION_CHECK || result == CERT_E_REVOCATION_FAILURE) {
        std::fprintf(stderr, "abstraction_ipc: runtime revocation not cached; its signature decides\n");
        result = verify_once(api, file, path, false, own);
    }
    Facts facts;
    bool unknown = false;  // a locality not known yet: a refusal is then no verdict
    if (result == CERT_E_UNTRUSTEDROOT) {
        facts.developer_mode = developer_mode();
        facts.in_install_folder = in_install_folder(file, &unknown);
    }
    if (result != ERROR_SUCCESS) facts.machine_owned = machine_owned(file, facts.why_not_owned);
    Verdict verdict = decide(result, own, facts);
    if (unknown) verdict.read = verdict.admitted;
    return verdict;
}

// The verdict for one server process instance, computed once: later calls
// to the same instance read it and never wait on a second check. A check
// that could not read the image keeps no verdict, and the next call asks
// again.
inline bool admits_instance(DWORD pid, const FILETIME& created, const std::wstring& image,
                            const std::string& program, HANDLE held) {
    struct Entry { std::once_flag once; Verdict verdict; };
    using Key = std::tuple<DWORD, DWORD, DWORD, std::wstring>;
    static std::mutex mu;
    static std::map<Key, std::shared_ptr<Entry>> verdicts;
    const Key key{pid, created.dwHighDateTime, created.dwLowDateTime, image};
    std::shared_ptr<Entry> entry;
    {
        std::lock_guard<std::mutex> lock(mu);
        auto& slot = verdicts[key];
        if (!slot) slot = std::make_shared<Entry>();
        entry = slot;
    }
    std::call_once(entry->once, [&] {
        entry->verdict = judge_held(held, image);
        if (!entry->verdict.admitted)
            std::fprintf(stderr, "abstraction_ipc: the runtime %s (pid %lu) was refused: %s\n", program.c_str(),
                static_cast<unsigned long>(pid), entry->verdict.reason.c_str());
    });
    if (!entry->verdict.read) {
        std::lock_guard<std::mutex> lock(mu);
        auto found = verdicts.find(key);
        if (found != verdicts.end() && found->second == entry) verdicts.erase(found);
    }
    return entry->verdict.admitted;
}

// The expected program, held open for reading so its bytes cannot change
// during the check, must be the running image (volume and id) and must stand
// as this account's OpenAbstractions runtime by its publisher.
inline bool admits_image(DWORD pid, const FILETIME& created, const std::wstring& image, const std::string& program,
                         ULONGLONG volume, const FILE_ID_128& id) {
    HANDLE held = ::CreateFileW(image.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (held == INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void, decltype(&::CloseHandle)> owned(held, ::CloseHandle);
    FILE_ID_INFO info{};
    if (!::GetFileInformationByHandleEx(held, FileIdInfo, &info, sizeof(info)) || info.VolumeSerialNumber != volume ||
        std::memcmp(info.FileId.Identifier, id.Identifier, sizeof(info.FileId.Identifier)) != 0) return false;
    return admits_instance(pid, created, image, program, held);
}
#endif

// The start time field of a Linux /proc/<pid>/stat line, field 22 in clock
// ticks since boot; 0 when the line cannot be read. The command name in
// parentheses may hold spaces and parentheses, so fields are counted after
// its last closing parenthesis.
inline unsigned long long proc_start_time(const std::string& stat) {
    const auto close = stat.rfind(')');
    if (close == std::string::npos) return 0;
    size_t at = close + 1;
    for (int field = 3; field <= 22; ++field) {
        while (at < stat.size() && stat[at] == ' ') ++at;
        if (at >= stat.size()) return 0;
        const size_t end = stat.find(' ', at);
        if (field == 22) {
            unsigned long long value = 0;
            for (size_t i = at; i < (end == std::string::npos ? stat.size() : end); ++i) {
                if (stat[i] < '0' || stat[i] > '9') return 0;
                value = value * 10 + static_cast<unsigned long long>(stat[i] - '0');
            }
            return value;
        }
        if (end == std::string::npos) return 0;
        at = end;
    }
    return 0;
}

// One log line per server process instance: true the first time pid, its
// start time and program are seen.
inline bool first_note(int pid, unsigned long long start, const std::string& program) {
    static std::mutex mu;
    static std::set<std::tuple<int, unsigned long long, std::string>> noted;
    std::lock_guard<std::mutex> lock(mu);
    return noted.emplace(pid, start, program).second;
}

// The feature bit this build reports for require_runtime_signer.
constexpr std::uint32_t feature() {
#if defined(_WIN32) || defined(__linux__)
    return OA_IPC_FEATURE_RUNTIME_SIGNER;
#else
    return 0;
#endif
}

#if defined(__linux__)
// This library reads no Linux signature file yet. It says so once per server
// process instance, named by pid and start time, and admits the runtime.
inline void note_unchecked(int pid, const std::string& program) {
    std::string stat;
    if (FILE* file = std::fopen(("/proc/" + std::to_string(pid) + "/stat").c_str(), "r")) {
        char buffer[1024];
        const size_t read = std::fread(buffer, 1, sizeof(buffer), file);
        std::fclose(file);
        stat.assign(buffer, read);
    }
    if (!first_note(pid, proc_start_time(stat), program)) return;
    std::fprintf(stderr, "abstraction_ipc: runtime %s (pid %d) connects; this library does not check a Linux runtime's signature file\n",
        program.c_str(), pid);
}
#endif

#ifdef __APPLE__
// The code requirement a server must meet beside its program's designated
// requirement: Apple's Developer ID chain and OA's team.
inline std::string apple_requirement() {
    return std::string("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
                       "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"") +
           apple_team + "\"";
}
#endif
}}}
