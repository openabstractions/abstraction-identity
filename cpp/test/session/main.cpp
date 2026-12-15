// A local byte-stream fixture for the public C session call. Two exchanges
// must use one physical connection and retain their individual frame bounds.
#include <abstraction/ipc/client.h>
#include <abstraction/ipc/frame.hpp>
#include "../../src/local_stream.h"
#include "../../src/session_test_hooks.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {
constexpr unsigned char session_flag = 0x80;
constexpr unsigned char proof_refusal[6] = {0xff, 0xff, 0xff, 0xfe, 1, 8};
enum class TestCase { ordinary, write_error, pooled_refusal, pooled_one_way_refusal, fresh_refusal,
    single_refusal, single_one_way_refusal, fallback_open_error, closing_open_error, pooled_closing_open_error,
    direct_refusal, direct_one_way_refusal,
    direct_malformed, direct_truncated, direct_old_eof, direct_oversize,
    direct_echo, direct_empty, direct_binary, direct_one_way_eof, direct_native, direct_empty_error, direct_zero_error };
bool direct_case(TestCase scenario) {
    return scenario >= TestCase::direct_refusal;
}
std::string direct_payload(TestCase scenario) {
    if (scenario == TestCase::direct_empty || scenario == TestCase::direct_empty_error) return {};
    return scenario == TestCase::direct_binary ? std::string("a\0\xff", 3) : "one";
}
std::atomic<int>* received_requests = nullptr;
std::atomic<bool>* release_second = nullptr;
std::atomic<int> injected_writes{0};
std::atomic<int> retry_opens{0};

oa_ipc_status empty_header_then_error(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
    const auto result = oa_ipc_write(c, bytes, 4, moved);
    if (result != OA_IPC_OK || (length != 4 && length != 7) || *moved != 4) return result;
    ++injected_writes;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    while (received_requests->load() < 1 && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    return OA_IPC_IO_ERROR;
}

oa_ipc_status full_write_then_error(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
    const auto result = oa_ipc_write(c, bytes, length, moved);
    if (result != OA_IPC_OK || length != 7 || *moved != length) return result;
    ++injected_writes;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    while (received_requests->load() < 2 && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    release_second->store(true);
    return OA_IPC_IO_ERROR;
}

oa_ipc_status refuse_retry_open(const std::string&, std::chrono::steady_clock::time_point,
    oa_ipc_cancellation*, const oa_ipc_server_expectation*, oa_ipc_connection**) {
    ++retry_opens;
    return OA_IPC_IO_ERROR;
}
oa_ipc_status first_open_then_error(const std::string& endpoint, std::chrono::steady_clock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expected, oa_ipc_connection** out) {
    if (++retry_opens != 1) return OA_IPC_IO_ERROR;
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    const auto ms = remaining > 0 ? static_cast<uint32_t>(remaining) : 0;
    return expected ? oa_ipc_open_verified(endpoint.data(), endpoint.size(), ms, cancellation, expected, out)
        : oa_ipc_open_cancelable(endpoint.data(), endpoint.size(), ms, cancellation, out);
}
oa_ipc_status initial_open_error = OA_IPC_IO_ERROR;
oa_ipc_status injected_initial_open(const std::string&, std::chrono::steady_clock::time_point,
    oa_ipc_cancellation*, const oa_ipc_server_expectation*, oa_ipc_connection**) { return initial_open_error; }
bool initial_open_classification() {
    abstraction::ipc_internal::session_test_open = injected_initial_open;
    bool ok = true;
    for (auto error : {OA_IPC_IO_ERROR, OA_IPC_TIMEOUT, OA_IPC_CANCELLED, OA_IPC_UNTRUSTED, OA_IPC_PROOF_UNAVAILABLE})
    for (uint32_t flags : {0u, 2u, 4u, 6u}) for (const auto& body : {std::string(), std::string("one")}) {
        initial_open_error = error;
        oa_ipc_reply* reply = nullptr; size_t sent = 99;
        const auto status = oa_ipc_session_call("initial-open-fixture", 20, 100, nullptr, nullptr,
            body.data(), body.size(), 3, flags, &reply, &sent);
        ok = ok && status == ((flags & OA_IPC_CALL_REPORT_OPEN_FAILURE) && error == OA_IPC_IO_ERROR ? OA_IPC_OPEN_IO_ERROR : error) &&
            reply == nullptr && sent == 0;
    }
    abstraction::ipc_internal::session_test_open = nullptr;
    return ok;
}

bool read_all(
#ifdef _WIN32
    HANDLE
#else
    int
#endif
    peer, unsigned char* bytes, size_t length) {
    for (size_t used = 0; used < length;) {
#ifdef _WIN32
        DWORD n = 0;
        if (!ReadFile(peer, bytes + used, static_cast<DWORD>(length - used), &n, nullptr) || !n) return false;
#else
        const auto n = recv(peer, bytes + used, length - used, 0);
        if (n <= 0) return false;
#endif
        used += static_cast<size_t>(n);
    }
    return true;
}

bool write_all(
#ifdef _WIN32
    HANDLE
#else
    int
#endif
    peer, const unsigned char* bytes, size_t length) {
    for (size_t used = 0; used < length;) {
#ifdef _WIN32
        DWORD n = 0;
        if (!WriteFile(peer, bytes + used, static_cast<DWORD>(length - used), &n, nullptr) || !n) return false;
#else
        const auto n = send(peer, bytes + used, length - used,
#ifdef MSG_NOSIGNAL
            MSG_NOSIGNAL
#else
            0
#endif
        );
        if (n <= 0) return false;
#endif
        used += static_cast<size_t>(n);
    }
    return true;
}

bool serve_two(
#ifdef _WIN32
    HANDLE
#else
    int
#endif
    peer, std::atomic<int>& received, std::atomic<bool>& release, TestCase scenario) {
    for (int i = 0; i < 2; ++i) {
        unsigned char header[4];
        const bool direct = direct_case(scenario);
        const bool one_way = (i == 1 && scenario == TestCase::pooled_one_way_refusal) ||
            (i == 0 && scenario == TestCase::single_one_way_refusal);
        if (!read_all(peer, header, sizeof header) || header[0] != (direct ? 0 : one_way ? 0xc0 : session_flag) ||
            header[1] != 0 || header[2] != 0 || header[3] != (direct ? direct_payload(scenario).size() : 3)) return false;
        if (i == 0) {
            if (scenario == TestCase::fallback_open_error) return true;
            if (scenario == TestCase::closing_open_error) {
                const unsigned char closing[4] = {0xff, 0xff, 0xff, 0xff};
                if (!write_all(peer, closing, sizeof closing)) return false;
                unsigned char byte; read_all(peer, &byte, 1); return true;
            }
            if (direct) {
                if (scenario == TestCase::direct_zero_error) { ++received; return true; }
                const auto payload = direct_payload(scenario);
                std::string body(payload.size(), '\0');
                if (!read_all(peer, reinterpret_cast<unsigned char*>(body.data()), body.size()) || body != payload) return false;
                ++received;
                if (scenario == TestCase::direct_old_eof || scenario == TestCase::direct_one_way_eof ||
                    scenario == TestCase::direct_empty_error) return true;
                if (scenario == TestCase::direct_echo || scenario == TestCase::direct_empty ||
                    scenario == TestCase::direct_binary || scenario == TestCase::direct_native) {
                    const unsigned char answer[4] = {0, 0, 0, static_cast<unsigned char>(body.size())};
                    if (!write_all(peer, answer, sizeof answer) ||
                        !write_all(peer, reinterpret_cast<const unsigned char*>(body.data()), body.size())) return false;
                    unsigned char byte; read_all(peer, &byte, 1);
                    return true;
                }
                if (scenario == TestCase::direct_oversize) {
                    const unsigned char oversized[4] = {0x40, 0, 0, 0};
                    if (!write_all(peer, oversized, sizeof oversized)) return false;
                } else if (scenario == TestCase::direct_truncated) {
                    if (!write_all(peer, proof_refusal, 5)) return false;
                    return true;
                } else if (scenario == TestCase::direct_malformed) {
                    const unsigned char malformed[6] = {0xff, 0xff, 0xff, 0xfe, 6, 8};
                    if (!write_all(peer, malformed, sizeof malformed)) return false;
                } else if (!write_all(peer, proof_refusal, sizeof proof_refusal)) return false;
                unsigned char byte;
                read_all(peer, &byte, 1);
                return true;
            }
            if (scenario == TestCase::fresh_refusal) {
                if (!write_all(peer, proof_refusal, sizeof proof_refusal)) return false;
                unsigned char byte;
                read_all(peer, &byte, 1);
                return true;
            }
            if (scenario == TestCase::single_refusal || scenario == TestCase::single_one_way_refusal) {
                const unsigned char unsupported[4] = {0x40, 0, 0, 0};
                if (!write_all(peer, unsupported, sizeof unsupported)) return false;
                unsigned char body[3];
                if (!read_all(peer, body, sizeof body)) return false;
                ++received;
                if (!write_all(peer, proof_refusal, sizeof proof_refusal)) return false;
                unsigned char byte;
                read_all(peer, &byte, 1);
                return true;
            }
            const unsigned char accept[4] = {session_flag, 0, 0, 0};
            if (!write_all(peer, accept, sizeof accept)) return false;
        }
        unsigned char body[3];
        if (!read_all(peer, body, sizeof body)) return false;
        ++received;
        if (i == 1 && scenario == TestCase::pooled_closing_open_error) {
            const unsigned char closing[4] = {0xff, 0xff, 0xff, 0xff};
            if (!write_all(peer, closing, sizeof closing)) return false;
            unsigned char byte; read_all(peer, &byte, 1); return true;
        }
        if (i == 1 && scenario == TestCase::write_error) {
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (!release.load() && std::chrono::steady_clock::now() < until)
                std::this_thread::yield();
            return true;
        }
        if (i == 1 && (scenario == TestCase::pooled_refusal || scenario == TestCase::pooled_one_way_refusal)) {
            if (!write_all(peer, proof_refusal, sizeof proof_refusal)) return false;
            unsigned char byte;
            read_all(peer, &byte, 1);
            return true;
        }
        const unsigned char response[4] = {static_cast<unsigned char>(i == 0 ? session_flag : 0), 0, 0, 3};
        if (!write_all(peer, response, sizeof response) || !write_all(peer, body, sizeof body)) return false;
        if (i == 1) {
            // Keep the Windows pipe alive until the client drains and closes.
            unsigned char byte;
            read_all(peer, &byte, 1);
        }
    }
    return true;
}
bool run_case(TestCase scenario) {
    const bool inject_error = scenario == TestCase::write_error;
    const bool later_open = scenario == TestCase::fallback_open_error || scenario == TestCase::closing_open_error ||
        scenario == TestCase::pooled_closing_open_error;
    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
        "-" + std::to_string(static_cast<int>(scenario));
#ifdef _WIN32
    const std::string endpoint = "\\\\.\\pipe\\oa-ipc-session-" + suffix;
    const std::wstring wide(endpoint.begin(), endpoint.end());
    auto listener = CreateNamedPipeW(wide.c_str(), PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, nullptr);
    if (listener == INVALID_HANDLE_VALUE) return 1;
#else
    const std::string endpoint = "/tmp/oa-ipc-session-" + suffix;
    const auto listener = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (listener < 0 || endpoint.size() >= sizeof addr.sun_path) return 1;
    std::memcpy(addr.sun_path, endpoint.c_str(), endpoint.size());
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof addr) || listen(listener, 1)) return 1;
#endif
    std::atomic<bool> served{false};
    std::atomic<int> received{0};
    std::atomic<bool> release{false};
    std::thread server([&] {
#ifdef _WIN32
        if (ConnectNamedPipe(listener, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED)
            served = serve_two(listener, received, release, scenario);
        DisconnectNamedPipe(listener);
#else
        const auto peer = accept(listener, nullptr, nullptr);
        if (peer >= 0) {
            served = serve_two(peer, received, release, scenario);
            close(peer);
        }
#endif
    });
    bool calls_ok = true;
    injected_writes = 0;
    retry_opens = 0;
    received_requests = &received;
    release_second = &release;
    if (later_open) abstraction::ipc_internal::session_test_open = first_open_then_error;
    if (direct_case(scenario)) {
        const auto payload = direct_payload(scenario);
        if (scenario == TestCase::direct_empty_error || scenario == TestCase::direct_zero_error)
            abstraction::ipc_internal::session_test_write = empty_header_then_error;
        try {
            auto transport = abstraction::ipc::FrameTransport(endpoint, 2000, 3).with_sessions(false);
            if (scenario == TestCase::direct_native) {
                oa_ipc_reply* reply = nullptr; size_t sent = 0, size = 0;
                const auto status = oa_ipc_session_call(endpoint.data(), endpoint.size(), 2000, nullptr, nullptr,
                    payload.data(), payload.size(), 3, OA_IPC_CALL_SINGLE_EXCHANGE, &reply, &sent);
                const auto* bytes = oa_ipc_reply_data(reply, &size);
                calls_ok = status == OA_IPC_OK && sent == payload.size() && size == payload.size() &&
                    bytes && !std::memcmp(bytes, payload.data(), size);
                oa_ipc_reply_release(reply);
            } else if (scenario == TestCase::direct_one_way_refusal || scenario == TestCase::direct_one_way_eof) {
                transport.write_frame(payload);
                calls_ok = scenario == TestCase::direct_one_way_eof;
            } else {
                const auto reply = transport.exchange_frame(payload);
                calls_ok = (scenario == TestCase::direct_echo || scenario == TestCase::direct_empty ||
                    scenario == TestCase::direct_binary) && reply == payload;
            }
        } catch (const abstraction::ipc::FrameError& error) {
            if (scenario == TestCase::direct_refusal || scenario == TestCase::direct_one_way_refusal)
                calls_ok = error.status == abstraction::ipc::Status::ProofUnavailable &&
                    std::string(error.what()).find("frame proof unavailable") != std::string::npos;
            else if (scenario == TestCase::direct_empty_error || scenario == TestCase::direct_zero_error)
                calls_ok = !dynamic_cast<const abstraction::ipc::detail::PreSendFrameError*>(&error) &&
                    std::string(error.what()).find("may have reached") != std::string::npos;
            else if (scenario == TestCase::direct_oversize)
                calls_ok = error.status == abstraction::ipc::Status::InvalidArgument;
            else
                calls_ok = error.status != abstraction::ipc::Status::ProofUnavailable;
        }
    } else for (const char* request : {"one", "two"}) {
        if ((scenario == TestCase::fresh_refusal || scenario == TestCase::single_refusal ||
             scenario == TestCase::single_one_way_refusal || scenario == TestCase::fallback_open_error ||
             scenario == TestCase::closing_open_error) && std::strcmp(request, "two") == 0) break;
        if (inject_error && std::strcmp(request, "two") == 0) {
            abstraction::ipc_internal::session_test_write = full_write_then_error;
            abstraction::ipc_internal::session_test_open = refuse_retry_open;
        }
        oa_ipc_reply* reply = nullptr;
        size_t sent = 0;
        const auto status = oa_ipc_session_call(endpoint.c_str(), endpoint.size(), 2000,
            nullptr, nullptr, request, 3, 3,
            (((scenario == TestCase::pooled_one_way_refusal && std::strcmp(request, "two") == 0) ||
                scenario == TestCase::single_one_way_refusal) ? OA_IPC_CALL_ONE_WAY : 0) |
                (later_open ? OA_IPC_CALL_REPORT_OPEN_FAILURE : 0),
            &reply, &sent);
        size_t length = 0;
        const auto* bytes = oa_ipc_reply_data(reply, &length);
        const bool expected_error = (inject_error && std::strcmp(request, "two") == 0) ||
            (later_open && (scenario != TestCase::pooled_closing_open_error || std::strcmp(request, "two") == 0));
        const bool expected_refusal = scenario == TestCase::fresh_refusal ||
            scenario == TestCase::single_refusal || scenario == TestCase::single_one_way_refusal ||
            ((scenario == TestCase::pooled_refusal || scenario == TestCase::pooled_one_way_refusal) &&
             std::strcmp(request, "two") == 0);
        if ((expected_error && (status != OA_IPC_IO_ERROR || sent != (later_open ? 0u : 3u) || reply != nullptr)) ||
            (expected_refusal && (status != OA_IPC_PROOF_UNAVAILABLE ||
                sent != (scenario == TestCase::fresh_refusal ? 0u : 3u) || reply != nullptr)) ||
            (!expected_error && !expected_refusal && (status != OA_IPC_OK || sent != 3 || length != 3 ||
            !bytes || std::memcmp(bytes, request, 3)))) {
            std::fprintf(stderr, "session call %s: status %d, sent %zu, reply %zu\n",
                request, static_cast<int>(status), sent, length);
            calls_ok = false;
        }
        oa_ipc_reply_release(reply);
        if (!calls_ok) break;
    }
    abstraction::ipc_internal::session_test_write = nullptr;
    abstraction::ipc_internal::session_test_open = nullptr;
    server.join();
#ifdef _WIN32
    CloseHandle(listener);
#else
    close(listener);
    unlink(endpoint.c_str());
#endif
    if (inject_error && (injected_writes != 1 || retry_opens != 0)) {
        std::fprintf(stderr, "complete write error: %d writes, %d retry opens\n",
            injected_writes.load(), retry_opens.load());
        calls_ok = false;
    }
    if ((scenario == TestCase::direct_empty_error || scenario == TestCase::direct_zero_error) && injected_writes != 1) calls_ok = false;
    if (later_open && retry_opens != 2) calls_ok = false;
    const int want_received = scenario == TestCase::fresh_refusal || scenario == TestCase::fallback_open_error ||
        scenario == TestCase::closing_open_error ? 0 :
        (scenario == TestCase::single_refusal || scenario == TestCase::single_one_way_refusal ||
         direct_case(scenario) ? 1 : 2);
    return calls_ok && served && received == want_received;
}

enum class EarlyControl { valid, partial, malformed, other, eof, cancelled };
enum class EarlyStage { body, header, header_direct, header_declined, header_unsupported,
                        declined_body, unsupported_body };
std::atomic<bool>* early_ready = nullptr;
bool early_pooled = false;
bool early_cancelled = false;
EarlyStage early_stage = EarlyStage::body;
std::atomic<int> early_writes{0};
oa_ipc_status fail_after_early_control(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
    const bool header_write = early_stage == EarlyStage::header || early_stage == EarlyStage::header_direct ||
        early_stage == EarlyStage::header_declined || early_stage == EarlyStage::header_unsupported;
    const size_t intercepted = header_write ? 4 : early_pooled ? 7 : 3;
    if (length != intercepted)
        return oa_ipc_write(c, bytes, length, moved);
    ++early_writes;
    *moved = 0;
    if (early_pooled || header_write) {
        const auto status = oa_ipc_write(c, bytes, 4, moved);
        if (status != OA_IPC_OK) return status;
    }
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!early_ready->load() && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    return early_cancelled ? OA_IPC_CANCELLED : OA_IPC_IO_ERROR;
}
bool run_early_case(bool pooled, bool one_way, EarlyControl kind, EarlyStage stage = EarlyStage::body) {
    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
        "-early-" + std::to_string(static_cast<int>(kind));
#ifdef _WIN32
    const std::string endpoint = "\\\\.\\pipe\\oa-ipc-session-" + suffix;
    const std::wstring wide(endpoint.begin(), endpoint.end());
    auto listener = CreateNamedPipeW(wide.c_str(), PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, nullptr);
    if (listener == INVALID_HANDLE_VALUE) return false;
#else
    const std::string endpoint = "/tmp/oa-ipc-session-" + suffix;
    const auto listener = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (listener < 0 || endpoint.size() >= sizeof addr.sun_path) return false;
    std::memcpy(addr.sun_path, endpoint.c_str(), endpoint.size());
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof addr) || listen(listener, 1)) return false;
#endif
    std::atomic<bool> ready{false};
    std::atomic<bool> served{false};
    std::thread server([&] {
#ifdef _WIN32
        const auto peer = listener;
        if (!(ConnectNamedPipe(listener, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED)) return;
#else
        const auto peer = accept(listener, nullptr, nullptr);
        if (peer < 0) return;
#endif
        bool ok = true;
        if (pooled) {
            unsigned char first[4];
            unsigned char body[3];
            const unsigned char accept[4] = {session_flag, 0, 0, 0};
            const unsigned char answer[7] = {session_flag, 0, 0, 3, 'o', 'n', 'e'};
            ok = read_all(peer, first, sizeof first) && write_all(peer, accept, sizeof accept) &&
                read_all(peer, body, sizeof body) && write_all(peer, answer, sizeof answer);
        }
        unsigned char header[4];
        ok = ok && read_all(peer, header, sizeof header) && header[0] == (one_way ? 0xC0 : session_flag) &&
            header[1] == 0 && header[2] == 0 && header[3] == 3;
        if (ok && !pooled && stage != EarlyStage::header_direct) {
            const unsigned char answer[4] = {
                static_cast<unsigned char>(stage == EarlyStage::declined_body ||
                    stage == EarlyStage::header_declined ? 0 :
                    stage == EarlyStage::unsupported_body || stage == EarlyStage::header_unsupported ?
                    0x40 : session_flag), 0, 0, 0};
            ok = write_all(peer, answer, sizeof answer);
        }
        if (ok && kind != EarlyControl::eof) {
            unsigned char control[6];
            std::memcpy(control, proof_refusal, sizeof control);
            if (kind == EarlyControl::malformed) control[4] = 6;
            if (kind == EarlyControl::other) control[0] = 0x80;
            ok = write_all(peer, control, kind == EarlyControl::partial ? 5 : sizeof control);
        }
        served = ok;
        ready = true;
        if (kind != EarlyControl::eof && kind != EarlyControl::partial) {
            unsigned char byte;
            read_all(peer, &byte, 1); // retain queued control until the client closes
        }
#ifdef _WIN32
        DisconnectNamedPipe(peer);
#else
        close(peer);
#endif
    });
    early_ready = &ready;
    early_pooled = pooled;
    early_cancelled = kind == EarlyControl::cancelled;
    early_stage = stage;
    early_writes = 0;
    retry_opens = 0;
    bool calls_ok = true;
    if (pooled) {
        oa_ipc_reply* first = nullptr;
        size_t sent = 0;
        const auto status = oa_ipc_session_call(endpoint.data(), endpoint.size(), 2000,
            nullptr, nullptr, "one", 3, 3, 0, &first, &sent);
        size_t size = 0;
        const auto* bytes = oa_ipc_reply_data(first, &size);
        calls_ok = status == OA_IPC_OK && sent == 3 && size == 3 && bytes && !std::memcmp(bytes, "one", 3);
        oa_ipc_reply_release(first);
    }
    abstraction::ipc_internal::session_test_write = fail_after_early_control;
    oa_ipc_reply* reply = nullptr;
    size_t sent = 0;
    const auto status = oa_ipc_session_call(endpoint.data(), endpoint.size(), 250,
        nullptr, nullptr, "two", 3, 3, one_way ? OA_IPC_CALL_ONE_WAY : 0, &reply, &sent);
    abstraction::ipc_internal::session_test_write = nullptr;
    const auto expected = kind == EarlyControl::valid ? OA_IPC_PROOF_UNAVAILABLE :
        kind == EarlyControl::cancelled ? OA_IPC_CANCELLED : OA_IPC_IO_ERROR;
    calls_ok = calls_ok && status == expected && reply == nullptr && sent == 0 && early_writes == 1;
    oa_ipc_reply_release(reply);
    server.join();
#ifdef _WIN32
    CloseHandle(listener);
#else
    close(listener);
    unlink(endpoint.c_str());
#endif
    if (!calls_ok || !served) std::fprintf(stderr, "early refusal: pooled %d one-way %d kind %d stage %d status %d sent %zu writes %d served %d\n",
        pooled, one_way, static_cast<int>(kind), static_cast<int>(stage), static_cast<int>(status), sent, early_writes.load(), served.load());
    return calls_ok && served;
}
#ifndef _WIN32
std::atomic<bool>* real_close_ready = nullptr;
std::atomic<int> real_write_status{OA_IPC_OK};
bool real_pooled = false;
oa_ipc_status write_after_real_close(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
    const size_t body_length = 2 * 1024 * 1024;
    if (length != body_length + (real_pooled ? 4 : 0)) return oa_ipc_write(c, bytes, length, moved);
    if (real_pooled) {
        const auto status = oa_ipc_write(c, bytes, 4, moved);
        if (status != OA_IPC_OK) return status;
    }
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!real_close_ready->load() && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    size_t body_moved = 0;
    const auto status = oa_ipc_write(c, bytes + (real_pooled ? 4 : 0), body_length, &body_moved);
    *moved = body_moved + (real_pooled ? 4 : 0);
    real_write_status = status;
    return status;
}
bool run_real_early_linux(bool pooled, bool one_way) {
    const std::string endpoint = "/tmp/oa-ipc-real-early-" + std::to_string(getpid()) +
        (pooled ? "-pooled" : "-fresh") + (one_way ? "-one" : "-exchange");
    const auto listener = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (listener < 0 || endpoint.size() >= sizeof addr.sun_path) return false;
    std::memcpy(addr.sun_path, endpoint.c_str(), endpoint.size());
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof addr) || listen(listener, 1)) return false;
    std::atomic<bool> ready{false};
    std::atomic<bool> served{false};
    std::thread server([&] {
        const auto peer = accept(listener, nullptr, nullptr);
        if (peer < 0) return;
        bool first_ok = true;
        if (pooled) {
            unsigned char first[4], body[3];
            const unsigned char accept_word[4] = {session_flag, 0, 0, 0};
            const unsigned char answer[7] = {session_flag, 0, 0, 3, 'o', 'n', 'e'};
            first_ok = read_all(peer, first, sizeof first) &&
                write_all(peer, accept_word, sizeof accept_word) &&
                read_all(peer, body, sizeof body) && write_all(peer, answer, sizeof answer);
        }
        unsigned char header[4];
        const unsigned char accept_word[4] = {session_flag, 0, 0, 0};
        served = first_ok && read_all(peer, header, sizeof header) &&
            header[0] == (one_way ? 0xC0 : session_flag) &&
            (pooled || write_all(peer, accept_word, sizeof accept_word)) &&
            write_all(peer, proof_refusal, sizeof proof_refusal);
        close(peer);
        ready = true;
    });
    real_close_ready = &ready;
    real_write_status = OA_IPC_OK;
    real_pooled = pooled;
    bool first_ok = true;
    if (pooled) {
        oa_ipc_reply* first = nullptr;
        size_t first_sent = 0;
        const auto first_status = oa_ipc_session_call(endpoint.data(), endpoint.size(), 2000,
            nullptr, nullptr, "one", 3, 3, 0, &first, &first_sent);
        size_t first_size = 0;
        const auto* bytes = oa_ipc_reply_data(first, &first_size);
        first_ok = first_status == OA_IPC_OK && first_sent == 3 && first_size == 3 &&
            bytes && !std::memcmp(bytes, "one", 3);
        oa_ipc_reply_release(first);
    }
    abstraction::ipc_internal::session_test_write = write_after_real_close;
    std::string body(2 * 1024 * 1024, 'x');
    oa_ipc_reply* reply = nullptr;
    size_t sent = 0;
    const auto status = oa_ipc_session_call(endpoint.data(), endpoint.size(), 2000,
        nullptr, nullptr, body.data(), body.size(), 1, one_way ? OA_IPC_CALL_ONE_WAY : 0,
        &reply, &sent);
    abstraction::ipc_internal::session_test_write = nullptr;
    oa_ipc_reply_release(reply);
    server.join();
    close(listener);
    unlink(endpoint.c_str());
    const bool ok = first_ok && served && real_write_status != OA_IPC_OK &&
        status == OA_IPC_PROOF_UNAVAILABLE && !reply;
    if (!ok) std::fprintf(stderr, "real early Linux: pooled %d one-way %d write %d result %d sent %zu served %d\n",
        pooled, one_way, real_write_status.load(), static_cast<int>(status), sent, served.load());
    return ok;
}
#endif
using TimedClock = std::chrono::steady_clock;
namespace stream_detail = abstraction::local_stream::detail;
constexpr uint32_t timed_call_ms = 2000;
constexpr auto timed_peer_budget = std::chrono::seconds(3);
#ifdef _WIN32
using TimedPeerHandle = HANDLE;
#else
using TimedPeerHandle = int;
#endif

struct TimedPeer {
    TimedPeerHandle handle;
    TimedClock::time_point deadline;

    bool read(unsigned char* bytes, size_t length) const {
        return transfer(bytes, length, false) == IO::complete;
    }
    bool write(const unsigned char* bytes, size_t length) const {
        return transfer(const_cast<unsigned char*>(bytes), length, true) == IO::complete;
    }
    bool closed() const {
        unsigned char byte;
        return transfer(&byte, 1, false) == IO::closed;
    }

private:
    enum class IO { complete, closed, failed };

    IO transfer(unsigned char* bytes, size_t length, bool writing) const {
        size_t used = 0;
        while (used < length) {
            if (TimedClock::now() >= deadline) return IO::failed;
#ifdef _WIN32
            DWORD moved = 0;
            const auto count = static_cast<DWORD>(length - used);
            const bool ok = writing
                ? stream_detail::overlapped_io(&::WriteFile, handle, bytes + used, count, deadline, &moved, nullptr)
                : stream_detail::overlapped_io(&::ReadFile, handle, bytes + used, count, deadline, &moved, nullptr);
            if (!ok) {
                const auto error = GetLastError();
                if (!writing && !used && (error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ||
                    error == ERROR_PIPE_NOT_CONNECTED)) return IO::closed;
                return IO::failed;
            }
#else
            if (!stream_detail::wait_ready(handle, writing ? POLLOUT : POLLIN, deadline, nullptr)) return IO::failed;
            const auto moved = writing ? send(handle, bytes + used, length - used, stream_detail::kSendFlags)
                : recv(handle, bytes + used, length - used, 0);
            if (moved < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (moved == 0 && !writing && !used) return IO::closed;
#endif
            if (moved <= 0) return IO::failed;
            used += static_cast<size_t>(moved);
        }
        return IO::complete;
    }
};

enum class TimedCase { pooled, repeat, old_peer, no_capability, declined, single_peer, one_way,
    direct, callback_error, oversized_frame, partial_write, full_write_error, no_budget, cancel_unbudgeted,
    signed_configuration };

uint32_t read_word(const TimedPeer& peer) {
    unsigned char bytes[4];
    if (!peer.read(bytes, 4)) return 0xffffffffu;
    return (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) | (uint32_t(bytes[2]) << 8) | bytes[3];
}

bool write_word(const TimedPeer& peer, uint32_t word) {
    const unsigned char bytes[] = {static_cast<unsigned char>(word >> 24), static_cast<unsigned char>(word >> 16),
        static_cast<unsigned char>(word >> 8), static_cast<unsigned char>(word)};
    return peer.write(bytes, 4);
}

bool timed_request(const TimedPeer& peer, bool session, bool rebuilt, std::string& body) {
    const auto word = read_word(peer);
    const auto length = word & 0x3fffffffu;
    if (length > 128 || (word >> 30) != (session ? 2u : 0u)) return false;
    body.resize(length);
    if (!peer.read(reinterpret_cast<unsigned char*>(body.data()), length)) return false;
    return rebuilt ? body.compare(0, 14, "{\"timeout_ms\":") == 0 : body == "one";
}

bool timed_echo(const TimedPeer& peer, const std::string& body, bool keep) {
    if (!write_word(peer, (keep ? 0x80000000u : 0) | static_cast<uint32_t>(body.size())) ||
        !peer.write(reinterpret_cast<const unsigned char*>(body.data()), body.size())) return false;
    return keep || peer.closed();
}

bool timed_peer(const TimedPeer& peer, TimedCase scenario, int connection, oa_ipc_cancellation* cancellation) {
    const bool old_plain = scenario == TimedCase::old_peer && (connection == 1 || connection == 2);
    const bool direct = scenario == TimedCase::direct;
    const bool one_way = scenario == TimedCase::one_way;
    const auto first = read_word(peer);
    uint32_t expected = 0xbfffffffu;
    if (old_plain) expected = 0x80000003u;
    if (direct) expected = 3;
    if (one_way) expected = 0xc0000003u;
    if (first != expected) return false;
    if (scenario == TimedCase::old_peer && connection == 0) {
        return write_word(peer, 0x80000000u) && peer.closed();
    }
    if (old_plain || direct || one_way) {
        unsigned char original[3];
        if ((!direct && !write_word(peer, 0x80000000u)) ||
            !peer.read(original, 3) || std::memcmp(original, "one", 3)) return false;
        return timed_echo(peer, one_way ? "" : "one", false);
    }
    auto answer = 0xa0000201u;
    if (scenario == TimedCase::no_capability) answer = 0xa0000200u;
    if (scenario == TimedCase::declined) answer = 0x20000001u;
    if (scenario == TimedCase::single_peer) answer = 0x60000001u;
    if (!write_word(peer, answer)) return false;
    if (scenario == TimedCase::callback_error || scenario == TimedCase::oversized_frame) return peer.closed();
    if (scenario == TimedCase::partial_write) {
        const auto header = read_word(peer);
        unsigned char prefix[2];
        return (header >> 30) == 2 && (header & 0x3fffffffu) > 3 &&
            peer.read(prefix, 2) && !std::memcmp(prefix, "{\"", 2) && peer.closed();
    }
    const bool session = scenario != TimedCase::declined && scenario != TimedCase::single_peer;
    std::string body;
    const bool rebuilt = scenario != TimedCase::no_capability && scenario != TimedCase::no_budget &&
        scenario != TimedCase::cancel_unbudgeted;
    if (!timed_request(peer, session, rebuilt, body)) return false;
    if (scenario == TimedCase::cancel_unbudgeted) {
        oa_ipc_cancellation_signal(cancellation);
        return peer.closed();
    }
    if (scenario == TimedCase::full_write_error) return peer.closed();
    if (scenario == TimedCase::repeat && connection == 0) {
        // Cross at least one millisecond boundary within the same call.
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        return write_word(peer, 0xffffffffu) && peer.closed();
    }
    if (scenario == TimedCase::pooled) {
        return timed_echo(peer, body, true) && timed_request(peer, true, true, body) && timed_echo(peer, body, false);
    }
    return timed_echo(peer, body, false);
}

struct RetimeRecord {
    std::deque<std::string> frames;
    std::vector<uint32_t> remainders;
    oa_ipc_status failure = OA_IPC_OK;
    bool oversized = false;
};

oa_ipc_status rebuild_test_frame(void* opaque, uint32_t remaining, const void** frame, size_t* length) {
    auto& record = *static_cast<RetimeRecord*>(opaque);
    record.remainders.push_back(remaining);
    if (record.failure != OA_IPC_OK) return record.failure;
    const auto& text = record.frames.emplace_back("{\"timeout_ms\":" + std::to_string(remaining) + "}");
    *frame = text.data();
    *length = record.oversized ? 0x3fffffffu : text.size();
    return OA_IPC_OK;
}

TimedClock::time_point peer_memory_time;
TimedClock::time_point test_peer_memory_time() { return peer_memory_time; }
bool inject_timed_partial;

oa_ipc_status timed_write_then_error(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
    const auto count = inject_timed_partial && length > 4 ? 6 : length;
    const auto status = oa_ipc_write(c, bytes, count, moved);
    return status == OA_IPC_OK && length > 4 ? OA_IPC_IO_ERROR : status;
}

#ifndef _WIN32
bool timed_nonblocking(int fd) {
    const auto flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

bool signed_configured_budget(const std::string& endpoint) {
    namespace ipc = abstraction::ipc;
    const auto outside = static_cast<int64_t>(UINT32_MAX) + 1;
    try {
        ipc::FrameTransport too_large(endpoint, outside);
        return false;
    } catch (const ipc::FrameError& error) {
        if (error.status != ipc::Status::InvalidArgument) return false;
    }

    auto expired = ipc::FrameTransport(endpoint, -1).with_sessions();
    try {
        expired.exchange_frame("one");
        return false;
    } catch (const ipc::FrameError& error) {
        if (error.status != ipc::Status::Timeout) return false;
    }

    // The listener's first request must be this scoped call. It rejects a
    // connection made by an expired configuration before this call begins.
    auto scoped = expired.with_call_deadline(TimedClock::now() + std::chrono::milliseconds(timed_call_ms));
    uint32_t remaining = 0;
    std::string rebuilt;
    try {
        const auto reply = ipc::detail::GeneratedFrameCall::exchange(scoped, "one", [&](uint32_t ms, std::string& frame) {
            remaining = ms;
            rebuilt = "{\"timeout_ms\":" + std::to_string(ms) + "}";
            frame = rebuilt;
        });
        return remaining > 0 && remaining < timed_call_ms && reply == rebuilt;
    } catch (const ipc::FrameError&) {
        return false;
    }
}

bool run_timed_case(TimedCase scenario) {
    oa_ipc_cancellation* signal = nullptr;
    if (scenario == TimedCase::cancel_unbudgeted && oa_ipc_cancellation_create(&signal) != OA_IPC_OK)
        return false;
    std::unique_ptr<oa_ipc_cancellation, decltype(&oa_ipc_cancellation_release)> cancellation(signal, oa_ipc_cancellation_release);
    const auto suffix = std::to_string(TimedClock::now().time_since_epoch().count()) +
        "-" + std::to_string(static_cast<int>(scenario));
#ifdef _WIN32
    const std::string endpoint = "\\\\.\\pipe\\oa-ipc-timed-" + suffix;
    const std::wstring wide(endpoint.begin(), endpoint.end());
    const auto listener = CreateNamedPipeW(wide.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT,
        1, 4096, 4096, 0, nullptr);
    if (listener == INVALID_HANDLE_VALUE) return false;
#else
    const std::string endpoint = "/tmp/oa-ipc-timed-" + suffix;
    const auto listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) return false;
    if (!timed_nonblocking(listener)) { close(listener); return false; }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, endpoint.c_str(), endpoint.size());
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof addr)) { close(listener); return false; }
    if (listen(listener, 1)) { close(listener); unlink(endpoint.c_str()); return false; }
#endif
    const int connections = scenario == TimedCase::old_peer ? 4 : scenario == TimedCase::repeat ? 2 : 1;
    bool served = false;
    const auto deadline = TimedClock::now() + timed_peer_budget;
    std::thread server([&] {
        for (int i = 0; i < connections; ++i) {
#ifdef _WIN32
            const auto connect = [](HANDLE pipe, void*, DWORD, DWORD*, OVERLAPPED* pending) {
                return ConnectNamedPipe(pipe, pending) || GetLastError() == ERROR_PIPE_CONNECTED;
            };
            DWORD moved = 0;
            if (!stream_detail::overlapped_io(connect, listener, nullptr, 0, deadline, &moved, nullptr)) return;
            const bool ok = timed_peer({listener, deadline}, scenario, i, signal);
            DisconnectNamedPipe(listener);
#else
            if (!stream_detail::wait_ready(listener, POLLIN, deadline, nullptr)) return;
            const auto peer = accept(listener, nullptr, nullptr);
            if (peer < 0) return;
            stream_detail::suppress_sigpipe(peer);
            const bool ok = timed_nonblocking(peer) && timed_peer({peer, deadline}, scenario, i, signal);
            close(peer);
#endif
            if (!ok) return;
        }
        served = true;
    });
    peer_memory_time = TimedClock::now();
    abstraction::ipc_internal::session_test_now = test_peer_memory_time;
    if (scenario == TimedCase::partial_write || scenario == TimedCase::full_write_error) {
        inject_timed_partial = scenario == TimedCase::partial_write;
        abstraction::ipc_internal::session_test_write = timed_write_then_error;
    }
    RetimeRecord record;
    if (scenario == TimedCase::callback_error) record.failure = OA_IPC_NO_MEMORY;
    record.oversized = scenario == TimedCase::oversized_frame;
    const bool signed_case = scenario == TimedCase::signed_configuration;
    bool calls_ok = !signed_case || signed_configured_budget(endpoint);
    const int calls = signed_case ? 0 : scenario == TimedCase::old_peer ? 3 : scenario == TimedCase::pooled ? 2 : 1;
    for (int i = 0; i < calls && calls_ok; ++i) {
        if (scenario == TimedCase::old_peer && i > 0) peer_memory_time += std::chrono::seconds(i == 1 ? 29 : 1);
        const auto count_before = record.remainders.size();
        const uint32_t flags = scenario == TimedCase::direct ? OA_IPC_CALL_SINGLE_EXCHANGE :
            scenario == TimedCase::one_way ? OA_IPC_CALL_ONE_WAY : 0;
        oa_ipc_reply* reply = nullptr;
        size_t sent = 99, reply_size = 0;
        const auto budget = scenario == TimedCase::no_budget || scenario == TimedCase::cancel_unbudgeted ?
            OA_IPC_NO_BUDGET : timed_call_ms;
        const auto status = oa_ipc_session_call_timed(endpoint.data(), endpoint.size(), budget, signal, nullptr,
            "one", 3, 128, flags, rebuild_test_frame, &record, &reply, &sent);
        const size_t count = record.remainders.size() - count_before;
        const auto* bytes = oa_ipc_reply_data(reply, &reply_size);
        const std::string result(bytes ? reinterpret_cast<const char*>(bytes) : "", reply_size);
        const auto expected = count > 0 && !record.frames.empty() ? record.frames.back() : std::string("one");
        const size_t expected_count = scenario == TimedCase::repeat ? 2 :
            scenario == TimedCase::pooled || scenario == TimedCase::declined || scenario == TimedCase::single_peer ||
            scenario == TimedCase::callback_error || scenario == TimedCase::oversized_frame ||
            scenario == TimedCase::partial_write || scenario == TimedCase::full_write_error ||
            (scenario == TimedCase::old_peer && i == 2) ? 1 : 0;
        calls_ok = calls_ok && count == expected_count;
        if (scenario == TimedCase::callback_error)
            calls_ok = calls_ok && status == OA_IPC_NO_MEMORY && sent == 0 && !reply;
        else if (scenario == TimedCase::cancel_unbudgeted)
            calls_ok = calls_ok && status == OA_IPC_CANCELLED && !reply;
        else if (scenario == TimedCase::oversized_frame)
            calls_ok = calls_ok && status == OA_IPC_INVALID_ARGUMENT && sent == 0 && !reply;
        else if (scenario == TimedCase::partial_write || scenario == TimedCase::full_write_error)
            calls_ok = calls_ok && status == OA_IPC_IO_ERROR && !reply &&
                sent == (scenario == TimedCase::partial_write ? 2 : expected.size());
        else
            calls_ok = calls_ok && status == OA_IPC_OK && sent == expected.size() &&
                (flags == OA_IPC_CALL_ONE_WAY ? !reply : result == expected);
        oa_ipc_reply_release(reply);
    }
    abstraction::ipc_internal::session_test_now = nullptr;
    abstraction::ipc_internal::session_test_write = nullptr;
    server.join();
#ifdef _WIN32
    CloseHandle(listener);
#else
    close(listener);
    unlink(endpoint.c_str());
#endif
    for (auto remainder : record.remainders) calls_ok = calls_ok && remainder > 0 && remainder < timed_call_ms;
    if (scenario == TimedCase::repeat && record.remainders.size() == 2)
        calls_ok = calls_ok && record.remainders[1] < record.remainders[0];
    if (!calls_ok || !served)
        std::fprintf(stderr, "timed session case %d: calls %d, peer %d\n", static_cast<int>(scenario), calls_ok, served);
    return calls_ok && served;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 5 && std::string(argv[1]) == "budget-vector") {
        namespace ipc = abstraction::ipc;
        auto client = ipc::FrameTransport(argv[2], static_cast<uint32_t>(std::stoul(argv[3]))).with_sessions();
        const auto started = ipc::Clock::now();
        if (std::string(argv[4]) != "none")
            client = client.with_call_deadline(started + std::chrono::milliseconds(std::stoll(argv[4])));
        try {
            auto reply = ipc::detail::GeneratedFrameCall::exchange(client, "{}", [](uint32_t remaining, std::string& frame) {
                frame = "{\"timeout_ms\":" + std::to_string(remaining) + "}";
            });
            std::printf("reply %s\n", reply.c_str());
            return 0;
        } catch (const ipc::FrameError& error) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(ipc::Clock::now() - started);
            std::printf("error %d %lld\n", static_cast<int>(error.status), static_cast<long long>(elapsed.count()));
            return 0;
        }
    }
    if (argc != 1) return 1;
    if (oa_ipc_version() != 1 || !(oa_ipc_features() & OA_IPC_FEATURE_CALLER_BUDGET)) return 1;
    oa_ipc_connection* expired = nullptr;
    if (oa_ipc_open("x", 1, 0, &expired) != OA_IPC_TIMEOUT || expired) return 1;
    if (!(oa_ipc_features() & OA_IPC_FEATURE_TIMED_CALL)) return 1;
    for (auto scenario : {TimedCase::pooled, TimedCase::repeat, TimedCase::old_peer, TimedCase::no_capability,
            TimedCase::declined, TimedCase::single_peer, TimedCase::one_way, TimedCase::direct,
            TimedCase::callback_error, TimedCase::oversized_frame, TimedCase::partial_write,
            TimedCase::full_write_error, TimedCase::no_budget, TimedCase::cancel_unbudgeted, TimedCase::signed_configuration})
        if (!run_timed_case(scenario)) return 1;
    if (!(oa_ipc_features() & OA_IPC_FEATURE_SINGLE_EXCHANGE)) return 1;
    if (!(oa_ipc_features() & OA_IPC_FEATURE_OPEN_FAILURE) || !initial_open_classification()) return 1;
    oa_ipc_reply* oversized_reply = nullptr;
    size_t oversized_sent = 0;
    const char byte = 'x';
    if (oa_ipc_session_call("x", 1, 100, nullptr, nullptr, &byte, size_t(0x40000000u), 1,
            0, &oversized_reply, &oversized_sent) != OA_IPC_INVALID_ARGUMENT || oversized_reply || oversized_sent)
        return 1;
    if (oa_ipc_session_call("x", 1, 100, nullptr, nullptr, &byte, 1, 1,
            16, &oversized_reply, &oversized_sent) != OA_IPC_INVALID_ARGUMENT || oversized_reply || oversized_sent)
        return 1;
    return run_case(TestCase::ordinary) && run_case(TestCase::write_error) &&
        run_case(TestCase::fresh_refusal) && run_case(TestCase::pooled_refusal) &&
        run_case(TestCase::pooled_one_way_refusal) && run_case(TestCase::single_refusal) &&
        run_case(TestCase::single_one_way_refusal) && run_case(TestCase::direct_refusal) &&
        run_case(TestCase::direct_one_way_refusal) && run_case(TestCase::direct_malformed) &&
        run_case(TestCase::direct_truncated) && run_case(TestCase::direct_old_eof) &&
        run_case(TestCase::direct_oversize) &&
        run_case(TestCase::direct_echo) && run_case(TestCase::direct_empty) &&
        run_case(TestCase::direct_binary) && run_case(TestCase::direct_one_way_eof) &&
        run_case(TestCase::direct_native) && run_case(TestCase::direct_empty_error) &&
        run_case(TestCase::direct_zero_error) &&
        run_case(TestCase::fallback_open_error) && run_case(TestCase::closing_open_error) &&
        run_case(TestCase::pooled_closing_open_error) &&
        run_early_case(false, false, EarlyControl::valid) &&
        run_early_case(false, true, EarlyControl::valid) &&
        run_early_case(false, false, EarlyControl::valid, EarlyStage::header) &&
        run_early_case(false, true, EarlyControl::valid, EarlyStage::header) &&
        run_early_case(false, false, EarlyControl::valid, EarlyStage::header_direct) &&
        run_early_case(false, false, EarlyControl::valid, EarlyStage::header_declined) &&
        run_early_case(false, true, EarlyControl::valid, EarlyStage::header_unsupported) &&
        run_early_case(false, false, EarlyControl::partial, EarlyStage::header) &&
        run_early_case(false, false, EarlyControl::valid, EarlyStage::declined_body) &&
        run_early_case(false, true, EarlyControl::valid, EarlyStage::declined_body) &&
        run_early_case(false, false, EarlyControl::malformed, EarlyStage::declined_body) &&
        run_early_case(false, false, EarlyControl::valid, EarlyStage::unsupported_body) &&
        run_early_case(false, true, EarlyControl::valid, EarlyStage::unsupported_body) &&
        run_early_case(true, false, EarlyControl::valid) &&
        run_early_case(true, true, EarlyControl::valid) &&
        run_early_case(true, false, EarlyControl::partial) &&
        run_early_case(true, false, EarlyControl::malformed) &&
        run_early_case(true, false, EarlyControl::other) &&
        run_early_case(true, false, EarlyControl::eof) &&
        run_early_case(true, false, EarlyControl::cancelled)
#ifndef _WIN32
        && run_real_early_linux(false, false) && run_real_early_linux(false, true) &&
        run_real_early_linux(true, false) && run_real_early_linux(true, true)
#endif
        ? 0 : 1;
}
