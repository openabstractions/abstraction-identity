// Run against an isolated Go XPC echo listener: SERVICE PROGRAM UID.
#include <abstraction/ipc/frame.hpp>
#include <iostream>
#include <stdexcept>

using namespace abstraction::ipc;

static void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

static oa_ipc_status reject_retime(void* called, uint32_t, const void**, size_t*) {
    *static_cast<bool*>(called) = true;
    return OA_IPC_INTERNAL_ERROR;
}

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: ipc_xpc_client SERVICE PROGRAM UID\n";
        return 2;
    }
    try {
        const std::string endpoint = std::string("xpc:") + argv[1];
        const ServerExpectation server{OA_IPC_PRINCIPAL_POSIX_UID, argv[3], argv[2]};
        auto transport = FrameTransport(endpoint, 5000).with_server_expectation(server);
        for (const auto& request : {std::string(), std::string("native-xpc-echo"), std::string(128 * 1024, 'x')}) {
            require(transport.exchange_frame(request) == request, "XPC echo payload mismatch");
        }
        bool retimed = false;
        const oa_ipc_server_expectation expected{sizeof(oa_ipc_server_expectation), 1, server.principal_kind, 0,
            server.principal.data(), server.principal.size(), server.program.data(), server.program.size()};
        const std::string plain = "native-xpc-echo";
        oa_ipc_reply* raw = nullptr;
        size_t sent = 0, received = 0;
        const auto status = oa_ipc_session_call_timed(endpoint.data(), endpoint.size(), 5000, nullptr, &expected,
            plain.data(), plain.size(), 128, 0, reject_retime, &retimed, &raw, &sent);
        std::unique_ptr<oa_ipc_reply, decltype(&oa_ipc_reply_release)> reply(raw, oa_ipc_reply_release);
        const auto* bytes = oa_ipc_reply_data(raw, &received);
        require(status == OA_IPC_OK && !retimed && sent == plain.size() && received == plain.size() &&
            bytes && plain.compare(0, plain.size(), reinterpret_cast<const char*>(bytes), received) == 0,
            "XPC timed entry must preserve the plain frame");
        transport.write_frame("one-way");
        CancellationSource cancelled;
        cancelled.cancel();
        try {
            transport.with_cancellation(cancelled.token()).exchange_frame("must-not-dispatch");
            throw std::runtime_error("cancelled request sent");
        } catch (const FrameError& error) {
            require(error.status == Status::Cancelled, "cancelled request lost typed error");
        }
        auto small = FrameTransport(endpoint, 5000, 8).with_server_expectation(server);
        try {
            small.exchange_frame(std::string(9, 'x'));
            throw std::runtime_error("oversized outgoing frame accepted");
        } catch (const FrameError& error) {
            require(error.status == Status::InvalidArgument, "oversized frame lost typed error");
        }
        auto expired = FrameTransport(endpoint, Clock::now()).with_server_expectation(server);
        try {
            expired.exchange_frame("private");
            throw std::runtime_error("expired request sent");
        } catch (const FrameError& error) {
            require(error.status == Status::Timeout, "expired request lost timeout");
        }
        const ServerExpectation wrong{OA_IPC_PRINCIPAL_POSIX_UID, argv[3], "/usr/bin/true"};
        try {
            FrameTransport(endpoint, 5000).with_server_expectation(wrong).exchange_frame("must-not-dispatch");
            throw std::runtime_error("wrong runtime accepted");
        } catch (const FrameError& error) {
            require(error.status == Status::Untrusted || error.status == Status::Disconnected,
                    "wrong runtime did not report trust/connection refusal");
        }
        std::cout << "PASS C++ XPC Go echo, one-way, cancellation, bounds, deadline and server refusal\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
