// Requests over 1 MiB from the C++ transport and the C ABI against the Go
// listener. listen/testdata/requestsize runs this program with its two
// endpoints: one that states 64 MiB, and one that states no size.
#include <abstraction/ipc/frame.hpp>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

namespace ipc = abstraction::ipc;
namespace {
constexpr std::size_t kMiB = std::size_t(1) << 20;
constexpr uint32_t kBudgetMs = 30000;

void require(bool ok, const std::string& what) {
    if (ok) return;
    std::cerr << "FAIL: " << what << "\n";
    std::exit(1);
}
// The pattern the listener compares a request with.
std::string request(std::size_t length) {
    std::string out(length, '\0');
    for (std::size_t i = 0; i < length; ++i) out[i] = static_cast<char>(i * 31 + (i >> 12));
    out[0] = 'x';
    return out;
}
// The listener's answer to a request that arrived byte-equal.
std::string arrived(std::size_t length) { return "equal " + std::to_string(length); }
struct Outcome { oa_ipc_status status; std::size_t sent; std::string reply; };
Outcome call(const std::string& endpoint, const std::string& frame, uint32_t flags) {
    oa_ipc_reply* raw = nullptr;
    Outcome out{};
    out.sent = 99;
    out.status = oa_ipc_session_call(endpoint.data(), endpoint.size(), kBudgetMs, nullptr, nullptr,
        frame.data(), frame.size(), 1 << 20, flags, &raw, &out.sent);
    std::size_t n = 0;
    const auto* data = oa_ipc_reply_data(raw, &n);
    if (n) out.reply.assign(reinterpret_cast<const char*>(data), n);
    oa_ipc_reply_release(raw);
    return out;
}
ipc::Status refused(ipc::FrameTransport transport, const std::string& frame) {
    try {
        transport.exchange_frame(frame);
    } catch (const ipc::detail::PreSendFrameError& e) {
        return e.status;
    } catch (const ipc::FrameError& e) {
        std::cerr << "not a pre-send refusal: " << e.what() << "\n";
    }
    return ipc::Status::Ok;
}
}

int main(int argc, char** argv) {
    require(argc == 3, "usage: ipc_request_size <stated endpoint> <unstated endpoint>");
    const std::string stated = argv[1], unstated = argv[2];
    const auto four = request(4 * kMiB);
    ipc::FrameTransport large(stated, kBudgetMs), plain(unstated, kBudgetMs);
    require((oa_ipc_features() & OA_IPC_FEATURE_LARGE_REQUEST) != 0, "feature bit 64");

    require(large.exchange_frame(four) == arrived(four.size()), "4 MiB arrived byte-equal");
    const auto most = request(64 * kMiB);
    require(large.exchange_frame(most) == arrived(most.size()), "64 MiB arrived byte-equal");
    require(refused(large, most + "x") == ipc::Status::TooLarge, "a request over 64 MiB is too large");

    // An endpoint that states no size.
    require(refused(plain, four) == ipc::Status::TooLarge, "an unstated endpoint is too_large");
    auto got = call(unstated, four, OA_IPC_CALL_LARGE_REQUEST);
    require(got.status == OA_IPC_TOO_LARGE && got.sent == 0, "C ABI: too_large with zero bytes");
    got = call(unstated, four, OA_IPC_CALL_LARGE_REQUEST | OA_IPC_CALL_SINGLE_EXCHANGE);
    require(got.status == OA_IPC_TOO_LARGE && got.sent == 0, "a single exchange states no size");
    require(plain.exchange_frame("c") == "1 1", "the refused requests sent nothing on the one channel");
    ipc::FrameTransport own(unstated, kBudgetMs, 8 * kMiB);
    require(own.exchange_frame(four) == arrived(four.size()), "a caller's own maximum applies to an unstated endpoint");
    require(refused(ipc::FrameTransport(stated, kBudgetMs, 2 * kMiB), four) == ipc::Status::InvalidArgument,
        "a frame over the caller's own maximum keeps invalid_argument");

    // The endpoint's own refusal, beside other calls on the same channel.
    require(large.exchange_frame("h") == "held", "hold the caller's share");
    std::thread beside([&] { require(large.exchange_frame("small") == "small", "a small call beside a refused one"); });
    require(refused(large, four) == ipc::Status::Busy, "a request over the caller's share is busy");
    beside.join();
    got = call(stated, four, OA_IPC_CALL_LARGE_REQUEST);
    require(got.status == OA_IPC_BUSY && got.sent == 0, "C ABI: busy with zero bytes");
    got = call(stated, four, 0);
    require(got.status == OA_IPC_INVALID_ARGUMENT && got.sent == 0, "a caller without the flag keeps status 4");
    require(large.exchange_frame("f") == "freed", "release the share");
    require(large.exchange_frame(four) == arrived(four.size()), "the request after release arrived byte-equal");
    const auto counts = large.exchange_frame("c");
    require(counts.substr(0, 2) == "1 ", "every call shared one channel: " + counts);

    // A small request refused for its weight was written and never dispatched.
    require(large.exchange_frame("h") == "held", "hold the share again");
    for (const uint32_t flags : {uint32_t(0), uint32_t(OA_IPC_CALL_SINGLE_EXCHANGE)}) {
        const auto weighed = call(stated, "w small", flags), heavy = call(stated, "W small", flags);
        require(weighed.status == OA_IPC_BUSY && weighed.sent == 0, "a small request busy by weight, zero bytes");
        require(heavy.status == OA_IPC_TOO_LARGE && heavy.sent == 0, "a small request too large by weight, zero bytes");
    }
    std::size_t sent = 99;
    oa_ipc_reply* none = nullptr;
    const std::string heavy = "W timed";
    const auto retime = [](void*, uint32_t, const void** out, std::size_t* length) -> oa_ipc_status {
        *out = "W timed"; *length = 7; return OA_IPC_OK; };
    require(oa_ipc_session_call_timed(stated.data(), stated.size(), kBudgetMs, nullptr, nullptr, heavy.data(), heavy.size(),
        1 << 20, 0, retime, nullptr, &none, &sent) == OA_IPC_TOO_LARGE && sent == 0, "a timed call refused by weight, zero bytes");
    require(refused(large, "W small") == ipc::Status::TooLarge, "a refusal by weight is a pre-send refusal");
    require(large.exchange_frame("f") == "freed", "release it again");

    // The caller's max_frame bounds the answer.
    bool bounded = false;
    try { large.exchange_frame("r"); } catch (const ipc::FrameError& e) { bounded = e.status == ipc::Status::InvalidArgument; }
    require(bounded, "a 4 MiB answer is over the default max_frame");
    require(ipc::FrameTransport(stated, kBudgetMs, 8 * kMiB).exchange_frame("r").size() == 4 * kMiB, "a 4 MiB answer");
    std::cout << "PASS: request size\n";
}
