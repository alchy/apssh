// @component apssh_ssh
// @purpose   Most mezi proudem ByteStream a soketem pro libssh, cteni uvodni vymeny, inicializace libssh.
// @depends   -
// @thread    any
#include "bridge.h"

#include <libssh/libssh.h>

#include <chrono>

namespace ithaca::apssh::ssh::detail {

namespace {

using Clock = std::chrono::steady_clock;

int remainingMs(Clock::time_point deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return left <= 0 ? 0 : static_cast<int>(left);
}

}  // namespace

void ensureLibssh() {
    static std::once_flag once;
    std::call_once(once, [] {
        ssh_init();
        ssh_set_log_level(SSH_LOG_NOLOG);
    });
}

std::string limitedText(const char* text) {
    std::string result = text != nullptr ? text : "";
    if (result.size() > 200) result.resize(200);
    return result;
}

Status StreamReader::readExactly(size_t count, int timeout_ms, std::vector<uint8_t>& out) {
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (pending_.size() < count) {
        const int wait_ms = remainingMs(deadline);
        if (wait_ms <= 0) return makeError(ErrorCode::Timeout, "the peer did not start SSH in time");
        ByteStream::Received received = stream_.receive(wait_ms < 250 ? wait_ms : 250);
        pending_.insert(pending_.end(), received.data.begin(), received.data.end());
        if (received.closed && pending_.size() < count) return makeError(ErrorCode::Io, "the stream ended before SSH started");
    }
    out.assign(pending_.begin(), pending_.begin() + static_cast<std::ptrdiff_t>(count));
    pending_.erase(pending_.begin(), pending_.begin() + static_cast<std::ptrdiff_t>(count));
    return okStatus();
}

Result<std::unique_ptr<StreamBridge>> StreamBridge::start(ByteStream& stream, std::vector<uint8_t> already_read) {
    Result<std::pair<net::TcpSocket, net::TcpSocket>> pair = net::TcpSocket::pair();
    if (!pair.ok()) return pair.error();
    Result<std::unique_ptr<net::Waker>> waker = net::Waker::create();
    if (!waker.ok()) return waker.error();
    std::unique_ptr<StreamBridge> bridge(new StreamBridge(stream));
    bridge->libssh_end_ = std::move(pair.value().first);
    bridge->own_end_ = std::move(pair.value().second);
    bridge->waker_ = waker.take();
    StreamBridge* self = bridge.get();
    try {
        bridge->outbound_ = std::thread([self] { self->socketToStream(); });
        bridge->inbound_ = std::thread([self, first = std::move(already_read)]() mutable { self->streamToSocket(std::move(first)); });
    } catch (const std::exception&) {
        bridge->finish();
        return makeError(ErrorCode::Io, "cannot start the threads of the SSH bridge");
    }
    return bridge;
}

StreamBridge::~StreamBridge() { finish(); }

bool StreamBridge::writeAll(const uint8_t* data, size_t size) {
    size_t offset = 0;
    while (offset < size) {
        if (stop_.load()) return false;
        const net::IoResult sent = own_end_.send(std::span<const uint8_t>(data + offset, size - offset));
        if (sent.status == net::IoStatus::Ok) {
            offset += sent.bytes;
        } else if (sent.status == net::IoStatus::WouldBlock) {
            (void)own_end_.wait(false, true, 250, nullptr);   // libssh necte: pockej na misto
        } else {
            return false;   // libssh soket zavrela
        }
    }
    return true;
}

void StreamBridge::streamToSocket(std::vector<uint8_t> first) {
    if (!first.empty() && !writeAll(first.data(), first.size())) return;
    while (!stop_.load()) {
        ByteStream::Received received = stream_.receive(250);
        if (!received.data.empty() && !writeAll(received.data.data(), received.data.size())) return;
        if (received.closed) {
            own_end_.shutdownSend();   // libssh pozna konec spojeni
            return;
        }
    }
}

void StreamBridge::socketToStream() {
    forwardSocket();
    std::lock_guard<std::mutex> lock(done_mutex_);
    outbound_done_ = true;
    done_changed_.notify_all();
}

void StreamBridge::forwardSocket() {
    uint8_t buffer[16384];
    for (;;) {
        const net::WaitResult waited = own_end_.wait(true, false, -1, waker_.get());
        if (waited.woken || waited.failed) return;
        for (;;) {
            const net::IoResult got = own_end_.receive(buffer);
            if (got.status == net::IoStatus::WouldBlock) break;
            if (got.status != net::IoStatus::Ok) return;                       // libssh soket zavrela: vse je predano
            if (!stream_.send(std::span<const uint8_t>(buffer, got.bytes)).ok()) return;   // proud skoncil
        }
    }
}

void StreamBridge::finish() {
    if (finished_) return;
    finished_ = true;
    // Konec libssh nezustal v nasi sprave (nikdo si ho nevzal): zavrit, at vlakno soket -> proud vidi konec.
    libssh_end_.close();
    if (outbound_.joinable()) {
        // Vlakno konci samo, jakmile libssh svuj konec zavre a zbytek dat je v proudu. Kdyz proud
        // data nebere (vlakno visi v send), po kratke mezi se proud zavre - to ho odblokuje.
        {
            std::unique_lock<std::mutex> lock(done_mutex_);
            if (!done_changed_.wait_for(lock, std::chrono::milliseconds(kDrainLimitMs), [this] { return outbound_done_; })) {
                lock.unlock();
                stream_.close();
                waker_->wake();
            }
        }
        outbound_.join();
    }
    stop_.store(true);
    stream_.close();
    if (inbound_.joinable()) inbound_.join();
    own_end_.close();
}

}  // namespace ithaca::apssh::ssh::detail
