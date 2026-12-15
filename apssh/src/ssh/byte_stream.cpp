// @component apssh_ssh
// @purpose   Par proudu bajtu v pameti (falesna implementace portu ByteStream pro testy).
// @depends   -
// @thread    any
#include <ithaca/apssh/ssh/byte_stream.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>

namespace ithaca::apssh::ssh {

namespace {

// Jeden smer: fronta bajtu s omezenou kapacitou.
struct Pipe {
    std::mutex              mutex;
    std::condition_variable changed;
    std::deque<uint8_t>     bytes;
    size_t                  capacity = 0;
    bool                    closed = false;
};

class MemoryStream final : public ByteStream {
public:
    MemoryStream(std::shared_ptr<Pipe> incoming, std::shared_ptr<Pipe> outgoing)
        : incoming_(std::move(incoming)), outgoing_(std::move(outgoing)) {}
    ~MemoryStream() override { close(); }

    Status send(std::span<const uint8_t> data) override {
        size_t offset = 0;
        std::unique_lock<std::mutex> lock(outgoing_->mutex);
        while (offset < data.size()) {
            outgoing_->changed.wait(lock, [&] { return outgoing_->closed || outgoing_->bytes.size() < outgoing_->capacity; });
            if (outgoing_->closed) return makeError(ErrorCode::Io, "stream is closed");
            const size_t room = outgoing_->capacity - outgoing_->bytes.size();
            const size_t count = data.size() - offset < room ? data.size() - offset : room;
            outgoing_->bytes.insert(outgoing_->bytes.end(), data.begin() + static_cast<std::ptrdiff_t>(offset),
                                    data.begin() + static_cast<std::ptrdiff_t>(offset + count));
            offset += count;
            outgoing_->changed.notify_all();
        }
        if (outgoing_->closed) return makeError(ErrorCode::Io, "stream is closed");
        return okStatus();
    }

    Received receive(int timeout_ms) override {
        Received result;
        std::unique_lock<std::mutex> lock(incoming_->mutex);
        const auto ready = [&] { return incoming_->closed || !incoming_->bytes.empty(); };
        if (timeout_ms < 0) {
            incoming_->changed.wait(lock, ready);
        } else if (timeout_ms > 0) {
            incoming_->changed.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
        }
        result.data.assign(incoming_->bytes.begin(), incoming_->bytes.end());
        incoming_->bytes.clear();
        result.closed = incoming_->closed && result.data.empty();
        incoming_->changed.notify_all();
        return result;
    }

    void close() override {
        for (const std::shared_ptr<Pipe>& pipe : {incoming_, outgoing_}) {
            std::lock_guard<std::mutex> lock(pipe->mutex);
            pipe->closed = true;
            pipe->changed.notify_all();
        }
    }

private:
    std::shared_ptr<Pipe> incoming_;
    std::shared_ptr<Pipe> outgoing_;
};

}  // namespace

MemoryStreamPair memoryStreamPair(size_t capacity) {
    auto there = std::make_shared<Pipe>();
    auto back = std::make_shared<Pipe>();
    there->capacity = back->capacity = capacity == 0 ? 1 : capacity;
    MemoryStreamPair pair;
    pair.first = std::make_unique<MemoryStream>(back, there);
    pair.second = std::make_unique<MemoryStream>(there, back);
    return pair;
}

}  // namespace ithaca::apssh::ssh
