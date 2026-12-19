// @component apchat_service_v2
// @purpose   Implementace Single-Actor ChatServiceV2: Core Worker vlakno, 5stupnova QoS fronta P0..P4, token-bucket, EWMA ETA, wake callback mimo zamky a streamovany import priloh.
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    any
#include <apchat/v2/service.h>

#include <apchat/v2/media_guard.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>

#include <mbedtls/sha256.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <utility>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <io.h>
#  include <windows.h>
#else
#  include <unistd.h>
#endif

namespace apchat::v2 {
namespace {

namespace fs = std::filesystem;
using ithaca::ap::codec::CborValue;

uint64_t nowUnixMs() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

uint64_t nowSteadyMs() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

bool isAllZero(ByteView bytes) noexcept {
    for (uint8_t b : bytes) {
        if (b != 0) return false;
    }
    return true;
}

struct ScopedZeroVec {
    std::vector<uint8_t>& vec;
    explicit ScopedZeroVec(std::vector<uint8_t>& v) noexcept : vec(v) {}
    ~ScopedZeroVec() noexcept {
        if (!vec.empty()) {
            crypto::secureZero(vec.data(), vec.size());
        }
    }
    ScopedZeroVec(const ScopedZeroVec&) = delete;
    ScopedZeroVec& operator=(const ScopedZeroVec&) = delete;
};

#if defined(_WIN32)
Result<size_t> readWin32HandleChunk(void* win32_handle, std::span<uint8_t> dst) {
    HANDLE h = static_cast<HANDLE>(win32_handle);
    size_t total = 0;
    while (total < dst.size()) {
        const DWORD want = static_cast<DWORD>(std::min<size_t>(dst.size() - total, 0x7FFFFFFFu));
        DWORD got = 0;
        if (!::ReadFile(h, dst.data() + total, want, &got, nullptr)) {
            const DWORD err = ::GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
                break;
            }
            return makeError(ErrorCode::Io, "ChatServiceV2: ReadFile(handle) failed");
        }
        if (got == 0) break;
        total += static_cast<size_t>(got);
    }
    return total;
}
#endif

Result<size_t> readFdChunk(int fd, std::span<uint8_t> dst) {
    size_t total = 0;
    while (total < dst.size()) {
#if defined(_WIN32)
        const int n = ::_read(fd, dst.data() + total, static_cast<unsigned int>(dst.size() - total));
#else
        const ssize_t n = ::read(fd, dst.data() + total, dst.size() - total);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return makeError(ErrorCode::Io, "ChatServiceV2: read(fd) failed");
        }
        if (n == 0) break;
        total += static_cast<size_t>(n);
    }
    return total;
}

struct ScopedSha256 {
    mbedtls_sha256_context ctx{};
    bool                   active = false;

    ScopedSha256() noexcept {
        mbedtls_sha256_init(&ctx);
    }
    ~ScopedSha256() noexcept {
        mbedtls_sha256_free(&ctx);
    }

    Status start() noexcept {
        if (mbedtls_sha256_starts(&ctx, 0) != 0) {
            return makeError(ErrorCode::Internal, "ChatServiceV2: sha256_starts failed");
        }
        active = true;
        return okStatus();
    }

    Status update(ByteView data) noexcept {
        if (data.empty()) return okStatus();
        if (mbedtls_sha256_update(&ctx, data.data(), data.size()) != 0) {
            return makeError(ErrorCode::Internal, "ChatServiceV2: sha256_update failed");
        }
        return okStatus();
    }

    Result<crypto::Sha256Digest> finish() noexcept {
        crypto::Sha256Digest out{};
        if (mbedtls_sha256_finish(&ctx, out.data()) != 0) {
            return makeError(ErrorCode::Internal, "ChatServiceV2: sha256_finish failed");
        }
        active = false;
        return out;
    }
};

}  // namespace

const char* serviceEventV2Name(const ServiceEventV2& ev) noexcept {
    return std::visit(
        [](const auto& item) noexcept -> const char* {
            using T = std::decay_t<decltype(item)>;
            if constexpr (std::is_same_v<T, MessageAddedEvent>) return "message_added";
            else if constexpr (std::is_same_v<T, ConversationUpdatedEvent>) return "conversation_updated";
            else if constexpr (std::is_same_v<T, PresenceChangedEvent>) return "presence_changed";
            else if constexpr (std::is_same_v<T, ContactUpdatedEvent>) return "contact_updated";
            else if constexpr (std::is_same_v<T, ScratchpadUpdatedEvent>) return "scratchpad_updated";
            else if constexpr (std::is_same_v<T, GroupUpdatedEvent>) return "group_updated";
            else if constexpr (std::is_same_v<T, BlobProgressEvent>) return "blob_progress";
            else return "lifecycle_changed";
        },
        ev);
}

struct ChatServiceV2::Impl {
    struct ConnectedPeerState {
        std::optional<UserFp>          account_fp;
        uint64_t                       connected_at_ms = 0;
        std::optional<PresenceFrameV2> presence;
    };

    ChatServiceV2Config                 config;
    std::shared_ptr<crypto::DeviceKeys> device_keys;
    DeviceId                            device_id{};
    UserFp                              self_user_fp{};
    StreamId                            self_stream{};

    // Stav vlastneny VYHRADNE Core Worker vlaknem:
    std::unique_ptr<ChatStoreV2>        store;
    std::unique_ptr<BlobStoreV2>        blob_store;
    ScratchpadEngine                    scratchpads;
    GroupRosterKeeper                   groups;
    std::set<ConversationId>            known_groups;
    ReminderEngine                      reminders;
    std::set<ConversationId>            known_reminder_convs;
    CallEngine                          calls;
    std::map<ConversationId, uint64_t>  next_seq;
    std::map<DeviceId, ConnectedPeerState> connected_peers;
    PresenceFrameV2                     my_presence{};
    bool                                started       = false;
    bool                                in_background = false;

    // 5stupnova QoS fronta (P0..P4) + token-bucket pro big prilohy + EWMA ETA:
    std::array<std::deque<OutboundFrameItem>, 5> qos_queues;
    double                                       big_tokens             = 0.0;
    uint64_t                                     big_last_refill_ms     = 0;
    std::map<BlobId, BlobTransferProgress>       blob_progress;

    // Single-Actor prikazova fronta (move-only task wrapper bez kopirovani std::promise):
    struct Task {
        struct Concept {
            virtual ~Concept() = default;
            virtual void run() = 0;
        };
        template <typename Fn>
        struct Model final : Concept {
            Fn fn;
            explicit Model(Fn&& f) : fn(std::move(f)) {}
            void run() override { fn(); }
        };
        std::unique_ptr<Concept> ptr;
        template <typename Fn>
        explicit Task(Fn&& f) : ptr(std::make_unique<Model<std::decay_t<Fn>>>(std::forward<Fn>(f))) {}
        Task() = default;
        void operator()() {
            if (ptr) ptr->run();
        }
    };
    std::mutex              cmd_mutex;
    std::condition_variable cmd_cv;
    std::deque<Task>        cmd_queue;
    bool                    stopping = false;
    std::mutex              join_mutex;
    std::thread             worker;
    std::thread::id         worker_id{};

    // Bez-deadlockova udalostni fronta:
    std::mutex                 event_mutex;
    std::condition_variable    event_cv;
    std::deque<ServiceEventV2> events;
    WakeCallback               wake_cb;
    uint64_t                   dropped_events = 0;
    std::atomic<bool>          closed{false};

    ~Impl() {
        stopWorker();
    }

    void startWorker() {
        std::lock_guard<std::mutex> lock(cmd_mutex);
        worker = std::thread([this]() { workerLoop(); });
        worker_id = worker.get_id();
    }

    void stopWorker() {
        std::lock_guard<std::mutex> jlock(join_mutex);
        std::thread::id wid{};
        {
            std::lock_guard<std::mutex> lock(cmd_mutex);
            stopping = true;
            wid = worker_id;
        }
        cmd_cv.notify_all();
        if (worker.joinable()) {
            if (std::this_thread::get_id() != wid) {
                worker.join();
                device_keys.reset();
                config.shared_device_keys.reset();
                config.device_keys.reset();
            }
        } else {
            device_keys.reset();
            config.shared_device_keys.reset();
            config.device_keys.reset();
        }
        {
            std::lock_guard<std::mutex> lock(event_mutex);
            closed.store(true, std::memory_order_release);
            wake_cb = nullptr;
        }
        event_cv.notify_all();
    }

    void workerLoop() {
        for (;;) {
            Task task;
            {
                std::unique_lock<std::mutex> lock(cmd_mutex);
                cmd_cv.wait(lock, [this]() { return stopping || !cmd_queue.empty(); });
                if (stopping && cmd_queue.empty()) {
                    break;
                }
                task = std::move(cmd_queue.front());
                cmd_queue.pop_front();
            }
            task();
        }
        // Bezpecne uzavreni SQLite pri ukonceni worker vlakna.
        if (store && store->isOpen()) {
            (void)store->onBackground();
        }
    }

    template <typename R, typename Fn>
    Result<R> invokeResult(Fn&& fn) {
        std::promise<Result<R>> prom;
        auto fut = prom.get_future();
        {
            std::lock_guard<std::mutex> lock(cmd_mutex);
            if (std::this_thread::get_id() == worker_id) {
                return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: re-entrant call from wake callback");
            }
            if (stopping) {
                return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
            }
            cmd_queue.emplace_back([p = std::move(prom), f = std::forward<Fn>(fn)]() mutable {
                p.set_value(f());
            });
        }
        cmd_cv.notify_one();
        return fut.get();
    }

    template <typename Fn>
    Status invokeStatus(Fn&& fn) {
        std::promise<Status> prom;
        auto fut = prom.get_future();
        {
            std::lock_guard<std::mutex> lock(cmd_mutex);
            if (std::this_thread::get_id() == worker_id) {
                return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: re-entrant call from wake callback");
            }
            if (stopping) {
                return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
            }
            cmd_queue.emplace_back([p = std::move(prom), f = std::forward<Fn>(fn)]() mutable {
                p.set_value(f());
            });
        }
        cmd_cv.notify_one();
        return fut.get();
    }

    template <typename T, typename Fn>
    T invokeValue(T fallback, Fn&& fn) {
        std::promise<T> prom;
        auto fut = prom.get_future();
        {
            std::lock_guard<std::mutex> lock(cmd_mutex);
            if (std::this_thread::get_id() == worker_id) {
                return fallback;
            }
            if (stopping) {
                return fallback;
            }
            cmd_queue.emplace_back([p = std::move(prom), f = std::forward<Fn>(fn)]() mutable {
                p.set_value(f());
            });
        }
        cmd_cv.notify_one();
        return fut.get();
    }

    // Vlozi udalost a zavola wake callback VZDY MIMO interni zamky (nulovy deadlock).
    void emitEvent(ServiceEventV2 ev) {
        WakeCallback cb_copy;
        {
            std::lock_guard<std::mutex> lock(event_mutex);
            if (events.size() >= config.max_queued_events) {
                events.pop_front();
                ++dropped_events;
            }
            events.push_back(std::move(ev));
            cb_copy = wake_cb;
        }
        event_cv.notify_all();
        if (cb_copy) {
            cb_copy();
        }
    }

    // ---- Pomocne metody bezici VYHRADNE na Core Worker vlakne ----

    Status requireStoreOpen() const {
        if (!store || !store->isOpen()) {
            return makeError(ErrorCode::Busy, "ChatServiceV2: store is closed (background)");
        }
        return okStatus();
    }

    Result<uint64_t> allocateSeqLocked(const ConversationId& conv_id) {
        auto it = next_seq.find(conv_id);
        if (it == next_seq.end()) {
            uint64_t max_seq = 0;
            auto streams = store->listStreamsHave(conv_id);
            if (!streams.ok()) return streams.error();
            for (const auto& s : streams.value()) {
                if (s.origin_device_id == device_id && s.stream == self_stream && s.have_seq > max_seq) {
                    max_seq = s.have_seq;
                }
            }
            it = next_seq.emplace(conv_id, max_seq).first;
        }
        if (it->second >= kMaxSeqV2) {
            return makeError(ErrorCode::Internal, "ChatServiceV2: sequence overflow");
        }
        it->second += 1;
        return it->second;
    }

    Status ensureConversationLocked(const ConversationId& conv_id, uint64_t now_ms) {
        auto existing = store->getConversation(conv_id);
        if (!existing.ok()) return existing.error();
        if (existing.value().has_value()) {
            ConversationRecord rec = *existing.value();
            if (now_ms > rec.last_sent_at_ms) {
                rec.last_sent_at_ms = now_ms;
                return store->upsertConversation(rec);
            }
            return okStatus();
        }
        ConversationRecord rec;
        rec.conv_id = conv_id;
        auto self_id = selfConversationIdV2(self_user_fp);
        if (self_id.ok() && self_id.value() == conv_id) {
            rec.kind = ConversationKindV2::Self;
            rec.title = "Notes";
        } else if (groups.currentRoster(conv_id) != nullptr) {
            rec.kind = ConversationKindV2::Group;
            rec.title = groups.currentRoster(conv_id)->name;
        } else {
            rec.kind = ConversationKindV2::Contact;
        }
        rec.last_sent_at_ms = now_ms;
        return store->upsertConversation(rec);
    }

    Status enqueueOutboundLocked(FrameV2 frame, bool blob_is_big) {
        size_t total_queued = 0;
        for (const auto& q : qos_queues) total_queued += q.size();
        if (total_queued >= kMaxQosQueuedFrames) {
            return makeError(ErrorCode::Busy, "ChatServiceV2: outbound QoS queue full");
        }
        auto encoded = encodeFrameV2(frame);
        if (!encoded.ok()) return encoded.error();
        auto wire = withLengthV2(encoded.value());
        if (!wire.ok()) return wire.error();

        const QosPriority prio = framePriority(frame, blob_is_big);
        OutboundFrameItem item;
        item.priority       = prio;
        item.frame          = std::move(frame);
        item.encoded_wire   = wire.take();
        item.blob_is_big    = blob_is_big;
        item.enqueued_at_ms = nowUnixMs();

        qos_queues[static_cast<size_t>(prio)].push_back(std::move(item));
        return okStatus();
    }

    void refillBigTokensLocked(uint64_t now_ms) noexcept {
        if (big_last_refill_ms == 0) {
            big_last_refill_ms = now_ms;
            big_tokens = static_cast<double>(config.big_blob_burst_bytes);
            return;
        }
        if (now_ms <= big_last_refill_ms) return;
        const uint64_t elapsed_ms = now_ms - big_last_refill_ms;
        big_last_refill_ms = now_ms;
        const double added = (static_cast<double>(elapsed_ms) / 1000.0) *
                             static_cast<double>(config.big_blob_rate_bytes_per_sec);
        big_tokens = std::min(static_cast<double>(config.big_blob_burst_bytes), big_tokens + added);
    }

    std::optional<OutboundFrameItem> takeNextOutboundLocked(uint64_t now_ms, bool allow_bulk = true) {
        if (now_ms == 0) now_ms = nowSteadyMs();
        refillBigTokensLocked(now_ms);

        const size_t max_prio = allow_bulk ? qos_queues.size() : (static_cast<size_t>(QosPriority::P2) + 1);
        for (size_t p = 0; p < max_prio; ++p) {
            auto& q = qos_queues[p];
            if (q.empty()) continue;
            if (p == static_cast<size_t>(QosPriority::P4)) {
                const double cost = static_cast<double>(q.front().encoded_wire.size());
                if (big_tokens < cost) {
                    continue;  // token-bucket skrceni pro big prilohy
                }
                big_tokens -= cost;
            }
            OutboundFrameItem out = std::move(q.front());
            q.pop_front();
            return out;
        }
        return std::nullopt;
    }

    void updateEwmaProgressLocked(const BlobId& blob_id, uint64_t bytes_done, uint64_t total_bytes,
                                  uint64_t chunk_bytes, uint64_t elapsed_ms, bool is_big) {
        auto& prog = blob_progress[blob_id];
        prog.blob_id     = blob_id;
        prog.bytes_done  = bytes_done;
        prog.total_bytes = total_bytes;
        prog.is_big      = is_big;

        const double dt_sec = std::max(0.001, static_cast<double>(elapsed_ms) / 1000.0);
        const double inst_bps = static_cast<double>(chunk_bytes) / dt_sec;
        constexpr double kAlpha = 0.25;
        if (prog.ewma_bytes_per_sec <= 0.0) {
            prog.ewma_bytes_per_sec = inst_bps;
        } else {
            prog.ewma_bytes_per_sec = kAlpha * inst_bps + (1.0 - kAlpha) * prog.ewma_bytes_per_sec;
        }

        if (total_bytes > bytes_done && prog.ewma_bytes_per_sec > 1.0) {
            const double remaining = static_cast<double>(total_bytes - bytes_done);
            prog.eta_ms = static_cast<uint64_t>((remaining / prog.ewma_bytes_per_sec) * 1000.0);
        } else {
            prog.eta_ms = 0;
        }
    }

    Result<AttachmentResult> finalizeAttachmentMessageLocked(const ConversationId& conv_id,
                                                             const BlobId& blob_id,
                                                             const crypto::Sha256Digest& sha256,
                                                             uint64_t total_size,
                                                             MediaKind media_kind,
                                                             std::string_view mime_hint,
                                                             std::string_view raw_filename,
                                                             std::string_view caption) {
        const std::string safe_filename = sanitizeExportFilename(raw_filename);
        const bool is_big = total_size > kDirectBlobThresholdBytes;
        const std::string mode = is_big ? "big" : "direct";

        std::string resolved_mime;
        if (isNativeMedia(media_kind)) {
            resolved_mime = mediaKindMime(media_kind);
        } else if (!mime_hint.empty() && mime_hint.size() <= 128 &&
                   mime_hint.find("svg") == std::string_view::npos &&
                   mime_hint.find("SVG") == std::string_view::npos &&
                   isAllowedTextV2(mime_hint, true)) {
            resolved_mime = std::string(mime_hint);
        } else {
            resolved_mime = mediaKindMime(MediaKind::File);
        }

        BlobMetaRecord meta;
        meta.blob_id    = blob_id;
        meta.sha256     = sha256;
        meta.size_bytes = total_size;
        meta.media_kind = mediaKindName(media_kind);
        meta.mime       = resolved_mime;
        meta.filename   = safe_filename;
        meta.mode       = mode;
        meta.state      = "ready";
        meta.bytes_done = total_size;
        meta.ref_count  = 1;

        if (const Status st = store->upsertBlobMeta(meta); !st.ok()) return st;

        CborValue att = CborValue::map();
        att.set("blob_id", CborValue::bytes(std::vector<uint8_t>(blob_id.begin(), blob_id.end())));
        att.set("filename", CborValue::text(safe_filename));
        att.set("media_kind", CborValue::text(meta.media_kind));
        att.set("mime", CborValue::text(resolved_mime));
        att.set("mode", CborValue::text(mode));
        att.set("sha256", CborValue::bytes(std::vector<uint8_t>(sha256.begin(), sha256.end())));
        att.set("size_bytes", CborValue::unsignedInteger(total_size));

        CborValue payload = CborValue::map();
        payload.set("attachment", std::move(att));
        if (!caption.empty()) {
            payload.set("text", CborValue::text(std::string(caption)));
        }

        const uint64_t now_ms = nowUnixMs();
        auto seq = allocateSeqLocked(conv_id);
        if (!seq.ok()) return seq.error();

        MessageFrameV2 msg;
        msg.conversation_id  = conv_id;
        msg.origin_device_id = device_id;
        msg.stream           = self_stream;
        msg.seq              = seq.value();
        msg.sent_at_ms       = now_ms;
        msg.kind             = "text.1";
        if (const auto* roster = groups.currentRoster(conv_id)) {
            msg.roster_ver = roster->version;
        }
        msg.payload_cbor = ithaca::ap::codec::encodeCbor(payload);

        if (const Status st = signEnvelope(msg, *device_keys); !st.ok()) return st;
        if (const Status st = ensureConversationLocked(conv_id, now_ms); !st.ok()) return st;
        auto appended = store->appendMessage(msg, now_ms);
        if (!appended.ok()) return appended.error();
        if (const Status st = enqueueOutboundLocked(msg, false); !st.ok()) return st;

        StoredMessage stored{std::move(msg), now_ms};
        auto prog_it = blob_progress.find(blob_id);
        if (prog_it != blob_progress.end()) {
            emitEvent(BlobProgressEvent{prog_it->second});
        }
        emitEvent(MessageAddedEvent{stored, true});
        emitEvent(ConversationUpdatedEvent{conv_id});

        return AttachmentResult{std::move(stored), std::move(meta)};
    }

    Result<AttachmentResult> storeSanitizedAttachmentLocked(const ConversationId& conv_id,
                                                            ByteView clean_bytes,
                                                            MediaKind media_kind,
                                                            std::string_view mime_hint,
                                                            std::string_view raw_filename,
                                                            std::string_view caption) {
        if (clean_bytes.empty() || clean_bytes.size() > kMaxBlobSizeBytes) {
            return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid attachment size");
        }

        BlobId blob_id{};
        if (const Status st = crypto::randomBytes(blob_id); !st.ok()) return st;

        ScopedSha256 sha;
        if (const Status st = sha.start(); !st.ok()) return st;

        const uint64_t total_size = clean_bytes.size();
        const bool is_big = total_size > kDirectBlobThresholdBytes;
        uint64_t offset = 0;

        while (offset < total_size) {
            const uint64_t t0 = nowSteadyMs();
            const size_t chunk_len = static_cast<size_t>(
                std::min<uint64_t>(kBlobChunkPlainBytes, total_size - offset));
            const bool is_final = (offset + chunk_len) == total_size;
            const ByteView chunk = clean_bytes.subspan(static_cast<size_t>(offset), chunk_len);

            if (const Status st = sha.update(chunk); !st.ok()) {
                (void)blob_store->removePart(blob_id);
                return st;
            }
            if (const Status st = blob_store->writeChunk(blob_id, offset, chunk, is_final); !st.ok()) {
                (void)blob_store->removePart(blob_id);
                return st;
            }
            offset += chunk_len;
            const uint64_t elapsed = nowSteadyMs() - t0;
            updateEwmaProgressLocked(blob_id, offset, total_size, chunk_len, elapsed, is_big);
        }

        auto digest = sha.finish();
        if (!digest.ok()) {
            (void)blob_store->removePart(blob_id);
            return digest.error();
        }
        if (const Status st = blob_store->finalizeBlob(blob_id, digest.value()); !st.ok()) {
            (void)blob_store->removePart(blob_id);
            return st;
        }

        return finalizeAttachmentMessageLocked(conv_id, blob_id, digest.value(), total_size,
                                               media_kind, mime_hint, raw_filename, caption);
    }

    template <typename ReadChunkFn>
    Result<AttachmentResult> importAndSendAttachmentStreamLocked(const ConversationId& conv_id,
                                                                 ReadChunkFn&& read_chunk,
                                                                 std::string_view mime_hint,
                                                                 std::string_view filename,
                                                                 std::string_view caption) {
        if (const Status st = requireStoreOpen(); !st.ok()) return st;

        std::vector<uint8_t> cur_buf(kBlobChunkPlainBytes);
        ScopedZeroVec zero_cur{cur_buf};
        auto first_n = read_chunk(std::span<uint8_t>(cur_buf));
        if (!first_n.ok()) return first_n.error();
        if (first_n.value() == 0) {
            return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: empty attachment stream");
        }
        cur_buf.resize(first_n.value());

        const MediaKind kind = classifyMedia(cur_buf);

        // Pro JPEG/PNG je nutny EXIF/GPS strip pres media_guard (omezeno na 8 MiB v RAM proti OOM).
        if (kind == MediaKind::Jpeg || kind == MediaKind::Png) {
            std::vector<uint8_t> all = std::move(cur_buf);
            ScopedZeroVec zero_all{all};
            std::vector<uint8_t> tmp(kBlobChunkPlainBytes);
            ScopedZeroVec zero_tmp{tmp};
            for (;;) {
                auto n = read_chunk(std::span<uint8_t>(tmp));
                if (!n.ok()) return n.error();
                if (n.value() == 0) break;
                if (all.size() + n.value() > kDirectBlobThresholdBytes) {
                    return makeError(ErrorCode::InvalidArgument,
                                     "ChatServiceV2: JPEG/PNG exceeds 8 MiB in-memory EXIF strip limit");
                }
                all.insert(all.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n.value()));
            }
            std::vector<uint8_t> clean;
            ScopedZeroVec zero_clean{clean};
            if (kind == MediaKind::Jpeg) {
                auto stripped = stripJpegMetadata(all);
                if (!stripped.ok()) return stripped.error();
                clean = stripped.take();
            } else {
                auto stripped = stripPngMetadata(all);
                if (!stripped.ok()) return stripped.error();
                clean = stripped.take();
            }
            // Bezpecne vynulovani a uvolneni vstupniho bufferu pred zapisem do BlobStoreV2.
            if (!all.empty()) crypto::secureZero(all.data(), all.size());
            all.clear();
            all.shrink_to_fit();
            return storeSanitizedAttachmentLocked(conv_id, clean, kind, mime_hint, filename, caption);
        }

        // Ostatni soubory a velka media: prime streamovani po 48 KiB blocich bez nacteni celeho souboru do RAM.
        BlobId blob_id{};
        if (const Status st = crypto::randomBytes(blob_id); !st.ok()) return st;

        ScopedSha256 sha;
        if (const Status st = sha.start(); !st.ok()) return st;

        std::vector<uint8_t> next_buf(kBlobChunkPlainBytes);
        ScopedZeroVec zero_next{next_buf};
        uint64_t offset = 0;

        for (;;) {
            const uint64_t t0 = nowSteadyMs();
            next_buf.resize(kBlobChunkPlainBytes);
            auto next_n = read_chunk(std::span<uint8_t>(next_buf));
            if (!next_n.ok()) {
                (void)blob_store->removePart(blob_id);
                return next_n.error();
            }
            next_buf.resize(next_n.value());

            const bool is_final = next_buf.empty();
            if (offset + cur_buf.size() > kMaxBlobSizeBytes) {
                (void)blob_store->removePart(blob_id);
                return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: attachment exceeds 100 MiB");
            }
            if (!is_final && cur_buf.size() != kBlobChunkPlainBytes) {
                (void)blob_store->removePart(blob_id);
                return makeError(ErrorCode::Io, "ChatServiceV2: short non-final chunk");
            }

            if (const Status st = sha.update(cur_buf); !st.ok()) {
                (void)blob_store->removePart(blob_id);
                return st;
            }
            if (const Status st = blob_store->writeChunk(blob_id, offset, cur_buf, is_final); !st.ok()) {
                (void)blob_store->removePart(blob_id);
                return st;
            }

            offset += cur_buf.size();
            const uint64_t elapsed = nowSteadyMs() - t0;
            updateEwmaProgressLocked(blob_id, offset, is_final ? offset : offset + next_buf.size(),
                                     cur_buf.size(), elapsed, offset > kDirectBlobThresholdBytes);

            if (is_final) break;
            cur_buf.swap(next_buf);
        }

        auto digest = sha.finish();
        if (!digest.ok()) {
            (void)blob_store->removePart(blob_id);
            return digest.error();
        }
        if (const Status st = blob_store->finalizeBlob(blob_id, digest.value()); !st.ok()) {
            (void)blob_store->removePart(blob_id);
            return st;
        }

        return finalizeAttachmentMessageLocked(conv_id, blob_id, digest.value(), offset,
                                               kind, mime_hint, filename, caption);
    }

    Status emitModuleMessageLocked(const ConversationId& conv_id, std::string_view kind,
                                   const CborValue& payload_val, uint64_t now_ms) {
        if (!store || !store->isOpen()) return okStatus();
        auto seq = allocateSeqLocked(conv_id);
        if (!seq.ok()) return seq.error();

        MessageFrameV2 msg;
        msg.conversation_id  = conv_id;
        msg.origin_device_id = device_id;
        msg.stream           = self_stream;
        msg.seq              = seq.value();
        msg.sent_at_ms       = now_ms;
        msg.kind             = std::string(kind);
        if (const auto* roster = groups.currentRoster(conv_id)) {
            msg.roster_ver = roster->version;
        }
        msg.payload_cbor = ithaca::ap::codec::encodeCbor(payload_val);

        if (const Status st = signEnvelope(msg, *device_keys); !st.ok()) return st;
        if (const Status st = ensureConversationLocked(conv_id, now_ms); !st.ok()) return st;
        if (auto app = store->appendMessage(msg, now_ms); !app.ok()) return app.error();
        return enqueueOutboundLocked(msg, false);
    }

    CallStateSnapshot snapshotCallLocked() const {
        CallStateSnapshot snap;
        snap.state                  = calls.state();
        snap.call_id                = calls.activeCallId();
        snap.conv_id                = calls.activeConversationId();
        snap.audio_profile          = calls.activeAudioProfile();
        snap.video_enabled          = calls.videoEnabled();
        snap.relay_fallback_allowed = calls.relayFallbackAllowed();
        snap.has_media_keys         = calls.hasMediaKeys();
        snap.decision               = calls.lastDecision();
        return snap;
    }
};

ChatServiceV2::ChatServiceV2(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

ChatServiceV2::~ChatServiceV2() {
    if (impl_) {
        impl_->stopWorker();
    }
}

Result<std::unique_ptr<ChatServiceV2>> ChatServiceV2::open(ChatServiceV2Config config) {
    if (config.store_dir.empty()) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: store_dir is empty");
    }
    if (config.master_key.size() != 32) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: master_key must be 32 bytes");
    }
    std::shared_ptr<crypto::DeviceKeys> resolved_keys = config.shared_device_keys;
    if (!resolved_keys && config.device_keys) {
        resolved_keys = std::shared_ptr<crypto::DeviceKeys>(std::move(config.device_keys));
    }
    if (!resolved_keys) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: device_keys is null");
    }
    if (config.max_queued_events == 0) {
        config.max_queued_events = 1;
    }
    if (config.big_blob_burst_bytes < kMaxFrameBytesV2 + 2) {
        config.big_blob_burst_bytes = kMaxFrameBytesV2 + 2;
    }

    std::error_code ec;
    fs::create_directories(config.store_dir, ec);
    if (ec) {
        return makeError(ErrorCode::Io, "ChatServiceV2: failed to create store_dir");
    }

    const fs::path db_path = fs::path(config.store_dir) / "apchat_v2.db";
    crypto::SecretBytes db_key   = config.master_key.clone();
    crypto::SecretBytes blob_key = config.master_key.clone();
    // Vymazani nadbytecne kopie master_key ihned po odvozeni klicu pro DB a BlobStore.
    config.master_key = crypto::SecretBytes{};

    auto store = ChatStoreV2::open(db_path.string(), std::move(db_key), config.quota);
    if (!store.ok()) return store.error();

    auto blob_store = BlobStoreV2::open(config.store_dir, std::move(blob_key));
    if (!blob_store.ok()) return blob_store.error();

    auto dev_hash = crypto::sha256(resolved_keys->signingPublicKey());
    if (!dev_hash.ok()) return dev_hash.error();

    auto impl = std::make_unique<Impl>();
    impl->device_keys = std::move(resolved_keys);
    impl->device_id   = dev_hash.value();
    if (isAllZero(config.self_user_fp)) {
        impl->self_user_fp = dev_hash.value();
    } else {
        impl->self_user_fp = config.self_user_fp;
    }
    // Deterministicky stream ID odvozeny z device_id (prvnich 8 bajtu SHA-256).
    auto stream_hash = crypto::sha256(impl->device_id);
    if (!stream_hash.ok()) return stream_hash.error();
    std::memcpy(impl->self_stream.data(), stream_hash.value().data(), impl->self_stream.size());

    impl->config     = std::move(config);
    impl->store      = store.take();
    impl->blob_store = blob_store.take();
    impl->big_tokens = static_cast<double>(impl->config.big_blob_burst_bytes);
    impl->my_presence.state      = PresenceStateV2::Available;
    impl->my_presence.changed_at = nowUnixMs() / 1000;

    // Obnova znamych skupin z ChatStoreV2 do GroupRosterKeeper.
    if (auto convs = impl->store->listConversations(true); convs.ok()) {
        for (const auto& c : convs.value()) {
            if (c.kind == ConversationKindV2::Group) {
                auto grp = impl->store->getGroup(c.conv_id);
                if (grp.ok() && grp.value().has_value() && grp.value()->latest_version > 0) {
                    bool restored = true;
                    for (uint64_t v = 1; v <= grp.value()->latest_version; ++v) {
                        auto r = impl->store->getGroupRoster(c.conv_id, v);
                        if (!r.ok() || !r.value().has_value() || !impl->groups.applyRoster(*r.value()).ok()) {
                            restored = false;
                            break;
                        }
                    }
                    if (restored) {
                        impl->known_groups.insert(c.conv_id);
                    }
                }
            }
        }
    }

    impl->startWorker();
    return std::unique_ptr<ChatServiceV2>(new ChatServiceV2(std::move(impl)));
}

Status ChatServiceV2::start() {
    return impl_->invokeStatus([this]() -> Status {
        if (!impl_->started) {
            impl_->started = true;
            if (impl_->in_background && impl_->store && !impl_->store->isOpen()) {
                if (const Status st = impl_->store->onForeground(); !st.ok()) return st;
                impl_->in_background = false;
            }
            impl_->emitEvent(LifecycleChangedEvent{"foreground", 0});
        }
        return okStatus();
    });
}

Status ChatServiceV2::close() {
    impl_->stopWorker();
    return okStatus();
}

bool ChatServiceV2::isClosed() const noexcept {
    return impl_->closed.load(std::memory_order_acquire);
}

bool ChatServiceV2::isStoreOpen() {
    return impl_->invokeValue<bool>(false, [this]() {
        return impl_->store && impl_->store->isOpen();
    });
}

void ChatServiceV2::setWakeCallback(WakeCallback cb) {
    std::lock_guard<std::mutex> lock(impl_->event_mutex);
    impl_->wake_cb = std::move(cb);
}

std::vector<ServiceEventV2> ChatServiceV2::drainEvents() {
    std::vector<ServiceEventV2> out;
    std::lock_guard<std::mutex> lock(impl_->event_mutex);
    out.reserve(impl_->events.size());
    while (!impl_->events.empty()) {
        out.push_back(std::move(impl_->events.front()));
        impl_->events.pop_front();
    }
    return out;
}

std::vector<ServiceEventV2> ChatServiceV2::waitEvents(int timeout_ms) {
    std::unique_lock<std::mutex> lock(impl_->event_mutex);
    auto pred = [this]() {
        return !impl_->events.empty() || impl_->closed.load(std::memory_order_acquire);
    };
    if (timeout_ms < 0) {
        impl_->event_cv.wait(lock, pred);
    } else if (timeout_ms > 0) {
        impl_->event_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred);
    }
    std::vector<ServiceEventV2> out;
    out.reserve(impl_->events.size());
    while (!impl_->events.empty()) {
        out.push_back(std::move(impl_->events.front()));
        impl_->events.pop_front();
    }
    return out;
}

uint64_t ChatServiceV2::droppedEvents() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->event_mutex);
    return impl_->dropped_events;
}

Status ChatServiceV2::onForeground() {
    return impl_->invokeStatus([this]() -> Status {
        if (impl_->store && !impl_->store->isOpen()) {
            if (const Status st = impl_->store->onForeground(); !st.ok()) return st;
        }
        impl_->in_background = false;
        impl_->emitEvent(LifecycleChangedEvent{"foreground", 0});
        return okStatus();
    });
}

Status ChatServiceV2::onBackground() {
    return impl_->invokeStatus([this]() -> Status {
        if (impl_->store && impl_->store->isOpen()) {
            if (const Status st = impl_->store->onBackground(); !st.ok()) return st;
        }
        impl_->in_background = true;
        impl_->emitEvent(LifecycleChangedEvent{"background", 0});
        return okStatus();
    });
}

Status ChatServiceV2::onNetworkChanged() {
    return impl_->invokeStatus([this]() -> Status {
        impl_->big_last_refill_ms = nowSteadyMs();
        impl_->big_tokens = static_cast<double>(impl_->config.big_blob_burst_bytes);
        impl_->emitEvent(LifecycleChangedEvent{"network_changed", 0});
        return okStatus();
    });
}

Status ChatServiceV2::onPushWake(uint32_t budget_ms) {
    return impl_->invokeStatus([this, budget_ms]() -> Status {
        if (impl_->store && !impl_->store->isOpen()) {
            if (const Status st = impl_->store->onForeground(); !st.ok()) return st;
        }
        impl_->emitEvent(LifecycleChangedEvent{"push_wake", budget_ms});
        return okStatus();
    });
}

DeviceId ChatServiceV2::deviceId() const noexcept {
    return impl_->device_id;
}

UserFp ChatServiceV2::selfUserFp() const noexcept {
    return impl_->self_user_fp;
}

std::shared_ptr<crypto::DeviceKeys> ChatServiceV2::sharedDeviceKeys() const noexcept {
    return impl_->device_keys;
}

std::string ChatServiceV2::primaryRelay() const {
    return impl_->config.primary_relay;
}

std::optional<RelayEndpointConfig> ChatServiceV2::secondaryRelay() const {
    return impl_->config.secondary_relay;
}

RelayFailoverConfig ChatServiceV2::failoverPolicy() const noexcept {
    return impl_->config.failover_policy;
}

Result<StoredMessage> ChatServiceV2::sendText(const ConversationId& conv_id, std::string_view text) {
    if (text.empty() || text.size() > kMaxTextMessageBytesV2 || !isAllowedTextV2(text, false)) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid text message");
    }
    std::string text_copy(text);
    return impl_->invokeResult<StoredMessage>([this, conv_id, text_copy = std::move(text_copy)]() -> Result<StoredMessage> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;

        CborValue payload = CborValue::map();
        payload.set("text", CborValue::text(text_copy));

        const uint64_t now_ms = nowUnixMs();
        auto seq = impl_->allocateSeqLocked(conv_id);
        if (!seq.ok()) return seq.error();

        MessageFrameV2 msg;
        msg.conversation_id  = conv_id;
        msg.origin_device_id = impl_->device_id;
        msg.stream           = impl_->self_stream;
        msg.seq              = seq.value();
        msg.sent_at_ms       = now_ms;
        msg.kind             = "text.1";
        if (const auto* roster = impl_->groups.currentRoster(conv_id)) {
            msg.roster_ver = roster->version;
        }
        msg.payload_cbor = ithaca::ap::codec::encodeCbor(payload);

        if (const Status st = signEnvelope(msg, *impl_->device_keys); !st.ok()) return st;
        if (const Status st = impl_->ensureConversationLocked(conv_id, now_ms); !st.ok()) return st;
        auto appended = impl_->store->appendMessage(msg, now_ms);
        if (!appended.ok()) return appended.error();
        if (const Status st = impl_->enqueueOutboundLocked(msg, false); !st.ok()) return st;

        StoredMessage stored{std::move(msg), now_ms};
        impl_->emitEvent(MessageAddedEvent{stored, true});
        impl_->emitEvent(ConversationUpdatedEvent{conv_id});
        return stored;
    });
}

Result<AttachmentResult> ChatServiceV2::importAndSendAttachment(const ConversationId& conv_id, ByteView data,
                                                                std::string_view mime_hint,
                                                                std::string_view filename,
                                                                std::string_view caption) {
    if (data.empty() || data.size() > kMaxBlobSizeBytes) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: attachment size out of bounds");
    }
    if (!caption.empty() && (caption.size() > kMaxTextMessageBytesV2 || !isAllowedTextV2(caption, false))) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid attachment caption");
    }

    const MediaKind kind = classifyMedia(data);
    std::vector<uint8_t> clean_bytes;
    if (kind == MediaKind::Jpeg) {
        auto stripped = stripJpegMetadata(data);
        if (!stripped.ok()) return stripped.error();
        clean_bytes = stripped.take();
    } else if (kind == MediaKind::Png) {
        auto stripped = stripPngMetadata(data);
        if (!stripped.ok()) return stripped.error();
        clean_bytes = stripped.take();
    } else {
        clean_bytes.assign(data.begin(), data.end());
    }

    std::string mime_copy(mime_hint);
    std::string file_copy(filename);
    std::string cap_copy(caption);

    return impl_->invokeResult<AttachmentResult>(
        [this, conv_id, clean_bytes = std::move(clean_bytes), kind,
         mime_copy = std::move(mime_copy), file_copy = std::move(file_copy),
         cap_copy = std::move(cap_copy)]() mutable -> Result<AttachmentResult> {
            ScopedZeroVec zero_clean{clean_bytes};
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
            return impl_->storeSanitizedAttachmentLocked(conv_id, clean_bytes, kind, mime_copy, file_copy, cap_copy);
        });
}

Result<AttachmentResult> ChatServiceV2::importAndSendAttachmentFd(const ConversationId& conv_id, int fd,
                                                                  std::string_view mime_hint,
                                                                  std::string_view filename,
                                                                  std::string_view caption) {
    if (fd < 0) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid file descriptor");
    }
    if (!caption.empty() && (caption.size() > kMaxTextMessageBytesV2 || !isAllowedTextV2(caption, false))) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid attachment caption");
    }

    std::string mime_copy(mime_hint);
    std::string file_copy(filename);
    std::string cap_copy(caption);

    return impl_->invokeResult<AttachmentResult>(
        [this, conv_id, fd, mime_copy = std::move(mime_copy),
         file_copy = std::move(file_copy), cap_copy = std::move(cap_copy)]() -> Result<AttachmentResult> {
            return impl_->importAndSendAttachmentStreamLocked(
                conv_id,
                [fd](std::span<uint8_t> dst) { return readFdChunk(fd, dst); },
                mime_copy, file_copy, cap_copy);
        });
}

Result<AttachmentResult> ChatServiceV2::importAndSendAttachmentHandle(const ConversationId& conv_id,
                                                                      void* win32_handle,
                                                                      std::string_view mime_hint,
                                                                      std::string_view filename,
                                                                      std::string_view caption) {
#if !defined(_WIN32)
    (void)conv_id;
    (void)win32_handle;
    (void)mime_hint;
    (void)filename;
    (void)caption;
    return makeError(ErrorCode::Unsupported, "ChatServiceV2: win32 handle import is only supported on Windows");
#else
    if (win32_handle == nullptr || win32_handle == INVALID_HANDLE_VALUE) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid Win32 HANDLE");
    }
    if (!caption.empty() && (caption.size() > kMaxTextMessageBytesV2 || !isAllowedTextV2(caption, false))) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid attachment caption");
    }

    std::string mime_copy(mime_hint);
    std::string file_copy(filename);
    std::string cap_copy(caption);

    return impl_->invokeResult<AttachmentResult>(
        [this, conv_id, win32_handle, mime_copy = std::move(mime_copy),
         file_copy = std::move(file_copy), cap_copy = std::move(cap_copy)]() -> Result<AttachmentResult> {
            return impl_->importAndSendAttachmentStreamLocked(
                conv_id,
                [win32_handle](std::span<uint8_t> dst) { return readWin32HandleChunk(win32_handle, dst); },
                mime_copy, file_copy, cap_copy);
        });
#endif
}

Result<bool> ChatServiceV2::hasBlob(const BlobId& blob_id) {
    return impl_->invokeResult<bool>([this, blob_id]() -> Result<bool> {
        return impl_->blob_store != nullptr && impl_->blob_store->hasBlob(blob_id);
    });
}

Result<size_t> ChatServiceV2::readBlobAt(const BlobId& blob_id, uint64_t offset, std::span<uint8_t> out) {
    if (out.empty()) return size_t{0};
    return impl_->invokeResult<size_t>([this, blob_id, offset, out]() -> Result<size_t> {
        return impl_->blob_store->readAt(blob_id, offset, out);
    });
}

Result<HistoryPageResult> ChatServiceV2::historyPage(const ConversationId& conv_id, size_t limit,
                                                     std::optional<MessageCursor> before_cursor) {
    return impl_->invokeResult<HistoryPageResult>([this, conv_id, limit, before_cursor]() -> Result<HistoryPageResult> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->historyPage(conv_id, limit, before_cursor);
    });
}

Result<std::vector<ConversationRecord>> ChatServiceV2::conversations(bool include_archived) {
    return impl_->invokeResult<std::vector<ConversationRecord>>([this, include_archived]() -> Result<std::vector<ConversationRecord>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->listConversations(include_archived);
    });
}

Status ChatServiceV2::markRead(const ConversationId& conv_id) {
    return impl_->invokeStatus([this, conv_id]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        auto existing = impl_->store->getConversation(conv_id);
        if (!existing.ok()) return existing.error();
        if (existing.value().has_value()) {
            ConversationRecord rec = *existing.value();
            rec.unread_count = 0;
            if (const Status st = impl_->store->upsertConversation(rec); !st.ok()) return st;
        }
        auto streams = impl_->store->listStreamsHave(conv_id);
        if (streams.ok()) {
            const uint64_t now_ms = nowUnixMs();
            for (const auto& s : streams.value()) {
                ReadFrameV2 rf;
                rf.conversation_id  = conv_id;
                rf.origin_device_id = s.origin_device_id;
                rf.stream           = s.stream;
                rf.seq              = s.have_seq;
                rf.read_at_ms       = now_ms;
                (void)impl_->enqueueOutboundLocked(rf, false);
            }
        }
        impl_->emitEvent(ConversationUpdatedEvent{conv_id});
        return okStatus();
    });
}

Status ChatServiceV2::setMyPresence(PresenceStateV2 state, std::string_view note) {
    if (note.size() > kMaxNoteBytesV2 || !isAllowedTextV2(note, true)) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid presence note");
    }
    std::string note_copy(note);
    return impl_->invokeStatus([this, state, note_copy = std::move(note_copy)]() -> Status {
        const uint64_t now_ms = nowUnixMs();
        PresenceFrameV2 pf;
        pf.state      = state;
        pf.note       = note_copy;
        pf.changed_at = now_ms / 1000;
        impl_->my_presence = pf;
        if (const Status st = impl_->enqueueOutboundLocked(pf, false); !st.ok()) return st;
        impl_->emitEvent(PresenceChangedEvent{state, pf.note, now_ms});
        return okStatus();
    });
}

PresenceFrameV2 ChatServiceV2::myPresence() {
    return impl_->invokeValue<PresenceFrameV2>(PresenceFrameV2{}, [this]() {
        return impl_->my_presence;
    });
}

Status ChatServiceV2::upsertContact(const ContactRecord& contact) {
    return impl_->invokeStatus([this, contact]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        ContactRecord rec = contact;
        const uint64_t now_ms = nowUnixMs();
        if (rec.created_at_ms == 0) rec.created_at_ms = now_ms;
        rec.updated_at_ms = now_ms;
        if (const Status st = impl_->store->upsertContact(rec); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{rec.user_fp});
        return okStatus();
    });
}

Result<std::vector<ContactRecord>> ChatServiceV2::listContacts() {
    return impl_->invokeResult<std::vector<ContactRecord>>([this]() -> Result<std::vector<ContactRecord>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->listContacts();
    });
}

Status ChatServiceV2::setContactVisibility(const UserFp& user_fp, bool visible) {
    return impl_->invokeStatus([this, user_fp, visible]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        const ContactVisibility vis = visible ? ContactVisibility::Visible : ContactVisibility::Invisible;
        if (const Status st = impl_->store->setContactVisibility(user_fp, vis); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{user_fp});
        return okStatus();
    });
}

Status ChatServiceV2::blockContact(const UserFp& user_fp, bool blocked) {
    return impl_->invokeStatus([this, user_fp, blocked]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->blockContact(user_fp, blocked); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{user_fp});
        return okStatus();
    });
}

Status ChatServiceV2::deleteContact(const UserFp& user_fp) {
    return impl_->invokeStatus([this, user_fp]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->deleteContact(user_fp); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{user_fp});
        return okStatus();
    });
}

Status ChatServiceV2::defineCustomAttr(const ContactAttrDef& def) {
    return impl_->invokeStatus([this, def]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->defineContactAttr(def);
    });
}

Result<std::vector<ContactAttrDef>> ChatServiceV2::listCustomAttrDefs() {
    return impl_->invokeResult<std::vector<ContactAttrDef>>([this]() -> Result<std::vector<ContactAttrDef>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->listContactAttrDefs();
    });
}

Status ChatServiceV2::setContactCustomAttr(const UserFp& user_fp, std::string_view attr_key, std::string_view value) {
    std::string key_copy(attr_key);
    std::string val_copy(value);
    return impl_->invokeStatus([this, user_fp, key_copy = std::move(key_copy), val_copy = std::move(val_copy)]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->setContactAttrValue(user_fp, key_copy, val_copy); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{user_fp});
        return okStatus();
    });
}

Result<std::vector<ContactAttrValue>> ChatServiceV2::getContactCustomAttrs(const UserFp& user_fp) {
    return impl_->invokeResult<std::vector<ContactAttrValue>>([this, user_fp]() -> Result<std::vector<ContactAttrValue>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->getContactAttrValues(user_fp);
    });
}

Status ChatServiceV2::setContactDevices(const UserFp& user_fp, std::vector<ContactDeviceRecord> devices) {
    return impl_->invokeStatus([this, user_fp, devices = std::move(devices)]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->setContactDevices(user_fp, devices); !st.ok()) return st;
        impl_->emitEvent(ContactUpdatedEvent{user_fp});
        return okStatus();
    });
}

Result<std::vector<ContactDeviceRecord>> ChatServiceV2::listAllContactDevices() {
    return impl_->invokeResult<std::vector<ContactDeviceRecord>>([this]() -> Result<std::vector<ContactDeviceRecord>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->listAllContactDevices();
    });
}

Result<std::vector<PeerHaveRecord>> ChatServiceV2::listPeerHave(const ConversationId& conv_id) {
    return impl_->invokeResult<std::vector<PeerHaveRecord>>([this, conv_id]() -> Result<std::vector<PeerHaveRecord>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->listPeerHave(conv_id);
    });
}

Result<ScratchpadRecord> ChatServiceV2::commitScratchpadWord(const ConversationId& conv_id, const PadId& pad_id,
                                                             std::string_view title, std::string_view body) {
    std::string title_copy(title);
    std::string body_copy(body);
    return impl_->invokeResult<ScratchpadRecord>(
        [this, conv_id, pad_id, title_copy = std::move(title_copy),
         body_copy = std::move(body_copy)]() -> Result<ScratchpadRecord> {
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;

            const uint64_t now_ms = nowUnixMs();
            const ScratchpadState* existing = impl_->scratchpads.findPad(conv_id, pad_id);

            auto applyAndEmit = [&](const ScratchpadUpdate& upd) -> Result<ScratchpadApplyResult> {
                auto res = impl_->scratchpads.applyUpdate(conv_id, upd);
                if (!res.ok()) return res.error();

                auto payload_cbor_val = encodeScratchpadPayload(upd);
                if (!payload_cbor_val.ok()) return payload_cbor_val.error();

                auto seq = impl_->allocateSeqLocked(conv_id);
                if (!seq.ok()) return seq.error();

                MessageFrameV2 msg;
                msg.conversation_id  = conv_id;
                msg.origin_device_id = impl_->device_id;
                msg.stream           = impl_->self_stream;
                msg.seq              = seq.value();
                msg.sent_at_ms       = now_ms;
                msg.kind             = "scratchpad.1";
                if (const auto* roster = impl_->groups.currentRoster(conv_id)) {
                    msg.roster_ver = roster->version;
                }
                msg.payload_cbor = ithaca::ap::codec::encodeCbor(payload_cbor_val.value());

                if (const Status st = signEnvelope(msg, *impl_->device_keys); !st.ok()) return st;
                if (const Status st = impl_->ensureConversationLocked(conv_id, now_ms); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(msg, now_ms); !app.ok()) return app.error();
                if (const Status st = impl_->enqueueOutboundLocked(msg, false); !st.ok()) return st;

                return res.value();
            };

            ScratchpadApplyResult last_apply{};
            if (existing == nullptr) {
                auto create_upd = impl_->scratchpads.makeCreate(conv_id, pad_id, impl_->device_id,
                                                                title_copy, body_copy, now_ms);
                if (!create_upd.ok()) return create_upd.error();
                auto res = applyAndEmit(create_upd.value());
                if (!res.ok()) return res.error();
                last_apply = res.value();
            } else {
                if (!title_copy.empty() && existing->title != title_copy) {
                    auto rename_upd = impl_->scratchpads.makeRename(conv_id, pad_id, impl_->device_id,
                                                                    title_copy, now_ms);
                    if (!rename_upd.ok()) return rename_upd.error();
                    auto res = applyAndEmit(rename_upd.value());
                    if (!res.ok()) return res.error();
                    last_apply = res.value();
                }
                auto edit_upd = impl_->scratchpads.makeEdit(conv_id, pad_id, impl_->device_id,
                                                            body_copy, now_ms);
                if (!edit_upd.ok()) return edit_upd.error();
                auto res = applyAndEmit(edit_upd.value());
                if (!res.ok()) return res.error();
                last_apply = res.value();
            }

            const ScratchpadState* state = impl_->scratchpads.findPad(conv_id, pad_id);
            if (state == nullptr) {
                return makeError(ErrorCode::Internal, "ChatServiceV2: scratchpad missing after apply");
            }

            ScratchpadRecord rec;
            rec.conv_id       = conv_id;
            rec.pad_id        = pad_id;
            rec.title         = state->title;
            rec.text          = state->text;
            rec.version       = state->version;
            rec.updated_at_ms = state->updated_at_ms;
            rec.deleted       = state->deleted;

            if (const Status st = impl_->store->upsertScratchpad(rec); !st.ok()) return st;

            ScratchpadRevisionRecord rev;
            rev.conv_id            = conv_id;
            rev.pad_id             = pad_id;
            rev.version            = state->version;
            rev.title              = state->title;
            rev.text               = state->text;
            rev.updated_at_ms      = state->updated_at_ms;
            rev.is_conflict_backup = last_apply.conflict_detected;
            if (const Status st = impl_->store->appendScratchpadRevision(rev); !st.ok()) return st;

            impl_->emitEvent(ScratchpadUpdatedEvent{conv_id, pad_id, state->version, last_apply.conflict_detected});
            return rec;
        });
}

Result<std::vector<ScratchpadRecord>> ChatServiceV2::listScratchpads(const ConversationId& conv_id) {
    return impl_->invokeResult<std::vector<ScratchpadRecord>>([this, conv_id]() -> Result<std::vector<ScratchpadRecord>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        const auto pads = impl_->scratchpads.listPads(conv_id);
        std::vector<ScratchpadRecord> out;
        out.reserve(pads.size());
        for (const auto& p : pads) {
            ScratchpadRecord rec;
            rec.conv_id       = conv_id;
            rec.pad_id        = p.pad_id;
            rec.title         = p.title;
            rec.text          = p.text;
            rec.version       = p.version;
            rec.updated_at_ms = p.updated_at_ms;
            rec.deleted       = p.deleted;
            out.push_back(std::move(rec));
        }
        return out;
    });
}

Result<std::vector<ScratchpadRevisionRecord>> ChatServiceV2::listScratchpadRevisions(const ConversationId& conv_id,
                                                                                     const PadId& pad_id) {
    return impl_->invokeResult<std::vector<ScratchpadRevisionRecord>>(
        [this, conv_id, pad_id]() -> Result<std::vector<ScratchpadRevisionRecord>> {
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
            return impl_->store->listScratchpadRevisions(conv_id, pad_id);
        });
}

Result<GroupRosterPayload> ChatServiceV2::createGroup(std::string_view name,
                                                      std::vector<GroupMember> initial_members) {
    if (name.empty() || name.size() > kMaxGroupNameBytes) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid group name");
    }
    std::string name_copy(name);
    return impl_->invokeResult<GroupRosterPayload>(
        [this, name_copy = std::move(name_copy),
         members = std::move(initial_members)]() mutable -> Result<GroupRosterPayload> {
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;

            GroupMember self_member;
            self_member.user_fp            = impl_->self_user_fp;
            self_member.signing_public_key = impl_->device_keys->signingPublicKey();
            self_member.role               = GroupRole::Admin;

            bool has_self = false;
            for (auto& m : members) {
                if (m.user_fp == impl_->self_user_fp) {
                    m.signing_public_key = self_member.signing_public_key;
                    m.role               = GroupRole::Admin;
                    has_self             = true;
                    break;
                }
            }
            if (!has_self) {
                members.push_back(self_member);
            }

            std::sort(members.begin(), members.end(),
                      [](const GroupMember& a, const GroupMember& b) { return a.user_fp < b.user_fp; });
            members.erase(std::unique(members.begin(), members.end(),
                                      [](const GroupMember& a, const GroupMember& b) { return a.user_fp == b.user_fp; }),
                          members.end());

            if (members.size() > kMaxGroupMembers) {
                return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: group exceeds 32 members");
            }

            ConversationId group_id{};
            if (const Status st = crypto::randomBytes(group_id); !st.ok()) return st;

            GroupRosterPayload roster;
            roster.group_id      = group_id;
            roster.version       = 1;
            roster.prev_hash     = {};
            roster.name          = name_copy;
            roster.members       = std::move(members);
            roster.admin_user_fp = impl_->self_user_fp;

            if (const Status st = signGroupRoster(roster, *impl_->device_keys); !st.ok()) return st;
            if (const Status st = impl_->groups.applyRoster(roster); !st.ok()) return st;

            const uint64_t now_ms = nowUnixMs();
            if (const Status st = impl_->store->saveGroupRoster(roster, now_ms); !st.ok()) return st;
            impl_->known_groups.insert(group_id);

            ConversationRecord conv;
            conv.conv_id         = group_id;
            conv.kind            = ConversationKindV2::Group;
            conv.title           = roster.name;
            conv.last_sent_at_ms = now_ms;
            if (const Status st = impl_->store->upsertConversation(conv); !st.ok()) return st;

            auto cbor_val = encodeGroupRosterPayload(roster);
            if (!cbor_val.ok()) return cbor_val.error();

            auto seq = impl_->allocateSeqLocked(group_id);
            if (!seq.ok()) return seq.error();

            MessageFrameV2 msg;
            msg.conversation_id  = group_id;
            msg.origin_device_id = impl_->device_id;
            msg.stream           = impl_->self_stream;
            msg.seq              = seq.value();
            msg.sent_at_ms       = now_ms;
            msg.kind             = "group_roster.1";
            msg.roster_ver       = roster.version;
            msg.payload_cbor     = ithaca::ap::codec::encodeCbor(cbor_val.value());

            if (const Status st = signEnvelope(msg, *impl_->device_keys); !st.ok()) return st;
            if (auto app = impl_->store->appendMessage(msg, now_ms); !app.ok()) return app.error();
            if (const Status st = impl_->enqueueOutboundLocked(msg, false); !st.ok()) return st;

            impl_->emitEvent(GroupUpdatedEvent{group_id, roster.version});
            impl_->emitEvent(ConversationUpdatedEvent{group_id});
            return roster;
        });
}

Status ChatServiceV2::applyGroupRoster(const GroupRosterPayload& roster) {
    return impl_->invokeStatus([this, roster]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->groups.applyRoster(roster); !st.ok()) return st;

        const uint64_t now_ms = nowUnixMs();
        if (const Status st = impl_->store->saveGroupRoster(roster, now_ms); !st.ok()) return st;
        impl_->known_groups.insert(roster.group_id);

        ConversationRecord conv;
        conv.conv_id         = roster.group_id;
        conv.kind            = ConversationKindV2::Group;
        conv.title           = roster.name;
        conv.last_sent_at_ms = now_ms;
        if (const Status st = impl_->store->upsertConversation(conv); !st.ok()) return st;

        impl_->emitEvent(GroupUpdatedEvent{roster.group_id, roster.version});
        impl_->emitEvent(ConversationUpdatedEvent{roster.group_id});
        return okStatus();
    });
}

Result<std::vector<GroupRosterPayload>> ChatServiceV2::listGroups() {
    return impl_->invokeResult<std::vector<GroupRosterPayload>>([this]() -> Result<std::vector<GroupRosterPayload>> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        std::vector<GroupRosterPayload> out;
        for (const auto& gid : impl_->known_groups) {
            if (const auto* r = impl_->groups.currentRoster(gid)) {
                out.push_back(*r);
            }
        }
        return out;
    });
}

// ---- Pripominky / budiky (ReminderEngine) -------------------------------------------------------

Result<ReminderRecord> ChatServiceV2::offerReminder(const ConversationId& conv_id, uint64_t fire_at_ms,
                                                    std::string_view text, uint8_t repeat_weekdays_mask,
                                                    std::optional<ReminderId> reminder_id, uint64_t now_ms) {
    std::string text_copy(text);
    return impl_->invokeResult<ReminderRecord>(
        [this, conv_id, fire_at_ms, text_copy = std::move(text_copy),
         repeat_weekdays_mask, reminder_id, now_ms]() -> Result<ReminderRecord> {
            ReminderId rid{};
            if (reminder_id.has_value()) {
                rid = *reminder_id;
            } else if (const Status st = crypto::randomBytes(rid); !st.ok()) {
                return st;
            }
            const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();

            ReminderPayload payload;
            payload.reminder_id          = rid;
            payload.op                   = ReminderOp::Offer;
            payload.fire_at_ms           = fire_at_ms;
            payload.text                 = text_copy;
            payload.repeat_weekdays_mask = repeat_weekdays_mask;

            if (const Status st = impl_->reminders.applyEvent(conv_id, impl_->self_user_fp, payload, ts); !st.ok()) {
                return st;
            }
            impl_->known_reminder_convs.insert(conv_id);

            auto cbor_val = encodeReminderPayload(payload);
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "reminder.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }

            const ReminderRecord* rec = impl_->reminders.findReminder(conv_id, rid);
            if (rec == nullptr) return makeError(ErrorCode::Internal, "ChatServiceV2: reminder missing after offer");
            impl_->emitEvent(ConversationUpdatedEvent{conv_id});
            return *rec;
        });
}

Result<ReminderRecord> ChatServiceV2::applyReminderOp(const ConversationId& conv_id, const ReminderId& reminder_id,
                                                      ReminderOp op, uint64_t now_ms) {
    if (op == ReminderOp::Offer) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: use offerReminder for Offer");
    }
    return impl_->invokeResult<ReminderRecord>(
        [this, conv_id, reminder_id, op, now_ms]() -> Result<ReminderRecord> {
            const ReminderRecord* existing = impl_->reminders.findReminder(conv_id, reminder_id);
            if (existing == nullptr) {
                return makeError(ErrorCode::NotFound, "ChatServiceV2: reminder not found");
            }
            const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();

            ReminderPayload payload;
            payload.reminder_id          = reminder_id;
            payload.op                   = op;
            payload.fire_at_ms           = existing->fire_at_ms;
            payload.text                 = existing->text;
            payload.repeat_weekdays_mask = existing->repeat_weekdays_mask;

            if (const Status st = impl_->reminders.applyEvent(conv_id, impl_->self_user_fp, payload, ts); !st.ok()) {
                return st;
            }

            auto cbor_val = encodeReminderPayload(payload);
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "reminder.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }

            const ReminderRecord* updated = impl_->reminders.findReminder(conv_id, reminder_id);
            if (updated == nullptr) return makeError(ErrorCode::Internal, "ChatServiceV2: reminder missing after op");
            impl_->emitEvent(ConversationUpdatedEvent{conv_id});
            return *updated;
        });
}

Status ChatServiceV2::snoozeReminder(const ReminderId& reminder_id, uint64_t now_ms, uint64_t snooze_ms,
                                     std::optional<ConversationId> conv_id) {
    return impl_->invokeStatus([this, reminder_id, now_ms, snooze_ms, conv_id]() -> Status {
        const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();
        if (conv_id.has_value()) {
            return impl_->reminders.snooze(*conv_id, reminder_id, ts, snooze_ms);
        }
        return impl_->reminders.snooze(reminder_id, ts, snooze_ms);
    });
}

size_t ChatServiceV2::tickReminders(uint64_t now_ms) {
    return impl_->invokeValue<size_t>(0, [this, now_ms]() {
        const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();
        return impl_->reminders.tick(ts);
    });
}

std::vector<ReminderRecord> ChatServiceV2::listReminders(std::optional<ConversationId> conv_id) {
    return impl_->invokeValue<std::vector<ReminderRecord>>({}, [this, conv_id]() {
        if (conv_id.has_value()) {
            return impl_->reminders.listReminders(*conv_id);
        }
        std::vector<ReminderRecord> all;
        for (const auto& cid : impl_->known_reminder_convs) {
            auto part = impl_->reminders.listReminders(cid);
            all.insert(all.end(), std::make_move_iterator(part.begin()), std::make_move_iterator(part.end()));
        }
        return all;
    });
}

std::optional<ReminderRecord> ChatServiceV2::nextActiveReminder(std::optional<ConversationId> conv_id) {
    return impl_->invokeValue<std::optional<ReminderRecord>>(std::nullopt, [this, conv_id]() {
        if (conv_id.has_value()) {
            return impl_->reminders.nextActiveReminder(*conv_id);
        }
        return impl_->reminders.nextActiveReminder();
    });
}

// ---- QR pozvanky (invite.h) ---------------------------------------------------------------------

Result<CreatedInvite> ChatServiceV2::createInvite(std::string_view display_name, ByteView signed_device_list) {
    std::string name_copy(display_name);
    std::vector<uint8_t> sdl_copy(signed_device_list.begin(), signed_device_list.end());
    return impl_->invokeResult<CreatedInvite>(
        [this, name_copy = std::move(name_copy), sdl_copy = std::move(sdl_copy)]() mutable -> Result<CreatedInvite> {
            auto ic_res = generateInviteCode();
            if (!ic_res.ok()) return ic_res.error();
            InviteCode ic = ic_res.take();

            auto formatted = formatInviteCode(ic.handle, ic.secret_k.view());
            if (!formatted.ok()) return formatted.error();

            InviteBundle bundle;
            bundle.version         = 1;
            bundle.user_public_key = impl_->device_keys->signingPublicKey();
            bundle.name            = std::move(name_copy);
            if (!sdl_copy.empty()) {
                bundle.signed_device_list = std::move(sdl_copy);
            } else {
                // Minimalni seznam zarizeni podepsany klicem tohoto zarizeni.
                CborValue dev = CborValue::map();
                dev.set("device_id", CborValue::bytes(impl_->device_id));
                dev.set("user_fp", CborValue::bytes(impl_->self_user_fp));
                std::vector<uint8_t> body = ithaca::ap::codec::encodeCbor(dev);
                auto sig = impl_->device_keys->sign(body);
                if (!sig.ok()) return sig.error();
                CborValue signed_list = CborValue::map();
                signed_list.set("body", CborValue::bytes(std::move(body)));
                signed_list.set("sig", CborValue::bytes(sig.value()));
                bundle.signed_device_list = ithaca::ap::codec::encodeCbor(signed_list);
            }

            auto box_a = sealInviteBoxA(ic.handle, ic.secret_k.view(), bundle);
            if (!box_a.ok()) return box_a.error();

            CreatedInvite out;
            out.code   = formatted.take();
            out.handle = ic.handle;
            out.box_a  = box_a.take();
            return out;
        });
}

Result<VerifiedInvite> ChatServiceV2::parseInvite(std::string_view code, ByteView box_a,
                                                  std::optional<UserFp> peer_user_fp) {
    std::string code_copy(code);
    std::vector<uint8_t> box_copy(box_a.begin(), box_a.end());
    return impl_->invokeResult<VerifiedInvite>(
        [this, code_copy = std::move(code_copy), box_copy = std::move(box_copy),
         peer_user_fp]() mutable -> Result<VerifiedInvite> {
            auto parsed = parseInviteCode(code_copy);
            crypto::secureZero(code_copy.data(), code_copy.size());
            if (!parsed.ok()) return parsed.error();
            InviteCode ic = parsed.take();

            VerifiedInvite out;
            out.handle       = ic.handle;
            out.peer_user_fp = peer_user_fp;

            if (!box_copy.empty()) {
                auto bundle = openInviteBoxA(ic.handle, ic.secret_k.view(), box_copy);
                if (!bundle.ok()) return bundle.error();
                auto fp_hash = crypto::sha256(bundle.value().user_public_key);
                if (!fp_hash.ok()) return fp_hash.error();
                if (!out.peer_user_fp.has_value()) {
                    out.peer_user_fp = fp_hash.value();
                }
                out.bundle = bundle.take();
            }

            if (out.peer_user_fp.has_value()) {
                const SafetyCode sc       = safetyCode(impl_->self_user_fp, *out.peer_user_fp);
                out.safety_code           = sc;
                out.safety_code_formatted = formatSafetyCode(sc);
            }
            return out;
        });
}

// ---- Hovory (CallEngine, call.1) ----------------------------------------------------------------

Result<CallSignalPayload> ChatServiceV2::startCall(const ConversationId& conv_id, AudioProfile profile,
                                                   bool video_enabled, bool relay_fallback_allowed,
                                                   uint8_t music_channels, std::optional<CallId> call_id) {
    return impl_->invokeResult<CallSignalPayload>(
        [this, conv_id, profile, video_enabled, relay_fallback_allowed, music_channels, call_id]()
            -> Result<CallSignalPayload> {
            CallId cid{};
            if (call_id.has_value()) {
                cid = *call_id;
            } else if (const Status st = crypto::randomBytes(cid); !st.ok()) {
                return st;
            }
            MediaSalt salt{};
            if (const Status st = crypto::randomBytes(salt); !st.ok()) return st;

            const uint64_t ts = nowUnixMs();
            auto sig = impl_->calls.startOutgoingCall(conv_id, cid, profile, video_enabled,
                                                      relay_fallback_allowed, salt, ts, music_channels);
            crypto::secureZero(salt.data(), salt.size());
            if (!sig.ok()) return sig.error();

            auto cbor_val = encodeCallSignalPayload(sig.value());
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "call.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }
            return sig.take();
        });
}

Result<CallSignalPayload> ChatServiceV2::acceptCall(const CallId& call_id, AudioProfile accepted_profile,
                                                    bool video_enabled, uint8_t music_channels) {
    return impl_->invokeResult<CallSignalPayload>(
        [this, call_id, accepted_profile, video_enabled, music_channels]() -> Result<CallSignalPayload> {
            MediaSalt salt{};
            if (const Status st = crypto::randomBytes(salt); !st.ok()) return st;

            const uint64_t ts = nowUnixMs();
            const ConversationId conv_id = impl_->calls.activeConversationId();
            auto sig = impl_->calls.acceptIncomingCall(call_id, accepted_profile, video_enabled,
                                                       salt, ts, music_channels);
            crypto::secureZero(salt.data(), salt.size());
            if (!sig.ok()) return sig.error();

            auto cbor_val = encodeCallSignalPayload(sig.value());
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "call.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }
            return sig.take();
        });
}

Result<CallSignalPayload> ChatServiceV2::changeCallMode(const CallId& call_id, AudioProfile profile,
                                                        bool video_enabled, uint8_t music_channels) {
    return impl_->invokeResult<CallSignalPayload>(
        [this, call_id, profile, video_enabled, music_channels]() -> Result<CallSignalPayload> {
            const uint64_t ts = nowUnixMs();
            const ConversationId conv_id = impl_->calls.activeConversationId();
            auto sig = impl_->calls.changeMode(call_id, profile, video_enabled, ts, music_channels);
            if (!sig.ok()) return sig.error();

            auto cbor_val = encodeCallSignalPayload(sig.value());
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "call.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }
            return sig.take();
        });
}

Result<CallSignalPayload> ChatServiceV2::hangupCall(const CallId& call_id, std::string_view reason) {
    std::string reason_copy(reason);
    return impl_->invokeResult<CallSignalPayload>(
        [this, call_id, reason_copy = std::move(reason_copy)]() mutable -> Result<CallSignalPayload> {
            const uint64_t ts = nowUnixMs();
            const ConversationId conv_id = impl_->calls.activeConversationId();
            auto sig = impl_->calls.hangup(call_id, std::move(reason_copy), ts);
            if (!sig.ok()) return sig.error();

            auto cbor_val = encodeCallSignalPayload(sig.value());
            if (!cbor_val.ok()) return cbor_val.error();
            if (const Status st = impl_->emitModuleMessageLocked(conv_id, "call.1", cbor_val.value(), ts); !st.ok()) {
                return st;
            }
            return sig.take();
        });
}

CallStateSnapshot ChatServiceV2::callState() {
    return impl_->invokeValue<CallStateSnapshot>(CallStateSnapshot{}, [this]() {
        return impl_->snapshotCallLocked();
    });
}

// ---- InboundDispatcher (Single Gate ze sitove vrstvy) -------------------------------------------

Status ChatServiceV2::onPeerConnected(const DeviceId& peer_device, const std::optional<UserFp>& peer_account_fp) {
    return impl_->invokeStatus([this, peer_device, peer_account_fp]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        const uint64_t now_ms = nowUnixMs();

        if (peer_account_fp.has_value()) {
            auto contact = impl_->store->getContact(*peer_account_fp);
            if (!contact.ok()) return contact.error();
            if (contact.value().has_value() && contact.value()->blocked) {
                return makeError(ErrorCode::VerificationFailed, "ChatServiceV2: peer contact is blocked");
            }
            (void)impl_->store->updateContactLastSeen(*peer_account_fp, now_ms);
        }

        Impl::ConnectedPeerState state;
        state.account_fp      = peer_account_fp;
        state.connected_at_ms = now_ms;
        impl_->connected_peers[peer_device] = std::move(state);
        return okStatus();
    });
}

Status ChatServiceV2::onPeerFrame(const DeviceId& peer_device, const std::optional<UserFp>& peer_account_fp,
                                  const FrameV2& frame, const std::array<uint8_t, 65>& peer_signing_pub) {
    return impl_->invokeStatus([this, peer_device, peer_account_fp, frame, peer_signing_pub]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        const uint64_t now_ms = nowUnixMs();

        if (const auto* msg = std::get_if<MessageFrameV2>(&frame)) {
            // 1. Prisne overeni podpisu obalky a vazby peer_signing_pub <-> peer_device <-> origin_device_id.
            if (const Status st = verifyEnvelopeSignature(*msg, peer_signing_pub); !st.ok()) {
                return makeError(ErrorCode::VerificationFailed,
                                 "ChatServiceV2: message envelope signature verification failed");
            }
            auto pub_hash = crypto::sha256(peer_signing_pub);
            if (!pub_hash.ok() || pub_hash.value() != peer_device || msg->origin_device_id != peer_device) {
                return makeError(ErrorCode::VerificationFailed,
                                 "ChatServiceV2: peer signing key does not match origin_device_id");
            }

            // 2. Dekodovani payloadu (je-li neprazdny) a striktni kontrola sender_user_fp.
            std::optional<CborValue> payload_cbor;
            if (!msg->payload_cbor.empty()) {
                auto decoded = ithaca::ap::codec::decodeCbor(msg->payload_cbor);
                if (!decoded.ok()) return decoded.error();
                payload_cbor = decoded.take();
            }

            UserFp sender_user_fp = impl_->self_user_fp;
            if (peer_account_fp.has_value()) {
                sender_user_fp = *peer_account_fp;

                // Zablokovany kontakt nesmi dorucit zadnou zpravu.
                auto contact = impl_->store->getContact(*peer_account_fp);
                if (!contact.ok()) return contact.error();
                if (contact.value().has_value() && contact.value()->blocked) {
                    return makeError(ErrorCode::VerificationFailed, "ChatServiceV2: peer contact is blocked");
                }

                // Cizi kontakt nesmi vkladat zpravy do vlastni Self/Notes konverzace.
                auto self_conv = selfConversationIdV2(impl_->self_user_fp);
                if (self_conv.ok() && self_conv.value() == msg->conversation_id) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: foreign contact cannot target self conversation");
                }

                // Pokud je konverzace znama kontaktni konverzace jineho uzivatele, zamitnout.
                auto existing_conv = impl_->store->getConversation(msg->conversation_id);
                if (!existing_conv.ok()) return existing_conv.error();
                if (existing_conv.value().has_value() &&
                    existing_conv.value()->kind == ConversationKindV2::Contact &&
                    existing_conv.value()->peer_user_fp.has_value() &&
                    *existing_conv.value()->peer_user_fp != *peer_account_fp) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: conversation belongs to a different contact");
                }

                // Pokud je zarizeni registrovane v contact_devices pod jinym uctem, zamitnout.
                if (auto devs = impl_->store->listAllContactDevices(); devs.ok()) {
                    for (const auto& d : devs.value()) {
                        if (d.device_id == peer_device && d.user_fp != *peer_account_fp) {
                            return makeError(ErrorCode::VerificationFailed,
                                             "ChatServiceV2: peer device belongs to a different contact account");
                        }
                    }
                }
            }

            // Pokud payload obsahuje pole "sender_user_fp", musi presne odpovidat overenemu uctu.
            if (payload_cbor.has_value() && payload_cbor->isMap()) {
                if (const CborValue* claimed = payload_cbor->find("sender_user_fp")) {
                    if (!claimed->isBytes() || claimed->asBytes().size() != sender_user_fp.size() ||
                        std::memcmp(claimed->asBytes().data(), sender_user_fp.data(), sender_user_fp.size()) != 0) {
                        return makeError(ErrorCode::VerificationFailed,
                                         "ChatServiceV2: sender_user_fp mismatch with authenticated peer account");
                    }
                }
            }

            auto ensureInboundConv = [&]() -> Status {
                auto existing = impl_->store->getConversation(msg->conversation_id);
                if (!existing.ok()) return existing.error();
                if (existing.value().has_value()) {
                    ConversationRecord rec = *existing.value();
                    bool dirty = false;
                    if (now_ms > rec.last_sent_at_ms) {
                        rec.last_sent_at_ms = now_ms;
                        dirty = true;
                    }
                    if (peer_account_fp.has_value() && rec.kind == ConversationKindV2::Contact &&
                        !rec.peer_user_fp.has_value()) {
                        rec.peer_user_fp = *peer_account_fp;
                        dirty = true;
                    }
                    return dirty ? impl_->store->upsertConversation(rec) : okStatus();
                }
                ConversationRecord rec;
                rec.conv_id         = msg->conversation_id;
                rec.last_sent_at_ms = now_ms;
                auto self_id = selfConversationIdV2(impl_->self_user_fp);
                if (self_id.ok() && self_id.value() == msg->conversation_id) {
                    rec.kind  = ConversationKindV2::Self;
                    rec.title = "Notes";
                } else if (impl_->groups.currentRoster(msg->conversation_id) != nullptr) {
                    rec.kind  = ConversationKindV2::Group;
                    rec.title = impl_->groups.currentRoster(msg->conversation_id)->name;
                } else {
                    rec.kind         = ConversationKindV2::Contact;
                    rec.peer_user_fp = peer_account_fp;
                }
                return impl_->store->upsertConversation(rec);
            };

            // 3. Smerovani podle kind.
            if (msg->kind == "text.1" || msg->kind == "text" || msg->kind == "chat") {
                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                auto appended = impl_->store->appendMessage(*msg, now_ms);
                if (!appended.ok()) return appended.error();
                if (appended.value()) {
                    StoredMessage stored{*msg, now_ms};
                    impl_->emitEvent(MessageAddedEvent{std::move(stored), msg->origin_device_id == impl_->device_id});
                    impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                }
                return okStatus();
            }

            if (msg->kind == "scratchpad.1") {
                if (!payload_cbor.has_value()) {
                    return makeError(ErrorCode::Format, "ChatServiceV2: empty scratchpad.1 payload");
                }
                auto upd = decodeScratchpadPayload(*payload_cbor, msg->origin_device_id, msg->sent_at_ms);
                if (!upd.ok()) return upd.error();
                auto applied = impl_->scratchpads.applyUpdate(msg->conversation_id, upd.value());
                if (!applied.ok()) return applied.error();

                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(*msg, now_ms); !app.ok()) return app.error();

                if (const ScratchpadState* state = impl_->scratchpads.findPad(msg->conversation_id, upd.value().pad_id)) {
                    ScratchpadRecord rec;
                    rec.conv_id       = msg->conversation_id;
                    rec.pad_id        = upd.value().pad_id;
                    rec.title         = state->title;
                    rec.text          = state->text;
                    rec.version       = state->version;
                    rec.updated_at_ms = state->updated_at_ms;
                    rec.deleted       = state->deleted;
                    if (const Status st = impl_->store->upsertScratchpad(rec); !st.ok()) return st;

                    ScratchpadRevisionRecord rev;
                    rev.conv_id            = msg->conversation_id;
                    rev.pad_id             = upd.value().pad_id;
                    rev.version            = state->version;
                    rev.title              = state->title;
                    rev.text               = state->text;
                    rev.updated_at_ms      = state->updated_at_ms;
                    rev.is_conflict_backup = applied.value().conflict_detected;
                    if (const Status st = impl_->store->appendScratchpadRevision(rev); !st.ok()) return st;

                    impl_->emitEvent(ScratchpadUpdatedEvent{msg->conversation_id, upd.value().pad_id,
                                                            state->version, applied.value().conflict_detected});
                }
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                return okStatus();
            }

            if (msg->kind == "reminder.1") {
                if (!payload_cbor.has_value()) {
                    return makeError(ErrorCode::Format, "ChatServiceV2: empty reminder.1 payload");
                }
                auto payload = decodeReminderPayload(*payload_cbor);
                if (!payload.ok()) return payload.error();
                if (const Status st = impl_->reminders.applyEvent(msg->conversation_id, sender_user_fp,
                                                                  payload.value(), now_ms);
                    !st.ok()) {
                    return st;
                }
                impl_->known_reminder_convs.insert(msg->conversation_id);
                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(*msg, now_ms); !app.ok()) return app.error();
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                return okStatus();
            }

            if (msg->kind == "call.1") {
                if (!payload_cbor.has_value()) {
                    return makeError(ErrorCode::Format, "ChatServiceV2: empty call.1 payload");
                }
                auto sig = decodeCallSignalPayload(*payload_cbor);
                if (!sig.ok()) return sig.error();
                if (const Status st = impl_->calls.onRemoteSignal(msg->conversation_id, sender_user_fp,
                                                                  sig.value(), now_ms);
                    !st.ok()) {
                    return st;
                }
                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(*msg, now_ms); !app.ok()) return app.error();
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                return okStatus();
            }

            if (msg->kind == "group_roster.1") {
                if (!payload_cbor.has_value()) {
                    return makeError(ErrorCode::Format, "ChatServiceV2: empty group_roster.1 payload");
                }
                auto roster = decodeGroupRosterPayload(*payload_cbor);
                if (!roster.ok()) return roster.error();
                if (const Status st = impl_->groups.applyRoster(roster.value()); !st.ok()) return st;
                if (const Status st = impl_->store->saveGroupRoster(roster.value(), now_ms); !st.ok()) return st;
                impl_->known_groups.insert(roster.value().group_id);
                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(*msg, now_ms); !app.ok()) return app.error();
                impl_->emitEvent(GroupUpdatedEvent{roster.value().group_id, roster.value().version});
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                return okStatus();
            }

            // Dopredna kompatibilita pro nezname druhy zprav.
            if (const Status st = ensureInboundConv(); !st.ok()) return st;
            auto appended = impl_->store->appendMessage(*msg, now_ms);
            if (!appended.ok()) return appended.error();
            if (appended.value()) {
                StoredMessage stored{*msg, now_ms};
                impl_->emitEvent(MessageAddedEvent{std::move(stored), msg->origin_device_id == impl_->device_id});
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
            }
            return okStatus();
        }

        if (const auto* pres = std::get_if<PresenceFrameV2>(&frame)) {
            auto& peer_state = impl_->connected_peers[peer_device];
            peer_state.account_fp = peer_account_fp;
            peer_state.presence   = *pres;
            if (peer_account_fp.has_value()) {
                (void)impl_->store->updateContactLastSeen(*peer_account_fp, now_ms);
            }
            const uint64_t ts = (pres->changed_at != 0) ? (pres->changed_at * 1000ull) : now_ms;
            impl_->emitEvent(PresenceChangedEvent{pres->state, pres->note, ts});
            return okStatus();
        }

        if (const auto* ack = std::get_if<AckFrameV2>(&frame)) {
            PeerHaveRecord rec;
            rec.peer_device_id   = peer_device;
            rec.origin_device_id = ack->origin_device_id;
            rec.stream           = ack->stream;
            rec.have_seq         = std::max(ack->have, ack->received);
            return impl_->store->upsertPeerHave(ack->conversation_id, rec);
        }

        if (const auto* rd = std::get_if<ReadFrameV2>(&frame)) {
            PeerHaveRecord rec;
            rec.peer_device_id   = peer_device;
            rec.origin_device_id = rd->origin_device_id;
            rec.stream           = rd->stream;
            rec.have_seq         = rd->seq;
            rec.read_seq         = rd->seq;
            rec.read_at_ms       = rd->read_at_ms;
            return impl_->store->upsertPeerHave(rd->conversation_id, rec);
        }

        return okStatus();
    });
}

void ChatServiceV2::onPeerDisconnected(const DeviceId& peer_device) {
    (void)impl_->invokeStatus([this, peer_device]() -> Status {
        impl_->connected_peers.erase(peer_device);
        return okStatus();
    });
}

Status ChatServiceV2::enqueueOutboundFrame(FrameV2 frame, bool blob_is_big) {
    return impl_->invokeStatus([this, frame = std::move(frame), blob_is_big]() mutable -> Status {
        return impl_->enqueueOutboundLocked(std::move(frame), blob_is_big);
    });
}

std::optional<OutboundFrameItem> ChatServiceV2::takeNextOutboundFrame(uint64_t now_ms, bool allow_bulk) {
    return impl_->invokeValue<std::optional<OutboundFrameItem>>(std::nullopt, [this, now_ms, allow_bulk]() {
        return impl_->takeNextOutboundLocked(now_ms, allow_bulk);
    });
}

size_t ChatServiceV2::outboundQueueSize() {
    return impl_->invokeValue<size_t>(0, [this]() {
        size_t total = 0;
        for (const auto& q : impl_->qos_queues) total += q.size();
        return total;
    });
}

std::optional<BlobTransferProgress> ChatServiceV2::blobProgress(const BlobId& blob_id) {
    return impl_->invokeValue<std::optional<BlobTransferProgress>>(std::nullopt, [this, blob_id]() -> std::optional<BlobTransferProgress> {
        auto it = impl_->blob_progress.find(blob_id);
        if (it == impl_->blob_progress.end()) return std::nullopt;
        return it->second;
    });
}

}  // namespace apchat::v2
