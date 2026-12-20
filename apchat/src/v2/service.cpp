// @component apchat_service_v2
// @purpose   Implementace Single-Actor ChatServiceV2: Core Worker vlakno, 5stupnova QoS fronta P0..P4, token-bucket, EWMA ETA, wake callback mimo zamky a streamovany import priloh.
// @depends   core, crypto, ap_codec, ap_identity, ap_secure, apchat_protocol_v2
// @thread    any
#include <apchat/v2/service.h>

#include <apchat/v2/media_guard.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/ap/secure/signatures.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/random.h>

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

bool hasForbiddenStreamedIsoBmffTag(ByteView window) noexcept {
    if (window.size() < 4) return false;
    static constexpr std::array<uint8_t, 4> kForbiddenTags[] = {
        {'E', 'x', 'i', 'f'},
        {'X', 'M', 'P', ' '},
        {'X', 'M', 'P', '_'},
        {0xA9u, 'x', 'y', 'z'},
        {'l', 'o', 'c', 'i'},
        {'g', 'p', 's', ' '},
    };
    for (const auto& tag : kForbiddenTags) {
        if (std::search(window.begin(), window.end(), tag.begin(), tag.end()) != window.end()) {
            return true;
        }
    }
    return false;
}

struct StagedAttachmentInfo {
    BlobId               blob_id{};
    crypto::Sha256Digest sha256{};
    uint64_t             total_size = 0;
    MediaKind            media_kind = MediaKind::File;
    std::string          resolved_mime;
    double               ewma_bps = 0.0;
};

Result<std::vector<uint8_t>> sanitizeMediaBuffer(MediaKind kind, ByteView raw) {
    switch (kind) {
        case MediaKind::Jpeg:
            return stripJpegMetadata(raw);
        case MediaKind::Png:
            return stripPngMetadata(raw);
        case MediaKind::WebP:
            return stripWebpMetadata(raw);
        case MediaKind::Heic:
        case MediaKind::Mp4:
            return stripIsoBmffMetadata(raw);
        case MediaKind::File:
            break;
    }
    return std::vector<uint8_t>(raw.begin(), raw.end());
}

Result<StagedAttachmentInfo> writeBufferToBlobStoreUnlocked(BlobStoreV2& bs,
                                                            ByteView clean_bytes,
                                                            MediaKind media_kind,
                                                            std::string resolved_mime) {
    if (clean_bytes.empty() || clean_bytes.size() > kMaxBlobSizeBytes) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid attachment size");
    }

    BlobId blob_id{};
    if (const Status st = crypto::randomBytes(blob_id); !st.ok()) return st;

    Sha256Stream sha;
    const uint64_t total_size = clean_bytes.size();
    uint64_t offset = 0;
    double ewma_bps = 0.0;

    while (offset < total_size) {
        const uint64_t t0 = nowSteadyMs();
        const size_t chunk_len = static_cast<size_t>(
            std::min<uint64_t>(kBlobChunkPlainBytes, total_size - offset));
        const bool is_final = (offset + chunk_len) == total_size;
        const ByteView chunk = clean_bytes.subspan(static_cast<size_t>(offset), chunk_len);

        sha.update(chunk);
        if (const Status st = bs.writeChunk(blob_id, offset, chunk, is_final); !st.ok()) {
            (void)bs.removePart(blob_id);
            return st;
        }
        offset += chunk_len;
        const double dt_sec = std::max(0.001, static_cast<double>(nowSteadyMs() - t0) / 1000.0);
        const double inst_bps = static_cast<double>(chunk_len) / dt_sec;
        ewma_bps = (ewma_bps <= 0.0) ? inst_bps : (0.25 * inst_bps + 0.75 * ewma_bps);
    }

    const crypto::Sha256Digest digest = sha.finish();
    if (const Status st = bs.finalizeBlob(blob_id, digest); !st.ok()) {
        (void)bs.removePart(blob_id);
        return st;
    }

    StagedAttachmentInfo info;
    info.blob_id       = blob_id;
    info.sha256        = digest;
    info.total_size    = total_size;
    info.media_kind    = media_kind;
    info.resolved_mime = std::move(resolved_mime);
    info.ewma_bps      = ewma_bps;
    return info;
}

template <typename ReadChunkFn>
Result<StagedAttachmentInfo> streamToBlobStoreUnlocked(BlobStoreV2& bs,
                                                       ReadChunkFn&& read_chunk,
                                                       std::string_view mime_hint) {
    std::vector<uint8_t> cur_buf(kBlobChunkPlainBytes);
    ScopedZeroVec zero_cur{cur_buf};
    auto first_n = read_chunk(std::span<uint8_t>(cur_buf));
    if (!first_n.ok()) return first_n.error();
    if (first_n.value() == 0) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: empty attachment stream");
    }
    cur_buf.resize(first_n.value());

    const MediaKind kind = classifyMedia(cur_buf);
    auto mime_res = normalizeAndValidateMime(kind, mime_hint);
    if (!mime_res.ok()) return mime_res.error();
    std::string resolved_mime = std::move(mime_res.value());

    // Pro obrazky (JPEG/PNG/WebP/HEIC) je vzdy nutny EXIF/XMP/GPS strip v RAM (limit 8 MiB).
    // U MP4: pokud je <= 8 MiB, provedeme stripIsoBmffMetadata v RAM; pokud > 8 MiB, prepneme
    // na 48 KiB streamovani s detekci/odmitnutim EXIF/XMP/GPS tagu, aby GPS nikdy neproslo.
    if (kind == MediaKind::Jpeg || kind == MediaKind::Png ||
        kind == MediaKind::WebP || kind == MediaKind::Heic) {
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
                                 "ChatServiceV2: image exceeds 8 MiB in-memory metadata strip limit");
            }
            all.insert(all.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n.value()));
        }
        auto stripped = sanitizeMediaBuffer(kind, all);
        if (!all.empty()) crypto::secureZero(all.data(), all.size());
        all.clear();
        all.shrink_to_fit();
        if (!stripped.ok()) return stripped.error();
        std::vector<uint8_t> clean = stripped.take();
        ScopedZeroVec zero_clean{clean};
        return writeBufferToBlobStoreUnlocked(bs, clean, kind, std::move(resolved_mime));
    }

    if (kind == MediaKind::Mp4) {
        std::vector<uint8_t> all = std::move(cur_buf);
        ScopedZeroVec zero_all{all};
        std::vector<uint8_t> tmp(kBlobChunkPlainBytes);
        ScopedZeroVec zero_tmp{tmp};
        bool exceeded_direct = false;
        while (!exceeded_direct) {
            auto n = read_chunk(std::span<uint8_t>(tmp));
            if (!n.ok()) return n.error();
            if (n.value() == 0) break;
            if (all.size() + n.value() > kDirectBlobThresholdBytes) {
                // Prechod na prime 48 KiB streamovani pro velka MP4 (> 8 MiB).
                tmp.resize(n.value());
                exceeded_direct = true;
                break;
            }
            all.insert(all.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n.value()));
        }
        if (!exceeded_direct) {
            auto stripped = stripIsoBmffMetadata(all);
            if (!all.empty()) crypto::secureZero(all.data(), all.size());
            all.clear();
            all.shrink_to_fit();
            if (!stripped.ok()) return stripped.error();
            std::vector<uint8_t> clean = stripped.take();
            ScopedZeroVec zero_clean{clean};
            return writeBufferToBlobStoreUnlocked(bs, clean, kind, std::move(resolved_mime));
        }

        // MP4 > 8 MiB: streamujeme z `all` + `tmp` + dalsich `read_chunk` a odmitneme jakykoli EXIF/XMP/GPS tag.
        if (hasForbiddenStreamedIsoBmffTag(all) || hasForbiddenStreamedIsoBmffTag(tmp)) {
            return makeError(ErrorCode::InvalidArgument,
                             "ChatServiceV2: large streamed MP4 contains forbidden EXIF/XMP/GPS metadata");
        }
        BlobId blob_id{};
        if (const Status st = crypto::randomBytes(blob_id); !st.ok()) return st;
        Sha256Stream sha;
        uint64_t offset = 0;
        double ewma_bps = 0.0;
        std::array<uint8_t, 3> tail_bytes{};
        bool has_tail = false;

        auto checkBoundaryAndTag = [&](ByteView chunk) -> bool {
            if (has_tail && !chunk.empty()) {
                std::array<uint8_t, 6> bridge{};
                std::memcpy(bridge.data(), tail_bytes.data(), 3);
                const size_t copy_n = std::min<size_t>(3, chunk.size());
                std::memcpy(bridge.data() + 3, chunk.data(), copy_n);
                if (hasForbiddenStreamedIsoBmffTag(ByteView(bridge.data(), 3 + copy_n))) return true;
            }
            if (hasForbiddenStreamedIsoBmffTag(chunk)) return true;
            if (chunk.size() >= 3) {
                std::memcpy(tail_bytes.data(), chunk.data() + chunk.size() - 3, 3);
                has_tail = true;
            }
            return false;
        };

        // Zapiseme jiz nactene 48 KiB bloky z `all`, zbytek spojime s `tmp`.
        size_t all_pos = 0;
        while (all_pos + kBlobChunkPlainBytes <= all.size()) {
            const uint64_t t0 = nowSteadyMs();
            const ByteView blk(all.data() + all_pos, kBlobChunkPlainBytes);
            if (checkBoundaryAndTag(blk)) {
                (void)bs.removePart(blob_id);
                return makeError(ErrorCode::InvalidArgument,
                                 "ChatServiceV2: large streamed MP4 contains forbidden EXIF/XMP/GPS metadata");
            }
            sha.update(blk);
            if (const Status st = bs.writeChunk(blob_id, offset, blk, false); !st.ok()) {
                (void)bs.removePart(blob_id);
                return st;
            }
            offset += kBlobChunkPlainBytes;
            all_pos += kBlobChunkPlainBytes;
            const double dt_sec = std::max(0.001, static_cast<double>(nowSteadyMs() - t0) / 1000.0);
            ewma_bps = (ewma_bps <= 0.0) ? (kBlobChunkPlainBytes / dt_sec)
                                         : (0.25 * (kBlobChunkPlainBytes / dt_sec) + 0.75 * ewma_bps);
        }

        cur_buf.assign(all.begin() + static_cast<std::ptrdiff_t>(all_pos), all.end());
        cur_buf.insert(cur_buf.end(), tmp.begin(), tmp.end());
        if (!all.empty()) crypto::secureZero(all.data(), all.size());
        all.clear();
        all.shrink_to_fit();

        std::vector<uint8_t> read_buf(kBlobChunkPlainBytes);
        ScopedZeroVec zero_rb{read_buf};
        bool stream_eof = false;
        for (;;) {
            while (!stream_eof && cur_buf.size() < 2 * kBlobChunkPlainBytes) {
                auto n = read_chunk(std::span<uint8_t>(read_buf));
                if (!n.ok()) {
                    (void)bs.removePart(blob_id);
                    return n.error();
                }
                if (n.value() == 0) {
                    stream_eof = true;
                    break;
                }
                cur_buf.insert(cur_buf.end(), read_buf.begin(),
                               read_buf.begin() + static_cast<std::ptrdiff_t>(n.value()));
            }
            const size_t take = std::min<size_t>(kBlobChunkPlainBytes, cur_buf.size());
            const bool is_final = stream_eof && (take == cur_buf.size());
            if (offset + take > kMaxBlobSizeBytes) {
                (void)bs.removePart(blob_id);
                return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: attachment exceeds 100 MiB");
            }
            const ByteView blk(cur_buf.data(), take);
            if (checkBoundaryAndTag(blk)) {
                (void)bs.removePart(blob_id);
                return makeError(ErrorCode::InvalidArgument,
                                 "ChatServiceV2: large streamed MP4 contains forbidden EXIF/XMP/GPS metadata");
            }
            const uint64_t t0 = nowSteadyMs();
            sha.update(blk);
            if (const Status st = bs.writeChunk(blob_id, offset, blk, is_final); !st.ok()) {
                (void)bs.removePart(blob_id);
                return st;
            }
            offset += take;
            cur_buf.erase(cur_buf.begin(), cur_buf.begin() + static_cast<std::ptrdiff_t>(take));
            const double dt_sec = std::max(0.001, static_cast<double>(nowSteadyMs() - t0) / 1000.0);
            ewma_bps = (ewma_bps <= 0.0) ? (static_cast<double>(take) / dt_sec)
                                         : (0.25 * (static_cast<double>(take) / dt_sec) + 0.75 * ewma_bps);
            if (is_final) break;
        }
        const crypto::Sha256Digest digest = sha.finish();
        if (const Status st = bs.finalizeBlob(blob_id, digest); !st.ok()) {
            (void)bs.removePart(blob_id);
            return st;
        }
        StagedAttachmentInfo info;
        info.blob_id       = blob_id;
        info.sha256        = digest;
        info.total_size    = offset;
        info.media_kind    = kind;
        info.resolved_mime = std::move(resolved_mime);
        info.ewma_bps      = ewma_bps;
        return info;
    }

    // MediaKind::File: prime streamovani po 48 KiB blocich MIMO Core Worker vlakno.
    BlobId blob_id{};
    if (const Status st = crypto::randomBytes(blob_id); !st.ok()) return st;

    Sha256Stream sha;
    std::vector<uint8_t> next_buf(kBlobChunkPlainBytes);
    ScopedZeroVec zero_next{next_buf};
    uint64_t offset = 0;
    double ewma_bps = 0.0;

    for (;;) {
        const uint64_t t0 = nowSteadyMs();
        next_buf.resize(kBlobChunkPlainBytes);
        auto next_n = read_chunk(std::span<uint8_t>(next_buf));
        if (!next_n.ok()) {
            (void)bs.removePart(blob_id);
            return next_n.error();
        }
        next_buf.resize(next_n.value());

        const bool is_final = next_buf.empty();
        if (offset + cur_buf.size() > kMaxBlobSizeBytes) {
            (void)bs.removePart(blob_id);
            return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: attachment exceeds 100 MiB");
        }
        if (!is_final && cur_buf.size() != kBlobChunkPlainBytes) {
            (void)bs.removePart(blob_id);
            return makeError(ErrorCode::Io, "ChatServiceV2: short non-final chunk");
        }

        sha.update(cur_buf);
        if (const Status st = bs.writeChunk(blob_id, offset, cur_buf, is_final); !st.ok()) {
            (void)bs.removePart(blob_id);
            return st;
        }

        offset += cur_buf.size();
        const double dt_sec = std::max(0.001, static_cast<double>(nowSteadyMs() - t0) / 1000.0);
        const double inst_bps = static_cast<double>(cur_buf.size()) / dt_sec;
        ewma_bps = (ewma_bps <= 0.0) ? inst_bps : (0.25 * inst_bps + 0.75 * ewma_bps);

        if (is_final) break;
        cur_buf.swap(next_buf);
    }

    const crypto::Sha256Digest digest = sha.finish();
    if (const Status st = bs.finalizeBlob(blob_id, digest); !st.ok()) {
        (void)bs.removePart(blob_id);
        return st;
    }

    StagedAttachmentInfo info;
    info.blob_id       = blob_id;
    info.sha256        = digest;
    info.total_size    = offset;
    info.media_kind    = kind;
    info.resolved_mime = std::move(resolved_mime);
    info.ewma_bps      = ewma_bps;
    return info;
}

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
            else if constexpr (std::is_same_v<T, InviteUpdatedEvent>) return "invite_updated";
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

    struct PendingInviteState {
        InviteHandle                     handle{};
        crypto::SecretBytes              secret_k;
        std::vector<uint8_t>             box_a;
        bool                             is_creator = true;
        std::optional<InviteBundle>      peer_bundle;
        std::optional<UserFp>            peer_user_fp;
        std::vector<ContactDeviceRecord> peer_devices;
    };

    ChatServiceV2Config                 config;
    std::shared_ptr<crypto::DeviceKeys> device_keys;
    DeviceId                            device_id{};
    UserFp                              self_user_fp{};
    StreamId                            self_stream{};
    crypto::P256PublicKey               self_user_public_key{};
    bool                                has_self_user_public_key = false;
    crypto::SecretBytes                 self_user_private_key;
    std::vector<uint8_t>                self_signed_device_list;

    // Stav vlastneny VYHRADNE Core Worker vlaknem (blob_store je sdileny thread-safe objekt pro streamovani MIMO worker):
    std::unique_ptr<ChatStoreV2>        store;
    mutable std::mutex                  blob_store_mutex;
    std::shared_ptr<BlobStoreV2>        blob_store;
    ScratchpadEngine                    scratchpads;
    GroupRosterKeeper                   groups;
    std::set<ConversationId>            known_groups;
    ReminderEngine                      reminders;
    std::set<ConversationId>            known_reminder_convs;
    CallEngine                          calls;
    std::map<ConversationId, uint64_t>  next_seq;
    std::map<DeviceId, ConnectedPeerState> connected_peers;
    std::map<InviteHandle, PendingInviteState> pending_invites;
    AppSettingsRecord                   app_settings;
    PresenceFrameV2                     my_presence{};
    bool                                started       = false;
    bool                                in_background = false;
    std::mutex                          hooks_mutex;
    std::function<void()>               contact_peers_sync_cb;
    std::function<void(const ConversationId&)> group_edges_sync_cb;
    std::function<void()>               transport_disconnect_cb;
    std::function<void()>               transport_wipe_cb;

    std::shared_ptr<BlobStoreV2> acquireBlobStore() const {
        std::lock_guard<std::mutex> lk(blob_store_mutex);
        return blob_store;
    }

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
                                                             const StagedAttachmentInfo& staged,
                                                             std::string_view raw_filename,
                                                             std::string_view caption) {
        if (const Status st = requireStoreOpen(); !st.ok()) return st;

        const std::string safe_filename = sanitizeExportFilename(raw_filename);
        const bool is_big = staged.total_size > kDirectBlobThresholdBytes;
        const std::string mode = is_big ? "big" : "direct";

        auto& prog = blob_progress[staged.blob_id];
        prog.blob_id            = staged.blob_id;
        prog.bytes_done         = staged.total_size;
        prog.total_bytes        = staged.total_size;
        prog.ewma_bytes_per_sec = staged.ewma_bps;
        prog.eta_ms             = 0;
        prog.is_big             = is_big;

        BlobMetaRecord meta;
        meta.blob_id    = staged.blob_id;
        meta.sha256     = staged.sha256;
        meta.size_bytes = staged.total_size;
        meta.media_kind = mediaKindName(staged.media_kind);
        meta.mime       = staged.resolved_mime;
        meta.filename   = safe_filename;
        meta.mode       = mode;
        meta.state      = "ready";
        meta.bytes_done = staged.total_size;
        meta.ref_count  = 1;

        if (const Status st = store->upsertBlobMeta(meta); !st.ok()) return st;

        CborValue att = CborValue::map();
        att.set("blob_id", CborValue::bytes(std::vector<uint8_t>(staged.blob_id.begin(), staged.blob_id.end())));
        att.set("filename", CborValue::text(safe_filename));
        att.set("media_kind", CborValue::text(meta.media_kind));
        att.set("mime", CborValue::text(staged.resolved_mime));
        att.set("mode", CborValue::text(mode));
        att.set("sha256", CborValue::bytes(std::vector<uint8_t>(staged.sha256.begin(), staged.sha256.end())));
        att.set("size_bytes", CborValue::unsignedInteger(staged.total_size));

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
        emitEvent(BlobProgressEvent{prog});
        emitEvent(MessageAddedEvent{stored, true});
        emitEvent(ConversationUpdatedEvent{conv_id});

        return AttachmentResult{std::move(stored), std::move(meta)};
    }

    void rehydrateFromOpenStoreLocked() {
        // Nacteni app_settings (is_invisible / is_sleep).
        if (auto settings_res = store->loadAppSettings(); settings_res.ok()) {
            app_settings = settings_res.take();
            if (app_settings.is_invisible) {
                my_presence.state = PresenceStateV2::Unavailable;
            } else if (app_settings.is_sleep) {
                my_presence.state = PresenceStateV2::Sleep;
            } else {
                my_presence.state = PresenceStateV2::Available;
            }
        }

        // Rehydratace ReminderEngine z DB.
        if (auto rem_res = store->listReminders(); rem_res.ok()) {
            for (const auto& stored : rem_res.value()) {
                reminders.restoreReminder(stored.conv_id, stored.reminder);
                known_reminder_convs.insert(stored.conv_id);
            }
        }

        // Rehydratace ScratchpadEngine se vsemi 3 per-field LWW LamportVersion registry + revizemi.
        if (auto pads_res = store->listAllScratchpads(); pads_res.ok()) {
            for (const auto& pad : pads_res.value()) {
                ScratchpadState state;
                state.pad_id          = pad.pad_id;
                state.title           = pad.title;
                state.text            = pad.text;
                state.version         = pad.version;
                state.title_version   = pad.title_version;
                state.text_version    = pad.text_version;
                state.deleted_version = pad.deleted_version;
                state.updated_at_ms   = pad.updated_at_ms;
                state.deleted         = pad.deleted;
                if (auto revs = store->listScratchpadRevisions(pad.conv_id, pad.pad_id); revs.ok()) {
                    for (auto it = revs.value().rbegin(); it != revs.value().rend(); ++it) {
                        PadRevision pr;
                        pr.version              = it->version;
                        pr.title                = it->title;
                        pr.text                 = it->text;
                        pr.updated_at_ms        = it->updated_at_ms;
                        pr.conflict_overwritten = it->is_conflict_backup;
                        state.revisions.push_back(std::move(pr));
                    }
                }
                scratchpads.restorePad(pad.conv_id, std::move(state));
            }
        }

        // Rehydratace vsech ulozenych skupin z tabulky groups + group_roster_history.
        if (auto grps = store->listAllGroups(); grps.ok()) {
            for (const auto& g : grps.value()) {
                if (g.latest_version == 0) continue;
                bool restored = true;
                for (uint64_t v = 1; v <= g.latest_version; ++v) {
                    auto r = store->getGroupRoster(g.group_id, v);
                    if (!r.ok() || !r.value().has_value() || !groups.applyRoster(*r.value()).ok()) {
                        restored = false;
                        break;
                    }
                }
                if (restored) {
                    known_groups.insert(g.group_id);
                }
            }
        }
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
        snap.expected_peer_fp       = calls.expectedPeerFp();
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

    auto dev_id_res = ithaca::ap::secure::deviceIdOf(resolved_keys->signingPublicKey());
    if (!dev_id_res.ok()) return dev_id_res.error();
    auto default_ufp_res = ithaca::ap::secure::userKeyFingerprint(resolved_keys->signingPublicKey());
    if (!default_ufp_res.ok()) return default_ufp_res.error();

    auto impl = std::make_unique<Impl>();
    impl->device_keys = std::move(resolved_keys);
    impl->device_id   = dev_id_res.value();
    if (isAllZero(config.self_user_fp)) {
        impl->self_user_fp = default_ufp_res.value();
    } else {
        impl->self_user_fp = config.self_user_fp;
    }
    // Deterministicky stream ID odvozeny z device_id (prvnich 8 bajtu SHA-256).
    auto stream_hash = crypto::sha256(impl->device_id);
    if (!stream_hash.ok()) return stream_hash.error();
    std::memcpy(impl->self_stream.data(), stream_hash.value().data(), impl->self_stream.size());

    impl->config     = std::move(config);
    if (impl->config.self_user_public_key.has_value()) {
        impl->self_user_public_key     = *impl->config.self_user_public_key;
        impl->has_self_user_public_key = true;
        if (isAllZero(impl->config.self_user_fp)) {
            if (auto ufp = ithaca::ap::secure::userKeyFingerprint(impl->self_user_public_key); ufp.ok()) {
                impl->self_user_fp = ufp.value();
            }
        }
    }
    if (!impl->config.self_user_private_key.empty()) {
        impl->self_user_private_key      = std::move(impl->config.self_user_private_key);
        impl->config.self_user_private_key = crypto::SecretBytes{};
    }
    if (!impl->config.self_signed_device_list.empty()) {
        impl->self_signed_device_list = std::move(impl->config.self_signed_device_list);
    }
    impl->store      = store.take();
    impl->blob_store = std::shared_ptr<BlobStoreV2>(blob_store.take());
    impl->big_tokens = static_cast<double>(impl->config.big_blob_burst_bytes);
    impl->my_presence.state      = PresenceStateV2::Available;
    impl->my_presence.changed_at = nowUnixMs() / 1000;

    // KRITICKE: Nacteni app_settings (is_invisible / is_sleep) a rehydratace modulu PRED prvnim pripojenim!
    impl->rehydrateFromOpenStoreLocked();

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

Status ChatServiceV2::wipeDevice() {
    // 1. Odpojeni transportu a smazani profilu (mimo zamky).
    std::function<void()> wipe_cb;
    std::function<void()> disc_cb;
    {
        std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
        wipe_cb = impl_->transport_wipe_cb;
        disc_cb = impl_->transport_disconnect_cb;
    }
    if (wipe_cb) {
        wipe_cb();
    } else if (disc_cb) {
        disc_cb();
    }

    // 2. Emitovani signalu pro odhlaseni push tokenu, vymazani QoS front, HW klicu a crypto-shred ulozist.
    Status st = impl_->invokeStatus([this]() -> Status {
        impl_->emitEvent(LifecycleChangedEvent{"push_unregister", 0});

        for (auto& q : impl_->qos_queues) {
            for (auto& item : q) {
                if (!item.encoded_wire.empty()) {
                    crypto::secureZero(item.encoded_wire.data(), item.encoded_wire.size());
                }
            }
            q.clear();
        }
        impl_->blob_progress.clear();
        impl_->next_seq.clear();
        impl_->connected_peers.clear();
        impl_->scratchpads = ScratchpadEngine{};
        impl_->groups      = GroupRosterKeeper{};
        impl_->known_groups.clear();
        impl_->reminders   = ReminderEngine{};
        impl_->known_reminder_convs.clear();
        (void)impl_->calls.resetToIdle();

        for (auto& [_, inv] : impl_->pending_invites) {
            if (!inv.secret_k.empty()) {
                crypto::secureZero(inv.secret_k.data(), inv.secret_k.size());
            }
        }
        impl_->pending_invites.clear();
        if (!impl_->self_user_private_key.empty()) {
            crypto::secureZero(impl_->self_user_private_key.data(), impl_->self_user_private_key.size());
            impl_->self_user_private_key = crypto::SecretBytes{};
        }
        if (!impl_->self_signed_device_list.empty()) {
            crypto::secureZero(impl_->self_signed_device_list.data(), impl_->self_signed_device_list.size());
            impl_->self_signed_device_list.clear();
        }

        if (impl_->device_keys) {
            const Status dk_st = impl_->device_keys->deleteStoredKeys();
            if (!dk_st.ok() && dk_st.code != ErrorCode::Unsupported) {
                return dk_st;
            }
        }

        if (impl_->store) {
            if (const Status s = impl_->store->cryptoShredAndClose(); !s.ok()) return s;
            impl_->store.reset();
        }
        std::shared_ptr<BlobStoreV2> bs;
        {
            std::lock_guard<std::mutex> lk(impl_->blob_store_mutex);
            bs = std::move(impl_->blob_store);
        }
        if (bs) {
            if (const Status s = bs->cryptoShredAll(); !s.ok()) return s;
            bs.reset();
        }
        if (!impl_->config.store_dir.empty()) {
            ChatStoreV2::cryptoShredPath(impl_->config.store_dir);
        }
        impl_->emitEvent(LifecycleChangedEvent{"device_wiped", 0});
        return okStatus();
    });

    impl_->stopWorker();
    return st;
}

void ChatServiceV2::setContactPeersSyncCallback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
    impl_->contact_peers_sync_cb = std::move(cb);
}

void ChatServiceV2::setGroupEdgesSyncCallback(std::function<void(const ConversationId&)> cb) {
    std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
    impl_->group_edges_sync_cb = std::move(cb);
}

void ChatServiceV2::setTransportDisconnectCallback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
    impl_->transport_disconnect_cb = std::move(cb);
}

void ChatServiceV2::setTransportWipeCallback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
    impl_->transport_wipe_cb = std::move(cb);
}

Status ChatServiceV2::setSelfIdentity(const crypto::P256PublicKey& user_public_key,
                                      std::vector<uint8_t> signed_device_list) {
    if (const auto pk = crypto::p256ParsePublicKey(user_public_key); !pk.ok()) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid user_public_key");
    }
    if (signed_device_list.empty() || signed_device_list.size() > kMaxInviteDeviceListBytes) {
        return makeError(ErrorCode::InvalidArgument, "ChatServiceV2: invalid signed_device_list size");
    }
    InviteBundle check_bundle;
    check_bundle.version            = 1;
    check_bundle.user_public_key    = user_public_key;
    check_bundle.signed_device_list = signed_device_list;
    if (const auto ver = verifyInviteBundle(check_bundle); !ver.ok()) {
        return ver.error();
    }
    return impl_->invokeStatus([this, user_public_key, sdl = std::move(signed_device_list)]() mutable -> Status {
        impl_->self_user_public_key     = user_public_key;
        impl_->has_self_user_public_key = true;
        impl_->self_signed_device_list  = std::move(sdl);
        if (auto fp = ithaca::ap::secure::userKeyFingerprint(user_public_key); fp.ok()) {
            impl_->self_user_fp = fp.value();
        }
        return okStatus();
    });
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
    if (isClosed()) {
        return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
    }
    auto bs = impl_->acquireBlobStore();
    if (!bs) {
        return makeError(ErrorCode::Io, "ChatServiceV2: blob store unavailable");
    }

    const MediaKind kind = classifyMedia(data);
    auto mime_res = normalizeAndValidateMime(kind, mime_hint);
    if (!mime_res.ok()) return mime_res.error();

    std::vector<uint8_t> clean_bytes;
    ScopedZeroVec zero_clean{clean_bytes};
    if (kind == MediaKind::Mp4 && data.size() > kDirectBlobThresholdBytes) {
        if (hasForbiddenStreamedIsoBmffTag(data)) {
            return makeError(ErrorCode::InvalidArgument,
                             "ChatServiceV2: large MP4 contains forbidden EXIF/XMP/GPS metadata");
        }
    } else if (kind != MediaKind::File) {
        auto stripped = sanitizeMediaBuffer(kind, data);
        if (!stripped.ok()) return stripped.error();
        clean_bytes = stripped.take();
    }

    const ByteView to_write = clean_bytes.empty() ? data : ByteView(clean_bytes);
    auto staged_res = writeBufferToBlobStoreUnlocked(*bs, to_write, kind, std::move(mime_res.value()));
    if (!staged_res.ok()) return staged_res.error();
    StagedAttachmentInfo staged = std::move(staged_res.value());

    std::string file_copy(filename);
    std::string cap_copy(caption);
    auto fin_res = impl_->invokeResult<AttachmentResult>(
        [this, conv_id, staged, file_copy = std::move(file_copy),
         cap_copy = std::move(cap_copy)]() -> Result<AttachmentResult> {
            return impl_->finalizeAttachmentMessageLocked(conv_id, staged, file_copy, cap_copy);
        });
    if (!fin_res.ok()) {
        (void)bs->removeBlob(staged.blob_id);
    }
    return fin_res;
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
    if (isClosed()) {
        return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
    }
    auto bs = impl_->acquireBlobStore();
    if (!bs) {
        return makeError(ErrorCode::Io, "ChatServiceV2: blob store unavailable");
    }

    // Streamovani bloku z FD do BlobStoreV2 probiha MIMO Core Worker vlakno a interni zamky!
    auto staged_res = streamToBlobStoreUnlocked(
        *bs,
        [fd](std::span<uint8_t> dst) { return readFdChunk(fd, dst); },
        mime_hint);
    if (!staged_res.ok()) return staged_res.error();
    StagedAttachmentInfo staged = std::move(staged_res.value());

    std::string file_copy(filename);
    std::string cap_copy(caption);
    auto fin_res = impl_->invokeResult<AttachmentResult>(
        [this, conv_id, staged, file_copy = std::move(file_copy),
         cap_copy = std::move(cap_copy)]() -> Result<AttachmentResult> {
            return impl_->finalizeAttachmentMessageLocked(conv_id, staged, file_copy, cap_copy);
        });
    if (!fin_res.ok()) {
        (void)bs->removeBlob(staged.blob_id);
    }
    return fin_res;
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
    if (isClosed()) {
        return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
    }
    auto bs = impl_->acquireBlobStore();
    if (!bs) {
        return makeError(ErrorCode::Io, "ChatServiceV2: blob store unavailable");
    }

    auto staged_res = streamToBlobStoreUnlocked(
        *bs,
        [win32_handle](std::span<uint8_t> dst) { return readWin32HandleChunk(win32_handle, dst); },
        mime_hint);
    if (!staged_res.ok()) return staged_res.error();
    StagedAttachmentInfo staged = std::move(staged_res.value());

    std::string file_copy(filename);
    std::string cap_copy(caption);
    auto fin_res = impl_->invokeResult<AttachmentResult>(
        [this, conv_id, staged, file_copy = std::move(file_copy),
         cap_copy = std::move(cap_copy)]() -> Result<AttachmentResult> {
            return impl_->finalizeAttachmentMessageLocked(conv_id, staged, file_copy, cap_copy);
        });
    if (!fin_res.ok()) {
        (void)bs->removeBlob(staged.blob_id);
    }
    return fin_res;
#endif
}

Result<bool> ChatServiceV2::hasBlob(const BlobId& blob_id) {
    if (isClosed()) return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
    auto bs = impl_->acquireBlobStore();
    return bs != nullptr && bs->hasBlob(blob_id);
}

Result<size_t> ChatServiceV2::readBlobAt(const BlobId& blob_id, uint64_t offset, std::span<uint8_t> out) {
    if (isClosed()) return makeError(ErrorCode::Io, "ChatServiceV2: service is closed");
    if (out.empty()) return size_t{0};
    auto bs = impl_->acquireBlobStore();
    if (!bs) return makeError(ErrorCode::Io, "ChatServiceV2: blob store unavailable");
    return bs->readAt(blob_id, offset, out);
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

Status ChatServiceV2::setConversationMutedUntil(const ConversationId& conv_id, uint64_t muted_until_ms) {
    return impl_->invokeStatus([this, conv_id, muted_until_ms]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->setConversationMutedUntil(conv_id, muted_until_ms); !st.ok()) return st;
        impl_->emitEvent(ConversationUpdatedEvent{conv_id});
        return okStatus();
    });
}

Result<uint64_t> ChatServiceV2::getConversationMutedUntil(const ConversationId& conv_id) {
    return impl_->invokeResult<uint64_t>([this, conv_id]() -> Result<uint64_t> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        return impl_->store->getConversationMutedUntil(conv_id);
    });
}

Result<AppSettingsRecord> ChatServiceV2::loadAppSettings() {
    return impl_->invokeResult<AppSettingsRecord>([this]() -> Result<AppSettingsRecord> {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        auto res = impl_->store->loadAppSettings();
        if (res.ok()) {
            impl_->app_settings = res.value();
        }
        return res;
    });
}

Status ChatServiceV2::saveAppSettings(const AppSettingsRecord& settings) {
    return impl_->invokeStatus([this, settings]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        if (const Status st = impl_->store->saveAppSettings(settings); !st.ok()) return st;
        impl_->app_settings = settings;
        const PresenceStateV2 target_state =
            settings.is_invisible ? PresenceStateV2::Unavailable
                                  : (settings.is_sleep ? PresenceStateV2::Sleep : PresenceStateV2::Available);
        if (impl_->my_presence.state != target_state) {
            const uint64_t now_ms = nowUnixMs();
            impl_->my_presence.state      = target_state;
            impl_->my_presence.changed_at = now_ms / 1000;
            if (const Status st = impl_->enqueueOutboundLocked(impl_->my_presence, false); !st.ok()) return st;
            impl_->emitEvent(PresenceChangedEvent{target_state, impl_->my_presence.note, now_ms});
        }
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
        // Perzistence is_invisible / is_sleep v app_settings, aby stav prezil restart.
        if (impl_->store && impl_->store->isOpen()) {
            impl_->app_settings.is_invisible = (state == PresenceStateV2::Unavailable);
            impl_->app_settings.is_sleep     = (state == PresenceStateV2::Sleep);
            (void)impl_->store->saveAppSettings(impl_->app_settings);
        }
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
            rec.conv_id         = conv_id;
            rec.pad_id          = pad_id;
            rec.title           = state->title;
            rec.text            = state->text;
            rec.version         = state->version;
            rec.title_version   = state->title_version;
            rec.text_version    = state->text_version;
            rec.deleted_version = state->deleted_version;
            rec.updated_at_ms   = state->updated_at_ms;
            rec.deleted         = state->deleted;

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
            rec.conv_id         = conv_id;
            rec.pad_id          = p.pad_id;
            rec.title           = p.title;
            rec.text            = p.text;
            rec.version         = p.version;
            rec.title_version   = p.title_version;
            rec.text_version    = p.text_version;
            rec.deleted_version = p.deleted_version;
            rec.updated_at_ms   = p.updated_at_ms;
            rec.deleted         = p.deleted;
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
    auto res = impl_->invokeResult<GroupRosterPayload>(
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

    if (res.ok()) {
        std::function<void(const ConversationId&)> grp_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            grp_cb = impl_->group_edges_sync_cb;
        }
        if (grp_cb) grp_cb(res.value().group_id);
    }
    return res;
}

Status ChatServiceV2::applyGroupRoster(const GroupRosterPayload& roster) {
    Status st = impl_->invokeStatus([this, roster]() -> Status {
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
    if (st.ok()) {
        std::function<void(const ConversationId&)> grp_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            grp_cb = impl_->group_edges_sync_cb;
        }
        if (grp_cb) grp_cb(roster.group_id);
    }
    return st;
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
            if (impl_->store && impl_->store->isOpen()) {
                if (const Status st = impl_->store->upsertReminder(StoredReminderRecord{conv_id, *rec}); !st.ok()) {
                    return st;
                }
            }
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
            if (impl_->store && impl_->store->isOpen()) {
                if (const Status st = impl_->store->upsertReminder(StoredReminderRecord{conv_id, *updated}); !st.ok()) {
                    return st;
                }
            }
            impl_->emitEvent(ConversationUpdatedEvent{conv_id});
            return *updated;
        });
}

Status ChatServiceV2::snoozeReminder(const ReminderId& reminder_id, uint64_t now_ms, uint64_t snooze_ms,
                                     std::optional<ConversationId> conv_id) {
    return impl_->invokeStatus([this, reminder_id, now_ms, snooze_ms, conv_id]() -> Status {
        const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();
        const Status st = conv_id.has_value()
                              ? impl_->reminders.snooze(*conv_id, reminder_id, ts, snooze_ms)
                              : impl_->reminders.snooze(reminder_id, ts, snooze_ms);
        if (!st.ok()) return st;
        if (impl_->store && impl_->store->isOpen()) {
            if (conv_id.has_value()) {
                if (const ReminderRecord* rec = impl_->reminders.findReminder(*conv_id, reminder_id)) {
                    (void)impl_->store->upsertReminder(StoredReminderRecord{*conv_id, *rec});
                }
            } else {
                for (const auto& [cid, rec] : impl_->reminders.allReminders()) {
                    if (rec.reminder_id == reminder_id) {
                        (void)impl_->store->upsertReminder(StoredReminderRecord{cid, rec});
                    }
                }
            }
        }
        return okStatus();
    });
}

size_t ChatServiceV2::tickReminders(uint64_t now_ms) {
    return impl_->invokeValue<size_t>(0, [this, now_ms]() {
        const uint64_t ts = (now_ms != 0) ? now_ms : nowUnixMs();
        const size_t triggered = impl_->reminders.tick(ts);
        if (triggered > 0 && impl_->store && impl_->store->isOpen()) {
            for (const auto& [cid, rec] : impl_->reminders.allReminders()) {
                if (rec.state == ReminderState::Ringing) {
                    (void)impl_->store->upsertReminder(StoredReminderRecord{cid, rec});
                }
            }
        }
        return triggered;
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

// ---- QR pozvanky (invite.h + skutecny SignedDeviceList) -----------------------------------------

namespace {

std::vector<ContactDeviceRecord> devicesFromDeviceList(const UserFp& user_fp,
                                                       const ithaca::ap::identity::DeviceList& dl) {
    std::vector<ContactDeviceRecord> out;
    out.reserve(dl.devices.size());
    for (const auto& entry : dl.devices) {
        ContactDeviceRecord rec;
        rec.user_fp            = user_fp;
        rec.device_id          = entry.device_id;
        rec.signing_public_key = entry.signing_key;
        out.push_back(rec);
    }
    return out;
}

std::string hexLower16(ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

// Vytvori deterministicky podepsany SignedDeviceList pro toto zarizeni, pokud aplikace nepredala vlastni z Device/profilu.
// Nikdy negeneruje nahodny efemerni user_pub, aby safetyCode na obou stranach pozvanky 100 % souhlasil!
Status buildFallbackSelfSignedDeviceList(crypto::DeviceKeys& device_keys, const DeviceId& device_id,
                                         crypto::P256PublicKey& user_pub, bool& has_user_pub,
                                         const crypto::SecretBytes& user_priv,
                                         UserFp& self_user_fp,
                                         std::vector<uint8_t>& signed_list) {
    if (!signed_list.empty() && has_user_pub) {
        return okStatus();
    }

    auto ka_sig = ithaca::ap::secure::signKeyAgreementKey(device_keys);
    if (!ka_sig.ok()) return ka_sig.error();

    if (user_priv.size() == 32) {
        if (!has_user_pub) {
            auto kp = crypto::p256KeyPairFromPrivateKey(user_priv.view());
            if (!kp.ok()) return kp.error();
            user_pub     = kp.value().public_key;
            has_user_pub = true;
        }
        auto ufp = ithaca::ap::secure::userKeyFingerprint(user_pub);
        if (!ufp.ok()) return ufp.error();
        self_user_fp = ufp.value();
        const std::string user_id = "u_" + hexLower16(ByteView(ufp.value().data(), 16));

        ithaca::ap::identity::NewDevice nd;
        nd.name                    = "apchat-device";
        nd.device_class            = ithaca::ap::identity::DeviceClass::Computer;
        nd.signing_key             = device_keys.signingPublicKey();
        nd.key_agreement_key       = device_keys.keyAgreementPublicKey();
        nd.key_agreement_signature = ka_sig.value();

        auto created = ithaca::ap::identity::createFirstDeviceList(
            user_id, "apchat", nd, 1ull, user_priv.view());
        if (!created.ok()) return created.error();
        signed_list = std::move(created.value().signed_device_list);
        return okStatus();
    }

    // Deterministicky fallback bez nahodneho efemerniho klice (funguje i nad HW CallbackDeviceKeys!):
    user_pub     = device_keys.signingPublicKey();
    has_user_pub = true;
    auto ufp = ithaca::ap::secure::userKeyFingerprint(user_pub);
    if (!ufp.ok()) return ufp.error();
    self_user_fp = ufp.value();
    const std::string user_id = "u_" + hexLower16(ByteView(ufp.value().data(), 16));

    ithaca::ap::identity::DeviceList dl;
    dl.realm     = "apchat";
    dl.user_id   = user_id;
    dl.version   = 1;
    dl.issued_at = 1ull;

    ithaca::ap::identity::DeviceEntry entry;
    entry.name                    = "apchat-device";
    entry.added_at                = 1ull;
    entry.device_id               = device_id;
    entry.signing_key             = device_keys.signingPublicKey();
    entry.device_class            = ithaca::ap::identity::DeviceClass::Computer;
    entry.key_agreement_key       = device_keys.keyAgreementPublicKey();
    entry.key_agreement_signature = ka_sig.value();
    dl.devices.push_back(std::move(entry));

    auto list_bytes = ithaca::ap::identity::encodeDeviceList(dl);
    if (!list_bytes.ok()) return list_bytes.error();

    constexpr std::string_view kListDomain = "ap-list/1";
    std::vector<uint8_t> signed_msg;
    signed_msg.reserve(kListDomain.size() + list_bytes.value().size());
    signed_msg.insert(signed_msg.end(), kListDomain.begin(), kListDomain.end());
    signed_msg.insert(signed_msg.end(), list_bytes.value().begin(), list_bytes.value().end());

    auto list_sig = device_keys.sign(signed_msg);
    if (!list_sig.ok()) return list_sig.error();

    signed_list = ithaca::ap::identity::encodeSignedDeviceList(list_bytes.value(), list_sig.value());
    return okStatus();
}

}  // namespace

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
            bundle.version = 1;
            bundle.name    = std::move(name_copy);

            if (!sdl_copy.empty()) {
                if (!impl_->has_self_user_public_key) {
                    return makeError(ErrorCode::InvalidArgument,
                                     "ChatServiceV2: self_user_public_key must be set when providing signed_device_list");
                }
                bundle.user_public_key    = impl_->self_user_public_key;
                bundle.signed_device_list = std::move(sdl_copy);
            } else {
                if (const Status st = buildFallbackSelfSignedDeviceList(
                        *impl_->device_keys, impl_->device_id, impl_->self_user_public_key,
                        impl_->has_self_user_public_key, impl_->self_user_private_key,
                        impl_->self_user_fp, impl_->self_signed_device_list);
                    !st.ok()) {
                    return st;
                }
                bundle.user_public_key    = impl_->self_user_public_key;
                bundle.signed_device_list = impl_->self_signed_device_list;
            }

            // Vlastni kontrola pred odeslanim: SignedDeviceList musi byt platny a <= 16 KiB.
            if (const auto ver = verifyInviteBundle(bundle); !ver.ok()) {
                return ver.error();
            }

            auto box_a = sealInviteBoxA(ic.handle, ic.secret_k.view(), bundle);
            if (!box_a.ok()) return box_a.error();

            Impl::PendingInviteState st;
            st.handle     = ic.handle;
            st.secret_k   = std::move(ic.secret_k);
            st.box_a      = box_a.value();
            st.is_creator = true;
            impl_->pending_invites[ic.handle] = std::move(st);

            impl_->emitEvent(InviteUpdatedEvent{ic.handle, "created", std::nullopt, {}, {}});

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
                auto verified = openAndVerifyInviteBoxA(ic.handle, ic.secret_k.view(), box_copy);
                if (!verified.ok()) return verified.error();

                if (out.peer_user_fp.has_value() && *out.peer_user_fp != verified.value().user_fp) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: invite peer_user_fp mismatch");
                }
                out.peer_user_fp = verified.value().user_fp;
                out.peer_devices = devicesFromDeviceList(verified.value().user_fp, verified.value().device_list);
                out.bundle       = std::move(verified.value().bundle);
            }

            if (out.peer_user_fp.has_value()) {
                const SafetyCode sc       = safetyCode(impl_->self_user_fp, *out.peer_user_fp);
                out.safety_code           = sc;
                out.safety_code_formatted = formatSafetyCode(sc);
            }
            return out;
        });
}

Result<AcceptedInvite> ChatServiceV2::acceptInvite(std::string_view code, ByteView box_a,
                                                   std::string_view display_name,
                                                   ByteView signed_device_list) {
    std::string code_copy(code);
    std::vector<uint8_t> box_a_copy(box_a.begin(), box_a.end());
    std::string name_copy(display_name);
    std::vector<uint8_t> sdl_copy(signed_device_list.begin(), signed_device_list.end());
    auto res = impl_->invokeResult<AcceptedInvite>(
        [this, code_copy = std::move(code_copy), box_a_copy = std::move(box_a_copy),
         name_copy = std::move(name_copy), sdl_copy = std::move(sdl_copy)]() mutable -> Result<AcceptedInvite> {
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;

            auto parsed = parseInviteCode(code_copy);
            crypto::secureZero(code_copy.data(), code_copy.size());
            if (!parsed.ok()) return parsed.error();
            InviteCode ic = parsed.take();

            auto verified_a = openAndVerifyInviteBoxA(ic.handle, ic.secret_k.view(), box_a_copy);
            if (!verified_a.ok()) return verified_a.error();

            InviteBundle my_bundle;
            my_bundle.version = 1;
            my_bundle.name    = std::move(name_copy);
            if (!sdl_copy.empty()) {
                if (!impl_->has_self_user_public_key) {
                    return makeError(ErrorCode::InvalidArgument,
                                     "ChatServiceV2: self_user_public_key must be set when providing signed_device_list");
                }
                my_bundle.user_public_key    = impl_->self_user_public_key;
                my_bundle.signed_device_list = std::move(sdl_copy);
            } else {
                if (const Status st = buildFallbackSelfSignedDeviceList(
                        *impl_->device_keys, impl_->device_id, impl_->self_user_public_key,
                        impl_->has_self_user_public_key, impl_->self_user_private_key,
                        impl_->self_user_fp, impl_->self_signed_device_list);
                    !st.ok()) {
                    return st;
                }
                my_bundle.user_public_key    = impl_->self_user_public_key;
                my_bundle.signed_device_list = impl_->self_signed_device_list;
            }
            if (const auto ver = verifyInviteBundle(my_bundle); !ver.ok()) {
                return ver.error();
            }

            auto box_b_res = sealInviteBoxB(ic.handle, ic.secret_k.view(), box_a_copy, my_bundle);
            if (!box_b_res.ok()) return box_b_res.error();

            const InviteBundle& peer_b = verified_a.value().bundle;
            const UserFp peer_fp       = verified_a.value().user_fp;
            auto peer_devs             = devicesFromDeviceList(peer_fp, verified_a.value().device_list);
            const SafetyCode sc        = safetyCode(impl_->self_user_fp, peer_fp);
            const std::string sc_fmt   = formatSafetyCode(sc);
            const uint64_t now_ms      = nowUnixMs();

            // Ulozime overeny kontakt a jeho zarizeni ihned v acceptInvite, aby prichozi relace od tvurce prosla!
            ContactRecord contact;
            contact.user_fp            = peer_fp;
            contact.display_name       = peer_b.name;
            contact.visibility         = ContactVisibility::Visible;
            contact.created_at_ms      = now_ms;
            contact.updated_at_ms      = now_ms;
            contact.user_public_key.assign(peer_b.user_public_key.begin(), peer_b.user_public_key.end());
            contact.signed_device_list = peer_b.signed_device_list;

            if (const Status st = impl_->store->upsertContact(contact); !st.ok()) return st;
            if (const Status st = impl_->store->setContactDevices(peer_fp, peer_devs); !st.ok()) return st;

            Impl::PendingInviteState st;
            st.handle       = ic.handle;
            st.secret_k     = std::move(ic.secret_k);
            st.box_a        = std::move(box_a_copy);
            st.is_creator   = false;
            st.peer_bundle  = peer_b;
            st.peer_user_fp = peer_fp;
            st.peer_devices = peer_devs;
            impl_->pending_invites[ic.handle] = std::move(st);

            impl_->emitEvent(ContactUpdatedEvent{peer_fp});
            impl_->emitEvent(InviteUpdatedEvent{ic.handle, "accepted", peer_fp, peer_b.name, sc_fmt});

            AcceptedInvite out;
            out.handle                = ic.handle;
            out.box_b                 = box_b_res.take();
            out.peer_user_fp          = peer_fp;
            out.safety_code           = sc;
            out.safety_code_formatted = sc_fmt;
            out.peer_name             = peer_b.name;
            out.peer_devices          = std::move(peer_devs);
            return out;
        });

    if (res.ok()) {
        std::function<void()> sync_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            sync_cb = impl_->contact_peers_sync_cb;
        }
        if (sync_cb) sync_cb();
    }
    return res;
}

Result<VerifiedInvite> ChatServiceV2::openInviteBoxB(const InviteHandle& handle, ByteView box_b) {
    std::vector<uint8_t> box_b_copy(box_b.begin(), box_b.end());
    return impl_->invokeResult<VerifiedInvite>(
        [this, handle, box_b_copy = std::move(box_b_copy)]() mutable -> Result<VerifiedInvite> {
            auto it = impl_->pending_invites.find(handle);
            if (it == impl_->pending_invites.end()) {
                return makeError(ErrorCode::NotFound, "ChatServiceV2: unknown invite handle");
            }
            auto verified_b = openAndVerifyInviteBoxB(handle, it->second.secret_k.view(),
                                                      it->second.box_a, box_b_copy);
            if (!verified_b.ok()) return verified_b.error();

            const UserFp peer_fp = verified_b.value().user_fp;
            auto peer_devs = devicesFromDeviceList(peer_fp, verified_b.value().device_list);
            const SafetyCode sc = safetyCode(impl_->self_user_fp, peer_fp);
            const std::string sc_fmt = formatSafetyCode(sc);

            it->second.peer_bundle  = verified_b.value().bundle;
            it->second.peer_user_fp = peer_fp;
            it->second.peer_devices = peer_devs;

            VerifiedInvite out;
            out.handle                = handle;
            out.bundle                = verified_b.value().bundle;
            out.peer_user_fp          = peer_fp;
            out.safety_code           = sc;
            out.safety_code_formatted = sc_fmt;
            out.peer_devices          = std::move(peer_devs);
            return out;
        });
}

Result<CompletedInvite> ChatServiceV2::completeInvite(const InviteHandle& handle, ByteView box_b) {
    std::vector<uint8_t> box_b_copy(box_b.begin(), box_b.end());
    auto res = impl_->invokeResult<CompletedInvite>(
        [this, handle, box_b_copy = std::move(box_b_copy)]() mutable -> Result<CompletedInvite> {
            if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
            auto it = impl_->pending_invites.find(handle);
            if (it == impl_->pending_invites.end()) {
                return makeError(ErrorCode::NotFound, "ChatServiceV2: unknown invite handle");
            }

            if (!box_b_copy.empty()) {
                auto verified_b = openAndVerifyInviteBoxB(handle, it->second.secret_k.view(),
                                                          it->second.box_a, box_b_copy);
                if (!verified_b.ok()) return verified_b.error();
                it->second.peer_bundle  = verified_b.value().bundle;
                it->second.peer_user_fp = verified_b.value().user_fp;
                it->second.peer_devices = devicesFromDeviceList(verified_b.value().user_fp,
                                                                verified_b.value().device_list);
            }

            if (!it->second.peer_bundle.has_value() || !it->second.peer_user_fp.has_value()) {
                return makeError(ErrorCode::InvalidArgument,
                                 "ChatServiceV2: invite has no verified peer bundle (provide box_b)");
            }

            const InviteBundle& peer_b = *it->second.peer_bundle;
            const UserFp peer_fp       = *it->second.peer_user_fp;
            const uint64_t now_ms      = nowUnixMs();

            ContactRecord contact;
            contact.user_fp            = peer_fp;
            contact.display_name       = peer_b.name;
            contact.visibility         = ContactVisibility::Visible;
            contact.created_at_ms      = now_ms;
            contact.updated_at_ms      = now_ms;
            contact.user_public_key.assign(peer_b.user_public_key.begin(), peer_b.user_public_key.end());
            contact.signed_device_list = peer_b.signed_device_list;

            if (const Status st = impl_->store->upsertContact(contact); !st.ok()) return st;
            if (const Status st = impl_->store->setContactDevices(peer_fp, it->second.peer_devices); !st.ok()) {
                return st;
            }

            const SafetyCode sc      = safetyCode(impl_->self_user_fp, peer_fp);
            const std::string sc_fmt = formatSafetyCode(sc);

            CompletedInvite out;
            out.handle                = handle;
            out.contact               = std::move(contact);
            out.peer_devices          = it->second.peer_devices;
            out.safety_code           = sc;
            out.safety_code_formatted = sc_fmt;

            // Vynulovani jednorazoveho tajemstvi pozvanky po dokonceni.
            if (!it->second.secret_k.empty()) {
                crypto::secureZero(it->second.secret_k.data(), it->second.secret_k.size());
            }
            impl_->pending_invites.erase(it);

            impl_->emitEvent(ContactUpdatedEvent{peer_fp});
            impl_->emitEvent(InviteUpdatedEvent{handle, "completed", peer_fp, out.contact.display_name, sc_fmt});
            return out;
        });

    // Okamzita synchronizace Device::setContactPeers(...) mimo interni zamky/worker.
    if (res.ok()) {
        std::function<void()> sync_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            sync_cb = impl_->contact_peers_sync_cb;
        }
        if (sync_cb) sync_cb();
    }
    return res;
}

Status ChatServiceV2::cancelInvite(const InviteHandle& handle) {
    return impl_->invokeStatus([this, handle]() -> Status {
        auto it = impl_->pending_invites.find(handle);
        if (it != impl_->pending_invites.end()) {
            if (!it->second.secret_k.empty()) {
                crypto::secureZero(it->second.secret_k.data(), it->second.secret_k.size());
            }
            impl_->pending_invites.erase(it);
        }
        impl_->emitEvent(InviteUpdatedEvent{handle, "cancelled", std::nullopt, {}, {}});
        return okStatus();
    });
}

Status ChatServiceV2::rejectInvite(const InviteHandle& handle) {
    return impl_->invokeStatus([this, handle]() -> Status {
        auto it = impl_->pending_invites.find(handle);
        if (it != impl_->pending_invites.end()) {
            if (!it->second.secret_k.empty()) {
                crypto::secureZero(it->second.secret_k.data(), it->second.secret_k.size());
            }
            impl_->pending_invites.erase(it);
        }
        impl_->emitEvent(InviteUpdatedEvent{handle, "rejected", std::nullopt, {}, {}});
        return okStatus();
    });
}

Status ChatServiceV2::removeContact(const UserFp& user_fp) {
    Status st = deleteContact(user_fp);
    if (st.ok()) {
        std::function<void()> sync_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            sync_cb = impl_->contact_peers_sync_cb;
        }
        if (sync_cb) sync_cb();
    }
    return st;
}

Status ChatServiceV2::withStoresForMigration(std::function<Status(ChatStoreV2&, BlobStoreV2&)> fn,
                                             bool rehydrate_after) {
    Status st = impl_->invokeStatus([this, fn = std::move(fn), rehydrate_after]() -> Status {
        if (const Status req_st = impl_->requireStoreOpen(); !req_st.ok()) return req_st;
        auto bs = impl_->acquireBlobStore();
        if (!bs) return makeError(ErrorCode::Internal, "ChatServiceV2: blob_store is null");
        const Status fn_st = fn(*impl_->store, *bs);
        if (!fn_st.ok()) return fn_st;
        if (rehydrate_after) {
            // Vycisteni starych in-memory map a enginu pred rehydrataci nove importovane DB.
            for (auto& [_, inv] : impl_->pending_invites) {
                if (!inv.secret_k.empty()) {
                    crypto::secureZero(inv.secret_k.data(), inv.secret_k.size());
                }
            }
            impl_->pending_invites.clear();
            for (auto& q : impl_->qos_queues) {
                for (auto& item : q) {
                    if (!item.encoded_wire.empty()) {
                        crypto::secureZero(item.encoded_wire.data(), item.encoded_wire.size());
                    }
                }
                q.clear();
            }
            impl_->blob_progress.clear();
            impl_->next_seq.clear();
            impl_->scratchpads = ScratchpadEngine{};
            impl_->groups      = GroupRosterKeeper{};
            impl_->known_groups.clear();
            impl_->reminders   = ReminderEngine{};
            impl_->known_reminder_convs.clear();
            (void)impl_->calls.resetToIdle();

            impl_->rehydrateFromOpenStoreLocked();
        }
        return okStatus();
    });

    if (st.ok() && rehydrate_after) {
        std::function<void()> sync_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            sync_cb = impl_->contact_peers_sync_cb;
        }
        if (sync_cb) sync_cb();
    }
    return st;
}

// ---- Hovory (CallEngine, call.1) ----------------------------------------------------------------

Result<CallSignalPayload> ChatServiceV2::startCall(const ConversationId& conv_id, AudioProfile profile,
                                                   bool video_enabled, bool relay_fallback_allowed,
                                                   uint8_t music_channels, std::optional<CallId> call_id,
                                                   std::optional<UserFp> expected_peer_fp) {
    return impl_->invokeResult<CallSignalPayload>(
        [this, conv_id, profile, video_enabled, relay_fallback_allowed,
         music_channels, call_id, expected_peer_fp]() mutable -> Result<CallSignalPayload> {
            if (!expected_peer_fp.has_value() && impl_->store && impl_->store->isOpen()) {
                if (auto conv = impl_->store->getConversation(conv_id);
                    conv.ok() && conv.value().has_value() && conv.value()->peer_user_fp.has_value()) {
                    expected_peer_fp = conv.value()->peer_user_fp;
                }
                if (!expected_peer_fp.has_value()) {
                    if (auto contacts = impl_->store->listContacts(); contacts.ok()) {
                        for (const auto& c : contacts.value()) {
                            auto cid = contactConversationIdV2(impl_->self_user_fp, c.user_fp);
                            if (cid.ok() && cid.value() == conv_id) {
                                expected_peer_fp = c.user_fp;
                                break;
                            }
                        }
                    }
                }
            }
            if (!expected_peer_fp.has_value()) {
                for (const auto& [_, pstate] : impl_->connected_peers) {
                    if (pstate.account_fp.has_value() && *pstate.account_fp != impl_->self_user_fp) {
                        auto cid = contactConversationIdV2(impl_->self_user_fp, *pstate.account_fp);
                        if (cid.ok() && cid.value() == conv_id) {
                            expected_peer_fp = pstate.account_fp;
                            break;
                        }
                    }
                }
            }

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
                                                      relay_fallback_allowed, salt, ts,
                                                      music_channels, expected_peer_fp);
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
    std::optional<ConversationId> synced_group_id;
    Status frame_st = impl_->invokeStatus([this, peer_device, peer_account_fp, frame,
                                           peer_signing_pub, &synced_group_id]() -> Status {
        if (const Status st = impl_->requireStoreOpen(); !st.ok()) return st;
        const uint64_t now_ms = nowUnixMs();

        // 0. Vzdy (pro VSECHNY typy ramcu vcetne Presence, Ack a Read!) overime vazbu
        //    deviceIdOf(peer_signing_pub) == peer_device a zkontrolujeme !contact->blocked.
        auto pub_dev_id = ithaca::ap::secure::deviceIdOf(peer_signing_pub);
        if (!pub_dev_id.ok() || pub_dev_id.value() != peer_device) {
            return makeError(ErrorCode::VerificationFailed,
                             "ChatServiceV2: peer signing key does not match peer_device");
        }

        UserFp sender_user_fp = impl_->self_user_fp;
        const bool is_foreign_peer = peer_account_fp.has_value() && (*peer_account_fp != impl_->self_user_fp);
        if (peer_account_fp.has_value()) {
            sender_user_fp = *peer_account_fp;
            auto contact = impl_->store->getContact(*peer_account_fp);
            if (!contact.ok()) return contact.error();
            if (contact.value().has_value() && contact.value()->blocked) {
                return makeError(ErrorCode::VerificationFailed, "ChatServiceV2: peer contact is blocked");
            }
            if (auto devs = impl_->store->listAllContactDevices(); devs.ok()) {
                for (const auto& d : devs.value()) {
                    if (d.device_id == peer_device && d.user_fp != *peer_account_fp) {
                        return makeError(ErrorCode::VerificationFailed,
                                         "ChatServiceV2: peer device belongs to a different contact account");
                    }
                }
            }
        }

        // Autorizace skupinove konverzace a ochrana proti 1:1 Conversation Squatting.
        auto authorizeConversation = [&](const ConversationId& conv_id, uint64_t msg_roster_ver,
                                         bool check_msg_roster_ver) -> Status {
            if (const auto* cur_roster = impl_->groups.currentRoster(conv_id)) {
                const uint64_t ver_to_check = check_msg_roster_ver ? msg_roster_ver : cur_roster->version;
                if (ver_to_check == 0 ||
                    !impl_->groups.isSenderAuthorized(conv_id, ver_to_check, sender_user_fp)) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: sender is not authorized for group conversation");
                }
                return okStatus();
            }

            if (is_foreign_peer) {
                auto self_conv = selfConversationIdV2(impl_->self_user_fp);
                if (self_conv.ok() && self_conv.value() == conv_id) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: foreign contact cannot target self conversation");
                }
                auto expected_1to1 = contactConversationIdV2(impl_->self_user_fp, sender_user_fp);
                if (!expected_1to1.ok() || conv_id != expected_1to1.value()) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: 1:1 conversation_id does not match contactConversationIdV2");
                }
            }
            return okStatus();
        };

        if (const auto* msg = std::get_if<MessageFrameV2>(&frame)) {
            // 1. Prisne overeni podpisu obalky a origin_device_id == peer_device.
            if (msg->origin_device_id != peer_device) {
                return makeError(ErrorCode::VerificationFailed,
                                 "ChatServiceV2: message origin_device_id does not match peer_device");
            }
            if (const Status st = verifyEnvelopeSignature(*msg, peer_signing_pub); !st.ok()) {
                return makeError(ErrorCode::VerificationFailed,
                                 "ChatServiceV2: message envelope signature verification failed");
            }

            // 2. Dekodovani payloadu (je-li neprazdny) a striktni kontrola sender_user_fp.
            std::optional<CborValue> payload_cbor;
            if (!msg->payload_cbor.empty()) {
                auto decoded = ithaca::ap::codec::decodeCbor(msg->payload_cbor);
                if (!decoded.ok()) return decoded.error();
                payload_cbor = decoded.take();
            }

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
                    if (is_foreign_peer && rec.kind == ConversationKindV2::Contact &&
                        !rec.peer_user_fp.has_value()) {
                        rec.peer_user_fp = sender_user_fp;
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
                    rec.peer_user_fp = is_foreign_peer ? std::optional<UserFp>(sender_user_fp) : std::nullopt;
                }
                return impl_->store->upsertConversation(rec);
            };

            if (msg->kind == "group_roster.1") {
                if (!payload_cbor.has_value()) {
                    return makeError(ErrorCode::Format, "ChatServiceV2: empty group_roster.1 payload");
                }
                auto roster = decodeGroupRosterPayload(*payload_cbor);
                if (!roster.ok()) return roster.error();
                if (roster.value().group_id != msg->conversation_id) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: group_roster.1 group_id mismatch with conversation_id");
                }
                if (msg->roster_ver != 0 && msg->roster_ver != roster.value().version) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: group_roster.1 roster_ver mismatch");
                }

                // Ochrana proti Conversation Squatting pres podvrzene group_id kolidujici s Self nebo 1:1 konverzaci.
                auto self_id = selfConversationIdV2(impl_->self_user_fp);
                if (self_id.ok() && self_id.value() == roster.value().group_id) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: group_id collides with self conversation");
                }
                auto existing_conv = impl_->store->getConversation(roster.value().group_id);
                if (!existing_conv.ok()) return existing_conv.error();
                if (existing_conv.value().has_value() &&
                    existing_conv.value()->kind != ConversationKindV2::Group) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: group_id collides with non-group conversation");
                }

                // Autorizace odesilatele group_roster.1:
                // - Pokud skupina uz existuje: odesilatel musi byt autorizovan v predchozi/aktualni verzi.
                // - Pokud je to verze 1 nove skupiny: odesilatel i tento uzivatel (self_user_fp) musi byt v members!
                if (const auto* cur = impl_->groups.currentRoster(roster.value().group_id)) {
                    const uint64_t check_ver = (roster.value().version > 1)
                                                   ? (roster.value().version - 1)
                                                   : cur->version;
                    if (!impl_->groups.isSenderAuthorized(roster.value().group_id, check_ver, sender_user_fp)) {
                        return makeError(ErrorCode::VerificationFailed,
                                         "ChatServiceV2: sender is not authorized to update group_roster.1");
                    }
                } else {
                    bool sender_in_roster = false;
                    bool self_in_roster   = false;
                    for (const auto& m : roster.value().members) {
                        if (m.user_fp == sender_user_fp) sender_in_roster = true;
                        if (m.user_fp == impl_->self_user_fp) self_in_roster = true;
                    }
                    if (!sender_in_roster || !self_in_roster) {
                        return makeError(ErrorCode::VerificationFailed,
                                         "ChatServiceV2: initial group_roster.1 must include sender and self");
                    }
                }

                if (const Status st = impl_->groups.applyRoster(roster.value()); !st.ok()) return st;
                if (!impl_->groups.isSenderAuthorized(roster.value().group_id, roster.value().version, sender_user_fp) &&
                    roster.value().admin_user_fp != sender_user_fp) {
                    return makeError(ErrorCode::VerificationFailed,
                                     "ChatServiceV2: unauthorized group_roster.1 sender");
                }
                if (const Status st = impl_->store->saveGroupRoster(roster.value(), now_ms); !st.ok()) return st;
                impl_->known_groups.insert(roster.value().group_id);
                if (const Status st = ensureInboundConv(); !st.ok()) return st;
                if (auto app = impl_->store->appendMessage(*msg, now_ms); !app.ok()) return app.error();
                synced_group_id = roster.value().group_id;
                impl_->emitEvent(GroupUpdatedEvent{roster.value().group_id, roster.value().version});
                impl_->emitEvent(ConversationUpdatedEvent{msg->conversation_id});
                return okStatus();
            }

            // Autorizace konverzace pro vsechny ostatni druhy MessageFrameV2.
            if (const Status auth_st = authorizeConversation(msg->conversation_id, msg->roster_ver, true);
                !auth_st.ok()) {
                return auth_st;
            }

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
                    rec.conv_id         = msg->conversation_id;
                    rec.pad_id          = upd.value().pad_id;
                    rec.title           = state->title;
                    rec.text            = state->text;
                    rec.version         = state->version;
                    rec.title_version   = state->title_version;
                    rec.text_version    = state->text_version;
                    rec.deleted_version = state->deleted_version;
                    rec.updated_at_ms   = state->updated_at_ms;
                    rec.deleted         = state->deleted;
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
                if (const ReminderRecord* rec = impl_->reminders.findReminder(msg->conversation_id, payload.value().reminder_id)) {
                    if (const Status st = impl_->store->upsertReminder(StoredReminderRecord{msg->conversation_id, *rec}); !st.ok()) {
                        return st;
                    }
                }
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
            if (const Status auth_st = authorizeConversation(ack->conversation_id, 0, false); !auth_st.ok()) {
                return auth_st;
            }
            PeerHaveRecord rec;
            rec.peer_device_id   = peer_device;
            rec.origin_device_id = ack->origin_device_id;
            rec.stream           = ack->stream;
            rec.have_seq         = std::max(ack->have, ack->received);
            return impl_->store->upsertPeerHave(ack->conversation_id, rec);
        }

        if (const auto* rd = std::get_if<ReadFrameV2>(&frame)) {
            if (const Status auth_st = authorizeConversation(rd->conversation_id, 0, false); !auth_st.ok()) {
                return auth_st;
            }
            PeerHaveRecord rec;
            rec.peer_device_id   = peer_device;
            rec.origin_device_id = rd->origin_device_id;
            rec.stream           = rd->stream;
            rec.have_seq         = rd->seq;
            rec.read_seq         = rd->seq;
            rec.read_at_ms       = rd->read_at_ms;
            return impl_->store->upsertPeerHave(rd->conversation_id, rec);
        }

        if (const auto* typ = std::get_if<TypingFrameV2>(&frame)) {
            return authorizeConversation(typ->conversation_id, 0, false);
        }

        if (const auto* syn = std::get_if<SyncFrameV2>(&frame)) {
            return authorizeConversation(syn->conversation_id, 0, false);
        }

        if (const auto* br = std::get_if<BlobRequestFrameV2>(&frame)) {
            return authorizeConversation(br->conversation_id, 0, false);
        }

        if (const auto* ci = std::get_if<CallInviteFrameV2>(&frame)) {
            return authorizeConversation(ci->conversation_id, 0, false);
        }

        return okStatus();
    });

    if (frame_st.ok() && synced_group_id.has_value()) {
        std::function<void(const ConversationId&)> grp_cb;
        {
            std::lock_guard<std::mutex> lk(impl_->hooks_mutex);
            grp_cb = impl_->group_edges_sync_cb;
        }
        if (grp_cb) grp_cb(*synced_group_id);
    }
    return frame_st;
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
