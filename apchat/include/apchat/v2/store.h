// @component apchat_store_v2
// @purpose   Sifrovane uloziste apchat v2: ChatStoreV2 (SQLite 3 nad AES-256-GCM VFS) a BlobStoreV2 (48 KiB chunked AEAD s O(1) random-access ctenim).
// @depends   core, crypto, apchat_protocol_v2, apchat_modules
// @thread    worker
#pragma once

#include <apchat/v2/frames.h>
#include <apchat/v2/group_roster.h>
#include <apchat/v2/reminder.h>
#include <apchat/v2/scratchpad.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/x25519.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using namespace ::ithaca;

inline constexpr size_t kBlobChunkPlainBytes = kMaxBlobChunkBytes;  // 48 KiB (49152 B)
inline constexpr size_t kBlobChunkNonceBytes = 12;
inline constexpr size_t kBlobChunkTagBytes   = 16;
inline constexpr size_t kBlobChunkEncBytes   = kBlobChunkNonceBytes + kBlobChunkPlainBytes + kBlobChunkTagBytes;  // 49180 B

inline constexpr size_t kMaxPeerHaveStreamsPerPeer         = 64;
inline constexpr size_t kMaxPeerHaveEntriesPerConversation = 256;
inline constexpr size_t kMaxDevicesPerContact              = 64;

struct StoreQuotaConfig {
    uint64_t max_bytes_per_author = 64ull * 1024 * 1024;
    uint64_t max_bytes_per_conv   = 128ull * 1024 * 1024;
    uint64_t max_bytes_total      = 512ull * 1024 * 1024;
};

struct ConversationRecord {
    ConversationId        conv_id{};
    ConversationKindV2    kind = ConversationKindV2::Self;
    std::string           title;
    std::optional<UserFp> peer_user_fp;
    bool                  archived        = false;
    uint64_t              unread_count    = 0;
    uint64_t              last_sent_at_ms = 0;
    uint64_t              muted_until_ms  = 0;
    bool operator==(const ConversationRecord&) const = default;
};

struct StoredMessage {
    MessageFrameV2 frame;
    uint64_t       received_at_ms = 0;
    bool operator==(const StoredMessage&) const = default;
};

struct MessageCursor {
    uint64_t sent_at_ms = 0;
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t seq = 0;
    bool operator==(const MessageCursor&) const = default;
};

struct HistoryPageResult {
    std::vector<StoredMessage>   messages;
    std::optional<MessageCursor> next_cursor;
    bool                         has_more = false;
};

struct StreamHaveRecord {
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t have_seq = 0;
    bool operator==(const StreamHaveRecord&) const = default;
};

struct PeerHaveRecord {
    DeviceId peer_device_id{};
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t have_seq   = 0;
    uint64_t read_seq   = 0;
    uint64_t read_at_ms = 0;
    bool operator==(const PeerHaveRecord&) const = default;
};

enum class ContactVisibility : uint8_t {
    Visible,
    Invisible,
};

const char*                      contactVisibilityName(ContactVisibility vis) noexcept;
std::optional<ContactVisibility> parseContactVisibility(std::string_view name) noexcept;

struct ContactRecord {
    UserFp               user_fp{};
    std::string          display_name;
    std::string          nickname;
    std::string          company;
    std::string          email;
    std::string          phone;
    bool                 key_verified  = false;
    ContactVisibility    visibility    = ContactVisibility::Visible;
    bool                 notify_online = false;
    bool                 blocked       = false;
    uint64_t             last_seen_ms  = 0;
    uint64_t             created_at_ms = 0;
    uint64_t             updated_at_ms = 0;
    std::vector<uint8_t> user_public_key;     // volitelny 65 B SEC1 verejny klic kontaktu
    std::vector<uint8_t> signed_device_list;  // volitelny podepsany seznam zarizeni kontaktu (CBOR)
    bool operator==(const ContactRecord&) const = default;
};

struct StoredReminderRecord {
    ConversationId conv_id{};
    ReminderRecord reminder;
    bool operator==(const StoredReminderRecord&) const = default;
};

struct AppSettingsRecord {
    bool        is_invisible             = false;
    bool        is_sleep                 = false;
    std::string theme_mode               = "system";
    std::string palette                  = "default";
    std::string wallpaper;
    double      surface_alpha            = 1.0;
    std::string lock_screen_privacy      = "name_only";
    std::string notification_sounds_json = "{}";
    bool        exif_strip               = true;
    bool operator==(const AppSettingsRecord&) const = default;
};

struct ContactDeviceRecord {
    UserFp                user_fp{};
    DeviceId              device_id{};
    crypto::P256PublicKey signing_public_key{};
    bool operator==(const ContactDeviceRecord&) const = default;
};

struct ContactAttrDef {
    std::string attr_key;
    std::string label;
    std::string value_type = "text";
    int32_t     sort_order = 0;
    bool operator==(const ContactAttrDef&) const = default;
};

struct ContactAttrValue {
    std::string attr_key;
    std::string value;
    bool operator==(const ContactAttrValue&) const = default;
};

struct ScratchpadRecord {
    ConversationId conv_id{};
    PadId          pad_id{};
    std::string    title;
    std::string    text;
    LamportVersion version;
    LamportVersion title_version;
    LamportVersion text_version;
    LamportVersion deleted_version;
    uint64_t       updated_at_ms = 0;
    bool           deleted       = false;
    bool operator==(const ScratchpadRecord&) const = default;
};

struct ScratchpadRevisionRecord {
    int64_t        rev_id = 0;
    ConversationId conv_id{};
    PadId          pad_id{};
    LamportVersion version;
    std::string    title;
    std::string    text;
    uint64_t       updated_at_ms      = 0;
    bool           is_conflict_backup = false;
    bool operator==(const ScratchpadRevisionRecord&) const = default;
};

struct GroupRecord {
    ConversationId group_id{};
    uint64_t       latest_version = 0;
    std::string    name;
    uint64_t       updated_at_ms = 0;
    bool operator==(const GroupRecord&) const = default;
};

struct BlobMetaRecord {
    BlobId               blob_id{};
    crypto::Sha256Digest sha256{};
    uint64_t             size_bytes = 0;
    std::string          media_kind;
    std::string          mime;
    std::string          filename;
    std::string          mode      = "direct";
    std::string          state     = "pending";
    uint64_t             bytes_done = 0;
    int64_t              ref_count  = 1;
    bool operator==(const BlobMetaRecord&) const = default;
};

struct PersistedAccountIdentity {
    std::string                            user_id;
    UserFp                                 user_fp{};
    std::vector<uint8_t>                   user_public_key;     // 65 B SEC1 nebo prazdne
    std::vector<uint8_t>                   signed_device_list;  // CBOR nebo prazdne
    std::string                            primary_relay;
    std::optional<crypto::X25519PublicKey> primary_service_key;
    std::string                            secondary_relay_host;
    std::optional<crypto::X25519PublicKey> secondary_service_key;
    bool operator==(const PersistedAccountIdentity&) const = default;
};

// Sifrovana SQLite 3 databaze apchat v2 nad 4 KiB AES-256-GCM VFS.
class ChatStoreV2 {
public:
    static Result<std::unique_ptr<ChatStoreV2>> open(const std::string& db_path,
                                                     crypto::SecretBytes master_key,
                                                     StoreQuotaConfig quota = {});
    ~ChatStoreV2();

    ChatStoreV2(const ChatStoreV2&) = delete;
    ChatStoreV2& operator=(const ChatStoreV2&) = delete;

    // Prevence iOS 0xdead10cc: flush + uvolneni pameti + zavreni SQLite deskriptoru.
    Status onBackground();
    // Znovuotevreni DB po navratu z pozadi.
    Status onForeground();
    bool   isOpen() const noexcept;

    // --- Konverzace ---
    Status                                      upsertConversation(const ConversationRecord& conv);
    Result<std::optional<ConversationRecord>>   getConversation(const ConversationId& conv_id);
    Result<std::vector<ConversationRecord>>     listConversations(bool include_archived = false);
    Status                                      markConversationRead(const ConversationId& conv_id);
    Status                                      setConversationMutedUntil(const ConversationId& conv_id,
                                                                          uint64_t muted_until_ms);
    Result<uint64_t>                            getConversationMutedUntil(const ConversationId& conv_id);

    // --- Zpravy (transakcni zapis s O(1) prirustkovou kontrolou kvot + O(log N) strankovani) ---
    // Vraci true pokud byla zprava nove vlozena, false pokud uz existovala (idempotentni).
    Result<bool>                          hasMessage(const ConversationId& conv_id,
                                                     const DeviceId& origin_device_id,
                                                     const StreamId& stream,
                                                     uint64_t seq);
    Result<bool>                          appendMessage(const MessageFrameV2& msg, uint64_t received_at_ms,
                                                        bool increment_unread = false);
    Result<HistoryPageResult>             historyPage(const ConversationId& conv_id, size_t limit,
                                                      std::optional<MessageCursor> before_cursor = std::nullopt);
    Result<std::vector<MessageFrameV2>>   listMessagesMissingForPeer(const ConversationId& conv_id,
                                                                     const DeviceId& peer_device_id,
                                                                     size_t max_messages = 256);

    // --- Sync a dorucenky ---
    Result<std::vector<StreamHaveRecord>> listStreamsHave(const ConversationId& conv_id);
    Status                                upsertPeerHave(const ConversationId& conv_id, const PeerHaveRecord& peer_have);
    Result<std::vector<PeerHaveRecord>>   listPeerHave(const ConversationId& conv_id);

    // --- Adresar, vlastni atributy a per-contact viditelnost ---
    Status                                 upsertContact(const ContactRecord& contact);
    Result<std::optional<ContactRecord>>   getContact(const UserFp& user_fp);
    Result<std::vector<ContactRecord>>     listContacts();
    Status                                 setContactVisibility(const UserFp& user_fp, ContactVisibility visibility);
    Status                                 setContactNotifyOnline(const UserFp& user_fp, bool notify_online);
    Status                                 blockContact(const UserFp& user_fp, bool blocked);
    Status                                 deleteContact(const UserFp& user_fp);
    Status                                 updateContactLastSeen(const UserFp& user_fp, uint64_t last_seen_ms);
    Status                                 defineContactAttr(const ContactAttrDef& def);
    Result<std::vector<ContactAttrDef>>    listContactAttrDefs();
    Status                                 setContactAttrValue(const UserFp& user_fp, std::string_view attr_key,
                                                               std::string_view value);
    Result<std::vector<ContactAttrValue>>  getContactAttrValues(const UserFp& user_fp);
    Status                                 setContactDevices(const UserFp& user_fp,
                                                             const std::vector<ContactDeviceRecord>& devices);
    Result<std::vector<ContactDeviceRecord>> listAllContactDevices();

    // --- Scratch-pady a kruhovy buffer revizi (max 32 revizi / pad) ---
    Status                                        upsertScratchpad(const ScratchpadRecord& pad);
    Result<std::optional<ScratchpadRecord>>       getScratchpad(const ConversationId& conv_id, const PadId& pad_id);
    Result<std::vector<ScratchpadRecord>>         listAllScratchpads();
    Status                                        appendScratchpadRevision(const ScratchpadRevisionRecord& rev);
    Result<std::vector<ScratchpadRevisionRecord>> listScratchpadRevisions(const ConversationId& conv_id,
                                                                          const PadId& pad_id);

    // --- Pripominky / budiky ---
    Status                                        upsertReminder(const StoredReminderRecord& rec);
    Result<std::vector<StoredReminderRecord>>     listReminders(std::optional<ConversationId> conv_id = std::nullopt);
    Status                                        deleteReminder(const ReminderId& id,
                                                                 std::optional<ConversationId> conv_id = std::nullopt);

    // --- Nastaveni aplikace a identita uctu (singleton radek id=1) ---
    Result<AppSettingsRecord>                     loadAppSettings();
    Status                                        saveAppSettings(const AppSettingsRecord& settings);
    Result<std::optional<PersistedAccountIdentity>> loadAccountIdentity();
    Status                                        saveAccountIdentity(const PersistedAccountIdentity& identity);

    // --- Atomicky WAL/SQLite snapshot pro migraci (bez plaintextu na disku) a crypto-shred ---
    struct StagedDbSnapshotInfo {
        uint64_t             db_size = 0;
        crypto::Sha256Digest db_sha256{};
    };
    Result<StagedDbSnapshotInfo>                  exportToEncryptedStagingDb(const std::string& staging_db_path,
                                                                             ByteView staging_key);
    static Status                                 streamFromEncryptedStagingDb(
                                                      const std::string& staging_db_path,
                                                      ByteView staging_key,
                                                      uint64_t expected_db_size,
                                                      const std::function<Status(ByteView)>& on_chunk);
    static Status                                 writeEncryptedStagingDbFromStream(
                                                      const std::string& staging_db_path,
                                                      ByteView staging_key,
                                                      uint64_t db_size,
                                                      const crypto::Sha256Digest& expected_sha256,
                                                      const std::function<Status(uint8_t* dst, size_t len)>& read_exact);
    Status                                        replaceFromEncryptedStagingDb(const std::string& staging_db_path,
                                                                                ByteView staging_key);
    static Status                                 cryptoShredPathChecked(const std::string& path);
    static void                                   cryptoShredPath(const std::string& path) noexcept;
    Status                                        cryptoShredAndClose();
    const std::string&                            dbPath() const noexcept;

    // --- Skupiny a historie rosteru ---
    Status                                      saveGroupRoster(const GroupRosterPayload& roster, uint64_t updated_at_ms);
    Result<bool>                                applyGroupRosterAtomic(const GroupRosterPayload& roster,
                                                                       const ConversationRecord& conv,
                                                                       const std::optional<MessageFrameV2>& msg,
                                                                       uint64_t now_ms,
                                                                       bool increment_unread = false);
    Result<std::optional<GroupRecord>>          getGroup(const ConversationId& group_id);
    Result<std::vector<GroupRecord>>            listAllGroups();
    Result<std::optional<GroupRosterPayload>>   getGroupRoster(const ConversationId& group_id, uint64_t version);

    // --- Metadata priloh (blobs_meta) ---
    Status                                 upsertBlobMeta(const BlobMetaRecord& meta);
    Result<std::optional<BlobMetaRecord>>  getBlobMeta(const BlobId& blob_id);
    Result<std::vector<BlobMetaRecord>>    listPendingBlobs();

private:
    struct Impl;
    explicit ChatStoreV2(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

// Oddelene sifrovane uloziste priloh (<dir>/blobs/) s 48 KiB AES-256-GCM bloky.
// Podporuje navazovatelny zapis .part, kumulativni SHA-256 + atomicky rename(.part -> .blob)
// a random-access desifrovani readAt() bez plaintextu na disku.
class BlobStoreV2 {
public:
    static Result<std::unique_ptr<BlobStoreV2>> open(const std::string& base_dir, crypto::SecretBytes master_key);
    ~BlobStoreV2();

    BlobStoreV2(const BlobStoreV2&) = delete;
    BlobStoreV2& operator=(const BlobStoreV2&) = delete;

    // Navazovatelny zapis 48 KiB bloku do `<dir>/blobs/<hex>.part`.
    // `offset` musi byt nasobkem 49152; pro !is_final musi byt data.size() == 49152.
    Status writeChunk(const BlobId& blob_id, uint64_t offset, ByteView data, bool is_final);

    // Overi AEAD vsech bloku i kumulativni SHA-256 a atomicky prejmenuje .part -> .blob.
    Status finalizeBlob(const BlobId& blob_id, const crypto::Sha256Digest& expected_sha256);

    // O(1) random-access desifrovani bez plaintextu na disku. Vraci pocet prectenych bajtu.
    Result<size_t> readAt(const BlobId& blob_id, uint64_t offset, std::span<uint8_t> out) const;

    Result<uint64_t>     partPlainSize(const BlobId& blob_id) const;
    Result<uint64_t>     blobPlainSize(const BlobId& blob_id) const;
    bool                 hasBlob(const BlobId& blob_id) const;
    Result<std::vector<BlobId>> listBlobIds() const;
    Status               removeBlob(const BlobId& blob_id);
    Status               removePart(const BlobId& blob_id);
    Status               cryptoShredAll();

    const std::string& blobsDir() const noexcept;

private:
    struct Impl;
    explicit BlobStoreV2(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat::v2
