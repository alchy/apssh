// @component apssh_ssh
// @purpose   Staticka tabulka katalogu udalosti aplikace apssh (jmena, urovne, pole a vycty) a zapis do loggeru.
// @depends   ap_events
// @thread    any
#include <ithaca/apssh/ssh/ssh_events.h>

namespace ithaca::apssh::ssh {

namespace {

using ap::events::EventSpec;
using ap::events::FieldInfo;
using ap::events::FieldType;

constexpr const char* kRoles[] = {"client", "server"};
constexpr const char* kRequests[] = {"none", "keyboard_interactive"};
constexpr const char* kMethods[] = {"password", "grant"};
constexpr const char* kFailures[] = {"bad_password", "blocked", "policy_denied", "cancelled",
                                     "account_locked", "password_expired", "account_restricted"};
constexpr const char* kAccessEnds[] = {"caller_request", "local_revoke", "account_revoked"};

constexpr FieldInfo kSession{"session_id", FieldType::Id16};
constexpr FieldInfo kPeer{"peer_device_id", FieldType::Id32};
constexpr FieldInfo kChannel{"channel", FieldType::Integer};

constexpr FieldInfo kStarted[] = {kSession, {"role", FieldType::Enum, "ssh_role", kRoles, 2}};
constexpr FieldInfo kRequested[] = {kSession, kPeer, {"request", FieldType::Enum, "ssh_request", kRequests, 2}};
constexpr FieldInfo kAuthenticated[] = {kSession, kPeer, {"method", FieldType::Enum, "ssh_method", kMethods, 2}};
constexpr FieldInfo kFailed[] = {kSession, kPeer, {"reason", FieldType::Enum, "ssh_failure", kFailures, 7},
                                 {"attempts_left", FieldType::Integer}};
constexpr FieldInfo kGranted[] = {kPeer};
constexpr FieldInfo kEnded[] = {kPeer, {"reason", FieldType::Enum, "access_end", kAccessEnds, 3}};
constexpr FieldInfo kBlocked[] = {kPeer, {"blocked_until", FieldType::Seconds}};
constexpr FieldInfo kOpened[] = {kSession, kChannel, {"channel_type", FieldType::Text}};
constexpr FieldInfo kExec[] = {kSession, kChannel};
constexpr FieldInfo kFinished[] = {kSession, kChannel, {"exit_status", FieldType::Integer}};
constexpr FieldInfo kClosed[] = {kSession, kChannel};

template <size_t N>
constexpr EventSpec spec(const char* name, log::Severity severity, const FieldInfo (&fields)[N]) {
    return EventSpec{name, severity, kEventChannel, fields, N};
}

// Poradi = EventId.
constexpr EventSpec kEvents[] = {
    spec("ssh_started", log::Severity::Info, kStarted),
    spec("ssh_authentication_requested", log::Severity::Info, kRequested),
    spec("ssh_authenticated", log::Severity::Info, kAuthenticated),
    spec("ssh_authentication_failed", log::Severity::Warning, kFailed),
    spec("access_granted", log::Severity::Info, kGranted),
    spec("access_ended", log::Severity::Info, kEnded),
    spec("access_blocked", log::Severity::Warning, kBlocked),
    spec("channel_opened", log::Severity::Info, kOpened),
    spec("exec_started", log::Severity::Info, kExec),
    spec("exec_finished", log::Severity::Info, kFinished),
    spec("channel_closed", log::Severity::Info, kClosed),
};
static_assert(sizeof(kEvents) / sizeof(kEvents[0]) == static_cast<size_t>(EventId::ChannelClosed) + 1,
              "tabulka katalogu aplikace a EventId se rozesly");

}  // namespace

const ap::events::EventSpec& eventSpec(EventId id) noexcept { return kEvents[static_cast<size_t>(id)]; }

Status writeEvent(log::Logger& logger, EventId id, std::initializer_list<ap::events::Field> fields) {
    return ap::events::writeEvent(logger, eventSpec(id), fields);
}

}  // namespace ithaca::apssh::ssh
