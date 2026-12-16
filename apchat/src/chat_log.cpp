// @component apchat
// @purpose   Zapis udalosti apchat do loggeru knihovny v pevnem tvaru JSON.
// @depends   log
// @thread    any
#include <apchat/chat_log.h>

namespace apchat {

const char* logEventName(LogEvent event) noexcept {
    switch (event) {
        case LogEvent::SessionOpened: return "chat_session_opened";
        case LogEvent::SessionClosed: return "chat_session_closed";
        case LogEvent::SessionRefused: return "chat_session_refused";
        case LogEvent::FrameRefused: return "chat_frame_refused";
        case LogEvent::StoreFailed: return "chat_store_failed";
        case LogEvent::PeerNotChat: return "chat_peer_not_chat";
        case LogEvent::Pairing: return "chat_pairing";
        case LogEvent::ContactState: return "chat_contact_state";
        case LogEvent::ContactRefused: return "chat_contact_refused";
        case LogEvent::Replacement: return "chat_replacement";
    }
    return "chat_unknown";
}

std::string logHex(std::span<const uint8_t> bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const uint8_t byte : bytes) {
        out += digits[byte >> 4];
        out += digits[byte & 15];
    }
    return out;
}

void writeLog(ithaca::log::Logger* logger, LogEvent event, std::initializer_list<LogField> fields) noexcept {
    if (logger == nullptr) return;
    try {
        nlohmann::ordered_json line;
        line["event"] = logEventName(event);
        for (const LogField& field : fields) line[std::string(field.first)] = field.second;
        const ithaca::log::Severity severity = event == LogEvent::StoreFailed    ? ithaca::log::Severity::Error
                                               : event == LogEvent::FrameRefused || event == LogEvent::ContactRefused ? ithaca::log::Severity::Warning
                                                                                 : ithaca::log::Severity::Info;
        logger->logFull(kLogChannel, severity, line.dump(-1, ' ', false, nlohmann::ordered_json::error_handler_t::replace));
    } catch (...) {
    }
}

}  // namespace apchat
