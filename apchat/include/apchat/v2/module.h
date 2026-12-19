// @component apchat_modules
// @purpose   Rozhrani sans-I/O funkcnich modulu apchat v2: VerifiedEnvelope, ModuleContext, IChatModule a ModuleRegistry.
// @depends   core, ap_codec, apchat_protocol_v2
// @thread    any
//
// Single Gate: k modulum se dostane vyhradne overena obalka (VerifiedEnvelope) s platnym podpisem
// a overenym clenstvim v konverzaci. Moduly nedelaji zadne I/O.
#pragma once

#include <apchat/v2/frames.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/core/result.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

// Overena obalka zpravy predavana z Single Gate do konkretniho modulu.
struct VerifiedEnvelope {
    MessageFrameV2   envelope;
    UserFp           sender_user_fp{};
    uint64_t         received_at_ms = 0;
    codec::CborValue payload;
};

// Obecna vystupni udalost generovana modulem smerem k enginu / UI.
struct ModuleEvent {
    std::string    module_kind;   // napr. "scratchpad.1", "group_roster.1"
    std::string    event_type;    // napr. "pad_updated", "pad_conflict", "roster_updated"
    ConversationId conversation_id{};
    std::string    detail;
};

// Bez-I/O kontext pro zpracovani jedne obalky modulem.
struct ModuleContext {
    DeviceId                 self_device_id{};
    UserFp                   self_user_fp{};
    uint64_t                 now_ms = 0;
    std::vector<ModuleEvent> emitted_events;

    void emit(std::string module_kind, std::string event_type, const ConversationId& conv_id, std::string detail = {}) {
        emitted_events.push_back(ModuleEvent{std::move(module_kind), std::move(event_type), conv_id, std::move(detail)});
    }
};

// Abstraktni rozhrani funkcnich modulu (text, scratchpad, group, call).
class IChatModule {
public:
    virtual ~IChatModule() = default;

    // Nazev schopnosti inzerovany v `hello.capabilities` (napr. "scratchpad.1", "group.1").
    virtual std::string_view capability() const noexcept = 0;
    // Zpracovava modul tento `message.kind`?
    virtual bool handlesKind(std::string_view kind) const noexcept = 0;
    // Zpracuje overenou obalku a aktualizuje domenu bez I/O.
    virtual Status onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) = 0;
};

// Registr aktivnich modulu: sestavuje serazene `capabilities` pro `hello` a smeruje obalky.
class ModuleRegistry {
public:
    Status registerModule(IChatModule* module) {
        if (module == nullptr || module->capability().empty()) {
            return makeError(ErrorCode::InvalidArgument, "ModuleRegistry: null or empty capability");
        }
        for (const IChatModule* existing : modules_) {
            if (existing->capability() == module->capability()) {
                return makeError(ErrorCode::InvalidArgument, "ModuleRegistry: duplicate capability");
            }
        }
        modules_.push_back(module);
        return okStatus();
    }

    // Serazeny, unikatni seznam schopnosti pro HelloFrameV2::capabilities.
    std::vector<std::string> capabilities() const {
        std::vector<std::string> caps;
        caps.reserve(modules_.size());
        for (const IChatModule* m : modules_) {
            caps.emplace_back(m->capability());
        }
        std::sort(caps.begin(), caps.end());
        return caps;
    }

    // Preda obalku prislusnemu modulu. Neznamy kind -> NotFound.
    Status dispatch(const VerifiedEnvelope& env, ModuleContext& ctx) {
        for (IChatModule* m : modules_) {
            if (m->handlesKind(env.envelope.kind)) {
                return m->onEnvelope(env, ctx);
            }
        }
        return makeError(ErrorCode::NotFound, "ModuleRegistry: no module handles kind");
    }

private:
    std::vector<IChatModule*> modules_;
};

}  // namespace apchat::v2
