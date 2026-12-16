// @component apchat
// @purpose   Parovaci automat kontaktu: strany A a B podle docs/contacts.md kap. 3, kontroly 3.5, odebrani a blokace, monotonni casovace.
// @depends   ap_device, ap_identity, ap_secure, ap_codec, crypto
// @thread    worker
#include <apchat/contact_pairing.h>

#include <ithaca/ap/identity/contact_invite.h>
#include <ithaca/ap/identity/device_list.h>

#include <algorithm>
#include <chrono>
#include <utility>

namespace apchat {
namespace {

using identity::InviteBundle;
using identity::InviteCode;

constexpr int kHandleRetries = 3;   // kolize uchytu: novy uchyt (kap. 3.1)

uint32_t secondsLeft(uint64_t deadline_ms, uint64_t now_ms) {
    if (now_ms >= deadline_ms) return 0;
    return static_cast<uint32_t>((deadline_ms - now_ms + 999) / 1000);
}

bool startsWith(const std::string& text, const char* prefix) { return text.rfind(prefix, 0) == 0; }

}  // namespace

const char* inviterPhaseName(InviterPhase phase) noexcept {
    switch (phase) {
        case InviterPhase::Idle: return "idle";
        case InviterPhase::Creating: return "creating";
        case InviterPhase::QrShown: return "qr_shown";
        case InviterPhase::RequestPending: return "request_pending";
        case InviterPhase::Approving: return "approving";
        case InviterPhase::Done: return "done";
        case InviterPhase::Ended: return "ended";
    }
    return "idle";
}

const char* inviteePhaseName(InviteePhase phase) noexcept {
    switch (phase) {
        case InviteePhase::Idle: return "idle";
        case InviteePhase::Fetching: return "fetching";
        case InviteePhase::AwaitingConfirm: return "awaiting_confirm";
        case InviteePhase::Accepting: return "accepting";
        case InviteePhase::WaitingApproval: return "waiting_approval";
        case InviteePhase::WaitingContact: return "waiting_contact";
        case InviteePhase::Done: return "done";
        case InviteePhase::Ended: return "ended";
    }
    return "idle";
}

// Protejsek z baliku po kontrolach: zaznam (bez stavu a aliasu), jmeno od nej a priznak vymeny klice.
struct ContactPairing::Candidate {
    ContactRecord record;
    std::string   name;
    bool          key_change = false;
};

struct ContactPairing::Inviter {
    InviterPhase          phase = InviterPhase::Idle;
    InviteCode            code{};
    bool                  has_code = false;
    std::vector<uint8_t>  box_a;
    control::InviteHandle handle{};
    uint64_t              qr_deadline_ms = 0;
    int                   retries = 0;
    Candidate             request;
    uint64_t              approve_deadline_ms = 0;
    std::string           alias;
    std::optional<Msg>    last;
};

struct ContactPairing::Invitee {
    InviteePhase          phase = InviteePhase::Idle;
    InviteCode            code{};
    bool                  has_code = false;
    std::vector<uint8_t>  box_a;
    control::InviteHandle handle{};
    Candidate             peer;
    std::optional<ContactRecord> prior;   // zaznam stejneho otisku pred parovanim (removed / blocked): pri nezdaru se vrati
    uint64_t              status_due_ms = 0;
    uint64_t              accepted_at_ms = 0;
    uint32_t              approval_seconds = 0;
    std::optional<Msg>    last;
};

ContactPairing::ContactPairing(identity::ContactDirectory& directory, Options options)
    : directory_(directory), options_(std::move(options)) {
    if (options_.random == nullptr) options_.random = &secure::systemRandomSource();
}

ContactPairing::~ContactPairing() = default;

uint64_t ContactPairing::wallSeconds() const {
    if (options_.wall_seconds) return options_.wall_seconds();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

void ContactPairing::setOwn(PairingOwn own) { own_ = std::move(own); }

bool ContactPairing::takeDirty() noexcept {
    const bool was = dirty_;
    dirty_ = false;
    return was;
}

std::vector<PairingAction> ContactPairing::takeActions() { return std::exchange(actions_, {}); }
std::vector<PairingNote>   ContactPairing::takeNotes() { return std::exchange(notes_, {}); }

void ContactPairing::act(PairingAction action) { actions_.push_back(std::move(action)); }

void ContactPairing::say(Msg message, bool inviter) {
    if (inviter && inviter_) inviter_->last = message;
    if (!inviter && invitee_) invitee_->last = message;
    PairingNote note;
    note.kind = NoteKind::Message;
    note.message = message;
    note.inviter = inviter;
    notes_.push_back(note);
}

void ContactPairing::phaseChanged(bool inviter) {
    PairingNote note;
    note.kind = NoteKind::PhaseChanged;
    note.inviter = inviter;
    notes_.push_back(note);
}

void ContactPairing::contactChanged(const Fingerprint& fp) {
    PairingNote note;
    note.kind = NoteKind::ContactChanged;
    note.fp = fp;
    notes_.push_back(note);
}

void ContactPairing::wipeInviter() {
    if (!inviter_) return;
    inviter_->code = InviteCode{};   // tajemstvi pozvanky jen v pameti (kap. 3.2 krok 1)
    inviter_->has_code = false;
    inviter_->box_a.clear();
}

void ContactPairing::wipeInvitee() {
    if (!invitee_) return;
    invitee_->code = InviteCode{};
    invitee_->has_code = false;
    invitee_->box_a.clear();
}

void ContactPairing::finishInviterWith(Msg message, InviterPhase phase) {
    wipeInviter();
    if (inviter_) inviter_->phase = phase;
    say(message, true);
    phaseChanged(true);
}

void ContactPairing::finishInviteeWith(Msg message, bool restore_prior) {
    if (!invitee_) return;
    // pending_out zanika; drivejsi zaznam stejneho otisku (removed / blocked) se vrati.
    const auto found = std::find_if(data_.contacts.begin(), data_.contacts.end(), [&](const ContactRecord& r) {
        return r.user_fp == invitee_->peer.record.user_fp && r.state == ContactState::PendingOut;
    });
    if (found != data_.contacts.end()) {
        dropPin(*found);
        data_.contacts.erase(found);
        if (restore_prior && invitee_->prior.has_value()) data_.contacts.push_back(*invitee_->prior);
        dirty();
        contactChanged(invitee_->peer.record.user_fp);
    }
    wipeInvitee();
    invitee_->phase = InviteePhase::Ended;
    say(message, false);
    phaseChanged(false);
}

bool ContactPairing::pinRecord(ContactRecord& record) {
    if (!record.has_key) return false;
    const Result<identity::ContactRecord> pinned = directory_.pin(record.user_public_key, record.signed_device_list);
    return pinned.ok();
}

void ContactPairing::dropPin(const ContactRecord& record) {
    if (!record.user_id.empty()) (void)directory_.remove(record.user_id);
}

// ---- nacteni ------------------------------------------------------------------------------------------

void ContactPairing::load(ContactData data, uint64_t now_ms) {
    data_ = std::move(data);
    data_.contacts.erase(std::remove_if(data_.contacts.begin(), data_.contacts.end(),
                                        [](const ContactRecord& r) { return r.state == ContactState::PendingIn; }),
                         data_.contacts.end());
    inviter_.reset();
    invitee_.reset();
    for (ContactRecord& record : data_.contacts) {
        if (record.state != ContactState::Active && record.state != ContactState::PendingOut) continue;
        if (!pinRecord(record)) {
            // Seznam uz neprojde (napr. zarizeni drzi jiny kontakt): kontakt zustane, ale bez relaci, dokud ho uzivatel nevyresi.
            if (record.state == ContactState::Active) {
                record.state = ContactState::KeyChanged;
                dirty();
            }
            continue;
        }
        if (record.state == ContactState::PendingOut && !invitee_) {
            invitee_ = std::make_unique<Invitee>();
            invitee_->peer.record = record;
            invitee_->handle = record.handle;
            invitee_->phase = record.relay_done ? InviteePhase::WaitingContact : InviteePhase::WaitingApproval;
            invitee_->status_due_ms = now_ms;   // po restartu se hned zeptat relay (vysledek drzi 15 minut)
            invitee_->accepted_at_ms = now_ms;
        }
    }
}

// ---- kontroly protejsku (kap. 2, 3.5) -----------------------------------------------------------------

ContactPairing::Verdict ContactPairing::inspect(const InviteBundle& bundle, Candidate& out) const {
    const Result<secure::Fingerprint> fp = secure::userKeyFingerprint(bundle.user_public_key);
    if (!fp.ok()) return Verdict::Corrupt;
    const Result<identity::SignedDeviceList> envelope = identity::decodeSignedDeviceList(bundle.signed_device_list);
    if (!envelope.ok()) return Verdict::Corrupt;
    const Result<identity::DeviceList> list = identity::parseDeviceList(envelope.value().list_bytes);
    if (!list.ok()) return Verdict::Corrupt;
    // user_id a realm se berou z PODEPSANEHO seznamu, ne z baliku (kap. 3.1); podpis overi registr nize.
    ContactRecord record;
    record.user_fp = fp.value();
    record.user_public_key = bundle.user_public_key;
    record.has_key = true;
    record.user_id = list.value().user_id;
    record.realm = list.value().realm;
    record.signed_device_list = bundle.signed_device_list;
    record.suggested_name = bundle.name;
    out.record = record;
    out.name = bundle.name;
    out.key_change = false;
    if (record.user_fp == own_.user_fp || record.user_id == own_.user_id) return Verdict::OwnAccount;
    if (record.realm != own_.realm) return Verdict::ForeignRealm;
    for (const identity::DeviceEntry& device : list.value().devices) {
        if (std::find(own_.devices.begin(), own_.devices.end(), device.device_id) != own_.devices.end()) return Verdict::Overlap;
    }
    if (isBlocked(data_, record.user_fp, record.user_id)) return Verdict::Blocked;
    if (const ContactRecord* held = findContact(data_, record.user_fp)) {
        if (held->state == ContactState::Active) return Verdict::AlreadyContact;
    }
    if (const ContactRecord* same_user = findContactByUserId(data_, record.user_id)) {
        // Stejny ucet s jinym klicem = zmena klice (kap. 3.5, 6). Zaznam bez klice (removed / blocked) pin nema.
        if (same_user->user_fp != record.user_fp && same_user->has_key &&
            (same_user->state == ContactState::Active || same_user->state == ContactState::KeyChanged))
            out.key_change = true;
    }
    // Podpis seznamu klicem z baliku a disjunktnost se seznamy ostatnich kontaktu: zkusebni registr.
    identity::ContactDirectory scratch;
    for (const ContactRecord& other : data_.contacts) {
        if (!other.has_key || other.user_fp == record.user_fp || other.user_id == record.user_id) continue;
        if (other.state != ContactState::Active && other.state != ContactState::PendingOut) continue;
        (void)scratch.pin(other.user_public_key, other.signed_device_list);
    }
    const Result<identity::ContactRecord> pinned = scratch.pin(bundle.user_public_key, bundle.signed_device_list);
    if (!pinned.ok()) return pinned.error().code == ErrorCode::InvalidArgument ? Verdict::Overlap : Verdict::Corrupt;
    return Verdict::Ok;
}

void ContactPairing::markKeyChangedFor(const std::string& user_id, const Fingerprint& except) {
    for (ContactRecord& record : data_.contacts) {
        if (record.user_id != user_id || record.user_fp == except || !record.has_key) continue;
        if (record.state != ContactState::Active) continue;
        dropPin(record);
        record.state = ContactState::KeyChanged;
        dirty();
        contactChanged(record.user_fp);
    }
}

// ---- strana A -----------------------------------------------------------------------------------------

Status ContactPairing::createInvitation(uint64_t now_ms) {
    if (!own_.valid) {
        say(Msg::NoAccount, true);
        return makeError(ErrorCode::InvalidArgument, "the device has no account");
    }
    if (inviter_ && (inviter_->phase == InviterPhase::RequestPending || inviter_->phase == InviterPhase::Approving)) {
        return makeError(ErrorCode::Busy, "a request is waiting for approval");
    }
    if (inviter_ && (inviter_->phase == InviterPhase::Creating || inviter_->phase == InviterPhase::QrShown)) {
        PairingAction cancel;
        cancel.kind = ActionKind::InviteCancel;
        cancel.handle = inviter_->handle;
        act(std::move(cancel));   // nejvys jedno zive QR: nove stare zrusi (relay ho zrusi i sam)
        wipeInviter();
    }
    inviter_ = std::make_unique<Inviter>();
    const Status status = [&]() -> Status {
        Result<InviteCode> code = identity::createInviteCode(options_.random);
        if (!code.ok()) return code.error();
        InviteBundle bundle;
        bundle.user_public_key = own_.user_public_key;
        bundle.signed_device_list = own_.signed_device_list;
        bundle.name = own_.name.empty() ? "apchat" : own_.name;
        Result<std::vector<uint8_t>> box = identity::sealInviteBoxA(options_.label, code.value(), bundle, options_.random);
        if (!box.ok()) return box.error();
        inviter_->code = code.value();
        inviter_->has_code = true;
        inviter_->handle = code.value().handle;
        inviter_->box_a = box.take();
        return okStatus();
    }();
    if (!status.ok()) {
        inviter_.reset();
        return status;
    }
    inviter_->phase = InviterPhase::Creating;
    PairingAction create;
    create.kind = ActionKind::InviteCreate;
    create.handle = inviter_->handle;
    create.box = inviter_->box_a;
    act(std::move(create));
    phaseChanged(true);
    (void)now_ms;
    return okStatus();
}

Status ContactPairing::closeInvitation(uint64_t now_ms) {
    if (!inviter_) return okStatus();
    switch (inviter_->phase) {
        case InviterPhase::Creating:
        case InviterPhase::QrShown: {
            PairingAction cancel;
            cancel.kind = ActionKind::InviteCancel;
            cancel.handle = inviter_->handle;
            act(std::move(cancel));
            wipeInviter();
            inviter_->phase = InviterPhase::Idle;
            phaseChanged(true);
            return okStatus();
        }
        case InviterPhase::RequestPending: return reject(now_ms);
        default: return okStatus();
    }
}

Status ContactPairing::reject(uint64_t) {
    if (!inviter_ || inviter_->phase != InviterPhase::RequestPending) return makeError(ErrorCode::NotFound, "no request waits for approval");
    PairingAction reject;
    reject.kind = ActionKind::InviteReject;
    reject.handle = inviter_->handle;
    act(std::move(reject));
    inviter_->phase = InviterPhase::Idle;   // zaznam pending_in zanika, nic se neuklada
    phaseChanged(true);
    return okStatus();
}

void ContactPairing::onInviteRequested(const control::InviteRequested& request, uint64_t now_ms) {
    // Jen zadost k nasemu zivemu QR; cokoli jineho (zname i neznamy uchyt, prehrani) se zahodi bez odpovedi.
    if (!inviter_ || inviter_->phase != InviterPhase::QrShown || request.handle != inviter_->handle || !inviter_->has_code) return;
    const auto reject_with = [&](Msg message) {
        PairingAction reject;
        reject.kind = ActionKind::InviteReject;
        reject.handle = inviter_->handle;
        act(std::move(reject));
        finishInviterWith(message, InviterPhase::Ended);
    };
    Result<InviteBundle> opened = identity::openInviteBoxB(options_.label, inviter_->code, inviter_->box_a, request.box);
    if (!opened.ok()) return reject_with(Msg::Corrupted);   // bez k (utocnik, relay, poskozeni): "poskozena nebo zneuzita"
    Candidate candidate;
    switch (inspect(opened.value(), candidate)) {
        case Verdict::Corrupt: return reject_with(Msg::Corrupted);
        case Verdict::OwnAccount: return reject_with(Msg::OwnAccount);
        case Verdict::Overlap: return reject_with(Msg::DeviceOverlap);
        case Verdict::ForeignRealm: return reject_with(Msg::ForeignRealm);
        case Verdict::AlreadyContact: return reject_with(Msg::AlreadyContact);
        case Verdict::Blocked:
            // Zablokovany: zadost se zahodi BEZ odpovedi (B uvidi az hlasku o peti minutach), A je varovan.
            finishInviterWith(Msg::BlockedRequester, InviterPhase::Ended);
            return;
        case Verdict::Ok: break;
    }
    inviter_->request = candidate;
    if (candidate.key_change) {
        markKeyChangedFor(candidate.record.user_id, candidate.record.user_fp);
        say(Msg::KeyChanged, true);
    }
    wipeInviter();   // tajemstvi uz nepotrebujeme
    inviter_->phase = InviterPhase::RequestPending;
    const uint64_t window_ms = static_cast<uint64_t>(request.expires_in) * 1000;
    inviter_->approve_deadline_ms = now_ms + (window_ms > options_.approval_reserve_ms ? window_ms - options_.approval_reserve_ms : 0);
    phaseChanged(true);
}

Status ContactPairing::approve(std::string_view alias, bool codes_match, bool confirm_key_change, uint64_t now_ms) {
    if (!inviter_ || inviter_->phase != InviterPhase::RequestPending) return makeError(ErrorCode::NotFound, "no request waits for approval");
    if (now_ms >= inviter_->approve_deadline_ms) {
        finishInviterWith(Msg::ApprovalExpired, InviterPhase::Ended);
        return makeError(ErrorCode::Timeout, "the time limit for the approval has expired");
    }
    const std::optional<std::string> name = normalizeAlias(alias);
    if (!name.has_value()) return makeError(ErrorCode::InvalidArgument, "alias: name the contact (1 to 64 bytes, no control characters)");
    if (!codes_match) return makeError(ErrorCode::InvalidArgument, "codes_match: confirm that the security codes match on both screens");
    if (inviter_->request.key_change && !confirm_key_change)
        return makeError(ErrorCode::InvalidArgument, "confirm_key_change: the key of this contact has changed, confirm the exchange explicitly");
    inviter_->alias = *name;
    inviter_->phase = InviterPhase::Approving;
    PairingAction done;
    done.kind = ActionKind::InviteDone;
    done.handle = inviter_->handle;
    act(std::move(done));
    phaseChanged(true);
    return okStatus();
}

InviterView ContactPairing::inviter(uint64_t now_ms) const {
    InviterView view;
    if (!inviter_) return view;
    view.phase = inviter_->phase;
    view.last_message = inviter_->last;
    if (inviter_->phase == InviterPhase::QrShown || inviter_->phase == InviterPhase::Creating) {
        if (inviter_->has_code) view.code_text = identity::formatInviteCode(inviter_->code);
        view.expires_in = inviter_->phase == InviterPhase::QrShown ? secondsLeft(inviter_->qr_deadline_ms, now_ms) : 0;
    }
    if (inviter_->phase == InviterPhase::RequestPending || inviter_->phase == InviterPhase::Approving) {
        view.suggested_name = inviter_->request.name;
        view.peer_fp = inviter_->request.record.user_fp;
        view.security_code = securityCodeText(own_.user_fp, view.peer_fp);
        view.key_change = inviter_->request.key_change;
        view.approve_expires_in = secondsLeft(inviter_->approve_deadline_ms, now_ms);
        view.can_approve = inviter_->phase == InviterPhase::RequestPending && now_ms < inviter_->approve_deadline_ms;
    }
    return view;
}

// ---- strana B -----------------------------------------------------------------------------------------

Status ContactPairing::enterCode(std::string_view text, uint64_t now_ms) {
    (void)now_ms;
    if (!own_.valid) {
        say(Msg::NoAccount, false);
        return makeError(ErrorCode::InvalidArgument, "the device has no account");
    }
    if (invitee_ && (invitee_->phase == InviteePhase::Fetching || invitee_->phase == InviteePhase::Accepting ||
                     invitee_->phase == InviteePhase::WaitingApproval || invitee_->phase == InviteePhase::WaitingContact)) {
        say(Msg::Busy, false);
        return makeError(ErrorCode::Busy, "another pairing is running");
    }
    const Result<InviteCode> code = identity::parseInviteCode(text);
    if (!code.ok()) {   // mistni chyba; relay se neptá (kap. 3.2 krok 2)
        if (invitee_) invitee_->last = Msg::CodeTypo;
        say(Msg::CodeTypo, false);
        return makeError(ErrorCode::InvalidArgument, "the code is copied wrongly");
    }
    invitee_ = std::make_unique<Invitee>();
    invitee_->code = code.value();
    invitee_->has_code = true;
    invitee_->handle = code.value().handle;
    invitee_->phase = InviteePhase::Fetching;
    PairingAction fetch;
    fetch.kind = ActionKind::InviteFetch;
    fetch.handle = invitee_->handle;
    act(std::move(fetch));
    phaseChanged(false);
    return okStatus();
}

void ContactPairing::onFetched(const control::InviteFetched& fetched, uint64_t) {
    if (!invitee_ || invitee_->phase != InviteePhase::Fetching || fetched.handle != invitee_->handle) return;
    const auto fail = [&](Msg message) {
        wipeInvitee();
        invitee_->phase = InviteePhase::Ended;
        say(message, false);
        phaseChanged(false);
    };
    Result<InviteBundle> opened = identity::openInviteBoxA(options_.label, invitee_->code, fetched.box);
    if (!opened.ok()) return fail(Msg::InviteInvalid);   // neplatny / podvrzeny box: jedina hlaska
    Candidate candidate;
    const Verdict verdict = inspect(opened.value(), candidate);
    switch (verdict) {
        case Verdict::Corrupt: return fail(Msg::InviteInvalid);
        case Verdict::OwnAccount: return fail(Msg::OwnAccount);
        case Verdict::Overlap: return fail(Msg::DeviceOverlap);
        case Verdict::ForeignRealm: return fail(Msg::ForeignRealm);
        case Verdict::Blocked: return fail(Msg::BlockedLocal);
        case Verdict::AlreadyContact: {
            // Nic se neposila, QR zustava zive.
            wipeInvitee();
            invitee_->phase = InviteePhase::Idle;
            say(Msg::AlreadyContact, false);
            phaseChanged(false);
            return;
        }
        case Verdict::Ok: break;
    }
    invitee_->peer = candidate;
    invitee_->box_a = fetched.box;
    if (candidate.key_change) {
        markKeyChangedFor(candidate.record.user_id, candidate.record.user_fp);
        say(Msg::KeyChanged, false);
    }
    invitee_->phase = InviteePhase::AwaitingConfirm;
    phaseChanged(false);
}

Status ContactPairing::confirmInvitation(std::string_view alias, bool confirm_key_change, uint64_t now_ms) {
    if (!invitee_ || invitee_->phase != InviteePhase::AwaitingConfirm || !invitee_->has_code)
        return makeError(ErrorCode::NotFound, "no invitation waits for confirmation");
    const std::optional<std::string> name = normalizeAlias(alias);
    if (!name.has_value()) return makeError(ErrorCode::InvalidArgument, "alias: name the contact (1 to 64 bytes, no control characters)");
    if (invitee_->peer.key_change && !confirm_key_change)
        return makeError(ErrorCode::InvalidArgument, "confirm_key_change: the key of this contact has changed, confirm the exchange explicitly");
    InviteBundle mine;
    mine.user_public_key = own_.user_public_key;
    mine.signed_device_list = own_.signed_device_list;
    mine.name = own_.name.empty() ? "apchat" : own_.name;
    Result<std::vector<uint8_t>> box = identity::sealInviteBoxB(options_.label, invitee_->code, invitee_->box_a, mine, options_.random);
    if (!box.ok()) return box.error();
    ContactRecord record = invitee_->peer.record;
    record.state = ContactState::PendingOut;
    record.alias = *name;
    record.suggested_name = invitee_->peer.name;
    record.verified = false;
    record.has_handle = true;
    record.handle = invitee_->handle;
    record.relay_done = false;
    record.list_received_at = wallSeconds();
    record.origin_device = own_.self_device;
    invitee_->prior.reset();
    for (auto it = data_.contacts.begin(); it != data_.contacts.end();) {
        if (it->user_fp == record.user_fp) {
            invitee_->prior = *it;
            it = data_.contacts.erase(it);
        } else if (invitee_->peer.key_change && it->user_id == record.user_id) {
            dropPin(*it);   // pin stareho klice pryc; nova vymena se potvrdila vyslovne
            it = data_.contacts.erase(it);
        } else {
            ++it;
        }
    }
    // Pin hned: A se po schvaleni ozve relaci a Device ji pusti jen od pripnuteho kontaktu (kap. 3.2 krok 6).
    if (!pinRecord(record)) return makeError(ErrorCode::VerificationFailed, "the contact list does not pass the registry rules");
    data_.contacts.push_back(record);
    dirty();
    contactChanged(record.user_fp);
    PairingAction accept;
    accept.kind = ActionKind::InviteAccept;
    accept.handle = invitee_->handle;
    accept.box = box.take();
    act(std::move(accept));
    invitee_->phase = InviteePhase::Accepting;
    phaseChanged(false);
    (void)now_ms;
    return okStatus();
}

Status ContactPairing::cancelEnter() {
    if (!invitee_ || (invitee_->phase != InviteePhase::AwaitingConfirm && invitee_->phase != InviteePhase::Fetching))
        return makeError(ErrorCode::NotFound, "nothing to cancel");
    wipeInvitee();
    invitee_->phase = InviteePhase::Idle;
    phaseChanged(false);
    return okStatus();
}

InviteeView ContactPairing::invitee(uint64_t now_ms) const {
    InviteeView view;
    if (!invitee_) return view;
    view.phase = invitee_->phase;
    view.last_message = invitee_->last;
    if (invitee_->phase == InviteePhase::AwaitingConfirm || invitee_->phase == InviteePhase::Accepting ||
        invitee_->phase == InviteePhase::WaitingApproval || invitee_->phase == InviteePhase::WaitingContact) {
        view.suggested_name = invitee_->peer.name.empty() ? invitee_->peer.record.suggested_name : invitee_->peer.name;
        view.peer_fp = invitee_->peer.record.user_fp;
        view.security_code = securityCodeText(own_.user_fp, view.peer_fp);
        view.key_change = invitee_->peer.key_change;
    }
    if (invitee_->phase == InviteePhase::WaitingApproval && invitee_->approval_seconds != 0) {
        view.expires_in = secondsLeft(invitee_->accepted_at_ms + static_cast<uint64_t>(invitee_->approval_seconds) * 1000, now_ms);
    }
    return view;
}

void ContactPairing::onResult(const control::InviteHandle& handle, control::InviteOutcome outcome, uint64_t) {
    if (!invitee_ || handle != invitee_->handle) return;
    if (invitee_->phase != InviteePhase::WaitingApproval && invitee_->phase != InviteePhase::Accepting) return;
    switch (outcome) {
        case control::InviteOutcome::Rejected: return finishInviteeWith(Msg::InviteRejected, true);
        case control::InviteOutcome::Expired: return finishInviteeWith(Msg::FiveMinutes, true);
        case control::InviteOutcome::Done: break;
    }
    for (ContactRecord& record : data_.contacts) {
        if (record.user_fp != invitee_->peer.record.user_fp || record.state != ContactState::PendingOut) continue;
        record.relay_done = true;
        dirty();
    }
    invitee_->phase = InviteePhase::WaitingContact;   // B je active, az se ozve zarizeni A v relaci chat
    phaseChanged(false);
    contactChanged(invitee_->peer.record.user_fp);
}

// ---- zpracovani udalosti ------------------------------------------------------------------------------

bool ContactPairing::handleEvent(const device::Event& event, uint64_t now_ms) {
    if (const auto* created = std::get_if<device::InviteCreated>(&event)) {
        if (inviter_ && inviter_->phase == InviterPhase::Creating && created->handle == inviter_->handle) {
            inviter_->phase = InviterPhase::QrShown;
            inviter_->qr_deadline_ms = now_ms + static_cast<uint64_t>(created->expires_in) * 1000;
            phaseChanged(true);
        }
        return true;
    }
    if (std::holds_alternative<device::InviteCancelDone>(event) || std::holds_alternative<device::InviteRejectDone>(event) ||
        std::holds_alternative<device::ContactRemoved>(event) || std::holds_alternative<device::ContactListReceived>(event))
        return true;
    if (const auto* fetched = std::get_if<device::InviteFetched>(&event)) {
        onFetched(*fetched, now_ms);
        return true;
    }
    if (const auto* accepted = std::get_if<device::InviteAccepted>(&event)) {
        if (invitee_ && invitee_->phase == InviteePhase::Accepting && accepted->handle == invitee_->handle) {
            invitee_->phase = InviteePhase::WaitingApproval;
            invitee_->accepted_at_ms = now_ms;
            invitee_->approval_seconds = accepted->expires_in;
            invitee_->status_due_ms = now_ms + static_cast<uint64_t>(accepted->expires_in) * 1000 + 1000;   // kap. 3.2 krok 6
            wipeInvitee();   // tajemstvi uz nepotrebujeme (box_b je odeslany)
            phaseChanged(false);
        }
        return true;
    }
    if (const auto* approved = std::get_if<device::InviteApproved>(&event)) {
        if (!inviter_ || inviter_->phase != InviterPhase::Approving || approved->handle != inviter_->handle) return true;
        ContactRecord record = inviter_->request.record;
        record.state = ContactState::Active;
        record.alias = inviter_->alias;
        record.suggested_name = inviter_->request.name;
        record.verified = true;   // A porovnal kody (povinne zaskrtnuti)
        record.list_received_at = wallSeconds();
        record.origin_device = own_.self_device;
        record.counter = 1;
        const Fingerprint fp = record.user_fp;
        const std::string user_id = record.user_id;
        const bool key_change = inviter_->request.key_change;
        for (auto it = data_.contacts.begin(); it != data_.contacts.end();) {
            if (it->user_fp == fp || (key_change && it->user_id == user_id)) {
                dropPin(*it);
                it = data_.contacts.erase(it);
            } else {
                ++it;
            }
        }
        if (!pinRecord(record)) {
            PairingAction remove;
            remove.kind = ActionKind::ContactRemove;
            remove.user_id = user_id;
            act(std::move(remove));   // hrana na relay vznikla, kontakt bez pinu nechceme
            finishInviterWith(Msg::Corrupted, InviterPhase::Ended);
            return true;
        }
        data_.contacts.push_back(std::move(record));
        dirty();
        inviter_->phase = InviterPhase::Done;
        say(Msg::ContactAdded, true);
        phaseChanged(true);
        contactChanged(fp);
        return true;
    }
    if (const auto* status = std::get_if<device::InviteStatusReceived>(&event)) {
        if (!invitee_ || status->handle != invitee_->handle) return true;
        if (invitee_->phase != InviteePhase::WaitingApproval) return true;
        switch (status->state) {
            case control::InviteState::Waiting:
                invitee_->status_due_ms = now_ms + static_cast<uint64_t>(status->expires_in) * 1000 + 1000;
                break;
            case control::InviteState::Done: onResult(status->handle, control::InviteOutcome::Done, now_ms); break;
            case control::InviteState::Rejected: onResult(status->handle, control::InviteOutcome::Rejected, now_ms); break;
            case control::InviteState::Expired: onResult(status->handle, control::InviteOutcome::Expired, now_ms); break;
        }
        return true;
    }
    if (const auto* request = std::get_if<device::InviteRequested>(&event)) {
        onInviteRequested(*request, now_ms);
        return true;
    }
    if (const auto* cancelled = std::get_if<device::InviteCancelledByRelay>(&event)) {
        if (inviter_ && (inviter_->phase == InviterPhase::Creating || inviter_->phase == InviterPhase::QrShown) && cancelled->handle == inviter_->handle)
            finishInviterWith(Msg::QrReplaced, InviterPhase::Ended);
        return true;
    }
    if (const auto* result = std::get_if<device::InviteResultReceived>(&event)) {
        onResult(result->handle, result->outcome, now_ms);
        return true;
    }
    if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
        if (!startsWith(failed->operation, "invite_") && failed->operation != "contact_remove" && failed->operation != "contact_list") return false;
        onFailed(*failed, now_ms);
        return true;
    }
    return false;
}

void ContactPairing::onFailed(const device::OperationFailed& failed, uint64_t now_ms) {
    const std::string& op = failed.operation;
    const std::string& error = failed.error;
    const auto handle_is = [&](const control::InviteHandle& handle) {
        return failed.id.empty() || (failed.id.size() == handle.size() && std::equal(failed.id.begin(), failed.id.end(), handle.begin()));
    };
    const auto relay_message = [&](bool inviter_side) {
        if (error == "throttled") return Msg::Throttled;
        if (error == "not_allowed") return Msg::NotAvailable;
        if (error == "contact_limit") return Msg::ContactLimit;
        return inviter_side ? Msg::Corrupted : Msg::InviteInvalid;
    };
    if (op == "invite_create" && inviter_ && inviter_->phase == InviterPhase::Creating && handle_is(inviter_->handle)) {
        if (error == "invite_invalid" && inviter_->retries < kHandleRetries) {
            // Kolize uchytu: relay odpovi stejne jako u neplatneho uchytu; A vygeneruje novy (kap. 3.1).
            const int retries = inviter_->retries + 1;
            inviter_.reset();
            Status again = createInvitation(now_ms);
            if (again.ok() && inviter_) inviter_->retries = retries;
            return;
        }
        return finishInviterWith(error == "invite_invalid" ? Msg::Busy : relay_message(true), InviterPhase::Ended);
    }
    if (op == "invite_done" && inviter_ && inviter_->phase == InviterPhase::Approving && handle_is(inviter_->handle)) {
        // Schvaleni po lhute (relay vymaha 300 s od accepted_at): tatez hlaska jako u B; zaznam se nevytvori.
        if (error == "invite_expired" || error == "invite_invalid") return finishInviterWith(Msg::FiveMinutes, InviterPhase::Ended);
        return finishInviterWith(relay_message(true), InviterPhase::Ended);
    }
    if (op == "invite_fetch" && invitee_ && invitee_->phase == InviteePhase::Fetching && handle_is(invitee_->handle)) {
        wipeInvitee();
        invitee_->phase = InviteePhase::Ended;
        say(error == "invite_invalid" ? Msg::InviteInvalid : relay_message(false), false);
        phaseChanged(false);
        return;
    }
    if (op == "invite_accept" && invitee_ && invitee_->phase == InviteePhase::Accepting && handle_is(invitee_->handle)) {
        if (error == "peer_offline" || error == "throttled") {
            // Nic se nestalo: pending_out zanika, QR dal plati, B muze potvrdit znovu.
            const auto found = std::find_if(data_.contacts.begin(), data_.contacts.end(), [&](const ContactRecord& r) {
                return r.user_fp == invitee_->peer.record.user_fp && r.state == ContactState::PendingOut;
            });
            if (found != data_.contacts.end()) {
                dropPin(*found);
                data_.contacts.erase(found);
                if (invitee_->prior.has_value()) data_.contacts.push_back(*invitee_->prior);
                dirty();
                contactChanged(invitee_->peer.record.user_fp);
            }
            invitee_->phase = InviteePhase::AwaitingConfirm;
            say(error == "peer_offline" ? Msg::PeerOffline : Msg::Throttled, false);
            phaseChanged(false);
            return;
        }
        return finishInviteeWith(error == "invite_invalid" ? Msg::InviteInvalid : relay_message(false), true);
    }
    if (op == "invite_status" && invitee_ && invitee_->phase == InviteePhase::WaitingApproval && handle_is(invitee_->handle)) {
        // Vysledek relay po 15 minutach smaze: bez nej se pozvanka nepovedla (kap. 3.4).
        if (error == "invite_invalid") return finishInviteeWith(Msg::FiveMinutes, true);
        invitee_->status_due_ms = now_ms + options_.status_retry_ms;
        return;
    }
    // invite_cancel / invite_reject / contact_remove / contact_list: nic dalsiho se nedeje.
}

void ContactPairing::onActionFailed(const PairingAction& action, const Error& error, uint64_t now_ms) {
    device::OperationFailed failed;
    switch (action.kind) {
        case ActionKind::InviteCreate: failed.operation = "invite_create"; break;
        case ActionKind::InviteFetch: failed.operation = "invite_fetch"; break;
        case ActionKind::InviteAccept: failed.operation = "invite_accept"; break;
        case ActionKind::InviteDone: failed.operation = "invite_done"; break;
        case ActionKind::InviteStatus: failed.operation = "invite_status"; break;
        default: return;
    }
    failed.id.assign(action.handle.begin(), action.handle.end());
    failed.error = error.code == ErrorCode::Busy ? "throttled" : "not_allowed";
    if (action.kind == ActionKind::InviteAccept) failed.error = "peer_offline";   // spojeni s relay neni: zkusit znovu
    if (action.kind == ActionKind::InviteStatus) failed.error = "io";
    if (action.kind == ActionKind::InviteDone) failed.error = "io";
    onFailed(failed, now_ms);
}

void ContactPairing::tick(uint64_t now_ms) {
    if (inviter_) {
        if (inviter_->phase == InviterPhase::QrShown && now_ms >= inviter_->qr_deadline_ms) {
            finishInviterWith(Msg::QrExpired, InviterPhase::Ended);   // QR vyprselo: relay uchyt smazal sam
        } else if (inviter_->phase == InviterPhase::RequestPending && now_ms >= inviter_->approve_deadline_ms) {
            // Tlacitko Schvalit zmizi driv, nez by zadost zamitl relay (rezerva).
            finishInviterWith(Msg::ApprovalExpired, InviterPhase::Ended);
        }
    }
    if (invitee_ && invitee_->phase == InviteePhase::WaitingApproval && now_ms >= invitee_->status_due_ms) {
        PairingAction status;
        status.kind = ActionKind::InviteStatus;
        status.handle = invitee_->handle;
        act(std::move(status));
        invitee_->status_due_ms = now_ms + options_.status_retry_ms;
    }
}

bool ContactPairing::onContactSession(const Fingerprint& user_fp) {
    ContactRecord* record = findContact(data_, user_fp);
    if (record == nullptr || record->state != ContactState::PendingOut) return false;
    // Zarizeni A se ozvalo relaci chat a obal ho overil proti klici z baliku: B je active (relayovemu invite_result se jen verilo
    // natolik, ze se cekalo na tuto relaci).
    record->state = ContactState::Active;
    record->verified = true;
    record->has_handle = false;
    record->relay_done = false;
    record->counter += 1;
    dirty();
    if (invitee_ && invitee_->peer.record.user_fp == user_fp) {
        invitee_->phase = InviteePhase::Done;
        wipeInvitee();
        say(Msg::ContactAdded, false);
        phaseChanged(false);
    }
    contactChanged(user_fp);
    return true;
}

// ---- sprava kontaktu ----------------------------------------------------------------------------------

Status ContactPairing::removeContact(const Fingerprint& user_fp) {
    ContactRecord* record = findContact(data_, user_fp);
    if (record == nullptr) return makeError(ErrorCode::NotFound, "no such contact");
    if (record->state == ContactState::Removed || record->state == ContactState::Blocked) return okStatus();
    if (record->state == ContactState::PendingOut) {
        // Zadost jeste nebyla schvalena: zrusit ji nelze na relay, jen lokalne (relay ji nechá vyprset); hrana nevznikla nebo
        // vznikla a smaze se nize.
        if (invitee_ && invitee_->peer.record.user_fp == user_fp) {
            invitee_->phase = InviteePhase::Ended;
            wipeInvitee();
            phaseChanged(false);
        }
    }
    PairingAction remove;
    remove.kind = ActionKind::ContactRemove;
    remove.user_id = record->user_id;
    act(std::move(remove));   // hrana zanika obema stranam, nikomu se to neoznamuje (kap. 10)
    dropPin(*record);
    record->state = ContactState::Removed;
    record->has_key = false;
    record->user_public_key = {};

    record->has_handle = false;
    record->relay_done = false;
    record->counter += 1;
    dirty();
    contactChanged(user_fp);
    return okStatus();
}

Status ContactPairing::blockContact(const Fingerprint& user_fp) {
    ContactRecord* record = findContact(data_, user_fp);
    if (record == nullptr) return makeError(ErrorCode::NotFound, "no such contact");
    const std::string user_id = record->user_id;
    Status removed = removeContact(user_fp);
    if (!removed.ok()) return removed;
    record = findContact(data_, user_fp);
    if (record == nullptr) return makeError(ErrorCode::NotFound, "no such contact");
    if (data_.blocks.size() >= kMaxContacts) return makeError(ErrorCode::Busy, "too many blocks");
    const bool marked = std::any_of(data_.blocks.begin(), data_.blocks.end(), [&](const BlockMark& mark) { return mark.user_fp == user_fp; });
    if (!marked) data_.blocks.push_back(BlockMark{user_fp, user_id});
    record->state = ContactState::Blocked;
    dirty();
    contactChanged(user_fp);
    return okStatus();
}

Status ContactPairing::unblockContact(const Fingerprint& user_fp) {
    const auto before = data_.blocks.size();
    data_.blocks.erase(std::remove_if(data_.blocks.begin(), data_.blocks.end(), [&](const BlockMark& mark) { return mark.user_fp == user_fp; }),
                       data_.blocks.end());
    if (data_.blocks.size() == before) return makeError(ErrorCode::NotFound, "the contact is not blocked");
    if (ContactRecord* record = findContact(data_, user_fp)) {
        if (record->state == ContactState::Blocked) record->state = ContactState::Removed;   // nic se neobnovi
    }
    dirty();
    contactChanged(user_fp);
    return okStatus();
}

Status ContactPairing::setAlias(const Fingerprint& user_fp, std::string_view alias) {
    ContactRecord* record = findContact(data_, user_fp);
    if (record == nullptr) return makeError(ErrorCode::NotFound, "no such contact");
    const std::optional<std::string> name = normalizeAlias(alias);
    if (!name.has_value()) return makeError(ErrorCode::InvalidArgument, "alias: 1 to 64 bytes, no control characters");
    if (record->alias == *name) return okStatus();
    record->alias = *name;
    record->counter += 1;
    dirty();
    contactChanged(user_fp);
    return okStatus();
}

bool ContactPairing::updateList(std::string_view user_id, const std::vector<uint8_t>& signed_device_list) {
    for (ContactRecord& record : data_.contacts) {
        if (record.user_id != user_id || !record.has_key || record.state != ContactState::Active) continue;
        if (record.signed_device_list == signed_device_list) return false;
        record.signed_device_list = signed_device_list;
        record.list_received_at = wallSeconds();
        dirty();
        contactChanged(record.user_fp);
        return true;
    }
    return false;
}

Status ContactPairing::markKeyChanged(const Fingerprint& user_fp) {
    ContactRecord* record = findContact(data_, user_fp);
    if (record == nullptr) return makeError(ErrorCode::NotFound, "no such contact");
    if (record->state != ContactState::Active) return okStatus();
    dropPin(*record);
    record->state = ContactState::KeyChanged;
    dirty();
    contactChanged(user_fp);
    return okStatus();
}

std::vector<ContactRecord> ContactPairing::contacts(uint64_t now_ms) const {
    std::vector<ContactRecord> out = data_.contacts;
    if (inviter_ && (inviter_->phase == InviterPhase::RequestPending || inviter_->phase == InviterPhase::Approving)) {
        ContactRecord pending = inviter_->request.record;
        pending.state = ContactState::PendingIn;
        pending.suggested_name = inviter_->request.name;
        out.erase(std::remove_if(out.begin(), out.end(), [&](const ContactRecord& r) { return r.user_fp == pending.user_fp; }), out.end());
        out.push_back(std::move(pending));
    }
    (void)now_ms;
    return out;
}

std::optional<ContactRecord> ContactPairing::contact(const Fingerprint& user_fp, uint64_t now_ms) const {
    for (ContactRecord& record : contacts(now_ms)) {
        if (record.user_fp == user_fp) return record;
    }
    return std::nullopt;
}

}  // namespace apchat
