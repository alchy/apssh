// @component apssh_ssh
// @purpose   Povoleni pristupu v pameti (s max TTL a idle vyprsenim) a pocitani spatnych hesel s progresivni eskalaci blokace; vyvoz a nacteni stavu pokusu jako JSON.
// @depends   ap_codec
// @thread    any
#include <ithaca/apssh/ssh/access_control.h>

#include <ithaca/ap/codec/text.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <limits>

namespace ithaca::apssh::ssh {

AccessControl::AccessControl(Options options) : options_(options) {
    if (options_.max_failures < 1) options_.max_failures = 1;
    if (options_.max_account_failures < options_.max_failures) options_.max_account_failures = options_.max_failures;
    if (options_.block_ms == 0) options_.block_ms = 1;
    if (options_.grant_ttl_ms == 0) options_.grant_ttl_ms = 1;
    if (options_.grant_idle_ms == 0) options_.grant_idle_ms = 1;
}

bool AccessControl::isGrantExpiredLocked(const GrantEntry& entry, uint64_t now_ms) const noexcept {
    const bool ttl_expired = now_ms >= entry.granted_at_ms && now_ms - entry.granted_at_ms >= options_.grant_ttl_ms;
    const bool idle_expired = now_ms >= entry.last_used_at_ms && now_ms - entry.last_used_at_ms >= options_.grant_idle_ms;
    return ttl_expired || idle_expired;
}

uint64_t AccessControl::blockDurationForStrikes(int strikes) const noexcept {
    uint64_t multiplier = 1ull;
    if (strikes == 2) {
        multiplier = 4ull;    // 2. po sobe jdouci blokace: 4 * 15 min = 60 min
    } else if (strikes >= 3) {
        multiplier = 16ull;   // 3.+ po sobe jdouci blokace: 16 * 15 min = 240 min
    }
    if (options_.block_ms > std::numeric_limits<uint64_t>::max() / multiplier) {
        return std::numeric_limits<uint64_t>::max() / 2;
    }
    return options_.block_ms * multiplier;
}

bool AccessControl::hasGrant(const ap::secure::DeviceId& device_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return grants_.find(device_id) != grants_.end();
}

bool AccessControl::hasGrant(const ap::secure::DeviceId& device_id, uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = grants_.find(device_id);
    if (found == grants_.end()) return false;
    if (isGrantExpiredLocked(found->second, now_ms)) {
        grants_.erase(found);
        return false;
    }
    return true;
}

bool AccessControl::useGrant(const ap::secure::DeviceId& device_id, uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = grants_.find(device_id);
    if (found == grants_.end()) return false;
    if (isGrantExpiredLocked(found->second, now_ms)) {
        grants_.erase(found);
        return false;
    }
    // Povoleni je stale uvnitr grant_ttl_ms i grant_idle_ms -> obnovime cas posledniho pouziti.
    if (now_ms > found->second.last_used_at_ms) {
        found->second.last_used_at_ms = now_ms;
    }
    return true;
}

void AccessControl::grant(const ap::secure::DeviceId& device_id, uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = grants_.find(device_id);
    if (found != grants_.end()) {
        if (isGrantExpiredLocked(found->second, now_ms)) {
            grants_.erase(found);
        } else {
            // Aktivni povoleni plati: cas vzniku (granted_at_ms) se neprepisuje, jen last_used_at_ms.
            if (now_ms > found->second.last_used_at_ms) {
                found->second.last_used_at_ms = now_ms;
            }
            return;
        }
    }
    grants_.emplace(device_id, GrantEntry{now_ms, now_ms});
}

bool AccessControl::revoke(const ap::secure::DeviceId& device_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return grants_.erase(device_id) > 0;
}

size_t AccessControl::revokeAll() {
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t count = grants_.size();
    grants_.clear();
    return count;
}

std::vector<AccessControl::Grant> AccessControl::grants() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Grant> result;
    result.reserve(grants_.size());
    for (const auto& [device_id, entry] : grants_) {
        result.push_back(Grant{device_id, entry.granted_at_ms, entry.last_used_at_ms});
    }
    return result;
}

std::vector<AccessControl::Grant> AccessControl::grants(uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Grant> result;
    for (auto it = grants_.begin(); it != grants_.end();) {
        if (isGrantExpiredLocked(it->second, now_ms)) {
            it = grants_.erase(it);
        } else {
            result.push_back(Grant{it->first, it->second.granted_at_ms, it->second.last_used_at_ms});
            ++it;
        }
    }
    return result;
}

AccessControl::Attempts* AccessControl::liveEntry(const Key& key, uint64_t now_ms) {
    const auto found = attempts_.find(key);
    if (found == attempts_.end()) return nullptr;
    Attempts& entry = found->second;
    if (entry.blocked_until_ms != 0 && now_ms >= entry.blocked_until_ms) {
        entry.last_block_end_ms = entry.blocked_until_ms;
        entry.blocked_until_ms = 0;
        entry.failures = 0;
    }
    if (entry.blocked_until_ms == 0 && entry.failures > 0 && now_ms >= entry.last_failure_ms &&
        now_ms - entry.last_failure_ms >= options_.block_ms) {
        entry.failures = 0;
    }
    if (entry.blocked_until_ms == 0 && entry.failures <= 0) {
        const uint64_t escalation_decay_ms = blockDurationForStrikes(3);
        const bool escalation_expired =
            entry.strikes <= 0 ||
            (now_ms >= entry.last_block_end_ms && now_ms - entry.last_block_end_ms >= escalation_decay_ms);
        if (escalation_expired) {
            attempts_.erase(found);
            return nullptr;
        }
    }
    return &entry;
}

AccessControl::Attempts* AccessControl::liveAccountEntry(const std::string& account, uint64_t now_ms) {
    const auto found = account_attempts_.find(account);
    if (found == account_attempts_.end()) return nullptr;
    Attempts& entry = found->second;
    if (entry.blocked_until_ms != 0 && now_ms >= entry.blocked_until_ms) {
        entry.last_block_end_ms = entry.blocked_until_ms;
        entry.blocked_until_ms = 0;
        entry.failures = 0;
    }
    if (entry.blocked_until_ms == 0 && entry.failures > 0 && now_ms >= entry.last_failure_ms &&
        now_ms - entry.last_failure_ms >= options_.block_ms) {
        entry.failures = 0;
    }
    if (entry.blocked_until_ms == 0 && entry.failures <= 0) {
        const uint64_t escalation_decay_ms = blockDurationForStrikes(3);
        const bool escalation_expired =
            entry.strikes <= 0 ||
            (now_ms >= entry.last_block_end_ms && now_ms - entry.last_block_end_ms >= escalation_decay_ms);
        if (escalation_expired) {
            account_attempts_.erase(found);
            return nullptr;
        }
    }
    return &entry;
}

uint64_t AccessControl::blockedUntil(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string account_key(account);
    const Attempts* pair_entry = liveEntry(Key(device_id, account_key), now_ms);
    const Attempts* account_entry = liveAccountEntry(account_key, now_ms);
    const uint64_t pair_until = pair_entry != nullptr ? pair_entry->blocked_until_ms : 0;
    const uint64_t account_until = account_entry != nullptr ? account_entry->blocked_until_ms : 0;
    return std::max(pair_until, account_until);
}

int AccessControl::attemptsLeft(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string account_key(account);
    const Attempts* pair_entry = liveEntry(Key(device_id, account_key), now_ms);
    const Attempts* account_entry = liveAccountEntry(account_key, now_ms);
    const int pair_left = pair_entry == nullptr
                              ? options_.max_failures
                              : (pair_entry->blocked_until_ms != 0 ? 0 : std::max(0, options_.max_failures - pair_entry->failures));
    const int account_left = account_entry == nullptr
                                 ? options_.max_account_failures
                                 : (account_entry->blocked_until_ms != 0 ? 0 : std::max(0, options_.max_account_failures - account_entry->failures));
    return std::min(pair_left, account_left);
}

AccessControl::FailureResult AccessControl::recordFailure(const ap::secure::DeviceId& device_id, std::string_view account,
                                                          uint64_t now_ms) {
    FailureResult         result;
    std::function<void()> changed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string account_key(account);
        const Key key(device_id, account_key);
        Attempts* pair_entry = liveEntry(key, now_ms);
        Attempts* account_entry = liveAccountEntry(account_key, now_ms);
        const uint64_t existing_block = std::max(pair_entry != nullptr ? pair_entry->blocked_until_ms : 0,
                                                 account_entry != nullptr ? account_entry->blocked_until_ms : 0);
        if (existing_block != 0) {
            return FailureResult{0, existing_block};   // uz blokovano: nic se nemeni
        }
        if (pair_entry == nullptr) pair_entry = &attempts_[key];
        pair_entry->failures += 1;
        pair_entry->last_failure_ms = now_ms;
        if (pair_entry->failures >= options_.max_failures) {
            if (pair_entry->strikes < 100) pair_entry->strikes += 1;
            pair_entry->blocked_until_ms = now_ms + blockDurationForStrikes(pair_entry->strikes);
        }

        if (account_entry == nullptr) account_entry = &account_attempts_[account_key];
        account_entry->failures += 1;
        account_entry->last_failure_ms = now_ms;
        if (account_entry->failures >= options_.max_account_failures) {
            if (account_entry->strikes < 100) account_entry->strikes += 1;
            account_entry->blocked_until_ms = now_ms + blockDurationForStrikes(account_entry->strikes);
        }

        result.blocked_until_ms = std::max(pair_entry->blocked_until_ms, account_entry->blocked_until_ms);
        if (result.blocked_until_ms != 0) {
            result.attempts_left = 0;
        } else {
            result.attempts_left = std::min(std::max(0, options_.max_failures - pair_entry->failures),
                                            std::max(0, options_.max_account_failures - account_entry->failures));
        }
        changed = changed_;
    }
    if (changed) changed();
    return result;
}

void AccessControl::recordSuccess(const ap::secure::DeviceId& device_id, std::string_view account) {
    std::function<void()> changed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string account_key(account);
        const size_t erased_pair = attempts_.erase(Key(device_id, account_key));
        const size_t erased_account = account_attempts_.erase(account_key);
        if (erased_pair == 0 && erased_account == 0) return;
        changed = changed_;
    }
    if (changed) changed();
}

AccessControl::VerificationSlot AccessControl::beginVerification(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms,
                                                                 int wait_ms) {
    std::unique_lock<std::mutex> lock(mutex_);
    const std::string account_key(account);
    const Key key(device_id, account_key);
    const bool free = verified_.wait_for(lock, std::chrono::milliseconds(wait_ms < 0 ? 0 : wait_ms),
                                         [&] { return verifying_.find(account_key) == verifying_.end(); });
    VerificationSlot slot;
    const Attempts* pair_entry = liveEntry(key, now_ms);
    const Attempts* account_entry = liveAccountEntry(account_key, now_ms);
    const uint64_t blocked = std::max(pair_entry != nullptr ? pair_entry->blocked_until_ms : 0,
                                      account_entry != nullptr ? account_entry->blocked_until_ms : 0);
    if (blocked != 0) {
        slot.blocked_until_ms = blocked;
        return slot;
    }
    if (!free) return slot;
    verifying_.insert(account_key);
    slot.started = true;
    return slot;
}

void AccessControl::endVerification(const ap::secure::DeviceId&, std::string_view account) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        verifying_.erase(std::string(account));
    }
    verified_.notify_all();
}

std::string AccessControl::exportState(uint64_t now_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    nlohmann::ordered_json entries = nlohmann::ordered_json::array();
    std::vector<Key> keys;
    for (const auto& [key, unused] : attempts_) keys.push_back(key);
    for (const Key& key : keys) {
        const Attempts* entry = liveEntry(key, now_ms);
        if (entry == nullptr || (entry->failures <= 0 && entry->blocked_until_ms == 0)) continue;
        nlohmann::ordered_json item;
        item["device_id"] = ap::codec::toHexLower(key.first);
        item["account"] = key.second;
        item["failures"] = entry->failures;
        if (entry->strikes > 1) item["strikes"] = entry->strikes;
        item["last_failure_at"] = entry->last_failure_ms;
        item["blocked_until"] = entry->blocked_until_ms;
        entries.push_back(std::move(item));
    }
    nlohmann::ordered_json accounts = nlohmann::ordered_json::array();
    std::vector<std::string> account_keys;
    for (const auto& [acct, unused] : account_attempts_) account_keys.push_back(acct);
    for (const std::string& acct : account_keys) {
        const Attempts* entry = liveAccountEntry(acct, now_ms);
        if (entry == nullptr || (entry->failures <= 0 && entry->blocked_until_ms == 0)) continue;
        nlohmann::ordered_json item;
        item["account"] = acct;
        item["failures"] = entry->failures;
        if (entry->strikes > 1) item["strikes"] = entry->strikes;
        item["last_failure_at"] = entry->last_failure_ms;
        item["blocked_until"] = entry->blocked_until_ms;
        accounts.push_back(std::move(item));
    }
    nlohmann::ordered_json root;
    root["version"] = 2;
    root["entries"] = std::move(entries);
    root["accounts"] = std::move(accounts);
    // Jmeno uctu nemusi byt platne UTF-8 (Linux): neplatne bajty se nahradi, vyjimka by ukoncila
    // vlakno serveru SSH (a s nim cely proces).
    return root.dump(-1, ' ', false, nlohmann::ordered_json::error_handler_t::replace);
}

Status AccessControl::importState(std::string_view json_text, uint64_t now_ms) {
    const nlohmann::json root = nlohmann::json::parse(json_text.begin(), json_text.end(), nullptr, false);
    const auto bad = [](const char* what) { return makeError(ErrorCode::Format, std::string("access state: ") + what); };
    if (root.is_discarded() || !root.is_object()) return bad("not a JSON object");
    if (!root.contains("version") || !root["version"].is_number_unsigned() || root["version"].get<uint64_t>() != 2) return bad("unknown version");
    if (!root.contains("entries") || !root["entries"].is_array()) return bad("entries are missing");
    if (!root.contains("accounts") || !root["accounts"].is_array()) return bad("accounts are missing");
    std::map<Key, Attempts> loaded;
    for (const nlohmann::json& item : root["entries"]) {
        if (!item.is_object() || !item.contains("device_id") || !item["device_id"].is_string() || !item.contains("account") ||
            !item["account"].is_string() || !item.contains("failures") || !item["failures"].is_number_unsigned() ||
            !item.contains("last_failure_at") || !item["last_failure_at"].is_number_unsigned() || !item.contains("blocked_until") ||
            !item["blocked_until"].is_number_unsigned()) {
            return bad("an entry is malformed");
        }
        if (item.contains("strikes") && !item["strikes"].is_number_unsigned()) return bad("an entry has malformed strikes");
        const Result<std::vector<uint8_t>> id = ap::codec::fromHex(item["device_id"].get<std::string>());
        ap::secure::DeviceId device_id{};
        if (!id.ok() || id.value().size() != device_id.size()) return bad("an entry has a bad device id");
        std::copy(id.value().begin(), id.value().end(), device_id.begin());
        Attempts entry;
        entry.failures = static_cast<int>(std::min<uint64_t>(item["failures"].get<uint64_t>(), static_cast<uint64_t>(options_.max_failures)));
        entry.last_failure_ms = std::min<uint64_t>(item["last_failure_at"].get<uint64_t>(), now_ms);
        entry.blocked_until_ms = item["blocked_until"].get<uint64_t>();
        if (item.contains("strikes")) {
            entry.strikes = static_cast<int>(std::min<uint64_t>(item["strikes"].get<uint64_t>(), 100));
        } else if (entry.blocked_until_ms != 0 || entry.failures >= options_.max_failures) {
            entry.strikes = 1;
        }
        const uint64_t max_block_ms = blockDurationForStrikes(std::max(1, entry.strikes));
        // Hodiny se mohly posunout: blokace nikdy nesaha dal nez prislusnou dobu blokace od ted.
        if (entry.blocked_until_ms > now_ms + max_block_ms) entry.blocked_until_ms = now_ms + max_block_ms;
        if (entry.failures >= options_.max_failures && entry.blocked_until_ms == 0) {
            entry.blocked_until_ms = entry.last_failure_ms + max_block_ms;
        }
        if (entry.failures > 0 || entry.strikes > 0) loaded[Key(device_id, item["account"].get<std::string>())] = entry;
    }
    std::map<std::string, Attempts> loaded_accounts;
    for (const nlohmann::json& item : root["accounts"]) {
        if (!item.is_object() || !item.contains("account") || !item["account"].is_string() ||
            !item.contains("failures") || !item["failures"].is_number_unsigned() ||
            !item.contains("last_failure_at") || !item["last_failure_at"].is_number_unsigned() ||
            !item.contains("blocked_until") || !item["blocked_until"].is_number_unsigned()) {
            return bad("an account entry is malformed");
        }
        if (item.contains("strikes") && !item["strikes"].is_number_unsigned()) return bad("an account entry has malformed strikes");
        Attempts entry;
        entry.failures = static_cast<int>(std::min<uint64_t>(item["failures"].get<uint64_t>(), static_cast<uint64_t>(options_.max_account_failures)));
        entry.last_failure_ms = std::min<uint64_t>(item["last_failure_at"].get<uint64_t>(), now_ms);
        entry.blocked_until_ms = item["blocked_until"].get<uint64_t>();
        if (item.contains("strikes")) {
            entry.strikes = static_cast<int>(std::min<uint64_t>(item["strikes"].get<uint64_t>(), 100));
        } else if (entry.blocked_until_ms != 0 || entry.failures >= options_.max_account_failures) {
            entry.strikes = 1;
        }
        const uint64_t max_block_ms = blockDurationForStrikes(std::max(1, entry.strikes));
        if (entry.blocked_until_ms > now_ms + max_block_ms) entry.blocked_until_ms = now_ms + max_block_ms;
        if (entry.failures >= options_.max_account_failures && entry.blocked_until_ms == 0) {
            entry.blocked_until_ms = entry.last_failure_ms + max_block_ms;
        }
        if (entry.failures > 0 || entry.strikes > 0) loaded_accounts[item["account"].get<std::string>()] = entry;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    attempts_ = std::move(loaded);
    account_attempts_ = std::move(loaded_accounts);
    return okStatus();
}

void AccessControl::setChangeHandler(std::function<void()> handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    changed_ = std::move(handler);
}

}  // namespace ithaca::apssh::ssh
