// @component apssh_ssh
// @purpose   AccessControl: povoleni pristupu pro volajici zarizeni (jen v pameti) a omezeni pokusu o heslo s blokaci, kterou jde ulozit a nacist.
// @depends   core, ap_secure
// @thread    any
//
// Pravidla (apssh docs/spec/design.md, B2):
//   - Po prvnim spravnem hesle dostane VOLAJICI ZARIZENI povoleni; dalsi spojeni tehoz zarizeni
//     SSH prijme bez hesla. Povoleni je jen v pameti: konci odvolanim (volajici `access-end@apssh`,
//     nebo cil) a koncem programu. Nikam se neuklada.
//   - Spatna hesla se pocitaji na dvojici volajici zarizeni x ucet (po `max_failures`, vychozi 3, je
//     dvojice na `block_ms`, vychozi 15 min, zablokovana) a zaroven globalne na cely ucet napric
//     vsemi zarizenimi (po `max_account_failures`, vychozi 5, je ucet na `block_ms` zablokovany pro
//     vsechna zarizeni), aby dve a vice zarizeni nezamkla ucet operacniho systemu. Stav pokusu a
//     blokaci jde vyvezt (exportState) a nacist (importState) - fasada ho drzi v profilu, aby blokace
//     prezila restart.
//
// Trida nema hodiny, disk ani vlakna: cas (ms od 1. 1. 1970 UTC) se predava. Vlakna: vsechny
// metody smi volat libovolne vlakno (vnitrni zamek). NENI RT-SAFE.
#pragma once

#include <ithaca/ap/secure/types.h>
#include <ithaca/core/result.h>

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ithaca::apssh::ssh {

class AccessControl {
public:
    struct Options {
        int      max_failures = 3;                 // tolikate spatne heslo blokuje dvojici zarizeni x ucet
        int      max_account_failures = 5;         // tolikate spatne heslo napric vsemi zarizenimi blokuje cely ucet
        uint64_t block_ms = 15ull * 60 * 1000;     // zakladni delka 1. blokace (eskalace: 1x = 15m, 4x = 60m, 16x = 240m)
        uint64_t grant_ttl_ms = 8ull * 3600ull * 1000ull;   // maximalni zivotnost povoleni (8 hodin)
        uint64_t grant_idle_ms = 30ull * 60ull * 1000ull;   // vyprseni povoleni pri necinnosti (30 minut)
    };
    struct Grant {
        ap::secure::DeviceId device_id{};
        uint64_t         granted_at_ms = 0;
        uint64_t         last_used_at_ms = 0;
    };
    struct FailureResult {
        int      attempts_left = 0;        // kolik pokusu zbyva do blokace
        uint64_t blocked_until_ms = 0;     // 0 = dvojice blokovana neni
    };
    // Vysledek beginVerification: started = smi se overovat (a pak MUSI prijit endVerification).
    struct VerificationSlot {
        bool     started = false;
        uint64_t blocked_until_ms = 0;     // != 0: dvojice je blokovana, neoverovat
    };

    AccessControl() : AccessControl(Options{}) {}
    explicit AccessControl(Options options);

    // ---- Povoleni (jen v pameti, s TTL a idle timeoutem M-22) ----
    bool   hasGrant(const ap::secure::DeviceId& device_id) const;
    bool   hasGrant(const ap::secure::DeviceId& device_id, uint64_t now_ms);
    // Overi platnost povoleni v case `now_ms` (TTL + idle) a pri uspechu obnovi `last_used_at_ms`
    // (pouze dokud `now_ms - granted_at_ms < grant_ttl_ms`). Vyprsele povoleni smaze a vrati false.
    bool   useGrant(const ap::secure::DeviceId& device_id, uint64_t now_ms);
    void   grant(const ap::secure::DeviceId& device_id, uint64_t now_ms);
    // true = povoleni existovalo a je zrusene.
    bool   revoke(const ap::secure::DeviceId& device_id);
    size_t revokeAll();
    std::vector<Grant> grants() const;
    std::vector<Grant> grants(uint64_t now_ms);

    // ---- Pokusy o heslo (dvojice zarizeni x ucet) ----
    // Do kdy je dvojice blokovana; 0 = neni.
    uint64_t      blockedUntil(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms);
    int           attemptsLeft(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms);
    // Zapocita spatne heslo. Pokus u jiz blokovane dvojice blokaci neprodluzuje.
    FailureResult recordFailure(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms);
    // Spravne heslo: pocitadlo dvojice se nuluje.
    void          recordSuccess(const ap::secure::DeviceId& device_id, std::string_view account);
    // Overeni hesla uctu jedno po druhem: overeni (pomale, system) a zapocteni vysledku musi byt
    // jeden krok, jinak by soubezna spojeni k temuz uctu (i z ruznych zarizeni) prosla kontrolou
    // blokace drive, nez se zapocte prvni spatne heslo. Ceka nejdele wait_ms, dokud bezi jine
    // overeni tehoz uctu; pak zkontroluje blokaci dvojice i globalni blokaci uctu. Vraci started =
    // false pri blokaci (blocked_until_ms) nebo po vyprseni cekani (blocked_until_ms == 0). Po
    // started = true volat endVerification.
    VerificationSlot beginVerification(const ap::secure::DeviceId& device_id, std::string_view account, uint64_t now_ms, int wait_ms);
    void             endVerification(const ap::secure::DeviceId& device_id, std::string_view account);

    // ---- Ulozeni stavu pokusu ----
    // JSON: {"version":2,"entries":[{"device_id":"<hex>","account":"..","failures":N,
    // "last_failure_at":<ms>,"blocked_until":<ms>}],"accounts":[{"account":"..","failures":N,
    // "last_failure_at":<ms>,"blocked_until":<ms>}]}; jen zive zaznamy, poradi podle klice.
    std::string exportState(uint64_t now_ms);
    // Nahradi stav pokusu ulozenym. Blokace delsi nez `block_ms` od ted se zkrati (posunute
    // hodiny). Chyba: Format (stav se nezmeni).
    Status      importState(std::string_view json_text, uint64_t now_ms);
    // Vola se po kazde zmene stavu pokusu (mimo zamek, z vlakna, ktere zmenu udelalo) - fasada
    // v nem stav ulozi. Nastavit pred pouzitim z vice vlaken.
    void        setChangeHandler(std::function<void()> handler);

private:
    struct GrantEntry {
        uint64_t granted_at_ms = 0;
        uint64_t last_used_at_ms = 0;
    };
    struct Attempts {
        int      failures = 0;
        int      strikes = 0;
        uint64_t last_failure_ms = 0;
        uint64_t blocked_until_ms = 0;
        uint64_t last_block_end_ms = 0;
    };
    using Key = std::pair<ap::secure::DeviceId, std::string>;

    bool      isGrantExpiredLocked(const GrantEntry& entry, uint64_t now_ms) const noexcept;
    uint64_t  blockDurationForStrikes(int strikes) const noexcept;
    Attempts* liveEntry(const Key& key, uint64_t now_ms);                    // pod zamkem; vyprsele zaznamy maze
    Attempts* liveAccountEntry(const std::string& account, uint64_t now_ms); // pod zamkem; vyprsele zaznamy maze

    Options                                      options_;
    mutable std::mutex                           mutex_;
    std::map<ap::secure::DeviceId, GrantEntry>   grants_;
    std::map<Key, Attempts>                      attempts_;
    std::map<std::string, Attempts>              account_attempts_;
    std::set<std::string>                        verifying_;    // ucty, jejichz heslo se prave overuje
    std::condition_variable                      verified_;
    std::function<void()>                        changed_;
};

}  // namespace ithaca::apssh::ssh
