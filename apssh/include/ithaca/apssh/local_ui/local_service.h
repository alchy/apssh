// @component apssh_local_ui
// @purpose   Sluzba mistniho rozhrani nad fasadou Device: snimek stavu jako JSON, akce rozhrani (registrace, pridani zarizeni, zkouska spojeni, prichozi relace, prikaz na jinem zarizeni), cerpadlo udalosti a mez 30 s prichozich zadosti.
// @depends   core, ap_device, ap_local_web
// @thread    any
//
// Vse, co rozhrani `apssh gui` potrebuje nad fasadou: jeden objekt drzi zarizeni (Device patri
// volajicimu a musi sluzbu prezit) a k nemu stav, ktery fasada nema - kod registrace, posledni chybu
// a vysledek operace, zkousky spojeni, radky "Posledni udalosti" a povoleni prikazu.
//
//   auto service = LocalService::open(*device, {});
//   service.value()->setOnChange([] { /* stav se zmenil: posli novy snimek */ });
//   service.value()->start(true);                                  // cerpadlo udalosti + pripojeni k relay
//   std::string state = service.value()->snapshot();               // JSON pro GET /api/state
//   auto reply = service.value()->action("register", R"({"email":"tomas@firma.cz"})");
//   // reply.status 200 + novy snimek, nebo 4xx + {"error": kod, "text": anglicky, "params": {...}}
//
// Tvar snimku a seznam akci: docs/api/apssh_local_ui.md. Texty pro uzivatele sluzba neposila cesky:
// kazda chyba, vysledek a duvod nese KOD (`error`, `code`, `reason`), parametry (`params`) a anglicky
// text (`text`); do jineho jazyka je preklada rozhrani podle kodu.
//
// Vzdaleny pristup (prikaz na jinem zarizeni, prikazy z mych zarizeni) je jen v sestaveni s
// APSSH_WITH_SSH; bez nej snimek hlasi `access.available = false` a akce `exec`,
// `access/allow`, `access/revoke` a `devices/end-access` vraci 409 `no_ssh`.
//
// Vlakna: metody smi volat libovolne vlakno (obsluha HTTP je vola soubezne). Sluzba ma vlakno
// cerpadla udalosti (cte Device::waitEvents) a jedno vlakno na zkousku spojeni a na prijatou
// relaci s ozvenou. `on_change` se vola z techto vlaken i z vlakna akce - nesmi blokovat.
// Akce `exec` blokuje volajici vlakno az do konce prikazu (nejdele 2 minuty). NENI RT-SAFE.
// Tajemstvi: kody z autentikatoru a heslo uctu cile jdou jen parametrem do fasady - sluzba je
// nezapisuje do logu, do stavu, do udalosti ani do textu chyby; heslo se po pouziti prepise nulami.
#pragma once

#include <ithaca/ap/device/device.h>
#include <ithaca/ap/local_ui/ui_backend.h>
#include <ithaca/core/result.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace ithaca::apssh::local_ui {

// Obecne webove rozhrani knihovny (UiBackend, Reply, LocalUi, Asset) - stranka apssh nad nim.
using namespace ::ithaca::ap::local_ui;

// Aplikace zkusebni relace (ozvena; stejna jako `apssh connect` / `apssh listen`).
inline constexpr const char* kTestApplication = "apsshtest";
// Aplikace relace vzdaleneho pristupu (access::kApplication).
inline constexpr const char* kAccessApplication = "apssh";
// Prichozi zadost bez odpovedi se po teto dobe odmitne.
inline constexpr int kIncomingLimitMs = 30000;

class LocalService : public UiBackend {
public:
    struct Options {
        // JEN TESTY: hesla prikazu z mych zarizeni overuje testovaci overovac knihovny (prijme presne
        // tuto hodnotu, aspon 8 bajtu), ne operacni system. Program ji bere z promenne prostredi
        // APSSH_TEST_ACCESS_PASSWORD a na chybovem vystupu na to upozorni.
        std::optional<std::string> access_test_password;
        // Verze sluzby ve snimku (`app_version`); prazdne = verze knihovny.
        std::string app_version;
        // Mez prichozi zadosti (testy ji zkracuji).
        int incoming_limit_ms = kIncomingLimitMs;
    };
    using Reply = UiBackend::Reply;   // JSON: snimek stavu, vysledek akce `exec`, nebo chyba

    // Vytvori sluzbu nad otevrenym zarizenim; nic nespousti. `device` musi sluzbu prezit.
    // Sluzba prikazu (cil) se otevre hned, se spoustenim VYPNUTYM; kdyz se neotevre, sluzba bezi dal
    // a duvod je ve snimku (`access.error`). Chyba: InvalidArgument (testovaci heslo kratsi nez 8 bajtu).
    static Result<std::unique_ptr<LocalService>> open(ap::device::Device& device, Options options);
    // close().
    ~LocalService() override;
    LocalService(const LocalService&) = delete;
    LocalService& operator=(const LocalService&) = delete;

    // Odberatel zmen stavu (nullptr = zadny). Nastavit pred start().
    void setOnChange(std::function<void()> on_change) override;
    // Spusti cerpadlo udalosti; s `connect` a zadanym relay se na pozadi pripoji (chyba spojeni je
    // ve snimku jako `failure`).
    void start(bool connect);
    // Zavre zkusebni relace, pocka na vlakna a zavre sluzbu prikazu. Zarizeni nezavira.
    void close();

    // Pristupove heslo tohoto pocitace (stranka i prikazy z mych zarizeni), jen v pameti. Nastaveni
    // zaroven odvola dosavadni povoleni a povoli prikazy. false = heslo je kratsi nez 6 znaku, sestaveni nema SSH, nebo sluzba bezi
    // s testovacim overovacem. accessPasswordMatches: porovnani s aktualnim heslem. Libovolne vlakno.
    bool setAccessPassword(std::string_view password);
    bool accessPasswordMatches(std::string_view password);

    // true = sestaveni umi vzdaleny pristup (APSSH_WITH_SSH).
    static bool accessAvailable() noexcept;

    // Snimek stavu pro rozhrani (text JSON v UTF-8).
    std::string snapshot() override;
    // Jedna akce rozhrani: `name` je cast cesty za /api/ ("connect", "devices/test", ...), `body`
    // text JSON (objekt). Vraci stav HTTP a telo odpovedi. Neznama akce = 404 `unknown_action`.
    // Akce `exec` heslo z tela vyjme a jeho kopii v rozebranem JSON prepise nulami.
    Reply action(std::string_view name, std::string_view body) override;

    // Telo chybove odpovedi {"error": kod, "text": anglicky text} (vrstva HTTP nad sluzbou).
    static std::string errorBody(std::string_view code, std::string_view text);

private:
    struct Impl;
    explicit LocalService(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace ithaca::apssh::local_ui
