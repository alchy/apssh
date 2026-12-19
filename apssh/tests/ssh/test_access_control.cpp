// @component apssh_ssh-tests
// @purpose   Test povoleni pristupu a pocitani spatnych hesel: blokace po trech pokusech, vyprseni, vyvoz a nacteni stavu (i ucet, ktery neni UTF-8), overovani dvojice jedno po druhem, klic hostitele, par proudu v pameti.
// @depends   -
#include <doctest.h>

#include "ssh_test_util.h"

#include <atomic>
#include <chrono>
#include <string>
#include <thread>

using namespace ithaca;
using namespace ithaca::apssh;
using apssh_test::secretOf;

namespace {

constexpr uint64_t kMinute = 60ull * 1000;

ap::secure::DeviceId deviceId(uint8_t fill) {
    ap::secure::DeviceId id{};
    id.fill(fill);
    return id;
}

}  // namespace

TEST_CASE("access_control: povoleni je na zarizeni, jen v pameti, rusi se odvolanim") {
    ssh::AccessControl access;
    const ap::secure::DeviceId first = deviceId(1);
    const ap::secure::DeviceId second = deviceId(2);
    CHECK_FALSE(access.hasGrant(first));
    access.grant(first, 1000);
    access.grant(first, 5000);   // druhe povoleni cas vzniku neprepise
    CHECK(access.hasGrant(first));
    CHECK_FALSE(access.hasGrant(second));
    REQUIRE(access.grants().size() == 1);
    CHECK(access.grants()[0].granted_at_ms == 1000);
    CHECK(access.grants()[0].device_id == first);
    CHECK(access.revoke(first));
    CHECK_FALSE(access.revoke(first));
    CHECK_FALSE(access.hasGrant(first));
    access.grant(first, 1);
    access.grant(second, 2);
    CHECK(access.revokeAll() == 2);
    CHECK(access.grants().empty());
    // Povoleni se nevyvazi: stav pokusu je prazdny.
    access.grant(first, 1);
    CHECK(access.exportState(10) == "{\"version\":2,\"entries\":[],\"accounts\":[]}");
}

TEST_CASE("access_control: treti spatne heslo blokuje dvojici zarizeni x ucet na 15 minut") {
    ssh::AccessControl access;
    const ap::secure::DeviceId device = deviceId(3);
    const uint64_t start = 1'700'000'000'000ull;
    CHECK(access.attemptsLeft(device, "ucet", start) == 3);
    CHECK(access.blockedUntil(device, "ucet", start) == 0);

    ssh::AccessControl::FailureResult result = access.recordFailure(device, "ucet", start);
    CHECK(result.attempts_left == 2);
    CHECK(result.blocked_until_ms == 0);
    result = access.recordFailure(device, "ucet", start + 1000);
    CHECK(result.attempts_left == 1);
    result = access.recordFailure(device, "ucet", start + 2000);
    CHECK(result.attempts_left == 0);
    CHECK(result.blocked_until_ms == start + 2000 + 15 * kMinute);
    CHECK(access.blockedUntil(device, "ucet", start + 3000) == start + 2000 + 15 * kMinute);
    CHECK(access.attemptsLeft(device, "ucet", start + 3000) == 0);

    // Dalsi pokus behem blokace ji neprodlouzi.
    result = access.recordFailure(device, "ucet", start + 5 * kMinute);
    CHECK(result.blocked_until_ms == start + 2000 + 15 * kMinute);
    // Jine zarizeni ani jiny ucet blokovany nejsou.
    CHECK(access.blockedUntil(deviceId(4), "ucet", start + 3000) == 0);
    CHECK(access.blockedUntil(device, "jiny", start + 3000) == 0);

    // Po 15 minutach blokace konci a pocita se znovu od nuly.
    CHECK(access.blockedUntil(device, "ucet", start + 2000 + 15 * kMinute) == 0);
    CHECK(access.attemptsLeft(device, "ucet", start + 2000 + 15 * kMinute) == 3);
}

TEST_CASE("access_control: spravne heslo a cas pocitadlo nuluji") {
    ssh::AccessControl access;
    const ap::secure::DeviceId device = deviceId(5);
    access.recordFailure(device, "ucet", 1000);
    access.recordFailure(device, "ucet", 2000);
    CHECK(access.attemptsLeft(device, "ucet", 3000) == 1);
    access.recordSuccess(device, "ucet");
    CHECK(access.attemptsLeft(device, "ucet", 3000) == 3);
    // Dva pokusy a pak 15 minut klid: zapomenuto.
    access.recordFailure(device, "ucet", 10'000);
    access.recordFailure(device, "ucet", 11'000);
    CHECK(access.attemptsLeft(device, "ucet", 11'000 + 15 * kMinute - 1) == 1);
    CHECK(access.attemptsLeft(device, "ucet", 11'000 + 15 * kMinute) == 3);
}

TEST_CASE("access_control: stav pokusu jde ulozit a nacist; zmenu hlasi zpetne volani") {
    ssh::AccessControl access;
    int changes = 0;
    access.setChangeHandler([&] { ++changes; });
    const ap::secure::DeviceId device = deviceId(0xAB);
    const uint64_t start = 1'700'000'000'000ull;
    access.recordFailure(device, "ucet", start);
    access.recordFailure(device, "ucet", start);
    access.recordFailure(device, "ucet", start);
    access.recordFailure(deviceId(0x01), "druhy", start);
    CHECK(changes == 4);
    const std::string state = access.exportState(start);
    CHECK(state.find("\"device_id\":\"abababab") != std::string::npos);
    CHECK(state.find("\"blocked_until\":1700000900000") != std::string::npos);
    CHECK(state.find("\"account\":\"druhy\"") != std::string::npos);

    // "Restart": novy objekt nacte stav a blokace plati dal.
    ssh::AccessControl restarted;
    REQUIRE(restarted.importState(state, start + kMinute).ok());
    CHECK(restarted.blockedUntil(device, "ucet", start + kMinute) == start + 15 * kMinute);
    CHECK(restarted.attemptsLeft(deviceId(0x01), "druhy", start + kMinute) == 2);
    CHECK(restarted.grants().empty());

    // Posunute hodiny: blokace z budoucnosti se zkrati na jednu dobu blokace od ted.
    ssh::AccessControl shifted;
    REQUIRE(shifted.importState(state, 1000).ok());
    CHECK(shifted.blockedUntil(device, "ucet", 1000) == 1000 + 15 * kMinute);

    // Poskozeny stav nic nezmeni.
    CHECK(restarted.importState("{", start).code == ErrorCode::Format);
    CHECK(restarted.importState("{\"version\":1,\"entries\":[],\"accounts\":[]}", start).code == ErrorCode::Format);
    CHECK(restarted.importState("{\"version\":3,\"entries\":[],\"accounts\":[]}", start).code == ErrorCode::Format);
    CHECK(restarted.importState("{\"version\":2,\"entries\":[{\"device_id\":\"zz\"}],\"accounts\":[]}", start).code == ErrorCode::Format);
    CHECK(restarted.blockedUntil(device, "ucet", start + kMinute) == start + 15 * kMinute);
    // Vyprsele zaznamy se nevyvazeji (a pri vyvozu se zahodi).
    CHECK(restarted.exportState(start + 16 * kMinute) == "{\"version\":2,\"entries\":[],\"accounts\":[]}");
    access.recordSuccess(device, "ucet");
    CHECK(changes == 5);
    access.recordSuccess(device, "ucet");   // nic k nulovani = zadna zmena
    CHECK(changes == 5);
}

TEST_CASE("host_key: vznik, ulozeni a nacteni davaji stejny verejny klic; vadny text je chyba") {
    Result<ssh::HostKey> made = ssh::HostKey::generate();
    REQUIRE(made.ok());
    const ssh::HostKey& key = made.value();
    CHECK(key.publicLine().rfind("ssh-ed25519 AAAA", 0) == 0);
    CHECK(key.fingerprint().rfind("SHA256:", 0) == 0);
    const std::string text(reinterpret_cast<const char*>(key.privateText().data()), key.privateText().size());
    CHECK(text.rfind("-----BEGIN OPENSSH PRIVATE KEY-----", 0) == 0);

    Result<ssh::HostKey> loaded = ssh::HostKey::fromPrivateText(key.privateText());
    REQUIRE(loaded.ok());
    CHECK(loaded.value().publicLine() == key.publicLine());
    CHECK(loaded.value().fingerprint() == key.fingerprint());

    Result<ssh::HostKey> other = ssh::HostKey::generate();
    REQUIRE(other.ok());
    CHECK(other.value().publicLine() != key.publicLine());

    CHECK(ssh::HostKey::fromPrivateText(crypto::SecretBytes()).error().code == ErrorCode::Format);
    CHECK(ssh::HostKey::fromPrivateText(secretOf("toto neni klic")).error().code == ErrorCode::Format);
    CHECK(ssh::HostKey::fromPrivateText(secretOf(key.publicLine())).error().code == ErrorCode::Format);
}

TEST_CASE("byte_stream: par v pameti - data obema smery, konec proudu, zpetny tlak") {
    ssh::MemoryStreamPair pair = ssh::memoryStreamPair(8);
    const std::vector<uint8_t> hello = {1, 2, 3};
    REQUIRE(pair.first->send(hello).ok());
    ssh::ByteStream::Received got = pair.second->receive(1000);
    CHECK(got.data == hello);
    CHECK_FALSE(got.closed);
    CHECK(pair.second->receive(0).data.empty());

    // Vic nez kapacita: odesilatel ceka, dokud prijemce necte.
    const std::vector<uint8_t> big = apssh_test::patternBytes(1000);
    std::thread writer([&] { CHECK(pair.second->send(big).ok()); });
    std::vector<uint8_t> collected;
    while (collected.size() < big.size()) {
        ssh::ByteStream::Received part = pair.first->receive(5000);
        REQUIRE_FALSE(part.closed);
        collected.insert(collected.end(), part.data.begin(), part.data.end());
    }
    writer.join();
    CHECK(collected == big);

    // Zavreni: rozepsana data se doctou, pak konec; zapis je chyba.
    REQUIRE(pair.first->send(hello).ok());
    pair.first->close();
    got = pair.second->receive(1000);
    CHECK(got.data == hello);
    CHECK(pair.second->receive(1000).closed);
    CHECK(pair.second->send(hello).code == ErrorCode::Io);
    CHECK(pair.first->send(hello).code == ErrorCode::Io);
}

TEST_CASE("access_control: ucet, ktery neni platne UTF-8, vyvoz stavu neshodi") {
    ssh::AccessControl access;
    int                changes = 0;
    access.setChangeHandler([&] {
        ++changes;
        (void)access.exportState(1000);   // jako fasada: uklada stav pri kazde zmene
    });
    const std::string account = std::string("u\xff\xfe") + "cet";
    const ap::secure::DeviceId first = deviceId(1);
    // Bez nahrazeni neplatnych bajtu hazi nlohmann::json type_error.316 (a vlakno serveru konci std::terminate).
    CHECK_NOTHROW(access.recordFailure(first, account, 1000));
    CHECK(changes == 1);
    const std::string state = access.exportState(1000);
    CHECK(state.find("\"failures\":1") != std::string::npos);
    ssh::AccessControl restored;
    CHECK(restored.importState(state, 1000).ok());
}

TEST_CASE("access_control: globalni limit na ucet napric vice zarizenimi brani zamceni uctu OS") {
    ssh::AccessControl access;   // max_failures = 3, max_account_failures = 5
    const ap::secure::DeviceId first = deviceId(0x11);
    const ap::secure::DeviceId second = deviceId(0x22);
    const ap::secure::DeviceId third = deviceId(0x33);
    const uint64_t start = 1'700'000'000'000ull;

    // Prvni zarizeni vycerpa sve 3 pokusy -> blokovano, ale ucet ma jeste 2 globalni pokusy.
    access.recordFailure(first, "ucet", start);
    access.recordFailure(first, "ucet", start + 1000);
    const auto r3 = access.recordFailure(first, "ucet", start + 2000);
    CHECK(r3.blocked_until_ms == start + 2000 + 15 * kMinute);
    CHECK(access.blockedUntil(second, "ucet", start + 3000) == 0);
    CHECK(access.attemptsLeft(second, "ucet", start + 3000) == 2);

    // Druhe zarizeni udela 2 dalsi chyby (celkem 5 na "ucet") -> ucet je globalne blokovany i pro treti zarizeni.
    const auto r4 = access.recordFailure(second, "ucet", start + 3000);
    CHECK(r4.attempts_left == 1);
    CHECK(r4.blocked_until_ms == 0);
    const auto r5 = access.recordFailure(second, "ucet", start + 4000);
    CHECK(r5.attempts_left == 0);
    CHECK(r5.blocked_until_ms == start + 4000 + 15 * kMinute);
    CHECK(access.blockedUntil(third, "ucet", start + 5000) == start + 4000 + 15 * kMinute);
    CHECK(access.attemptsLeft(third, "ucet", start + 5000) == 0);
    // Jiny ucet blokovany neni.
    CHECK(access.blockedUntil(third, "jiny", start + 5000) == 0);

    // Globalni blokace prezije export/import.
    const std::string exported = access.exportState(start + 5000);
    ssh::AccessControl restored;
    REQUIRE(restored.importState(exported, start + 6000).ok());
    CHECK(restored.blockedUntil(third, "ucet", start + 6000) == start + 4000 + 15 * kMinute);
    // Po vyprseni okna je ucet zase volny.
    CHECK(restored.blockedUntil(third, "ucet", start + 4000 + 15 * kMinute) == 0);
}

TEST_CASE("access_control: overeni hesla uctu jedno po druhem - cekajici vidi blokaci od predchoziho") {
    ssh::AccessControl::Options options;
    options.max_failures = 1;
    options.max_account_failures = 2;
    ssh::AccessControl access(options);
    const ap::secure::DeviceId first = deviceId(1);
    const ap::secure::DeviceId second = deviceId(2);
    const ssh::AccessControl::VerificationSlot own = access.beginVerification(first, "ucet", 1000, 0);
    REQUIRE(own.started);
    // Jiny ucet neceka.
    const ssh::AccessControl::VerificationSlot other_account = access.beginVerification(second, "jiny", 1000, 0);
    CHECK(other_account.started);
    access.endVerification(second, "jiny");
    // Stejny ucet (i jine zarizeni): bez cekani nedostane slot, a neni to blokace.
    const ssh::AccessControl::VerificationSlot busy = access.beginVerification(second, "ucet", 1000, 0);
    CHECK_FALSE(busy.started);
    CHECK(busy.blocked_until_ms == 0);

    std::atomic<bool>                  waiting_done{false};
    ssh::AccessControl::VerificationSlot waited;
    std::thread                        waiter([&] {
        waited = access.beginVerification(first, "ucet", 1000, 10000);
        waiting_done = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK_FALSE(waiting_done.load());   // ceka na konec prvniho overeni
    const ssh::AccessControl::FailureResult failure = access.recordFailure(first, "ucet", 1000);
    CHECK(failure.blocked_until_ms != 0);
    access.endVerification(first, "ucet");
    waiter.join();
    CHECK_FALSE(waited.started);
    CHECK(waited.blocked_until_ms == failure.blocked_until_ms);
}