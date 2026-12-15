// @component apchat-tests
// @purpose   Sluzba chatu bez relay: otevreni bez slozky, zapnuti zalozi slozku, nastaveni pres nove otevreni, chyby odeslani, zavreni, zamek slozky, cekani destruktoru i close() na volani, odmitnute connect a jmena udalosti.
// @depends   apchat
// @thread    test
#include <apchat/chat_service.h>

#include "support/apchat_test_util.h"

#include <doctest.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <thread>
#include <vector>

namespace chat = apchat;
namespace device = ithaca::apssh::device;
using ithaca::ErrorCode;

namespace {

std::unique_ptr<device::Device> openDevice(const std::string& directory) {
    device::Device::Options options;
    options.directory = directory;
    ithaca::Result<std::unique_ptr<device::Device>> opened = device::Device::open(std::move(options));
    REQUIRE_MESSAGE(opened.ok(), ithaca::errorText(opened.error()));
    return opened.take();
}

std::unique_ptr<chat::ChatService> openService(device::Device& device) {
    ithaca::Result<std::unique_ptr<chat::ChatService>> service = chat::ChatService::open(device, {});
    REQUIRE_MESSAGE(service.ok(), ithaca::errorText(service.error()));
    return service.take();
}

}  // namespace

TEST_CASE("chat service without an account and without a folder") {
    test_support::TempDir dir("chat-service");
    const std::filesystem::path folder = dir.path / chat::kStoreFolder;
    {
        auto device = openDevice(dir.str());
        auto service = openService(*device);
        CHECK_FALSE(service->settings().store_open);
        CHECK_FALSE(service->settings().enabled);
        CHECK_FALSE(std::filesystem::exists(folder));
        service->start();

        const chat::ConversationId nothing{};
        ithaca::Result<chat::StoredMessage> sent = service->send(nothing, "Ahoj");
        REQUIRE_FALSE(sent.ok());
        CHECK(sent.error().code == ErrorCode::InvalidArgument);
        CHECK(service->setVisibility(chat::Visibility::Hidden).code == ErrorCode::InvalidArgument);
        CHECK(service->setPresence(chat::PresenceState::Away, "a\nb").code == ErrorCode::InvalidArgument);
        CHECK(service->conversations().empty());
        CHECK(service->peers().empty());
        CHECK(service->history(nothing, 0, std::nullopt).error().code == ErrorCode::InvalidArgument);
        CHECK(service->history(nothing, 10, std::nullopt).error().code == ErrorCode::NotFound);

        REQUIRE(service->setEnabled(true).ok());
        CHECK(std::filesystem::exists(folder));
        CHECK(service->settings().enabled);
        CHECK(service->settings().store_open);
        REQUIRE(service->setPresence(chat::PresenceState::Busy, "porada").ok());
        REQUIRE(service->setVisibility(chat::Visibility::Hidden).ok());
        // Bez uctu nejsou konverzace.
        CHECK(service->send(nothing, "Ahoj").error().code == ErrorCode::NotFound);
        CHECK(service->send(nothing, "a\x01").error().code == ErrorCode::InvalidArgument);
        CHECK(service->send(nothing, std::string(8193, 'a')).error().code == ErrorCode::InvalidArgument);

        service->close();
        ithaca::Result<std::vector<chat::ChatEvent>> events = service->waitEvents(0);
        REQUIRE_FALSE(events.ok());
        CHECK(events.error().code == ErrorCode::Io);
        CHECK(service->setEnabled(false).code == ErrorCode::Io);
        service->close();   // podruhe nic
    }
    auto device = openDevice(dir.str());
    auto service = openService(*device);
    const chat::ChatSettings settings = service->settings();
    CHECK(settings.enabled);
    CHECK(settings.visibility == chat::Visibility::Hidden);
    CHECK(settings.state == chat::PresenceState::Busy);
    CHECK(settings.note == "porada");
    CHECK(settings.changed_at > 0);
}

TEST_CASE("chat service accept without start refuses the session") {
    test_support::TempDir dir("chat-service-accept");
    auto device = openDevice(dir.str());
    auto service = openService(*device);
    CHECK(service->accept(ithaca::apssh::control::Id16{}).code == ErrorCode::Io);
    device::OperationFailed failed;
    failed.operation = "connect";
    CHECK_FALSE(service->handleDeviceEvent(failed));
    CHECK_FALSE(service->handleDeviceEvent(device::Connected{true}));
    // Odmitnuty connect jine aplikace (uzivatel sam vytaci, i k zarizeni, se kterym chat prave mluvi) patri
    // aplikaci, ne chatu; vytaceni chatu chat spolkne.
    failed.application = "apssh";
    CHECK_FALSE(service->handleDeviceEvent(failed));
    failed.application = chat::kApplication;
    CHECK(service->handleDeviceEvent(failed));
}

TEST_CASE("chat service holds its folder alone") {
    test_support::TempDir dir("chat-service-lock");
    auto device = openDevice(dir.str());
    auto first = openService(*device);
    ithaca::Result<std::unique_ptr<chat::ChatService>> second = chat::ChatService::open(*device, {});
    REQUIRE_FALSE(second.ok());
    CHECK(second.error().code == ErrorCode::Busy);
    first.reset();
    CHECK(chat::ChatService::open(*device, {}).ok());
}

TEST_CASE("chat service destruction waits for a call in another thread") {
    test_support::TempDir dir("chat-service-wait");
    auto       device = openDevice(dir.str());
    auto       service = openService(*device);
    ErrorCode  code = ErrorCode::Ok;
    std::thread waiter([&] {
        ithaca::Result<std::vector<chat::ChatEvent>> events = service->waitEvents(10000);
        code = events.ok() ? ErrorCode::Ok : events.error().code;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    chat::ChatService* raw = service.release();
    delete raw;   // close() vzbudi cekajiciho; destruktor pocka, az volani skonci
    waiter.join();
    CHECK(code == ErrorCode::Io);
}

TEST_CASE("chat service close waits for calls in other threads") {
    // close() se vrati az po soubeznych volanich (accept() smi byt uprostred acceptIncoming): po close()
    // smi volajici zarizeni uvolnit (apchat_close + apssh_device_free).
    test_support::TempDir dir("chat-service-close-wait");
    auto                  device = openDevice(dir.str());
    auto                  service = openService(*device);
    std::atomic<int>      finished{0};
    std::vector<std::thread> callers;
    for (int index = 0; index < 4; ++index) {
        callers.emplace_back([&, index] {
            if (index % 2 == 0) (void)service->waitEvents(10000);
            else
                for (int round = 0; round < 200; ++round) (void)service->accept(ithaca::apssh::control::Id16{});
            ++finished;
        });
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const auto started = std::chrono::steady_clock::now();
    service->close();
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));   // zadne uvaznuti
    CHECK(service->accept(ithaca::apssh::control::Id16{}).code == ErrorCode::Io);  // po close() na zarizeni nesaha
    for (std::thread& caller : callers) caller.join();
    CHECK(finished.load() == 4);
    service.reset();
    device.reset();
}

TEST_CASE("chat event names") {
    CHECK(std::string(chat::chatEventName(chat::MessageAdded{})) == "message_added");
    CHECK(std::string(chat::chatEventName(chat::MessageDelivered{})) == "message_delivered");
    CHECK(std::string(chat::chatEventName(chat::PresenceChanged{})) == "presence_changed");
    CHECK(std::string(chat::chatEventName(chat::TypingChanged{})) == "typing_changed");
    CHECK(std::string(chat::chatEventName(chat::PeerLinkChanged{})) == "peer_link_changed");
    CHECK(std::string(chat::chatEventName(chat::ConversationChanged{})) == "conversation_changed");
    CHECK(std::string(chat::chatEventName(chat::StorageFailed{})) == "storage_failed");
    CHECK(std::string(chat::chatEventName(chat::EventsDropped{})) == "events_dropped");
    CHECK(std::string(chat::visibilityName(chat::Visibility::Hidden)) == "hidden");
    CHECK(chat::parseVisibility("devices") == chat::Visibility::Devices);
    CHECK_FALSE(chat::parseVisibility("friends").has_value());
}
