// @component apchat-tests
// @purpose   Ramce chatu: zlate vektory tam a zpet, id konverzaci, prisna odmitnuti, skladani ramcu z proudu a znaky textu.
// @depends   apchat
// @thread    test
#include <apchat/chat_frames.h>

#include "support/apchat_test_util.h"

#include <doctest.h>

namespace chat = apchat;
using apchat_test::hexArray;
using apchat_test::hexBytes;
using ithaca::io::Json;

namespace {

std::vector<chat::StreamSeq> haveOf(const Json& list) {
    std::vector<chat::StreamSeq> have;
    for (const Json& item : list) {
        have.push_back(chat::StreamSeq{hexArray<32>(item["origin_device_id"]), hexArray<8>(item["stream"]), item["seq"].get<uint64_t>()});
    }
    return have;
}

// Ramec z JSON tvaru vektoru (kap. 7.8): kazde pole rucne.
chat::Frame frameOf(const Json& json) {
    const std::string type = json["type"].get<std::string>();
    if (type == "hello") {
        chat::HelloFrame frame;
        frame.protocol_versions = json["protocol_versions"].get<std::vector<uint16_t>>();
        frame.device_id = hexArray<32>(json["device_id"]);
        return frame;
    }
    if (type == "sync") {
        chat::SyncFrame frame;
        frame.conversation_id = hexArray<16>(json["conversation_id"]);
        frame.kind = *chat::parseConversationKind(json["kind"].get<std::string>());
        frame.have = haveOf(json["have"]);
        frame.more = json["more"].get<bool>();
        return frame;
    }
    if (type == "message") {
        chat::MessageFrame frame;
        frame.conversation_id = hexArray<16>(json["conversation_id"]);
        frame.origin_device_id = hexArray<32>(json["origin_device_id"]);
        frame.stream = hexArray<8>(json["stream"]);
        frame.seq = json["seq"].get<uint64_t>();
        frame.sent_at_ms = json["sent_at_ms"].get<uint64_t>();
        frame.text = json["text"].get<std::string>();
        return frame;
    }
    if (type == "ack") {
        chat::AckFrame frame;
        frame.conversation_id = hexArray<16>(json["conversation_id"]);
        frame.origin_device_id = hexArray<32>(json["origin_device_id"]);
        frame.stream = hexArray<8>(json["stream"]);
        frame.received = json["received"].get<uint64_t>();
        frame.have = json["have"].get<uint64_t>();
        return frame;
    }
    if (type == "presence") {
        chat::PresenceFrame frame;
        frame.state = *chat::parsePresenceState(json["state"].get<std::string>());
        frame.note = json["note"].get<std::string>();
        frame.changed_at = json["changed_at"].get<uint64_t>();
        return frame;
    }
    if (type == "typing") {
        return chat::TypingFrame{hexArray<16>(json["conversation_id"]), json["active"].get<bool>()};
    }
    REQUIRE(type == "bye");
    return chat::ByeFrame{*chat::parseByeReason(json["reason"].get<std::string>())};
}

std::vector<uint8_t> vectorFrame(const Json& fixture, const std::string& name) {
    for (const Json& item : fixture["frames"]) {
        if (item["name"].get<std::string>() == name) return hexBytes(item["frame"]);
    }
    FAIL("missing vector " << name);
    return {};
}

}  // namespace

TEST_CASE("chat frames match the golden vectors both ways") {
    const Json fixture = apchat_test::loadFixture("chat-frames.json");
    REQUIRE(fixture["frames"].size() == 11);
    for (const Json& item : fixture["frames"]) {
        CAPTURE(item["name"].get<std::string>());
        const chat::Frame                   frame = frameOf(item["json"]);
        ithaca::Result<std::vector<uint8_t>> body = chat::encodeFrame(frame);
        REQUIRE(body.ok());
        CHECK(chat::withLength(body.value()) == hexBytes(item["frame"]));
        ithaca::Result<chat::Frame> decoded = chat::decodeFrame(body.value());
        REQUIRE(decoded.ok());
        CHECK(decoded.value() == frame);
        CHECK(std::string(chat::frameTypeName(decoded.value())) == item["json"]["type"].get<std::string>());
    }
}

TEST_CASE("chat conversation ids") {
    const Json  fixture = apchat_test::loadFixture("chat-frames.json");
    const Json& ids = fixture["ids"];
    ithaca::Result<chat::ConversationId> own = chat::selfConversationId(ids["user_id"].get<std::string>());
    REQUIRE(own.ok());
    CHECK(own.value() == hexArray<16>(ids["self_conversation_id"]));
    const std::string a = ids["user_fp"].get<std::string>();
    const std::string b = ids["other_user_fp"].get<std::string>();
    ithaca::Result<chat::ConversationId> ab = chat::contactConversationId(a, b);
    ithaca::Result<chat::ConversationId> ba = chat::contactConversationId(b, a);
    REQUIRE(ab.ok());
    REQUIRE(ba.ok());
    CHECK(ab.value() == ba.value());
    CHECK(ab.value() == hexArray<16>(ids["contact_conversation_id"]));
    CHECK(chat::contactConversationId(a, a).error().code == ithaca::ErrorCode::InvalidArgument);   // dva ruzne ucty
    CHECK_FALSE(chat::contactConversationId(a, "u_x").ok());
    CHECK_FALSE(chat::contactConversationId(a, ids["user_id"].get<std::string>()).ok());   // user_id neni otisk
    CHECK_FALSE(chat::contactConversationId(a, "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789").ok());   // velka pismena
    ithaca::Result<chat::ConversationId> bad = chat::selfConversationId("x");
    REQUIRE_FALSE(bad.ok());
    CHECK(bad.error().code == ithaca::ErrorCode::InvalidArgument);
    CHECK_FALSE(chat::selfConversationId("u_0123456789ABCDEF0123456789abcdef").ok());
}

TEST_CASE("chat frames refuse everything outside their shape") {
    const Json fixture = apchat_test::loadFixture("chat-frames.json");
    REQUIRE(fixture["refusals"].size() == 17);
    for (const Json& item : fixture["refusals"]) {
        CAPTURE(item["name"].get<std::string>());
        ithaca::Result<chat::Frame> decoded = chat::decodeFrame(hexBytes(item["body"]));
        REQUIRE_FALSE(decoded.ok());
        CHECK(decoded.error().code == ithaca::ErrorCode::Format);
        CHECK(decoded.error().message == item["reason"].get<std::string>());
    }
    ithaca::Result<chat::Frame> garbage = chat::decodeFrame(std::vector<uint8_t>{0xff, 0x00});
    REQUIRE_FALSE(garbage.ok());
    CHECK(garbage.error().message == "decode");

    // Koder hlida tytez meze.
    chat::MessageFrame empty;
    empty.seq = 1;
    ithaca::Result<std::vector<uint8_t>> refused = chat::encodeFrame(empty);
    REQUIRE_FALSE(refused.ok());
    CHECK(refused.error().code == ithaca::ErrorCode::InvalidArgument);
    CHECK(refused.error().message == "field");
}

TEST_CASE("chat frame reader joins frames from any split") {
    const Json                 fixture = apchat_test::loadFixture("chat-frames.json");
    const std::vector<uint8_t> hello = vectorFrame(fixture, "hello_1");
    const std::vector<uint8_t> ack = vectorFrame(fixture, "ack_1");
    const std::vector<uint8_t> bye = vectorFrame(fixture, "bye_idle");
    std::vector<uint8_t>       stream = hello;
    stream.insert(stream.end(), ack.begin(), ack.end());
    stream.insert(stream.end(), bye.begin(), bye.end());
    const std::vector<std::vector<uint8_t>> expected = {std::vector<uint8_t>(hello.begin() + 2, hello.end()),
                                                        std::vector<uint8_t>(ack.begin() + 2, ack.end()),
                                                        std::vector<uint8_t>(bye.begin() + 2, bye.end())};

    SUBCASE("byte by byte") {
        chat::FrameReader                 reader;
        std::vector<std::vector<uint8_t>> bodies;
        for (const uint8_t byte : stream) {
            REQUIRE(reader.feed(std::vector<uint8_t>{byte}).ok());
            while (std::optional<std::vector<uint8_t>> body = reader.next()) bodies.push_back(*body);
        }
        CHECK(bodies == expected);
        CHECK(reader.pending() == 0);
    }
    SUBCASE("all at once") {
        chat::FrameReader reader;
        REQUIRE(reader.feed(stream).ok());
        std::vector<std::vector<uint8_t>> bodies;
        while (std::optional<std::vector<uint8_t>> body = reader.next()) bodies.push_back(*body);
        CHECK(bodies == expected);
    }
    SUBCASE("zero length") {
        chat::FrameReader reader;
        ithaca::Status    status = reader.feed(std::vector<uint8_t>{0x00, 0x00});
        CHECK(status.code == ithaca::ErrorCode::Format);
        CHECK(status.message == "frame_length");
        CHECK(reader.feed(hello).message == "frame_length");
        CHECK_FALSE(reader.next().has_value());
    }
    SUBCASE("too long") {
        chat::FrameReader reader;
        CHECK(reader.feed(std::vector<uint8_t>{0x40, 0x01}).message == "frame_length");
    }
}

TEST_CASE("chat text characters and newlines") {
    CHECK(chat::normalizeNewlines("a\r\nb\rc") == "a\nb\nc");
    CHECK(chat::isAllowedText("a\tb\n", false));
    CHECK_FALSE(chat::isAllowedText("a\tb", true));
    CHECK_FALSE(chat::isAllowedText("a\x7f", false));
    CHECK_FALSE(chat::isAllowedText("a\rb", false));
    CHECK(chat::isAllowedText("\xc5\x99\xc3\xa1" "dek \xe2\x80\xae", true));
}
