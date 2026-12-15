// @component apchat-app
// @purpose   Sluzba za oknem apchat (UiBackend): snimek stavu zarizeni a chatu jako JSON (lide, ne zarizeni), akce registrace, pridani zarizeni, schvaleni a chatu.
// @depends   apchat, apssh_local_web, apssh_device
// @thread    any
//
// Okno ukazuje lidi: zatim jen "ja (Poznamky)" - konverzaci self pres vsechna moje zarizeni; zarizeni jsou
// v detailu cloveka. Kontakty mezi ucty (apchat/docs/contacts.md) se sem doplni jako dalsi lide.
// Text zprav jde jen do odpovedi akce chat/history a chat/send (stranka ho vklada jako text), nikdy do logu.
// Udalosti zarizeni a chatu predava vlakno programu (onDeviceEvent, onChatEvents); snapshot() a action()
// vola server HTTP z vlastnich vlaken. NENI RT-SAFE.
#pragma once

#include <apchat/chat_service.h>
#include <ithaca/apssh/device/device.h>
#include <ithaca/apssh/local_ui/ui_backend.h>

#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::app {

class ChatBackend final : public ithaca::apssh::local_ui::UiBackend {
public:
    ChatBackend(ithaca::apssh::device::Device& device, ChatService& chat);

    std::string snapshot() override;
    Reply       action(std::string_view name, std::string_view body) override;
    void        setOnChange(std::function<void()> on_change) override;

    // Z vlakna programu: udalost zarizeni, kterou chat nespotreboval; udalosti chatu.
    void onDeviceEvent(const ithaca::apssh::device::Event& event);
    void onChatEvents(const std::vector<ChatEvent>& events);
    // Pripojeni k relay (blokuje nejdele mez otevreni spojeni); chybu si pamatuje pro stranku.
    void connect();
    // Zmena stavu z jineho mista (napr. konec pripojovani): rozeslat snimek.
    void changed();

private:
    Reply chatAction(std::string_view name, const std::string& body);

    ithaca::apssh::device::Device& device_;
    ChatService&                   chat_;
    mutable std::mutex             mutex_;
    std::function<void()>          on_change_;
    std::string                    registration_code_;   // z RegistrationStarted (stranka ho porovna se strankou z e-mailu)
    std::string                    problem_;             // posledni chyba operace (kod nebo anglicky text knihovny / relay)
    std::vector<std::pair<std::string, std::string>> typing_;   // (conversation_id hex, device_id hex), kdo prave pise
    uint64_t                       revision_ = 0;        // roste s kazdou zmenou zprav (stranka pak nacte historii znovu)
    std::mutex                     connect_mutex_;
};

}  // namespace apchat::app
