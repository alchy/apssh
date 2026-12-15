// @component apssh_ssh
// @purpose   Port ByteStream: spolehlivy proud bajtu, nad kterym bezi SSH (relace mezi zarizenimi); par proudu v pameti pro testy.
// @depends   core
// @thread    any
//
// Vrstva L3 nevi, odkud proud je: ve fasade je to sifrovana relace dvou zarizeni (apssh obal),
// v testech par v pameti. SSH je tak vzdy UVNITR naseho kanalu mezi zarizenimi (zakon 3).
//
// Vlakna: send() a receive() smi bezet zaroven na dvou vlaknech (kazdy smer jedno vlakno);
// close() smi volat kdokoli a odblokuje obe. NENI RT-SAFE.
#pragma once

#include <ithaca/core/result.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace ithaca::apssh::ssh {

class ByteStream {
public:
    struct Received {
        std::vector<uint8_t> data;       // prijata data v poradi (smi byt prazdna)
        bool                 closed = false;   // proud skoncil a vsechna data jsou prectena
    };

    virtual ~ByteStream() = default;
    // Odesle data protejsku; pri zahlceni ceka. Chyba: Io (proud skoncil).
    virtual Status send(std::span<const uint8_t> data) = 0;
    // Ceka nejdele `timeout_ms` (0 = neceka, < 0 = bez meze) na data nebo konec proudu.
    virtual Received receive(int timeout_ms) = 0;
    // Zavre proud v obou smerech. Opakovane volani nic nedela.
    virtual void close() = 0;
};

// Dva propojene proudy v pameti (co jeden posle, druhy prijme). `capacity` = kolik bajtu smi
// cekat v jednom smeru, nez send() zacne cekat (zpetny tlak).
struct MemoryStreamPair {
    std::unique_ptr<ByteStream> first;
    std::unique_ptr<ByteStream> second;
};
MemoryStreamPair memoryStreamPair(size_t capacity = 1u << 20);

}  // namespace ithaca::apssh::ssh
