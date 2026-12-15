// @component apssh_ssh
// @purpose   Vnitrni: most mezi proudem ByteStream a soketem pro libssh (dve vlakna pumpy), uvodni vymena pred SSH a jednorazova inicializace libssh.
// @depends   core, net
// @thread    any
//
// libssh chce popisovac soketu, ne nas proud. Most zalozi par spojenych soketu (net::TcpSocket::pair):
// jeden konec dostane libssh, druhy obsluhuji dve vlakna - jedno preleva proud -> soket, druhe
// soket -> proud. Zadny port neposloucha (viz net::TcpSocket::pair).
//
// Konec: kdyz libssh svuj soket zavre, vlakno soket -> proud docte zbytek a skonci samo; finish()
// pak zavre proud (tim skonci i vlakno proud -> soket) a obe vlakna pripoji. Kdyz skonci proud,
// vlakno proud -> soket zavre zapis do soketu a libssh pozna konec spojeni.
#pragma once

#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/core/result.h>
#include <ithaca/net/socket.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace ithaca::apssh::ssh::detail {

// Uvodni vymena pred SSH (ithaca-lib docs/protocols/ap-protocol.md, kap. "SSH uvnitr relace").
inline constexpr uint8_t kPreambleVersion = 1;
inline constexpr size_t  kPreambleMagicSize = 8;
inline constexpr char    kPreambleMagic[kPreambleMagicSize + 1] = "apsshssh";
inline constexpr size_t  kMaxHostKeyLine = 1024;
// Stav v odpovedi cile.
inline constexpr uint8_t kPreambleOk = 0;
inline constexpr uint8_t kPreambleVersionUnsupported = 1;
inline constexpr uint8_t kPreambleRefused = 2;

// Algoritmy SSH, ktere nabizime (obe strany stejne; docs/protocols/apssh-ssh.md): vymena klice jen
// nad Curve25519 (hybridne s ML-KEM-768), sifry jen AEAD. Seznam je vyslovny, aby nezavisel na tom,
// co je prave zapnute v mbedTLS (spolecna kopie s komponentou crypto nema CBC ani P-521).
inline constexpr const char* kKeyExchangeAlgorithms = "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org";
inline constexpr const char* kCipherAlgorithms = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com";
inline constexpr const char* kMacAlgorithms = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com";

// Jednou za proces: ssh_init() a vypnuti logu libssh (nikdy nelogujeme jeji vypisy).
void ensureLibssh();

// Cteni presneho poctu bajtu z proudu s mezi; co prijde navic, zustava v `pending` pro most.
class StreamReader {
public:
    explicit StreamReader(ByteStream& stream) : stream_(stream) {}
    // Chyba: Timeout, Io (proud skoncil).
    Status readExactly(size_t count, int timeout_ms, std::vector<uint8_t>& out);
    std::vector<uint8_t> takePending() { return std::move(pending_); }

private:
    ByteStream&          stream_;
    std::vector<uint8_t> pending_;
};

class StreamBridge {
public:
    // Zalozi par soketu a spusti vlakna. `already_read` = bajty, ktere uz byly z proudu precteny
    // (prebytek po uvodni vymene) a patri SSH. Chyba: Io.
    static Result<std::unique_ptr<StreamBridge>> start(ByteStream& stream, std::vector<uint8_t> already_read);
    ~StreamBridge();
    StreamBridge(const StreamBridge&) = delete;
    StreamBridge& operator=(const StreamBridge&) = delete;

    // Kdo zavira konec soketu pro libssh, urcuje libssh (0.12), ne my:
    //   server (ssh_bind_accept_fd)  soket vlastni libssh a zavre ho pri ssh_disconnect / ssh_free
    //                                -> takeLibsshSocket() (vlastnictvi prechazi, jen jednou);
    //   klient (SSH_OPTIONS_FD)      soket predany volbou libssh pri ssh_disconnect NEZAVIRA (jen
    //                                na nej zapomene) -> libsshSocket() (vlastnikem zustava most a
    //                                zavre ho finish()); klient proto pred ssh_free VZDY vola
    //                                ssh_disconnect, jinak by soket zavrela i libssh.
    net::SocketHandle takeLibsshSocket() noexcept { return libssh_end_.release(); }
    net::SocketHandle libsshSocket() const noexcept { return libssh_end_.handle(); }
    // Po uvolneni relace libssh: pocka na dodani zbytku dat, zavre proud a pripoji vlakna.
    void finish();

private:
    explicit StreamBridge(ByteStream& stream) : stream_(stream) {}
    void streamToSocket(std::vector<uint8_t> first);
    void socketToStream();
    void forwardSocket();
    bool writeAll(const uint8_t* data, size_t size);

    ByteStream&                 stream_;
    net::TcpSocket              libssh_end_;
    net::TcpSocket              own_end_;
    std::unique_ptr<net::Waker> waker_;      // prerusi cekani vlakna soket -> proud
    std::atomic<bool>           stop_{false};
    std::thread                 inbound_;    // proud -> soket
    std::thread                 outbound_;   // soket -> proud
    bool                        finished_ = false;
    std::mutex                  done_mutex_;
    std::condition_variable     done_changed_;
    bool                        outbound_done_ = false;   // vlakno soket -> proud skoncilo
    static constexpr int        kDrainLimitMs = 5000;
};

// Text chyby libssh bez tajemstvi (jen pro Error::message; hesla v nem libssh neuvadi).
std::string limitedText(const char* text);

}  // namespace ithaca::apssh::ssh::detail
