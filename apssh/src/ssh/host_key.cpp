// @component apssh_ssh
// @purpose   Klic hostitele SSH nad libssh: vznik, import a export textu OpenSSH, verejny radek a otisk.
// @depends   -
// @thread    any
#include <ithaca/apssh/ssh/host_key.h>

#include "bridge.h"

#include <libssh/libssh.h>

#include <cstring>
#include <vector>

namespace ithaca::apssh::ssh {

namespace {

struct KeyGuard {
    ssh_key key = nullptr;
    ~KeyGuard() {
        if (key != nullptr) ssh_key_free(key);
    }
};

// Verejny radek a otisk z klice (soukromeho nebo verejneho).
Status describe(ssh_key key, std::string& public_line, std::string& fingerprint) {
    char* base64 = nullptr;
    if (ssh_pki_export_pubkey_base64(key, &base64) != SSH_OK || base64 == nullptr) {
        return makeError(ErrorCode::Internal, "cannot export the SSH host public key");
    }
    public_line = std::string(ssh_key_type_to_char(ssh_key_type(key))) + " " + base64;
    ssh_string_free_char(base64);
    unsigned char* hash = nullptr;
    size_t         hash_size = 0;
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hash_size) != SSH_OK || hash == nullptr) {
        return makeError(ErrorCode::Internal, "cannot hash the SSH host public key");
    }
    char* text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hash_size);
    ssh_clean_pubkey_hash(&hash);
    if (text == nullptr) return makeError(ErrorCode::Internal, "cannot format the SSH host key fingerprint");
    fingerprint = text;
    ssh_string_free_char(text);
    return okStatus();
}

}  // namespace

Result<HostKey> HostKey::generate() {
    detail::ensureLibssh();
    KeyGuard guard;
    if (ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &guard.key) != SSH_OK || guard.key == nullptr) {
        return makeError(ErrorCode::Internal, "cannot generate the SSH host key");
    }
    char* text = nullptr;
    if (ssh_pki_export_privkey_base64(guard.key, nullptr, nullptr, nullptr, &text) != SSH_OK || text == nullptr) {
        return makeError(ErrorCode::Internal, "cannot export the SSH host key");
    }
    const size_t size = std::strlen(text);
    HostKey key;
    key.private_text_ = crypto::SecretBytes(crypto::ByteView(reinterpret_cast<const uint8_t*>(text), size));
    crypto::secureZero(text, size);
    ssh_string_free_char(text);
    const Status described = describe(guard.key, key.public_line_, key.fingerprint_);
    if (!described.ok()) return described;
    return key;
}

Result<HostKey> HostKey::fromPrivateText(const crypto::SecretBytes& private_text) {
    detail::ensureLibssh();
    if (private_text.empty() || private_text.size() > 16384) return makeError(ErrorCode::Format, "the SSH host key is not a private key");
    // libssh chce text ukonceny nulou: docasna kopie, ktera se hned nuluje.
    std::vector<char> text(private_text.size() + 1, '\0');
    std::memcpy(text.data(), private_text.data(), private_text.size());
    KeyGuard  guard;
    const int imported = ssh_pki_import_privkey_base64(text.data(), nullptr, nullptr, nullptr, &guard.key);
    crypto::secureZero(text.data(), text.size());
    if (imported != SSH_OK || guard.key == nullptr) return makeError(ErrorCode::Format, "the SSH host key is not a private key");
    if (ssh_key_type(guard.key) != SSH_KEYTYPE_ED25519) return makeError(ErrorCode::Format, "the SSH host key is not an Ed25519 key");
    HostKey key;
    key.private_text_ = private_text.clone();
    const Status described = describe(guard.key, key.public_line_, key.fingerprint_);
    if (!described.ok()) return described;
    return key;
}

}  // namespace ithaca::apssh::ssh
