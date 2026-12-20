// @component apssh_ssh
// @purpose   Klic hostitele SSH nad libssh: vznik, import a export textu OpenSSH, bezpecne nacteni/ulozeni souboru 0600 s vynucenim 0700 slozky a kontrolou symlinku (M-23).
// @depends   util
// @thread    any
#include <ithaca/apssh/ssh/host_key.h>

#include "bridge.h"

#include <ithaca/util/utf8_path.h>

#include <libssh/libssh.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <vector>

#if defined(_WIN32)
#  include <aclapi.h>
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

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

#if defined(_WIN32)

Status applyCurrentUserProtectedDacl(const std::wstring& wpath, bool is_dir) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return makeError(ErrorCode::Io, "cannot open process token for DACL enforcement");
    }
    DWORD needed = 0;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    std::vector<uint8_t> user_buf(needed);
    if (needed == 0 || !GetTokenInformation(token, TokenUser, user_buf.data(), needed, &needed)) {
        CloseHandle(token);
        return makeError(ErrorCode::Io, "cannot query process token user");
    }
    CloseHandle(token);

    PSID user_sid = reinterpret_cast<TOKEN_USER*>(user_buf.data())->User.Sid;
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = is_dir ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = static_cast<LPWSTR>(user_sid);

    PACL acl = nullptr;
    if (SetEntriesInAclW(1, &ea, nullptr, &acl) != ERROR_SUCCESS || acl == nullptr) {
        return makeError(ErrorCode::Io, "cannot build private DACL");
    }
    std::wstring mutable_path = wpath;
    const DWORD rc = SetNamedSecurityInfoW(
        mutable_path.data(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    if (rc != ERROR_SUCCESS) {
        return makeError(ErrorCode::Io, "cannot apply private DACL");
    }
    return okStatus();
}

Status ensurePrivateDir0700(const std::filesystem::path& dir) {
    if (dir.empty()) return okStatus();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::wstring wdir = dir.wstring();
    const DWORD attrs = GetFileAttributesW(wdir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return makeError(ErrorCode::Io, "SSH host key directory is invalid or a reparse point");
    }
    return applyCurrentUserProtectedDacl(wdir, true);
}

Result<std::vector<uint8_t>> enforceAndReadPrivateKeyFile(const std::filesystem::path& fs_path) {
    const std::wstring wpath = fs_path.wstring();
    const DWORD attrs = GetFileAttributesW(wpath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return makeError(ErrorCode::Io, "SSH host key file must be a regular file, not a symlink/reparse point");
    }
    const Status acl_ok = applyCurrentUserProtectedDacl(wpath, false);
    if (!acl_ok.ok()) return acl_ok;

    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return makeError(ErrorCode::Io, "cannot open SSH host key file");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow > 16384) {
        CloseHandle(h);
        return makeError(ErrorCode::Io, "invalid SSH host key file attributes or size");
    }
    std::vector<uint8_t> out(info.nFileSizeLow);
    DWORD got = 0;
    const BOOL ok = out.empty() ? TRUE : ReadFile(h, out.data(), info.nFileSizeLow, &got, nullptr);
    CloseHandle(h);
    if (!ok || got != info.nFileSizeLow) {
        crypto::secureZero(out.data(), out.size());
        return makeError(ErrorCode::Io, "cannot read SSH host key file");
    }
    return out;
}

Status writeAtomicPrivateKeyFile(const std::filesystem::path& fs_path, crypto::ByteView bytes) {
    const std::filesystem::path tmp_path = fs_path.wstring() + L".tmp";
    const std::wstring wtmp = tmp_path.wstring();
    const std::wstring wdst = fs_path.wstring();
    (void)DeleteFileW(wtmp.c_str());

    HANDLE h = CreateFileW(wtmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return makeError(ErrorCode::Io, "cannot create temporary SSH host key file");
    }
    const Status acl_ok = applyCurrentUserProtectedDacl(wtmp, false);
    if (!acl_ok.ok()) {
        CloseHandle(h);
        (void)DeleteFileW(wtmp.c_str());
        return acl_ok;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != bytes.size()) {
        (void)DeleteFileW(wtmp.c_str());
        return makeError(ErrorCode::Io, "cannot write SSH host key file");
    }
    if (!MoveFileExW(wtmp.c_str(), wdst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        (void)DeleteFileW(wtmp.c_str());
        return makeError(ErrorCode::Io, "cannot atomically replace SSH host key file");
    }
    return applyCurrentUserProtectedDacl(wdst, false);
}

#else

Status ensurePrivateDir0700(const std::filesystem::path& dir) {
    if (dir.empty()) return okStatus();
    std::error_code ec;
    const std::filesystem::file_status pre = std::filesystem::symlink_status(dir, ec);
    if (pre.type() == std::filesystem::file_type::symlink) {
        return makeError(ErrorCode::Io, "SSH host key directory must not be a symlink");
    }
    if (pre.type() == std::filesystem::file_type::not_found) {
        const std::filesystem::path parent = dir.parent_path();
        if (!parent.empty() && !std::filesystem::exists(parent, ec)) {
            std::filesystem::create_directories(parent, ec);
            if (ec) return makeError(ErrorCode::Io, "cannot create parent directory: " + ec.message());
        }
        if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
            return makeError(ErrorCode::Io, "cannot create private directory");
        }
    }
    struct stat st{};
    if (::lstat(dir.c_str(), &st) != 0) {
        return makeError(ErrorCode::Io, "cannot stat SSH host key directory");
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return makeError(ErrorCode::Io, "SSH host key parent path is not a directory");
    }
    if (st.st_uid != ::geteuid()) {
        return makeError(ErrorCode::Io, "SSH host key directory is owned by another user");
    }
    if ((st.st_mode & 0077) != 0 || (st.st_mode & 0700) != 0700) {
        if (::chmod(dir.c_str(), 0700) != 0) {
            return makeError(ErrorCode::Io, "cannot enforce 0700 on SSH host key directory");
        }
    }
    return okStatus();
}

Result<std::vector<uint8_t>> enforceAndReadPrivateKeyFile(const std::filesystem::path& fs_path) {
    struct stat lst{};
    if (::lstat(fs_path.c_str(), &lst) != 0) {
        return makeError(ErrorCode::Io, "cannot lstat SSH host key file");
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        return makeError(ErrorCode::Io, "SSH host key file must be a regular file, not a symlink");
    }
    if (lst.st_uid != ::geteuid()) {
        return makeError(ErrorCode::Io, "SSH host key file is owned by another user");
    }
    int flags = O_RDONLY | O_CLOEXEC;
#if defined(O_NOFOLLOW)
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(fs_path.c_str(), flags);
    if (fd < 0) {
        return makeError(ErrorCode::Io, "cannot open SSH host key file");
    }
    struct FdGuard {
        int fd;
        ~FdGuard() { if (fd >= 0) ::close(fd); }
    } guard{fd};

    struct stat fst{};
    if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_uid != ::geteuid()) {
        return makeError(ErrorCode::Io, "SSH host key file validation failed");
    }
    if ((fst.st_mode & 0077) != 0 || (fst.st_mode & 0600) != 0600) {
        if (::fchmod(fd, 0600) != 0) {
            return makeError(ErrorCode::Io, "cannot enforce 0600 permissions on SSH host key file");
        }
    }
    if (fst.st_size < 0 || fst.st_size > 16384) {
        return makeError(ErrorCode::Format, "the SSH host key file has an invalid size");
    }
    std::vector<uint8_t> out(static_cast<size_t>(fst.st_size));
    size_t offset = 0;
    while (offset < out.size()) {
        const ssize_t n = ::read(fd, out.data() + offset, out.size() - offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::Io, "cannot read SSH host key file");
        }
        if (n == 0) break;
        offset += static_cast<size_t>(n);
    }
    out.resize(offset);
    return out;
}

Status writeAtomicPrivateKeyFile(const std::filesystem::path& fs_path, crypto::ByteView bytes) {
    const std::string tmp_path = fs_path.string() + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    (void)::unlink(tmp_path.c_str());
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
#if defined(O_NOFOLLOW)
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(tmp_path.c_str(), flags, 0600);
    if (fd < 0) {
        return makeError(ErrorCode::Io, "cannot create temporary SSH host key file");
    }
    if (::fchmod(fd, 0600) != 0) {
        ::close(fd);
        (void)::unlink(tmp_path.c_str());
        return makeError(ErrorCode::Io, "cannot set 0600 on temporary SSH host key file");
    }
    size_t offset = 0;
    while (offset < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + offset, bytes.size() - offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            (void)::unlink(tmp_path.c_str());
            return makeError(ErrorCode::Io, "cannot write temporary SSH host key file");
        }
        offset += static_cast<size_t>(n);
    }
    ::close(fd);
    if (::rename(tmp_path.c_str(), fs_path.c_str()) != 0) {
        (void)::unlink(tmp_path.c_str());
        return makeError(ErrorCode::Io, "cannot rename temporary SSH host key file into place");
    }
    return okStatus();
}

#endif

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

Result<HostKey> HostKey::loadOrCreateFile(const std::string& path) {
    if (path.empty()) {
        return makeError(ErrorCode::InvalidArgument, "SSH host key path must not be empty");
    }
    const std::filesystem::path fs_path = util::u8path(path);
    const Status dir_ok = ensurePrivateDir0700(fs_path.parent_path());
    if (!dir_ok.ok()) return dir_ok;

    std::error_code ec;
    const std::filesystem::file_status st = std::filesystem::symlink_status(fs_path, ec);
    if (st.type() == std::filesystem::file_type::symlink) {
        return makeError(ErrorCode::Io, "SSH host key file must not be a symlink");
    }
    if (ec && st.type() != std::filesystem::file_type::not_found) {
        return makeError(ErrorCode::Io, "cannot inspect SSH host key file: " + ec.message());
    }

    if (st.type() != std::filesystem::file_type::not_found) {
        Result<std::vector<uint8_t>> content = enforceAndReadPrivateKeyFile(fs_path);
        if (!content.ok()) return content.error();
        Result<HostKey> loaded = fromPrivateText(crypto::SecretBytes(crypto::ByteView(content.value())));
        crypto::secureZero(content.value().data(), content.value().size());
        if (!loaded.ok()) {
            return makeError(ErrorCode::Format, "the SSH host key in the profile is damaged (" + util::u8str(fs_path.filename()) + ")");
        }
        return loaded;
    }

    Result<HostKey> made = generate();
    if (!made.ok()) return made.error();
    const Status written = writeAtomicPrivateKeyFile(fs_path, made.value().privateText().view());
    if (!written.ok()) return written;
    return made;
}

}  // namespace ithaca::apssh::ssh
