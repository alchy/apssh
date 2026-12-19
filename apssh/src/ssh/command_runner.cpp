// @component apssh_ssh
// @purpose   Adapter portu CommandRunner: prikaz `exec` vykona shell uctu jako podproces (komponenta process), vystup jako surove bajty.
// @depends   util
// @thread    worker
#include <ithaca/apssh/ssh/command_runner.h>

#include <ithaca/util/utf8_path.h>

#include <cstdlib>
#include <filesystem>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <pwd.h>
#  include <unistd.h>
#endif

namespace ithaca::apssh::ssh {

namespace {

#if defined(_WIN32)
std::string narrow(const wchar_t* wide) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) return {};
    std::string text(static_cast<size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, text.data(), size, nullptr, nullptr);
    return text;
}

// Plna absolutni cesta k programu v PATH (nebo prazdne, kdyz nenalezeno).
std::string findInPath(const wchar_t* program) {
    const DWORD needed = SearchPathW(nullptr, program, nullptr, 0, nullptr, nullptr);
    if (needed == 0) return {};
    std::wstring buffer(needed, L'\0');
    const DWORD  written = SearchPathW(nullptr, program, nullptr, needed, buffer.data(), nullptr);
    if (written == 0 || written >= needed) return {};
    buffer.resize(written);
    return narrow(buffer.c_str());
}

// Preferuje plnou absolutni cestu k pwsh.exe / powershell.exe ze SearchPathW.
std::string findPowerShell() {
    if (std::string pwsh = findInPath(L"pwsh.exe"); !pwsh.empty()) return pwsh;
    if (std::string ps = findInPath(L"powershell.exe"); !ps.empty()) return ps;
    return "powershell.exe";
}

// Base64 (RFC 4648, s vyplni) - text prikazu do obalu PowerShellu.
std::string base64(const std::string& text) {
    static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string       out;
    out.reserve((text.size() + 2) / 3 * 4);
    for (size_t at = 0; at < text.size(); at += 3) {
        const size_t   left = text.size() - at;
        const uint32_t block = (static_cast<uint32_t>(static_cast<uint8_t>(text[at])) << 16) |
                               (left > 1 ? static_cast<uint32_t>(static_cast<uint8_t>(text[at + 1])) << 8 : 0u) |
                               (left > 2 ? static_cast<uint32_t>(static_cast<uint8_t>(text[at + 2])) : 0u);
        out.push_back(kAlphabet[(block >> 18) & 63]);
        out.push_back(kAlphabet[(block >> 12) & 63]);
        out.push_back(left > 1 ? kAlphabet[(block >> 6) & 63] : '=');
        out.push_back(left > 2 ? kAlphabet[block & 63] : '=');
    }
    return out;
}

std::string homeDirectory() {
    wchar_t buffer[32768];
    const DWORD size = GetEnvironmentVariableW(L"USERPROFILE", buffer, 32768);
    return size > 0 && size < 32768 ? narrow(buffer) : std::string();
}
#else
// Zaznam uctu procesu: shell a domovska slozka.
void accountEntry(std::string& shell, std::string& home) {
    std::vector<char> buffer(4096);
    passwd  entry{};
    passwd* found = nullptr;
    if (getpwuid_r(geteuid(), &entry, buffer.data(), buffer.size(), &found) == 0 && found != nullptr) {
        if (found->pw_shell != nullptr) shell = found->pw_shell;
        if (found->pw_dir != nullptr) home = found->pw_dir;
    }
}
#endif

class ProcessCommand final : public RunningCommand {
public:
    Status start(const std::string& command) {
        process::ProcessSpec spec;
        spec.args = shellCommandLine(command);
        spec.open_stdin = true;
        spec.kill_grace_ms = 2000;
        std::string home;
#if defined(_WIN32)
        home = homeDirectory();
#else
        std::string shell;
        accountEntry(shell, home);
#endif
        std::error_code ignored;
        if (!home.empty() && std::filesystem::is_directory(util::u8path(home), ignored)) spec.working_dir = home;
        return process_.start(spec);
    }

    bool pump(process::IByteSink& sink, int timeout_ms) override { return process_.pumpBytes(&sink, timeout_ms); }
    Status writeInput(std::span<const uint8_t> data) override { return process_.write(data); }
    void   closeInput() override { process_.closeStdin(); }
    void   terminate() override { process_.terminate(); }
    int    exitStatus() const override {
        const process::ProcessExit exit = process_.exitInfo();
        // Kod prikazu jako u ssh: 0-255. Windows vraci 32 bitu (pady 0xC000...): vse mimo rozsah = 255.
        if (exit.code < 0 || exit.code > 255) return 255;
        return exit.code;
    }

private:
    process::Process process_;
};

// Hodnota TERM od volajiciho: jen bezne znaky, jinak vychozi.
std::string safeTerm(const std::string& term) {
    const bool plain = !term.empty() && term.size() <= 64 &&
                       term.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-") == std::string::npos;
    return plain ? term : "xterm-256color";
}

class ShellTerminal final : public RunningTerminal {
public:
    Status start(const std::string& term, process::PtySize size) {
        process::PtySpec spec;
        spec.size = size;
        spec.env = {{"TERM", safeTerm(term)}};
        std::string home;
#if defined(_WIN32)
        home = homeDirectory();
        spec.args = {findPowerShell(), "-NoLogo"};
#else
        std::string shell;
        accountEntry(shell, home);
        if (shell.empty() || access(shell.c_str(), X_OK) != 0) shell = "/bin/sh";
        spec.args = {shell, "-l"};   // prihlasovaci shell jako u ssh
#endif
        std::error_code ignored;
        if (!home.empty() && std::filesystem::is_directory(util::u8path(home), ignored)) spec.working_dir = home;
        return terminal_.start(spec);
    }

    bool pump(process::IByteSink& sink, int timeout_ms) override { return terminal_.pump(&sink, timeout_ms); }
    Result<size_t> writeSome(std::span<const uint8_t> data) override { return terminal_.writeSome(data); }
    void resize(process::PtySize size) override { (void)terminal_.resize(size); }
    void terminate() override { terminal_.terminate(); }
    int  exitStatus() const override {
        const int code = terminal_.exitCode();
        return code < 0 || code > 255 ? 255 : code;
    }

private:
    process::PtyProcess terminal_;
};

class ShellRunner final : public CommandRunner {
public:
    Result<std::unique_ptr<RunningTerminal>> startTerminal(const std::string& term, process::PtySize size) override {
        auto         running = std::make_unique<ShellTerminal>();
        const Status started = running->start(term, size);
        if (!started.ok()) return started;
        return std::unique_ptr<RunningTerminal>(std::move(running));
    }

    Result<std::unique_ptr<RunningCommand>> start(const std::string& command) override {
        auto         running = std::make_unique<ProcessCommand>();
        const Status started = running->start(command);
        if (!started.ok()) return started;
        return std::unique_ptr<RunningCommand>(std::move(running));
    }
};

}  // namespace

std::vector<std::string> shellCommandLine(const std::string& command) {
#if defined(_WIN32)
    // Vystup v UTF-8 bez BOM; za prikazem navratovy kod posledniho programu (jinak PowerShell
    // vraci jen 0 / 1). Prikaz se do obalu vklada jako base64 a vykona se jako vlastni blok
    // skriptu: chybove hlasky PowerShellu pak ukazuji jen text prikazu, nikdy obal. Chybu syntaxe
    // prikazu obal zachyti predem a vypise jen jeji text. Zaver s navratovym kodem je poslednim
    // radkem bloku (za prikazem, aby mu nevadil komentar na konci) - musi bezet ve stejnem bloku
    // jako prikaz, jinak by $? nepatrilo poslednimu prikazu.
    const std::string script =
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; "
        "$apsshCommand = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" +
        base64(command) +
        "')); "
        "try { $null = [scriptblock]::Create($apsshCommand) } catch { "
        "$apsshError = $_.Exception; if ($apsshError.InnerException) { $apsshError = $apsshError.InnerException }; "
        "[Console]::Error.WriteLine($apsshError.Message); exit 1 }; "
        ". ([scriptblock]::Create($apsshCommand + [char]10 + 'if (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE }; exit 1 }; exit 0'))";
    return {findPowerShell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script};
#else
    std::string shell;
    std::string home;
    accountEntry(shell, home);
    if (shell.empty() || access(shell.c_str(), X_OK) != 0) shell = "/bin/sh";
    return {shell, "-c", command};
#endif
}

std::unique_ptr<CommandRunner> shellCommandRunner() { return std::make_unique<ShellRunner>(); }

}  // namespace ithaca::apssh::ssh
