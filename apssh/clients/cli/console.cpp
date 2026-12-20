// @component apssh_cli
// @purpose   Mistni terminal programu apssh a cista obsluha signalu SIGINT/SIGTERM (M-26): Windows konzole (VT vstup i vystup) a POSIX termios s async-signal-safe nouzovou obnovou.
// @depends   process
// @thread    main
#include "console.h"
#include <ithaca/process/pty_process.h>

#include <atomic>
#include <csignal>
#include <cstdio>

#if defined(_WIN32)
#  include <fcntl.h>
#  include <io.h>
#  include <windows.h>
#else
#  include <poll.h>
#  include <sys/ioctl.h>
#  include <termios.h>
#  include <unistd.h>
#endif

namespace apssh_cli {

namespace {

volatile std::sig_atomic_t g_stop_signal = 0;

#if defined(_WIN32)

std::atomic<bool>  g_win_input_saved{false};
std::atomic<DWORD> g_win_input_mode{0};
std::atomic<bool>  g_win_output_saved{false};
std::atomic<DWORD> g_win_output_mode{0};
std::atomic<UINT>  g_win_output_cp{0};

void emergencyRestoreConsole() noexcept {
    if (g_win_input_saved.load(std::memory_order_acquire)) {
        SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), g_win_input_mode.load(std::memory_order_relaxed));
    }
    if (g_win_output_saved.load(std::memory_order_acquire)) {
        SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), g_win_output_mode.load(std::memory_order_relaxed));
        const UINT cp = g_win_output_cp.load(std::memory_order_relaxed);
        if (cp != 0) SetConsoleOutputCP(cp);
    }
}

BOOL WINAPI onConsoleCtrl(DWORD ctrl_type) noexcept {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
            g_stop_signal = SIGINT;
            emergencyRestoreConsole();
            return TRUE;
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            g_stop_signal = SIGTERM;
            emergencyRestoreConsole();
            return TRUE;
        default:
            return FALSE;
    }
}

void onCrtSignal(int sig) noexcept {
    if (g_stop_signal == 0) g_stop_signal = sig;
    emergencyRestoreConsole();
}

#else

termios                    g_emergency_termios{};
volatile std::sig_atomic_t g_emergency_termios_valid = 0;

void registerEmergencyTermios(const termios& saved) noexcept {
    g_emergency_termios = saved;
    std::atomic_signal_fence(std::memory_order_release);
    g_emergency_termios_valid = 1;
}

void unregisterEmergencyTermios() noexcept {
    g_emergency_termios_valid = 0;
    std::atomic_signal_fence(std::memory_order_release);
}

void onPosixSignal(int sig) noexcept {
    if (g_stop_signal == 0) {
        g_stop_signal = sig;
    }
    if (g_emergency_termios_valid != 0) {
        // tcsetattr je async-signal-safe dle POSIX.1-2008.
        (void)tcsetattr(STDIN_FILENO, TCSADRAIN, &g_emergency_termios);
    }
}

#endif

}  // namespace

void installSignalHandlers() noexcept {
    g_stop_signal = 0;
#if defined(_WIN32)
    (void)SetConsoleCtrlHandler(&onConsoleCtrl, TRUE);
    (void)std::signal(SIGINT, &onCrtSignal);
    (void)std::signal(SIGTERM, &onCrtSignal);
#else
    struct sigaction sa{};
    sa.sa_handler = &onPosixSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;   // bez SA_RESTART: blokujici read/poll se okamzite probudi s EINTR
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGHUP, &sa, nullptr);

    struct sigaction ignore_pipe{};
    ignore_pipe.sa_handler = SIG_IGN;
    sigemptyset(&ignore_pipe.sa_mask);
    ignore_pipe.sa_flags = 0;
    (void)sigaction(SIGPIPE, &ignore_pipe, nullptr);
#endif
}

int stopSignal() noexcept {
    return static_cast<int>(g_stop_signal);
}

#if defined(_WIN32)

QuietTerminalGuard::QuietTerminalGuard() noexcept {
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD        mode = 0;
    if (input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0) {
        g_win_input_mode.store(mode, std::memory_order_relaxed);
        g_win_input_saved.store(true, std::memory_order_release);
        if (SetConsoleMode(input, (mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT)) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) != 0) {
            active_ = true;
        } else {
            g_win_input_saved.store(false, std::memory_order_release);
        }
    }
}

QuietTerminalGuard::~QuietTerminalGuard() {
    if (active_) {
        SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), g_win_input_mode.load(std::memory_order_relaxed));
        g_win_input_saved.store(false, std::memory_order_release);
    }
}

struct Console::Impl {
    HANDLE  input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE  output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD   input_mode = 0;
    DWORD   output_mode = 0;
    UINT    output_page = 0;
    bool    input_console = false;
    bool    output_console = false;
    wchar_t high = 0;          // prvni polovina dvojice UTF-16
    bool    ended = false;     // roura na vstupu skoncila

    void append(wchar_t unit, std::vector<uint8_t>& out) {
        if (unit >= 0xD800 && unit <= 0xDBFF) {
            high = unit;
            return;
        }
        wchar_t text[2] = {unit, 0};
        int     length = 1;
        if (unit >= 0xDC00 && unit <= 0xDFFF && high != 0) {
            text[0] = high;
            text[1] = unit;
            length = 2;
        }
        high = 0;
        char      bytes[8];
        const int count = WideCharToMultiByte(CP_UTF8, 0, text, length, bytes, sizeof(bytes), nullptr, nullptr);
        out.insert(out.end(), bytes, bytes + count);
    }
};

Console::Console() : impl_(std::make_unique<Impl>()) {
    Impl& impl = *impl_;
    impl.input_console = GetConsoleMode(impl.input, &impl.input_mode) != 0;
    impl.output_console = GetConsoleMode(impl.output, &impl.output_mode) != 0;
    if (impl.input_console) {
        g_win_input_mode.store(impl.input_mode, std::memory_order_relaxed);
        g_win_input_saved.store(true, std::memory_order_release);
        SetConsoleMode(impl.input, ENABLE_VIRTUAL_TERMINAL_INPUT);
    }
    if (impl.output_console) {
        impl.output_page = GetConsoleOutputCP();
        g_win_output_mode.store(impl.output_mode, std::memory_order_relaxed);
        g_win_output_cp.store(impl.output_page, std::memory_order_relaxed);
        g_win_output_saved.store(true, std::memory_order_release);
        SetConsoleMode(impl.output, impl.output_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
        SetConsoleOutputCP(CP_UTF8);
    } else {
        (void)_setmode(_fileno(stdout), _O_BINARY);
    }
}

Console::~Console() {
    Impl& impl = *impl_;
    std::fflush(stdout);
    if (impl.input_console) {
        SetConsoleMode(impl.input, impl.input_mode);
        g_win_input_saved.store(false, std::memory_order_release);
    }
    if (impl.output_console) {
        SetConsoleMode(impl.output, impl.output_mode);
        SetConsoleOutputCP(impl.output_page);
        g_win_output_saved.store(false, std::memory_order_release);
    }
}

bool Console::interactive() const noexcept { return impl_->input_console; }

ithaca::process::PtySize Console::size() const {
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (!impl_->output_console || GetConsoleScreenBufferInfo(impl_->output, &info) == 0) return {};
    return {static_cast<uint16_t>(info.srWindow.Right - info.srWindow.Left + 1),
            static_cast<uint16_t>(info.srWindow.Bottom - info.srWindow.Top + 1)};
}

void Console::read(std::vector<uint8_t>& out) {
    if (stopSignal() != 0) return;
    Impl& impl = *impl_;
    if (!impl.input_console) {
        DWORD available = 0;
        if (impl.ended) return;
        if (!PeekNamedPipe(impl.input, nullptr, 0, nullptr, &available, nullptr)) {
            // Neni to roura (soubor, NUL) nebo uz skoncila.
            if (GetFileType(impl.input) != FILE_TYPE_DISK) {
                impl.ended = true;
                return;
            }
            available = 4096;
        }
        if (available == 0) return;
        uint8_t buffer[4096];
        DWORD   count = 0;
        if (!ReadFile(impl.input, buffer, available < sizeof(buffer) ? available : sizeof(buffer), &count, nullptr) || count == 0) {
            impl.ended = true;
            return;
        }
        out.insert(out.end(), buffer, buffer + count);
        return;
    }
    DWORD pending = 0;
    while (GetNumberOfConsoleInputEvents(impl.input, &pending) != 0 && pending > 0 && out.size() < 4096) {
        INPUT_RECORD record{};
        DWORD        count = 0;
        if (ReadConsoleInputW(impl.input, &record, 1, &count) == 0 || count == 0) break;
        if (record.EventType != KEY_EVENT) continue;
        const KEY_EVENT_RECORD& key = record.Event.KeyEvent;
        const wchar_t           unit = key.uChar.UnicodeChar;
        // Znak pri stisku; pri uvolneni Alt prijde znak zadany kodem (i vlozeny text).
        const bool typed = key.bKeyDown != 0 ? unit != 0 : (key.wVirtualKeyCode == VK_MENU && unit != 0);
        const bool nul = key.bKeyDown != 0 && unit == 0 && key.wVirtualKeyCode == VK_SPACE &&
                         (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
        if (nul) out.push_back(0);
        if (!typed) continue;
        for (WORD repeat = 0; repeat < (key.wRepeatCount == 0 ? 1 : key.wRepeatCount); ++repeat) impl.append(unit, out);
    }
}

#else

QuietTerminalGuard::QuietTerminalGuard() noexcept {
    termios saved{};
    if (isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &saved) == 0) {
        registerEmergencyTermios(saved);
        termios quiet = saved;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) == 0) {
            active_ = true;
        } else {
            unregisterEmergencyTermios();
        }
    }
}

QuietTerminalGuard::~QuietTerminalGuard() {
    if (active_) {
        const termios restore = g_emergency_termios;
        unregisterEmergencyTermios();
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &restore);
    }
}

struct Console::Impl {
    termios saved{};
    bool    terminal = false;
    bool    ended = false;
};

Console::Console() : impl_(std::make_unique<Impl>()) {
    Impl& impl = *impl_;
    impl.terminal = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &impl.saved) == 0;
    if (impl.terminal) {
        registerEmergencyTermios(impl.saved);
        termios raw = impl.saved;
        cfmakeraw(&raw);
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
}

Console::~Console() {
    std::fflush(stdout);
    if (impl_->terminal) {
        unregisterEmergencyTermios();
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &impl_->saved);
    }
}

bool Console::interactive() const noexcept { return impl_->terminal; }

ithaca::process::PtySize Console::size() const {
    winsize value{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &value) != 0 || value.ws_col == 0 || value.ws_row == 0) return {};
    return {value.ws_col, value.ws_row};
}

void Console::read(std::vector<uint8_t>& out) {
    if (impl_->ended || stopSignal() != 0) return;
    pollfd fd{STDIN_FILENO, POLLIN, 0};
    if (poll(&fd, 1, 0) <= 0) return;
    uint8_t       buffer[4096];
    const ssize_t count = ::read(STDIN_FILENO, buffer, sizeof(buffer));
    if (count > 0) out.insert(out.end(), buffer, buffer + count);
    else if (count == 0) impl_->ended = true;
}

#endif

void Console::write(std::span<const uint8_t> data) {
    (void)std::fwrite(data.data(), 1, data.size(), stdout);
    (void)std::fflush(stdout);
}

bool EscapeFilter::feed(std::span<const uint8_t> in, std::vector<uint8_t>& out) {
    for (const uint8_t byte : in) {
        if (held_) {
            held_ = false;
            if (byte == '.') return false;
            if (byte != '~') out.push_back('~');
        } else if (line_start_ && byte == '~') {
            held_ = true;
            line_start_ = false;
            continue;
        }
        out.push_back(byte);
        line_start_ = byte == '\r' || byte == '\n';
    }
    return true;
}

}  // namespace apssh_cli
