// @component apssh_cli
// @purpose   Mistni terminal programu apssh: Windows konzole (VT vstup i vystup) a POSIX termios; u roury a souboru jen cteni a zapis.
// @depends   process
// @thread    main
#include "console.h"
#include <ithaca/process/pty_process.h>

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

#if defined(_WIN32)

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
    if (impl.input_console) SetConsoleMode(impl.input, ENABLE_VIRTUAL_TERMINAL_INPUT);
    if (impl.output_console) {
        SetConsoleMode(impl.output, impl.output_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
        impl.output_page = GetConsoleOutputCP();
        SetConsoleOutputCP(CP_UTF8);
    } else {
        (void)_setmode(_fileno(stdout), _O_BINARY);
    }
}

Console::~Console() {
    Impl& impl = *impl_;
    std::fflush(stdout);
    if (impl.input_console) SetConsoleMode(impl.input, impl.input_mode);
    if (impl.output_console) {
        SetConsoleMode(impl.output, impl.output_mode);
        SetConsoleOutputCP(impl.output_page);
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

struct Console::Impl {
    termios saved{};
    bool    terminal = false;
    bool    ended = false;
};

Console::Console() : impl_(std::make_unique<Impl>()) {
    Impl& impl = *impl_;
    impl.terminal = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &impl.saved) == 0;
    if (impl.terminal) {
        termios raw = impl.saved;
        cfmakeraw(&raw);
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
}

Console::~Console() {
    std::fflush(stdout);
    if (impl_->terminal) (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &impl_->saved);
}

bool Console::interactive() const noexcept { return impl_->terminal; }

ithaca::process::PtySize Console::size() const {
    winsize value{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &value) != 0 || value.ws_col == 0 || value.ws_row == 0) return {};
    return {value.ws_col, value.ws_row};
}

void Console::read(std::vector<uint8_t>& out) {
    if (impl_->ended) return;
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
