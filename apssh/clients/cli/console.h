// @component apssh_cli
// @purpose   Mistni terminal programu apssh pro `shell` a spravu signalu SIGINT/SIGTERM (M-26): primy rezim (bez radkovani a ozveny), nouzova obnova termios pri signalu, neblokujici vstup, velikost, vystup, odpojeni `~.`.
// @depends   process
// @thread    main
#pragma once

#include <ithaca/process/pty_process.h>

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace apssh_cli {

// Nainstaluje obsluhu SIGINT / SIGTERM (a SIGHUP na POSIX, SetConsoleCtrlHandler na Windows) bez
// SA_RESTART, ktera v pripade aktivniho prepnuti terminalu nouzove vrati puvodni rezim (termios /
// ConsoleMode) a nastavi priznak ukonceni pro cisty uklid relaci a podprocesu (M-26).
void installSignalHandlers() noexcept;

// Cislo zachyceneho signalu ukonceni (0 = zadny; napr. SIGINT = 2, SIGTERM = 15).
int stopSignal() noexcept;

// RAII pojistka pro docasne vypnuti ozveny terminalu pri zadavani hesla (obnovi termios v
// destruktoru i nouzove pri SIGINT / SIGTERM).
class QuietTerminalGuard {
public:
    QuietTerminalGuard() noexcept;
    ~QuietTerminalGuard();
    QuietTerminalGuard(const QuietTerminalGuard&) = delete;
    QuietTerminalGuard& operator=(const QuietTerminalGuard&) = delete;

    bool active() const noexcept { return active_; }

private:
    bool active_ = false;
};

// Po dobu zivota objektu je terminal v primem rezimu (vstup i Ctrl+C jdou jako bajty); destruktor
// vrati puvodni nastaveni. Kdyz vstup neni terminal (roura, soubor), nic se neprepina.
class Console {
public:
    Console();
    ~Console();
    Console(const Console&) = delete;
    Console& operator=(const Console&) = delete;

    bool interactive() const noexcept;                 // vstupem je terminal
    ithaca::process::PtySize size() const;             // velikost okna (bez okna 80x24)
    void read(std::vector<uint8_t>& out);              // prida, co je prave k dispozici; neceka
    void write(std::span<const uint8_t> data);         // vystup terminalu na standardni vystup

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Odpojeni jako u ssh: `~.` na zacatku radku. `~~` posle jednu vlnovku.
class EscapeFilter {
public:
    // Projde vstup: co ma jit na cil, prida do `out`. false = uzivatel se odpojuje.
    bool feed(std::span<const uint8_t> in, std::vector<uint8_t>& out);

private:
    bool line_start_ = true;
    bool held_ = false;       // vlnovka na zacatku radku ceka na dalsi znak
};

}  // namespace apssh_cli
