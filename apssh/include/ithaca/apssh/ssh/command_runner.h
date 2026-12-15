// @component apssh_ssh
// @purpose   Port CommandRunner: spusteni prikazu `exec` na cili (stdout a stderr zvlast jako bajty, vstup, navratovy kod) a adapter, ktery prikaz preda shellu uctu.
// @depends   core, process
// @thread    worker
//
// Server SSH prikaz sam nevykonava - preda ho tomuto portu. Adapter shellCommandRunner() ho spusti
// jako podproces POD UCTEM, POD KTERYM BEZI PROGRAM (jiny ucet by chtel prava sluzby):
//   Windows  `pwsh`, je-li v PATH, jinak `powershell.exe`, s -NoLogo -NoProfile -NonInteractive
//            -Command; pred prikaz se vlozi nastaveni vystupu na UTF-8 a za nej predani navratoveho
//            kodu posledniho programu (PowerShell by jinak vratil jen 0 / 1).
//   Linux, macOS  shell uctu z databaze uzivatelu (jinak /bin/sh) s -c.
// Prikaz jde shellu cely jako jeden argument (text tak, jak ho poslal volajici). Roury, zadny
// terminal; pracovni slozka = domovska slozka uctu; cely strom procesu se pri konci ukonci
// (Job Object / skupina procesu, komponenta process).
// Vlakna: jeden bezici prikaz obsluhuje jedno vlakno (vlakno spojeni SSH); terminate() smi
// volat kdokoli. NENI RT-SAFE.
#pragma once

#include <ithaca/core/result.h>
#include <ithaca/process/process.h>
#include <ithaca/process/pty_process.h>

#include <memory>
#include <span>
#include <string>
#include <vector>

namespace ithaca::apssh::ssh {

// Bezici prikaz.
class RunningCommand {
public:
    virtual ~RunningCommand() = default;
    // Jedno kolo: ceka nejdele `timeout_ms` na vystup a preda ho `sink`. false = prikaz skoncil
    // a vystup je docteny (exitStatus() plati).
    virtual bool pump(process::IByteSink& sink, int timeout_ms) = 0;
    // Bajty na vstup prikazu. Chyba: Io (prikaz vstup zavrel nebo skoncil), Timeout (necte).
    virtual Status writeInput(std::span<const uint8_t> data) = 0;
    // Konec vstupu.
    virtual void closeInput() = 0;
    // Ukonci prikaz (cely strom procesu); dotazeni udela dalsi pump().
    virtual void terminate() = 0;
    // Navratovy kod (0-255; ukonceni signalem 128 + cislo signalu).
    virtual int exitStatus() const = 0;
};

// Bezici interaktivni shell na pseudoterminalu.
class RunningTerminal {
public:
    virtual ~RunningTerminal() = default;
    // Jako RunningCommand::pump; vystup terminalu je jeden proud (sink.onStdoutBytes).
    virtual bool pump(process::IByteSink& sink, int timeout_ms) = 0;
    // Zapise na vstup, co se prave vejde; vrati pocet bajtu. Chyba: Io.
    virtual Result<size_t> writeSome(std::span<const uint8_t> data) = 0;
    virtual void resize(process::PtySize size) = 0;
    virtual void terminate() = 0;
    virtual int  exitStatus() const = 0;
};

class CommandRunner {
public:
    virtual ~CommandRunner() = default;
    // Spusti prikaz. Chyba: NotFound (shell neni), Io.
    virtual Result<std::unique_ptr<RunningCommand>> start(const std::string& command) = 0;
    // Spusti interaktivni shell; `term` je hodnota TERM volajiciho. Chyby: Unsupported (spoustec
    // terminal neumi), NotFound, Io.
    virtual Result<std::unique_ptr<RunningTerminal>> startTerminal(const std::string& term, process::PtySize size) {
        (void)term;
        (void)size;
        return makeError(ErrorCode::Unsupported, "this runner has no terminal");
    }
};

// Adapter nad komponentou process: prikaz vykona shell uctu, pod kterym bezi program.
std::unique_ptr<CommandRunner> shellCommandRunner();
// Radka, kterou adapter spusti (args[0] = shell). Verejne kvuli testum a dokumentaci.
std::vector<std::string> shellCommandLine(const std::string& command);

}  // namespace ithaca::apssh::ssh
