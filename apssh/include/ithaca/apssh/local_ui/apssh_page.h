// @component apssh_local_ui
// @purpose   Stranka `apssh gui` vlozena do programu (index.html, app.css, app.js ze src/apssh/local_ui/static) pro LocalUi::Options::assets.
// @depends   apssh_local_web
// @thread    any
#pragma once

#include <ithaca/apssh/local_ui/local_ui.h>

#include <span>
#include <string_view>

namespace ithaca::apssh::local_ui {

// Soubory stranky apssh gui. Vlakno: libovolne, RT-SAFE.
std::span<const Asset> apsshPage() noexcept;
// Soubor stranky podle cesty pozadavku; nullptr = neni. Vlakno: libovolne.
const Asset* findAsset(std::string_view path) noexcept;

}  // namespace ithaca::apssh::local_ui
