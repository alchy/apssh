// @component apssh_local_ui
// @purpose   Pristup ke strance `apssh gui` vlozene pri prekladu (generovany local_ui_assets.cpp).
// @depends   -
// @thread    any
#include <ithaca/apssh/local_ui/apssh_page.h>

namespace ithaca::apssh::local_ui {

namespace detail {
// Generovany zdroj (cmake/ApLocalUiAssets.cmake) ze souboru clients/web_local/static/ (NAMESPACE ithaca::apssh::local_ui::detail).
extern const Asset  kAssets[];
extern const size_t kAssetCount;
}  // namespace detail

std::span<const Asset> apsshPage() noexcept { return {detail::kAssets, detail::kAssetCount}; }

const Asset* findAsset(std::string_view path) noexcept {
    for (const Asset& asset : apsshPage()) {
        if (path == asset.path) return &asset;
    }
    return nullptr;
}

}  // namespace ithaca::apssh::local_ui
