package com.autumnpartials.apchat.design

import android.content.Context
import android.content.res.Configuration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import java.util.Locale

enum class APAppLanguage(val code: String, val label: String) {
    CS("cs", "Čeština"),
    EN("en", "English");

    companion object {
        fun fromCode(raw: String): APAppLanguage =
            if (raw.equals("en", ignoreCase = true)) EN else CS
    }
}

fun createLocalizedAppContext(base: Context, language: APAppLanguage): Context {
    val locale = Locale.forLanguageTag(language.code)
    val config = Configuration(base.resources.configuration)
    config.setLocale(locale)
    return base.createConfigurationContext(config)
}

@Composable
fun APLocalizedContainer(
    language: APAppLanguage,
    content: @Composable () -> Unit
) {
    val base = LocalContext.current
    val localized = remember(base, language) {
        createLocalizedAppContext(base, language)
    }
    CompositionLocalProvider(
        LocalContext provides localized,
        LocalConfiguration provides localized.resources.configuration,
        content = content
    )
}
