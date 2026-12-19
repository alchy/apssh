package com.autumnpartials.apchat.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APChatUiState
import com.autumnpartials.apchat.bridge.APContact
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APBottomActionDock
import com.autumnpartials.apchat.design.APDockAction
import com.autumnpartials.apchat.design.APDockLayout
import com.autumnpartials.apchat.design.APEnclaveCard
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APListCardRow
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.APReadOnlyFieldCard
import com.autumnpartials.apchat.design.APSearchHeader
import com.autumnpartials.apchat.design.LocalAPColors

@Composable
fun ContactsScreen(
    state: APChatUiState,
    onUpsertContact: (APContact) -> Unit,
    onRemoveContact: (String) -> Unit,
    onCreateGroup: (String, List<String>) -> Unit,
    onOpenChatWithContact: (APContact) -> Unit,
    onCopyText: (String) -> Unit,
    onSecureScreenChanged: (Boolean) -> Unit
) {
    val colors = LocalAPColors.current
    var searchQuery by remember { mutableStateOf("") }
    var selectedContactId by remember { mutableStateOf<String?>(null) }
    var isEditing by remember { mutableStateOf(false) }
    var showAddContactModal by remember { mutableStateOf(false) }
    var showNewGroupModal by remember { mutableStateOf(false) }
    var showQrVerifyModal by remember { mutableStateOf(false) }
    var confirmRemoveContact by remember { mutableStateOf<APContact?>(null) }

    val selectedContact = state.contacts.find { it.id == selectedContactId }

    // Aktivuje FLAG_SECURE pri otevrenem QR parovani / overeni klice
    DisposableEffect(showQrVerifyModal) {
        onSecureScreenChanged(showQrVerifyModal)
        onDispose {
            if (showQrVerifyModal) {
                onSecureScreenChanged(false)
            }
        }
    }

    if (selectedContact != null) {
        ContactDetailView(
            contact = selectedContact,
            globalInvisible = state.visibility.isInvisible,
            isEditing = isEditing,
            onBack = {
                isEditing = false
                selectedContactId = null
            },
            onStartEdit = { isEditing = true },
            onCancelEdit = { isEditing = false },
            onSaveEdit = { updated ->
                onUpsertContact(updated)
                isEditing = false
            },
            onCopy = onCopyText,
            onOpenQrVerify = { showQrVerifyModal = true },
            onWriteMessage = { onOpenChatWithContact(selectedContact) },
            onRequestRemove = { confirmRemoveContact = selectedContact },
            onToggleBlock = {
                onUpsertContact(selectedContact.copy(isBlocked = !selectedContact.isBlocked))
            },
            onToggleVisibility = { visible ->
                onUpsertContact(selectedContact.copy(visibleToContact = visible))
            }
        )
    } else {
        Column(modifier = Modifier.fillMaxSize()) {
            APSearchHeader(
                query = searchQuery,
                onQueryChange = { searchQuery = it },
                placeholder = "Hledat kontakty…"
            )

            val filtered = remember(state.contacts, searchQuery) {
                if (searchQuery.isBlank()) {
                    state.contacts
                } else {
                    val q = searchQuery.trim().lowercase()
                    state.contacts.filter {
                        it.displayName.lowercase().contains(q) ||
                            it.nickname.lowercase().contains(q) ||
                            it.company.lowercase().contains(q)
                    }
                }
            }

            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filtered, key = { it.id }) { contact ->
                    APListCardRow(
                        avatarInitials = contact.displayName.split(" ")
                            .mapNotNull { it.firstOrNull()?.toString() }
                            .joinToString(""),
                        presence = contact.presence,
                        title = contact.displayName,
                        inlineTag = contact.company.ifBlank { null },
                        subtitle = contact.nickname,
                        lastSeen = contact.lastSeen,
                        onClick = { selectedContactId = contact.id }
                    )
                }
            }

            // DRY specifikace: nezvyraznene `+ Nova skupina` NAD hlavnim `+ Pridat novy kontakt`
            APBottomActionDock(
                secondaryAction = APDockAction(
                    label = "+ Nová skupina",
                    onClick = { showNewGroupModal = true }
                ),
                primaryAction = APDockAction(
                    label = "+ Přidat nový kontakt",
                    onClick = { showAddContactModal = true }
                ),
                layout = APDockLayout.Stack2
            )
        }
    }

    if (showAddContactModal) {
        var name by remember { mutableStateOf("") }
        var nick by remember { mutableStateOf("") }
        var company by remember { mutableStateOf("") }
        APInFrameModal(
            title = "Přidat nový kontakt",
            onDismiss = { showAddContactModal = false },
            confirmLabel = "Přidat",
            onConfirm = {
                if (name.isNotBlank()) {
                    onUpsertContact(
                        APContact(
                            id = "c-${System.currentTimeMillis()}",
                            displayName = name.trim(),
                            nickname = nick.trim(),
                            company = company.trim()
                        )
                    )
                    showAddContactModal = false
                }
            }
        ) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Jméno") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = nick,
                onValueChange = { nick = it },
                label = { Text("Přezdívka") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = company,
                onValueChange = { company = it },
                label = { Text("Firma (volitelné)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
    }

    if (showNewGroupModal) {
        var groupName by remember { mutableStateOf("") }
        APInFrameModal(
            title = "Nová skupina (max 32 členů)",
            onDismiss = { showNewGroupModal = false },
            confirmLabel = "Vytvořit",
            onConfirm = {
                onCreateGroup(groupName.trim(), state.contacts.take(3).map { it.id })
                showNewGroupModal = false
            }
        ) {
            OutlinedTextField(
                value = groupName,
                onValueChange = { groupName = it },
                label = { Text("Název skupiny") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = "Skupina podporuje 100 % funkcí 1:1 chatu: budíky, sdílené scratch-pady i přílohy.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }

    if (confirmRemoveContact != null) {
        val target = confirmRemoveContact!!
        APInFrameModal(
            title = "Opravdu odebrat kontakt?",
            onDismiss = { confirmRemoveContact = null },
            confirmLabel = "Odebrat",
            isDestructive = true,
            onConfirm = {
                onRemoveContact(target.id)
                confirmRemoveContact = null
                selectedContactId = null
            }
        ) {
            Text(
                text = "Kontakt ${target.displayName} bude odebrán z lokálního adresáře.",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }

    if (showQrVerifyModal && selectedContact != null) {
        var qrTab by remember { mutableStateOf("my") }
        APInFrameModal(
            title = "QR párování & bezpečnostní kód",
            onDismiss = { showQrVerifyModal = false }
        ) {
            // Plynula casova lista bez ciselneho counteru
            LinearProgressIndicator(
                progress = { 0.72f },
                color = colors.accent,
                trackColor = colors.bgSubtle,
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                APActionPillButton(
                    label = if (qrTab == "my") "● Můj QR" else "Můj QR",
                    onClick = { qrTab = "my" },
                    modifier = Modifier.weight(1f)
                )
                APActionPillButton(
                    label = if (qrTab == "scan") "● Naskenovat QR" else "Naskenovat QR",
                    onClick = { qrTab = "scan" },
                    modifier = Modifier.weight(1f)
                )
            }
            APEnclaveCard(
                primaryTitle = "Crockford Base32 fallback (41 znaků)",
                secondarySubtitle = "FLAG_SECURE aktivní · 256-bit bezpečnostní kód",
                monoValue = "7F83-B165"
            ) {
                Text(
                    text = "Base32: 7J4M8-K2P9Q-R5T6V-W8X9Y-Z2A3B-C4D5E-F6G7H-8",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "64-hex: ${selectedContact.safetyCode64Hex.ifBlank { "0".repeat(64) }}",
                    color = colors.textMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                OutlinedButton(
                    onClick = { },
                    modifier = Modifier.weight(1f).heightIn(min = 40.dp)
                ) { Text("Obnovit", fontSize = 12.sp) }
                OutlinedButton(
                    onClick = { showQrVerifyModal = false },
                    modifier = Modifier.weight(1f).heightIn(min = 40.dp)
                ) { Text("Zrušit", fontSize = 12.sp) }
                Button(
                    onClick = {
                        onUpsertContact(selectedContact.copy(keyVerified = true))
                        showQrVerifyModal = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent),
                    modifier = Modifier.weight(1f).heightIn(min = 40.dp)
                ) { Text("Potvrdit", fontSize = 12.sp) }
            }
        }
    }
}

@Composable
private fun ContactDetailView(
    contact: APContact,
    globalInvisible: Boolean,
    isEditing: Boolean,
    onBack: () -> Unit,
    onStartEdit: () -> Unit,
    onCancelEdit: () -> Unit,
    onSaveEdit: (APContact) -> Unit,
    onCopy: (String) -> Unit,
    onOpenQrVerify: () -> Unit,
    onWriteMessage: () -> Unit,
    onRequestRemove: () -> Unit,
    onToggleBlock: () -> Unit,
    onToggleVisibility: (Boolean) -> Unit
) {
    val colors = LocalAPColors.current
    var draftName by remember(contact, isEditing) { mutableStateOf(contact.displayName) }
    var draftNick by remember(contact, isEditing) { mutableStateOf(contact.nickname) }
    var draftCompany by remember(contact, isEditing) { mutableStateOf(contact.company) }
    var draftEmail by remember(contact, isEditing) { mutableStateOf(contact.email) }
    var draftPhone by remember(contact, isEditing) { mutableStateOf(contact.phone) }
    var draftAttrs by remember(contact, isEditing) { mutableStateOf(contact.customAttributes) }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            APNavPillButton(
                label = if (isEditing) "Zrušit" else "Kontakty",
                onClick = if (isEditing) onCancelEdit else onBack,
                showBackChevron = !isEditing
            )
            if (isEditing) {
                APActionPillButton(
                    label = "Uložit",
                    onClick = {
                        onSaveEdit(
                            contact.copy(
                                displayName = draftName.trim().ifBlank { contact.displayName },
                                nickname = draftNick.trim(),
                                company = draftCompany.trim(),
                                email = draftEmail.trim(),
                                phone = draftPhone.trim(),
                                customAttributes = draftAttrs
                            )
                        )
                    }
                )
            } else {
                APActionPillButton(label = "Upravit", onClick = onStartEdit)
            }
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (isEditing) {
                item {
                    OutlinedTextField(
                        value = draftName,
                        onValueChange = { draftName = it },
                        label = { Text("Jméno") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                item {
                    OutlinedTextField(
                        value = draftNick,
                        onValueChange = { draftNick = it },
                        label = { Text("Přezdívka") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                item {
                    OutlinedTextField(
                        value = draftCompany,
                        onValueChange = { draftCompany = it },
                        label = { Text("Firma") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                item {
                    OutlinedTextField(
                        value = draftEmail,
                        onValueChange = { draftEmail = it },
                        label = { Text("E-mail") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                item {
                    OutlinedTextField(
                        value = draftPhone,
                        onValueChange = { draftPhone = it },
                        label = { Text("Telefon") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                items(draftAttrs.entries.toList()) { (k, v) ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        // Destruktivni akce smazani vlastniho atributu VZDY vlevo
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = colors.statusDangerBg,
                            border = BorderStroke(1.dp, colors.statusDangerBorder),
                            modifier = Modifier.clickable {
                                draftAttrs = draftAttrs - k
                            }
                        ) {
                            Text("🗑", modifier = Modifier.padding(10.dp))
                        }
                        OutlinedTextField(
                            value = v,
                            onValueChange = { newVal -> draftAttrs = draftAttrs + (k to newVal) },
                            label = { Text(k) },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            } else {
                // Read-Only rezim s tlacitkem Kopirovat vpravo
                item { APReadOnlyFieldCard("Jméno", contact.displayName, onCopy) }
                item { APReadOnlyFieldCard("Přezdívka", contact.nickname, onCopy) }
                item { APReadOnlyFieldCard("Firma", contact.company, onCopy) }
                item { APReadOnlyFieldCard("E-mail", contact.email, onCopy) }
                item { APReadOnlyFieldCard("Telefon", contact.phone, onCopy) }
                items(contact.customAttributes.entries.toList()) { (k, v) ->
                    APReadOnlyFieldCard(k, v, onCopy)
                }

                // Per-kontakt viditelnost & stavove kolize
                item {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.bgSubtle,
                        border = BorderStroke(1.dp, colors.borderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Jsem viditelný pro tento kontakt",
                                    color = colors.textPrimary,
                                    fontSize = 13.sp
                                )
                                Switch(
                                    checked = contact.visibleToContact,
                                    onCheckedChange = onToggleVisibility
                                )
                            }
                            if (globalInvisible) {
                                Text(
                                    text = "Přepsáno globálním režimem Skrytý",
                                    color = colors.statusSleep,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            } else if (contact.isBlocked) {
                                Text(
                                    text = "Blokováno",
                                    color = colors.statusDanger,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }

                item {
                    APActionPillButton(
                        label = "Ověřit bezpečnostní kód (QR)",
                        onClick = onOpenQrVerify,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                // Bezpecne oddelena karta: destruktivni Odebrat kontakt VLEVO / Blokovat VPRAVO
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = onRequestRemove,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, colors.statusDangerBorder),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.statusDangerBg,
                                contentColor = colors.statusDanger
                            ),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) {
                            Text("Odebrat kontakt", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = onToggleBlock,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, colors.borderStrong),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) {
                            Text(
                                if (contact.isBlocked) "Odblokovat" else "Blokovat",
                                fontSize = 13.sp
                            )
                        }
                    }
                }
            }
        }

        if (!isEditing) {
            APBottomActionDock(
                primaryAction = APDockAction("Napsat zprávu", onWriteMessage),
                secondaryAction = APDockAction("Zavolat", { }),
                layout = APDockLayout.Grid2
            )
        }
    }
}
