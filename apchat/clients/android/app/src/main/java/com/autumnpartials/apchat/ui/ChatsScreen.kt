package com.autumnpartials.apchat.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APAlarmRecord
import com.autumnpartials.apchat.bridge.APChatUiState
import com.autumnpartials.apchat.bridge.APConversation
import com.autumnpartials.apchat.bridge.APNotePad
import com.autumnpartials.apchat.bridge.AlarmState
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APBottomActionDock
import com.autumnpartials.apchat.design.APChatBubble
import com.autumnpartials.apchat.design.APDockAction
import com.autumnpartials.apchat.design.APDockLayout
import com.autumnpartials.apchat.design.APEnclaveCard
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APKeyChangedBanner
import com.autumnpartials.apchat.design.APLinedNotebookEditor
import com.autumnpartials.apchat.design.APListCardRow
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.APRoundedNoteCard
import com.autumnpartials.apchat.design.APSearchHeader
import com.autumnpartials.apchat.design.LocalAPColors

private enum class ChatFilter(val label: String) {
    All("Vše"),
    Unread("Nepřečtené"),
    Groups("Skupiny")
}

private enum class SelfSpaceTab(val label: String) {
    Notes("Poznámky"),
    Alarms("Budíky")
}

@Composable
fun ChatsScreen(
    state: APChatUiState,
    onSendMessage: (String, String) -> Unit,
    onSetMute: (String, String?) -> Unit,
    onUpsertNote: (APNotePad) -> Unit,
    onDeleteNote: (String) -> Unit,
    onAddAlarm: (String, Long, Int, String?) -> Unit,
    onCancelAlarm: (String) -> Unit,
    onAcknowledgeAlarm: (String) -> Unit,
    onSectionTitleChange: (String) -> Unit,
    onVerifyKeyInContacts: () -> Unit = {}
) {
    val colors = LocalAPColors.current
    var searchQuery by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(ChatFilter.All) }
    var activeConversationId by remember { mutableStateOf<String?>(null) }
    var inSelfSpace by remember { mutableStateOf(false) }
    var inSharedScratchpads by remember { mutableStateOf(false) }
    var editingNoteId by remember { mutableStateOf<String?>(null) }
    var showNewAlarmModal by remember { mutableStateOf(false) }
    var confirmDeleteNote by remember { mutableStateOf<APNotePad?>(null) }
    var showGroupDetail by remember { mutableStateOf(false) }

    val activeConversation = state.conversations.find { it.id == activeConversationId }

    BackHandler(
        enabled = showNewAlarmModal || confirmDeleteNote != null || showGroupDetail ||
            editingNoteId != null || inSharedScratchpads || inSelfSpace || activeConversationId != null
    ) {
        when {
            confirmDeleteNote != null -> confirmDeleteNote = null
            showNewAlarmModal -> showNewAlarmModal = false
            showGroupDetail -> showGroupDetail = false
            editingNoteId != null -> editingNoteId = null
            inSharedScratchpads -> inSharedScratchpads = false
            inSelfSpace -> inSelfSpace = false
            activeConversationId != null -> activeConversationId = null
        }
    }

    when {
        editingNoteId != null -> {
            val note = state.notes.find { it.id == editingNoteId }
            if (note != null) {
                onSectionTitleChange(if (note.scopeConversationId == null) "Píšu sám sobě" else "Scratch-pady")
                NoteEditorScreen(
                    note = note,
                    backLabel = if (note.scopeConversationId == null) "Poznámky" else "Scratch-pady",
                    onBack = { editingNoteId = null },
                    onSave = { updated -> onUpsertNote(updated) },
                    onRequestDelete = { confirmDeleteNote = note }
                )
            } else {
                editingNoteId = null
            }
        }

        inSelfSpace -> {
            onSectionTitleChange("Píšu sám sobě")
            SelfSpaceScreen(
                notes = state.notes.filter { it.scopeConversationId == null },
                alarms = state.alarms.filter { it.state == AlarmState.Accepted || it.state == AlarmState.Ringing },
                reducedMotion = state.reducedMotion,
                onBack = { inSelfSpace = false },
                onOpenNote = { editingNoteId = it.id },
                onRequestDeleteNote = { confirmDeleteNote = it },
                onNewNote = {
                    val created = APNotePad(
                        id = "note-${System.currentTimeMillis()}",
                        scopeConversationId = null,
                        title = "Nová poznámka",
                        body = "",
                        updatedLabel = "teď"
                    )
                    onUpsertNote(created)
                    editingNoteId = created.id
                },
                onNewAlarm = { showNewAlarmModal = true },
                onAcknowledgeAlarm = onAcknowledgeAlarm,
                onCancelAlarm = onCancelAlarm
            )
        }

        activeConversation != null && inSharedScratchpads -> {
            onSectionTitleChange("Scratch-pady · ${activeConversation.title}")
            SharedScratchpadsScreen(
                conversation = activeConversation,
                notes = state.notes.filter { it.scopeConversationId == activeConversation.id },
                onBack = { inSharedScratchpads = false },
                onOpenNote = { editingNoteId = it.id },
                onRequestDeleteNote = { confirmDeleteNote = it },
                onNewNote = {
                    val created = APNotePad(
                        id = "pad-${System.currentTimeMillis()}",
                        scopeConversationId = activeConversation.id,
                        title = "Sdílená poznámka",
                        body = "",
                        updatedLabel = "teď"
                    )
                    onUpsertNote(created)
                    editingNoteId = created.id
                }
            )
        }

        activeConversation != null -> {
            onSectionTitleChange(activeConversation.title)
            ConversationDetailScreen(
                conversation = activeConversation,
                messages = state.messages.filter { it.conversationId == activeConversation.id },
                reducedMotion = state.reducedMotion,
                onBack = {
                    activeConversationId = null
                    showGroupDetail = false
                },
                onSend = { text -> onSendMessage(activeConversation.id, text) },
                onOpenScratchpads = { inSharedScratchpads = true },
                onOpenNewAlarm = { showNewAlarmModal = true },
                onToggleMute = {
                    val next = if (activeConversation.mutedUntilLabel == null) "8 h" else null
                    onSetMute(activeConversation.id, next)
                },
                onOpenGroupDetail = { showGroupDetail = true },
                onVerifyKeyInContacts = onVerifyKeyInContacts
            )
        }

        else -> {
            onSectionTitleChange("Chaty")
            Column(modifier = Modifier.fillMaxSize()) {
                APSearchHeader(
                    query = searchQuery,
                    onQueryChange = { searchQuery = it },
                    placeholder = "Hledat chaty a skupiny…",
                    bottomSlot = {
                        // 3 stejne siroke filtry Vse / Neprectene / Skupiny
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            ChatFilter.entries.forEach { f ->
                                val selected = filter == f
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = if (selected) colors.accentSoft else colors.bgSubtle,
                                    border = BorderStroke(
                                        1.dp,
                                        if (selected) colors.accentBorder else colors.borderSubtle
                                    ),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 44.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable { filter = f }
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Text(
                                            text = f.label,
                                            color = if (selected) colors.accent else colors.textSecondary,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                    }
                                }
                            }
                        }
                    }
                )

                val filtered = remember(state.conversations, searchQuery, filter) {
                    state.conversations.filter { conv ->
                        val matchesQuery = searchQuery.isBlank() ||
                            conv.title.contains(searchQuery.trim(), ignoreCase = true) ||
                            conv.lastMessagePreview.contains(searchQuery.trim(), ignoreCase = true)
                        val matchesFilter = when (filter) {
                            ChatFilter.All -> true
                            ChatFilter.Unread -> conv.unreadCount > 0
                            ChatFilter.Groups -> conv.isGroup
                        }
                        matchesQuery && matchesFilter
                    }
                }

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(filtered, key = { it.id }) { conv ->
                        APListCardRow(
                            avatarInitials = conv.title.split(" ")
                                .mapNotNull { it.firstOrNull()?.toString() }
                                .joinToString(""),
                            presence = conv.presence,
                            title = conv.title,
                            inlineTag = if (conv.isGroup) "Skupina · ${conv.members.size}" else null,
                            subtitle = conv.lastMessagePreview,
                            isMuted = conv.mutedUntilLabel != null,
                            trailingMeta = conv.lastMessageTime,
                            unreadCount = conv.unreadCount,
                            onClick = { activeConversationId = conv.id }
                        )
                    }
                }

                // DRY specifikace: Chaty -> cista jednoucelova palcova lista `Pisu sam sobe`
                APBottomActionDock(
                    primaryAction = APDockAction(
                        label = "Píšu sám sobě",
                        onClick = { inSelfSpace = true }
                    ),
                    layout = APDockLayout.Single
                )
            }
        }
    }

    if (showNewAlarmModal) {
        NewAlarmModal(
            onDismiss = { showNewAlarmModal = false },
            onSave = { title, delayMinutes, repeatMask ->
                val fireAt = System.currentTimeMillis() + delayMinutes * 60_000L
                onAddAlarm(title, fireAt, repeatMask, activeConversationId)
                showNewAlarmModal = false
            }
        )
    }

    if (confirmDeleteNote != null) {
        val target = confirmDeleteNote!!
        APInFrameModal(
            title = "Opravdu smazat poznámku?",
            onDismiss = { confirmDeleteNote = null },
            confirmLabel = "Smazat",
            isDestructive = true,
            onConfirm = {
                onDeleteNote(target.id)
                if (editingNoteId == target.id) {
                    editingNoteId = null
                }
                confirmDeleteNote = null
            }
        ) {
            Text(
                text = "Poznámka „${target.title}“ bude trvale odstraněna.",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }

    if (showGroupDetail && activeConversation != null && activeConversation.isGroup) {
        APInFrameModal(
            title = "Detail skupiny · ${activeConversation.title}",
            onDismiss = { showGroupDetail = false },
            confirmLabel = "Zavřít",
            onConfirm = { showGroupDetail = false }
        ) {
            Text(
                text = "Členové (${activeConversation.members.size} / 32 max):",
                color = colors.textMuted,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold
            )
            activeConversation.members.forEach { member ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(member.displayName, color = colors.textPrimary, fontSize = 13.sp)
                    Text(
                        text = if (member.isAdmin) "admin" else "member",
                        color = if (member.isAdmin) colors.accent else colors.textMuted,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun SelfSpaceScreen(
    notes: List<APNotePad>,
    alarms: List<APAlarmRecord>,
    reducedMotion: Boolean,
    onBack: () -> Unit,
    onOpenNote: (APNotePad) -> Unit,
    onRequestDeleteNote: (APNotePad) -> Unit,
    onNewNote: () -> Unit,
    onNewAlarm: () -> Unit,
    onAcknowledgeAlarm: (String) -> Unit,
    onCancelAlarm: (String) -> Unit
) {
    val colors = LocalAPColors.current
    var selectedTab by remember { mutableStateOf(SelfSpaceTab.Notes) }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            APNavPillButton(label = "Chaty", onClick = onBack)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                SelfSpaceTab.entries.forEach { tab ->
                    val active = tab == selectedTab
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = if (active) colors.accentSoft else colors.bgSubtle,
                        border = BorderStroke(1.dp, if (active) colors.accentBorder else colors.borderSubtle),
                        modifier = Modifier
                            .heightIn(min = 44.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { selectedTab = tab }
                    ) {
                        Box(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = tab.label,
                                color = if (active) colors.accent else colors.textSecondary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            if (selectedTab == SelfSpaceTab.Notes) {
                items(notes, key = { it.id }) { note ->
                    APRoundedNoteCard(
                        title = note.title,
                        preview = note.body.lineSequence().firstOrNull().orEmpty(),
                        updatedLabel = note.updatedLabel,
                        isChecklist = note.isChecklist,
                        onOpen = { onOpenNote(note) },
                        onRequestDelete = { onRequestDeleteNote(note) }
                    )
                }
            } else {
                items(alarms, key = { it.id }) { alarm ->
                    APEnclaveCard(
                        primaryTitle = alarm.title,
                        secondarySubtitle = alarm.repeatSummary(),
                        monoValue = alarm.formattedTime(),
                        accentBarColor = if (alarm.state == AlarmState.Ringing) colors.statusDanger else colors.accent,
                        onDeleteLeft = { onCancelAlarm(alarm.id) },
                        onPrimaryTapRight = { onAcknowledgeAlarm(alarm.id) },
                        primaryActionLabel = "Mám to ✓",
                        reducedMotion = reducedMotion
                    )
                }
            }
        }

        // DRY specifikace: `Pisu sam sobe` -> `⏰ + Novy budik` (nad) + `+ Nova poznamka` (hlavni dole)
        APBottomActionDock(
            secondaryAction = APDockAction("⏰ + Nový budík", onNewAlarm),
            primaryAction = APDockAction("+ Nová poznámka", onNewNote),
            layout = APDockLayout.Stack2
        )
    }
}

@Composable
private fun SharedScratchpadsScreen(
    conversation: APConversation,
    notes: List<APNotePad>,
    onBack: () -> Unit,
    onOpenNote: (APNotePad) -> Unit,
    onRequestDeleteNote: (APNotePad) -> Unit,
    onNewNote: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            APNavPillButton(label = conversation.title, onClick = onBack)
        }
        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            items(notes, key = { it.id }) { note ->
                APRoundedNoteCard(
                    title = note.title,
                    preview = note.body.lineSequence().firstOrNull().orEmpty(),
                    updatedLabel = note.updatedLabel,
                    isChecklist = note.isChecklist,
                    onOpen = { onOpenNote(note) },
                    onRequestDelete = { onRequestDeleteNote(note) }
                )
            }
        }
        APBottomActionDock(
            primaryAction = APDockAction("+ Nová poznámka", onNewNote),
            layout = APDockLayout.Single
        )
    }
}

@Composable
private fun NoteEditorScreen(
    note: APNotePad,
    backLabel: String,
    onBack: () -> Unit,
    onSave: (APNotePad) -> Unit,
    onRequestDelete: () -> Unit
) {
    var title by remember(note.id) { mutableStateOf(note.title) }
    var body by remember(note.id) { mutableStateOf(note.body) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            APNavPillButton(label = backLabel, onClick = {
                onSave(note.copy(title = title, body = body, updatedLabel = "teď"))
                onBack()
            })
            APActionPillButton(
                label = "Historie (${note.revisionCount})",
                onClick = { onSave(note.copy(title = title, body = body, updatedLabel = "teď")) }
            )
        }

        APLinedNotebookEditor(
            title = title,
            onTitleChange = { title = it },
            body = body,
            onBodyChange = { body = it },
            concurrentConflictBanner = if (note.hasConcurrentConflict) {
                "⚠ Souběžná úprava · Předchozí verze uložena"
            } else {
                null
            },
            modifier = Modifier.weight(1f)
        )

        Row(modifier = Modifier.fillMaxWidth()) {
            APNavPillButton(
                label = "🗑 Smazat poznámku",
                onClick = onRequestDelete,
                showBackChevron = false
            )
        }
    }
}

@Composable
private fun ConversationDetailScreen(
    conversation: APConversation,
    messages: List<com.autumnpartials.apchat.bridge.APMessage>,
    reducedMotion: Boolean,
    onBack: () -> Unit,
    onSend: (String) -> Unit,
    onOpenScratchpads: () -> Unit,
    onOpenNewAlarm: () -> Unit,
    onToggleMute: () -> Unit,
    onOpenGroupDetail: () -> Unit,
    onVerifyKeyInContacts: () -> Unit
) {
    val colors = LocalAPColors.current
    var draft by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            APNavPillButton(label = "Chaty", onClick = onBack)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                APActionPillButton(
                    label = if (conversation.mutedUntilLabel != null) "🔇 Ztlumeno" else "Mute",
                    onClick = onToggleMute
                )
                APActionPillButton(label = "Poznámky", onClick = onOpenScratchpads)
                APActionPillButton(label = "⏰", onClick = onOpenNewAlarm)
                if (conversation.isGroup) {
                    APActionPillButton(label = "Skupina", onClick = onOpenGroupDetail)
                }
            }
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (conversation.keyChangedWarning) {
                item {
                    APKeyChangedBanner(
                        contactName = conversation.title,
                        onVerifyQr = onVerifyKeyInContacts
                    )
                }
            }
            items(messages, key = { it.id }) { msg ->
                APChatBubble(
                    text = msg.text,
                    isOutgoing = msg.isOutgoing,
                    timestampLabel = msg.timestampLabel,
                    delivered = msg.delivered,
                    senderName = if (conversation.isGroup) msg.senderName else null,
                    attachment = msg.attachment,
                    reducedMotion = reducedMotion
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.bgSurface)
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                placeholder = { Text("Napsat zprávu…") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            Button(
                onClick = {
                    if (draft.isNotBlank()) {
                        onSend(draft)
                        draft = ""
                    }
                },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                modifier = Modifier.heightIn(min = 44.dp)
            ) {
                Text("Odeslat")
            }
        }
    }
}

@Composable
private fun NewAlarmModal(
    onDismiss: () -> Unit,
    onSave: (title: String, delayMinutes: Long, repeatWeekdaysMask: Int) -> Unit
) {
    val colors = LocalAPColors.current
    var title by remember { mutableStateOf("Připomenutí") }
    var delayMinutes by remember { mutableStateOf("15") }
    var isRepeating by remember { mutableStateOf(false) }
    var repeatMask by remember { mutableIntStateOf(0b0010101) } // Po · St · Pa
    val dayLabels = listOf("Po", "Út", "St", "Čt", "Pá", "So", "Ne")

    APInFrameModal(
        title = "Nastavit Připomenutí / Budík",
        onDismiss = onDismiss,
        confirmLabel = "Uložit",
        onConfirm = {
            val mins = delayMinutes.toLongOrNull()?.coerceAtLeast(1L) ?: 15L
            onSave(title, mins, if (isRepeating) repeatMask else 0)
        }
    ) {
        OutlinedTextField(
            value = title,
            onValueChange = { title = it },
            label = { Text("Název budíku") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = delayMinutes,
            onValueChange = { delayMinutes = it.filter(Char::isDigit).take(4) },
            label = { Text("Za kolik minut") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            APActionPillButton(
                label = if (!isRepeating) "● Jen jednou" else "Jen jednou",
                onClick = { isRepeating = false },
                modifier = Modifier.weight(1f)
            )
            APActionPillButton(
                label = if (isRepeating) "● Opakovaně" else "Opakovaně",
                onClick = { isRepeating = true },
                modifier = Modifier.weight(1f)
            )
        }
        if (isRepeating) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                dayLabels.forEachIndexed { idx, label ->
                    val bit = 1 shl idx
                    val selected = (repeatMask and bit) != 0
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(if (selected) colors.accent else colors.bgSubtle)
                            .clickable { repeatMask = repeatMask xor bit },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = label,
                            color = if (selected) colors.onAccent else colors.textSecondary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }
    }
}
