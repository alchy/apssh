package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.APAlarmRecord
import com.autumnpartials.apchat.bridge.AlarmQueue
import com.autumnpartials.apchat.bridge.AlarmState
import com.autumnpartials.apchat.bridge.VisibilityState
import com.autumnpartials.apchat.design.APPresenceMark
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneOffset
import java.time.ZonedDateTime

class VisibilityAndAlarmQueueTest {

    @Test
    fun togglingSleepNeverRevealsInvisibleUser() {
        var state = VisibilityState(isInvisible = true, isSleep = false)
        assertEquals(APPresenceMark.Offline, state.effectiveExternalPresence())

        // Zapnuti Sleep ze stavu Skryty nesmi zrusit isInvisible
        state = state.toggleSleep()
        assertTrue(state.isInvisible)
        assertTrue(state.isSleep)
        assertEquals(APPresenceMark.Offline, state.effectiveExternalPresence())

        // Vypnuti Sleep stale ponecha uzivatele skryteho
        state = state.toggleSleep()
        assertTrue(state.isInvisible)
        assertEquals(APPresenceMark.Offline, state.effectiveExternalPresence())

        // Teprve explicitni vypnuti Skryty vrati Online
        state = state.toggleInvisible()
        assertEquals(APPresenceMark.Online, state.effectiveExternalPresence())
    }

    @Test
    fun alarmQueueSwitchesToEarlierAlarmAfterSnoozePlus5Min() {
        val baseMs = 1_700_000_000_000L
        val a1 = APAlarmRecord(id = "a1", title = "První", fireAtMs = baseMs, state = AlarmState.Accepted)
        val a2 = APAlarmRecord(id = "a2", title = "Druhý", fireAtMs = baseMs + 2 * 60_000L, state = AlarmState.Accepted)

        // Tick v case baseMs -> a1 vyzvani a ma prednost
        val ticked = AlarmQueue.tick(listOf(a1, a2), nowMs = baseMs)
        val ringing = AlarmQueue.nextActiveAlarm(ticked)
        assertNotNull(ringing)
        assertEquals("a1", ringing!!.id)
        assertEquals(AlarmState.Ringing, ringing.state)

        // Snooze +5 min posune a1 na baseMs + 5 min -> a2 (baseMs + 2 min) je nyni nejblizsi!
        val snoozed = AlarmQueue.snooze(ticked, alarmId = "a1", nowMs = baseMs)
        val next = AlarmQueue.nextActiveAlarm(snoozed)
        assertNotNull(next)
        assertEquals("a2", next!!.id)
        assertEquals(AlarmState.Accepted, next.state)
    }

    @Test
    fun repeatingAlarmReschedulesUsingRepeatWeekdaysMask() {
        // Pondeli 2026-01-05 09:00 UTC
        val monday = ZonedDateTime.of(2026, 1, 5, 9, 0, 0, 0, ZoneOffset.UTC)
        val mondayMs = monday.toInstant().toEpochMilli()

        // Po (bit 0) + St (bit 2) + Pa (bit 4) = 0b0010101
        val mask = (1 shl 0) or (1 shl 2) or (1 shl 4)
        val alarm = APAlarmRecord(
            id = "rep-1",
            title = "Stand-up",
            fireAtMs = mondayMs,
            repeatWeekdaysMask = mask,
            state = AlarmState.Ringing
        )

        val updated = AlarmQueue.acknowledge(listOf(alarm), "rep-1", ZoneOffset.UTC)
        val rescheduled = updated.first()
        assertEquals(AlarmState.Accepted, rescheduled.state)

        // Dalsi vybrany den po pondeli je streda 2026-01-07 09:00 UTC (+2 dny)
        val expectedWednesdayMs = monday.plusDays(2).toInstant().toEpochMilli()
        assertEquals(expectedWednesdayMs, rescheduled.fireAtMs)
    }

    @Test
    fun cancellingLastAlarmClearsBadge() {
        val alarm = APAlarmRecord(id = "only", title = "Jediný", fireAtMs = 1_700_000_000_000L)
        val cancelled = AlarmQueue.cancel(listOf(alarm), "only")
        assertNull(AlarmQueue.nextActiveAlarm(cancelled))
    }
}
