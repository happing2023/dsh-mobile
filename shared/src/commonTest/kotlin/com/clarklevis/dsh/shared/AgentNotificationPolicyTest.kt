package com.clarklevis.dsh.shared

import com.clarklevis.dsh.shared.projection.AgentNotificationPolicy
import com.clarklevis.dsh.shared.projection.LocalAlertAction
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AgentNotificationPolicyTest {
    @Test fun deliveryModesAreExclusiveAndMasterWins() {
        assertTrue(AgentNotificationPolicy.defaultLocalEnabled(false))
        assertEquals(false, AgentNotificationPolicy.defaultLocalEnabled(true))
        for (master in listOf(false, true)) for (local in listOf(false, true)) {
            val remote = AgentNotificationPolicy.remoteEnabled(master, local)
            val notify = AgentNotificationPolicy.localAction(master && local, true, true) == LocalAlertAction.NOTIFY
            assertEquals(master, remote || notify)
            assertEquals(false, remote && notify)
        }
    }

    @Test fun botAvatarsRequireChatContent() {
        assertTrue(AgentNotificationPolicy.defaultBotAvatars)
        for (kind in listOf("message", "group")) {
            assertTrue(AgentNotificationPolicy.isBotMessage(kind, "hello"))
            assertEquals(false, AgentNotificationPolicy.isBotMessage(kind, " "))
        }
        for (kind in listOf("done", "approval", "question", "view", "failed", "test")) {
            assertEquals(false, AgentNotificationPolicy.isBotMessage(kind, "hello"))
        }
    }

    @Test fun scopeMatchesOnlyTheChosenSessionUnlessAllIsEnabled() {
        assertTrue(AgentNotificationPolicy.includesSession(AgentNotificationPolicy.defaultAllSessions, null, "web"))
        assertTrue(AgentNotificationPolicy.includesSession(false, "selected", "selected"))
        assertEquals(false, AgentNotificationPolicy.includesSession(false, null, "web"))
        assertEquals(false, AgentNotificationPolicy.includesSession(false, "selected", "web"))
    }

    @Test fun notificationsDefaultOnAndOnlyFireInBackground() {
        assertTrue(AgentNotificationPolicy.defaultEnabled)
        for (pending in listOf(true, false)) {
            assertEquals(LocalAlertAction.SKIP, AgentNotificationPolicy.localAction(false, true, pending))
            assertEquals(LocalAlertAction.NOTIFY, AgentNotificationPolicy.localAction(true, true, pending))
        }
    }

    @Test fun foregroundReadStateDoesNotDependOnTheSwitch() {
        for (enabled in listOf(true, false)) {
            assertEquals(LocalAlertAction.SKIP, AgentNotificationPolicy.localAction(enabled, false, true))
            assertEquals(LocalAlertAction.MARK_READ, AgentNotificationPolicy.localAction(enabled, false, false))
        }
    }
}
