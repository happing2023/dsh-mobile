package com.clarklevis.dsh.android.ui

import android.graphics.Bitmap
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.test.platform.app.InstrumentationRegistry
import com.clarklevis.dsh.android.LocalNotificationSettings
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class BotNotificationSettingsDeviceTest {
    @get:Rule val compose = createComposeRule()

    @Test fun switchIsIndependentAndPersistent() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val settings = LocalNotificationSettings(context)
        val original = settings.botAvatars
        val master = settings.masterEnabled
        val local = settings.enabled
        val scale = mutableFloatStateOf(1f)
        try {
            settings.masterEnabled = true
            settings.enabled = true
            settings.botAvatars = true
            compose.setContent {
                DshTheme {
                    CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, scale.floatValue)) {
                        NotificationSettingsScreen {}
                    }
                }
            }
            val toggle = compose.onNodeWithTag("bot-notification-avatar-switch")
            fun capture(name: String) {
                toggle.performScrollTo().assertIsDisplayed()
                val orientation = context.resources.configuration.orientation
                File(context.getExternalFilesDir(null), "bot-icon-$orientation-$name.png").outputStream().use {
                    compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
                }
            }
            toggle.assertIsOn()
            capture("on")
            toggle.performClick().assertIsOff()
            assertEquals(false, LocalNotificationSettings(context).botAvatars)
            val localSwitch = compose.onNodeWithTag("local-notifications-switch")
            localSwitch.performScrollTo().assertIsOn().performClick().assertIsOff()
            assertEquals(false, LocalNotificationSettings(context).enabled)
            compose.onNodeWithTag("send-test-notification").assertIsNotEnabled()
            capture("local-off")
            localSwitch.performScrollTo().performClick().assertIsOn()
            assertEquals(true, LocalNotificationSettings(context).enabled)
            toggle.assertIsOff()
            compose.runOnIdle { scale.floatValue = 1.5f }
            capture("large")
            toggle.performClick().assertIsOn()
            compose.onNodeWithTag("notifications-enabled").performScrollTo().performClick()
            toggle.assertIsNotEnabled()
            assertEquals(true, LocalNotificationSettings(context).botAvatars)
        } finally {
            settings.enabled = local
            settings.masterEnabled = master
            settings.botAvatars = original
        }
    }
}
