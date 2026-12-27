package com.passbundle.app

import com.passbundle.app.AutofillSetup.ChromeSwitch
import com.passbundle.app.AutofillSetup.Way
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

// Where "Turn on" for autofill goes (AutofillSetup.kt): Android's own prompt
// first, on every version the app runs on. And which Chrome the card names,
// from what Chrome says about its own switch.
class AutofillSetupTest {
    @Test fun `Android's own prompt comes first, then Settings`() {
        for (sdk in 29..33) {
            assertEquals("API $sdk", listOf(Way.PROMPT, Way.SETTINGS), AutofillSetup.ways(sdk))
        }
    }

    @Test fun `Android 14 and later try the page of password and passkey services before Settings`() {
        for (sdk in 34..37) {
            assertEquals("API $sdk", listOf(Way.PROMPT, Way.PROVIDERS, Way.SETTINGS), AutofillSetup.ways(sdk))
        }
    }

    @Test fun `each way has the name Dart hears`() {
        assertEquals(listOf("prompt", "providers", "settings"), Way.entries.map { it.id })
    }

    private val stable = "com.android.chrome"
    private val beta = "com.chrome.beta"

    /** What the card names, on a phone with these, each with its answer. */
    private fun named(vararg here: Pair<String, Int?>): Pair<String, ChromeSwitch>? {
        val phone = here.toMap()
        return AutofillSetup.chromeToTurnOn(version = { if (it in phone) "159.0.7339.51" else null }, says = { phone[it] })
    }

    @Test fun `no Chrome on the phone, nothing to turn on`() {
        assertNull(named())
        assertNull(named("org.mozilla.firefox" to 0))
    }

    @Test fun `Chrome's switch is on, nothing to turn on`() {
        assertNull(named(stable to 1))
    }

    @Test fun `Chrome's switch is off`() {
        assertEquals(stable to ChromeSwitch.OFF, named(stable to 0))
    }

    @Test fun `Chrome gives no answer, or one that's neither on nor off`() {
        assertEquals(stable to ChromeSwitch.UNKNOWN, named(stable to null))
        assertEquals(stable to ChromeSwitch.UNKNOWN, named(stable to 2))
    }

    @Test fun `a Chrome from before the switch is old, and isn't asked`() {
        for (version in listOf("134.0.6998.39", "113.0.5672.136", "99")) {
            assertEquals(
                version,
                stable to ChromeSwitch.OLD,
                AutofillSetup.chromeToTurnOn({ if (it == stable) version else null }, { throw AssertionError("asked") }),
            )
        }
    }

    @Test fun `only its version makes a Chrome old, not an answer Android refuses`() {
        for (version in listOf("135.0.7049.38", "159.0.7339.51", "1000.1", "", "canary")) {
            assertEquals(
                version,
                stable to ChromeSwitch.UNKNOWN,
                AutofillSetup.chromeToTurnOn({ if (it == stable) version else null }, { null }),
            )
        }
    }

    // Android 11 and later hide an app the manifest doesn't ask about. The
    // main manifest is in every build, a release too.
    @Test fun `every Chrome the card asks is one the app may see`() {
        val manifest = File("src/main/AndroidManifest.xml").readText()
        val queries = manifest.substringAfter("<queries>").substringBefore("</queries>")
        for (chrome in AutofillSetup.CHROMES) {
            assertTrue(chrome, queries.contains("<package android:name=\"$chrome\" />"))
        }
    }

    @Test fun `with several, the first that isn't on`() {
        assertEquals(beta to ChromeSwitch.OFF, named(stable to 1, beta to 0))
        assertEquals(stable to ChromeSwitch.OFF, named(stable to 0, beta to 0))
        assertNull(named(stable to 1, beta to 1))
    }

    @Test fun `each switch has the name Dart hears`() {
        assertEquals(listOf("on", "off", "unknown", "old"), ChromeSwitch.entries.map { it.id })
    }
}
