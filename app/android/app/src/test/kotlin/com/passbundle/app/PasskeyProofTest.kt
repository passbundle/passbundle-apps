package com.passbundle.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

// How a passkey sign-in has the person prove who they are once it's picked
// (PasskeyProof.kt): as before, by what the site wants; and where the
// person's or an organization's setting asks again on the site (D38), always,
// with biometrics where they're on and else the master password; and an
// unlock in Android's sheet for the same request counting as the check,
// once, for its account, within the minute.
class PasskeyProofTest {
    @Test fun `as before, by what the site wants, where nothing asks again`() {
        assertEquals(PasskeyProof.Way.NOTHING, PasskeyProof.way("discouraged", askAgain = false, biometric = true))
        assertEquals(PasskeyProof.Way.BIOMETRIC, PasskeyProof.way("preferred", askAgain = false, biometric = true))
        assertEquals(PasskeyProof.Way.BIOMETRIC, PasskeyProof.way("required", askAgain = false, biometric = true))
        assertEquals(PasskeyProof.Way.NOTHING, PasskeyProof.way("preferred", askAgain = false, biometric = false))
        assertEquals(PasskeyProof.Way.MASTER_PASSWORD, PasskeyProof.way("required", askAgain = false, biometric = false))
        assertEquals("This site wants to know it's you.", PasskeyProof.masterPasswordWords(askAgain = false))
    }

    @Test fun `always where a setting asks again, whatever the site wants`() {
        for (wants in listOf("discouraged", "preferred", "required", "")) {
            assertEquals(wants, PasskeyProof.Way.BIOMETRIC, PasskeyProof.way(wants, askAgain = true, biometric = true))
            assertEquals(wants, PasskeyProof.Way.MASTER_PASSWORD, PasskeyProof.way(wants, askAgain = true, biometric = false))
        }
        assertEquals("Confirm it's you before signing in with a passkey here.", PasskeyProof.masterPasswordWords(askAgain = true))
    }

    @Test fun `an unlock in the sheet for the request is the check, and nothing more is asked`() {
        for (wants in listOf("discouraged", "preferred", "required", "")) {
            for (biometric in listOf(true, false)) {
                assertEquals(wants, PasskeyProof.Way.UNLOCKED_FOR_IT, PasskeyProof.way(wants, askAgain = true, biometric = biometric, unlockedForIt = true))
            }
        }
        assertEquals(PasskeyProof.Way.UNLOCKED_FOR_IT, PasskeyProof.way("preferred", askAgain = false, biometric = true, unlockedForIt = true))
        assertEquals(PasskeyProof.Way.UNLOCKED_FOR_IT, PasskeyProof.way("required", askAgain = false, biometric = false, unlockedForIt = true))
        // Where the site doesn't want it and nothing asks again, nothing is said to be checked.
        assertEquals(PasskeyProof.Way.NOTHING, PasskeyProof.way("discouraged", askAgain = false, biometric = true, unlockedForIt = true))
    }

    private val site = PasskeyProof.SheetUnlocks.Request("passkeys.example.test", "challenge-1")

    @Test fun `the sheet's unlock counts once, for its account and request, from the app that asked`() {
        var now = 1_000L
        val unlocks = PasskeyProof.SheetUnlocks { now }
        unlocks.unlocked("account-a", setOf(site), "com.example.app")
        now += 5_000
        assertTrue(unlocks.take("account-a", site, "com.example.app"))
        // Once: the next pick asks.
        assertFalse(unlocks.take("account-a", site, "com.example.app"))
        assertFalse(PasskeyProof.SheetUnlocks().take("account-a", site, "com.example.app"))
    }

    @Test fun `never for another account, site, request, or app, and the pick that doesn't match uses it up`() {
        val unlocks = PasskeyProof.SheetUnlocks { 1_000L }
        for ((account, request, caller) in listOf(
            Triple("account-b", site, "com.example.app"),
            Triple("account-a", site.copy(rpId = "other.example.test"), "com.example.app"),
            Triple("account-a", site.copy(challenge = "challenge-2"), "com.example.app"),
            Triple("account-a", site, "com.example.other"),
        )) {
            unlocks.unlocked("account-a", setOf(site), "com.example.app")
            assertFalse("$account $request $caller", unlocks.take(account, request, caller))
            assertFalse("$account $request $caller", unlocks.take("account-a", site, "com.example.app"))
        }
    }

    @Test fun `only within the minute`() {
        var now = 1_000L
        val unlocks = PasskeyProof.SheetUnlocks { now }
        unlocks.unlocked("account-a", setOf(site), "com.example.app")
        now += PasskeyProof.SheetUnlocks.WITHIN_MS
        assertTrue(unlocks.take("account-a", site, "com.example.app"))
        unlocks.unlocked("account-a", setOf(site), "com.example.app")
        now += PasskeyProof.SheetUnlocks.WITHIN_MS + 1
        assertFalse(unlocks.take("account-a", site, "com.example.app"))
        // A clock that went back doesn't count either.
        unlocks.unlocked("account-a", setOf(site), "com.example.app")
        now -= 10_000
        assertFalse(unlocks.take("account-a", site, "com.example.app"))
    }
}
