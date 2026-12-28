package com.passbundle.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

// What Android's autofill offers and how a locked account unlocks there
// (Unlocking.kt): signed out, it offers to sign in; locked without biometric
// unlock, it asks for the master password in PassBundle's own dialog, naming
// the account when there's more than one, rather than losing the fill; once
// unlocked, where the app last heard someone is getting back into the
// account, one line says so.
class UnlockingTest {
    @Test fun `it offers what the core says there is`() {
        assertEquals(Unlocking.Offer.NOTHING, Unlocking.offer(busy = true, signedOut = false, locked = false))
        // No account on the phone: the core says locked and signed out.
        assertEquals(Unlocking.Offer.SIGN_IN, Unlocking.offer(busy = false, signedOut = true, locked = true))
        assertEquals(Unlocking.Offer.UNLOCK, Unlocking.offer(busy = false, signedOut = false, locked = true))
        assertEquals(Unlocking.Offer.LOGINS, Unlocking.offer(busy = false, signedOut = false, locked = false))
    }

    @Test fun `after unlocking, one line says someone is getting back in, from the app's kept count only`() {
        assertTrue(Unlocking.recoveryWaiting(ok = true, waiting = 1))
        assertFalse(Unlocking.recoveryWaiting(ok = true, waiting = 0))
        assertFalse(Unlocking.recoveryWaiting(ok = false, waiting = 1))
        assertEquals("Someone is getting back into your account", Unlocking.RECOVERY_LINE)
    }

    @Test fun `biometric unlock when it's on, else the master password`() {
        assertEquals(Unlocking.Way.BIOMETRIC, Unlocking.way("setUp"))
        for (other in listOf("notSetUp", "unavailable", "")) {
            assertEquals(other, Unlocking.Way.MASTER_PASSWORD, Unlocking.way(other))
        }
    }

    @Test fun `an item that asks for the master password, or doesn't fill, says what it is`() {
        assertEquals("This login asks for your master password.", Unlocking.asks(Kind.LOGIN))
        assertEquals("This login asks for your master password.", Unlocking.asks(Kind.CODE))
        assertEquals("This card asks for your master password.", Unlocking.asks(Kind.CARD))
        assertEquals("This identity asks for your master password.", Unlocking.asks(Kind.IDENTITY))
        assertEquals("That login doesn't fill here.", Unlocking.doesntFill(Kind.CODE))
        assertEquals("That card can't be filled now.", Unlocking.doesntFill(Kind.CARD))
        assertEquals("That identity can't be filled now.", Unlocking.doesntFill(Kind.IDENTITY))
    }

    @Test fun `a login saved for HTTPS asks before it fills on a page that came without it`() {
        assertTrue(Unlocking.asksUnsecured("http", savedForHttps = true))
        assertTrue(Unlocking.asksUnsecured("HTTP", savedForHttps = true))
        assertFalse(Unlocking.asksUnsecured("https", savedForHttps = true))
        assertFalse(Unlocking.asksUnsecured("http", savedForHttps = false))
        // An app's own screen, or a browser that doesn't say.
        assertFalse(Unlocking.asksUnsecured(null, savedForHttps = true))
        assertTrue(Unlocking.unsecured("example.com").startsWith("example.com opened over HTTP"))
        assertTrue(Unlocking.unsecured(null).startsWith("This page opened over HTTP"))
    }

    @Test fun `each kind of fill has the name FillActivity hears`() {
        assertEquals(listOf("login", "code", "card", "identity"), Kind.entries.map { it.id })
        for (kind in Kind.entries) assertEquals(kind, Kind.of(kind.id))
        assertEquals(null, Kind.of("password"))
        assertEquals(null, Kind.of(null))
    }

    @Test fun `the dialog names the account when there's more than one, and says why it's asking`() {
        assertEquals("Enter your master password to fill this in.", Unlocking.message(null))
        assertEquals("Enter the master password for Work to fill this in.", Unlocking.message("Work"))
        assertEquals(
            "Unlocking with fingerprint is off. Use your master password.\n\nEnter your master password to fill this in.",
            Unlocking.message("", "Unlocking with fingerprint is off. Use your master password."),
        )
    }
}
