package com.passbundle.app

import org.junit.Assert.assertEquals
import org.junit.Test

// How a passkey sign-in has the person prove who they are once it's picked
// (PasskeyProof.kt): as before, by what the site wants; and where the
// person's or an organization's setting asks again on the site (D38), always,
// with biometrics where they're on and else the master password.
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
}
