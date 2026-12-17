package com.passbundle.app

/**
 * How a sign-in with a passkey has the person prove who they are once it's
 * picked (PasskeyActivity.kt; docs/phones.md, "Passkeys"), for an unlocked
 * account whose login doesn't ask for its master password again: the way
 * unlocking works on the phone, the fingerprint or face where biometric
 * unlock is on, else the master password; or nothing.
 *
 * Where the person's setting or an organization's asks again before a
 * passkey sign-in on the site (D38; meta DESIGN.md, "Asking again before a
 * passkey sign-in (D38)"), it always asks, whatever the site wants. Otherwise
 * as before: what the site wants ("required", "preferred", or
 * "discouraged"), the master password only where it's required.
 */
object PasskeyProof {
    enum class Way { NOTHING, BIOMETRIC, MASTER_PASSWORD }

    fun way(siteWants: String, askAgain: Boolean, biometric: Boolean): Way =
        when {
            askAgain -> if (biometric) Way.BIOMETRIC else Way.MASTER_PASSWORD
            siteWants == "discouraged" -> Way.NOTHING
            biometric -> Way.BIOMETRIC
            siteWants == "required" -> Way.MASTER_PASSWORD
            else -> Way.NOTHING
        }

    /** What the master password's dialog says. */
    fun masterPasswordWords(askAgain: Boolean): String =
        if (askAgain) "Confirm it's you before signing in with a passkey here." else "This site wants to know it's you."
}
