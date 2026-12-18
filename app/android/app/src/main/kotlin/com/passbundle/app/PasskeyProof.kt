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
 *
 * Where the account was unlocked in Android's sheet ("Unlock PassBundle")
 * for this very request a moment before, that unlock was the check, so it
 * isn't asked again ([SheetUnlocks]).
 */
object PasskeyProof {
    enum class Way { NOTHING, BIOMETRIC, MASTER_PASSWORD, UNLOCKED_FOR_IT }

    fun way(siteWants: String, askAgain: Boolean, biometric: Boolean, unlockedForIt: Boolean = false): Way =
        when {
            askAgain && unlockedForIt -> Way.UNLOCKED_FOR_IT
            askAgain -> if (biometric) Way.BIOMETRIC else Way.MASTER_PASSWORD
            siteWants == "discouraged" -> Way.NOTHING
            unlockedForIt -> Way.UNLOCKED_FOR_IT
            biometric -> Way.BIOMETRIC
            siteWants == "required" -> Way.MASTER_PASSWORD
            else -> Way.NOTHING
        }

    /** What the master password's dialog says. */
    fun masterPasswordWords(askAgain: Boolean): String =
        if (askAgain) "Confirm it's you before signing in with a passkey here." else "This site wants to know it's you."

    /**
     * The last unlock in Android's sheet, for the site's request it came
     * with: the check for the passkey picked from that sheet next. It counts
     * once, for the account it unlocked, only for that request (the same
     * site, challenge, and app asking), and only for a minute; the next pick
     * takes it whatever it is, so it never counts for another request.
     */
    class SheetUnlocks(private val now: () -> Long = System::currentTimeMillis) {
        private class Unlock(val account: String, val requests: Set<Request>, val caller: String, val at: Long)

        /** A site's request: its relying party ID and its challenge. */
        data class Request(val rpId: String, val challenge: String)

        private var last: Unlock? = null

        /** [account] was unlocked in the sheet for these requests from [caller] (a package name). */
        @Synchronized
        fun unlocked(account: String, requests: Set<Request>, caller: String) {
            last = Unlock(account, requests, caller, now())
        }

        /** Whether [account] was unlocked in the sheet for this request from [caller], within the minute. Once only. */
        @Synchronized
        fun take(account: String, request: Request, caller: String): Boolean {
            val unlock = last ?: return false
            last = null
            return unlock.account == account &&
                request in unlock.requests &&
                unlock.caller == caller &&
                now() - unlock.at in 0..WITHIN_MS
        }

        companion object {
            /** As long as a vault "Immediately" locks stays open for the pick (Core.offered). */
            const val WITHIN_MS = 60_000L
        }
    }
}
