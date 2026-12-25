package com.passbundle.app

/**
 * What autofill does for the fields it's asked about, how it unlocks, and
 * what it says (docs/phones.md, "Autofill"): plain decisions, kept apart
 * from Android's classes so they're tested on the computer (src/test,
 * UnlockingTest).
 */
object Unlocking {
    /** What autofill offers: nothing while the core is busy, signing in with no account here, unlocking while locked, or the logins. */
    enum class Offer { NOTHING, SIGN_IN, UNLOCK, LOGINS }

    /** From what the core says (Core.fillable): `busy`, `signedOut`, and `locked`. */
    fun offer(busy: Boolean, signedOut: Boolean, locked: Boolean): Offer =
        when {
            busy -> Offer.NOTHING
            signedOut -> Offer.SIGN_IN
            locked -> Offer.UNLOCK
            else -> Offer.LOGINS
        }

    /** How a locked account unlocks for autofill: its biometric unlock when it's on, else its master password in PassBundle's own dialog. */
    enum class Way { BIOMETRIC, MASTER_PASSWORD }

    /** From the account's biometric unlock (Biometric.status): "setUp" is the only one that unlocks. */
    fun way(biometric: String): Way = if (biometric == "setUp") Way.BIOMETRIC else Way.MASTER_PASSWORD

    /** What an item that asks for the master password again says before it fills: a login (or its code), a card, or an identity. */
    fun asks(kind: Kind): String = "This ${word(kind)} asks for your master password."

    /** What's said when a picked item doesn't fill: a login that no longer matches the app or site, or a card or an identity that's gone. */
    fun doesntFill(kind: Kind): String =
        when (kind) {
            Kind.LOGIN, Kind.CODE -> "That login doesn't fill here."
            Kind.CARD, Kind.IDENTITY -> "That ${word(kind)} can't be filled now."
        }

    /** What's said when a field would show a password the person's organization hides from them. */
    const val HIDDEN_PASSWORD = "Your organization hides this password from you, and this field would show it, so it isn't filled."

    /**
     * Whether a login asks before it fills on a page: one the browser says
     * came over plain HTTP, for a login saved for that site over HTTPS
     * (Core.fillable's `https`), as the browser extension asks there.
     */
    fun asksUnsecured(webScheme: String?, savedForHttps: Boolean): Boolean =
        savedForHttps && webScheme.equals("http", ignoreCase = true)

    const val UNSECURED_TITLE = "This page isn't secure"

    /** What's asked then, about the page's domain. */
    fun unsecured(domain: String?): String =
        "${domain ?: "This page"} opened over HTTP, so other people on the network could see or change what you send. " +
            "This login was saved for a secure (HTTPS) page."

    private fun word(kind: Kind) =
        when (kind) {
            Kind.LOGIN, Kind.CODE -> "login"
            Kind.CARD -> "card"
            Kind.IDENTITY -> "identity"
        }

    /**
     * The line after autofill unlocks an account a request to get into waits
     * on (DESIGN.md in the meta repo, "Notices and Cancel"), with Review,
     * which opens PassBundle. Nothing about the request: autofill never asks
     * the server.
     */
    const val RECOVERY_LINE = "Someone is getting back into your account"

    /** Whether that line shows, from the core's count after it asked the server (Core.recoveryWaitingNow): `{ok, waiting}`. */
    fun recoveryWaiting(ok: Boolean, waiting: Int): Boolean = ok && waiting > 0

    /** What the master password dialog says, naming the account when there's more than one on the phone. */
    fun message(accountLabel: String?, why: String? = null): String {
        val ask =
            if (accountLabel.isNullOrBlank()) {
                "Enter your master password to fill this in."
            } else {
                "Enter the master password for $accountLabel to fill this in."
            }
        return if (why.isNullOrBlank()) ask else "$why\n\n$ask"
    }
}
