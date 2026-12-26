package com.passbundle.app

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Parcelable
import android.text.InputType
import android.view.KeyEvent
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.Toast
import org.json.JSONObject

/**
 * What Android's autofill opens when someone picks one of PassBundle's
 * entries (Responses.kt): fills a login, a login's one-time code, a card,
 * or an identity, taking its values from the core only now, or unlocks
 * first. It has no screen of its own; unlocking shows
 * Android's biometric prompt, or asks for the account's master password in
 * PassBundle's own dialog, here, so the fill isn't lost; either way it hands
 * back the items to pick from, never a fill nobody picked (docs/phones.md,
 * "Autofill"). An item that asks for the master password again asks for it
 * in a dialog here first (docs/core.md, "Asking for the master password
 * again"). An app that isn't a browser PassBundle knows asks here, in
 * PassBundle's own dialog, before its web domain counts (Browsers.kt).
 * Signed out, it opens PassBundle to sign in. After unlocking, where someone
 * is getting back into the account, one line says so first, with Review.
 */
class FillActivity : Activity() {
    companion object {
        const val MODE = "com.passbundle.app.mode"
        /** The account to unlock, or the login's account: its id on this device. */
        const val ACCOUNT = "com.passbundle.app.account"
        const val ITEM = "com.passbundle.app.item"
        const val ASKS = "com.passbundle.app.asks"
        /** The account to unlock's name, when there's more than one on the phone. */
        const val LABEL = "com.passbundle.app.label"
        /** What's filled (Kind.id): a login, a login's code alone, a card, or an identity. */
        const val KIND = "com.passbundle.app.kind"
        const val FILL = "fill"
        const val UNLOCK = "unlock"
        const val TRUST = "trust"
        const val SIGN_IN = "signIn"
        /** How long the list waits for the server's answer after an unlock, at most. */
        const val ASKS_FOR_MS = 5_000L

        /** How long the fill's own check waits for checking an app's sites (AppSites.kt). */
        private const val SITES_WAIT_MS = 2000L
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Core.start(applicationContext)
        Biometric.init(applicationContext)
        Core.openIfClosed(filesDir.absolutePath)
        val fields = Fields.from(intent)
        val account = intent.getStringExtra(ACCOUNT) ?: ""
        when (intent.getStringExtra(MODE)) {
            FILL ->
                Kind.of(intent.getStringExtra(KIND))?.let { kind ->
                    fill(fields, account, intent.getStringExtra(ITEM), intent.getBooleanExtra(ASKS, false), kind)
                } ?: finishWith(null)
            UNLOCK -> unlock(fields, account, intent.getStringExtra(LABEL))
            TRUST -> trust(fields)
            SIGN_IN -> signIn()
            else -> finishWith(null)
        }
    }

    /**
     * Whether the login still fills here, now: the app (and its page, if it's
     * a browser trusted now, or a site that names it) still matches it.
     * Android hands the app being filled the request to open this, which it
     * could keep and send again later, so nothing it was once offered fills
     * unless it still would be, from the same account. Checking a site may
     * fetch: off the main thread. The login as the core offers it here, or null.
     */
    private fun stillMatches(fields: Fields, account: String, item: String): JSONObject? {
        val domain = Browsers.domain(fields.webDomain)?.takeIf { Browsers.trusts(this, fields.packageName) }
        val logins = runCatching { Responses.logins(this, fields, domain, SITES_WAIT_MS) }.getOrNull() ?: return null
        return logins.firstOrNull { it.optString("id") == item && it.optString("account") == account }
    }

    /**
     * Whether the item still fills here, now: a login (or its code) as
     * `stillMatches` says; a card or an identity while it's still one in
     * use in that account, as autofill offers them anywhere. Null when it
     * doesn't.
     */
    private fun stillFills(fields: Fields, account: String, item: String, kind: Kind): JSONObject? =
        when (kind) {
            Kind.LOGIN, Kind.CODE -> stillMatches(fields, account, item)
            Kind.CARD, Kind.IDENTITY ->
                Responses.anywhere(kind).orEmpty().firstOrNull { it.optString("id") == item && it.optString("account") == account }
        }

    private fun fill(fields: Fields, account: String, item: String?, asks: Boolean, kind: Kind) {
        if (item == null) return finishWith(null)
        Thread {
            val offered = runCatching { stillFills(fields, account, item, kind) }.getOrNull()
            runOnUiThread {
                fun go() = if (asks) askMasterPassword(fields, account, item, kind) else finishFilled(fields, account, item, kind)
                when {
                    isFinishing || isDestroyed -> Unit
                    offered == null -> {
                        Toast.makeText(this, Unlocking.doesntFill(kind), Toast.LENGTH_LONG).show()
                        finishWith(null)
                    }
                    Unlocking.asksUnsecured(fields.webScheme, offered.optBoolean("https")) -> askUnsecured(fields) { go() }
                    else -> go()
                }
            }
        }.start()
    }

    /** A login saved for HTTPS, on a page that came without it: it fills once the person says so. */
    private fun askUnsecured(fields: Fields, fill: () -> Unit) {
        val dialog = AlertDialog.Builder(this)
            .setTitle(Unlocking.UNSECURED_TITLE)
            .setMessage(Unlocking.unsecured(Browsers.domain(fields.webDomain)))
            .setPositiveButton("Fill anyway") { _, _ -> fill() }
            .setNegativeButton("Cancel") { _, _ -> finishWith(null) }
            .setOnCancelListener { finishWith(null) }
            .create()
        keepPrivate(dialog)
        dialog.show()
    }

    /**
     * After unlocking here: the phone asks the account's server what's
     * waiting first, with the session the unlock opened (Core.recoveryWaitingNow,
     * off the main thread; where it can't be asked, what the app last heard),
     * and where a request to get into the account isn't this device's own
     * (DESIGN.md in the meta repo, "Notices and Cancel"), one line says so,
     * with Review, which opens PassBundle, whose vault prompts for it; Not
     * now goes on to the list. A server that hasn't answered within a few
     * seconds doesn't hold the list up: it comes without the line, and the
     * app's vault asks again as it opens.
     */
    private fun afterUnlock(fields: Fields, account: String) {
        var settled = false
        fun settle(now: JSONObject?) {
            if (settled || isFinishing || isDestroyed) return
            settled = true
            showRecoveryLine(fields, now)
        }
        Handler(Looper.getMainLooper()).postDelayed({ settle(null) }, ASKS_FOR_MS)
        Thread {
            val now = runCatching { JSONObject(Core.recoveryWaitingNow(account) ?: "{}") }.getOrNull()
            runOnUiThread { settle(now) }
        }.start()
    }

    private fun showRecoveryLine(fields: Fields, now: JSONObject?) {
        if (now == null || !Unlocking.recoveryWaiting(now.optBoolean("ok"), now.optInt("waiting"))) {
            return handBackList(fields)
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("PassBundle")
            .setMessage(Unlocking.RECOVERY_LINE)
            .setPositiveButton("Review") { _, _ ->
                startActivity(
                    Intent(this, MainActivity::class.java)
                        .setAction(Push.OPEN)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                )
                finishWith(null)
            }
            .setNegativeButton("Not now") { _, _ -> handBackList(fields) }
            .setOnCancelListener { handBackList(fields) }
            .create()
        keepPrivate(dialog)
        dialog.show()
    }

    /**
     * After unlocking, or trusting a browser: the list to pick from, built
     * the same as when the vault was open (Responses.entries, where every
     * entry is a pick holding no value), never a fill nobody picked; on the
     * keyboard too, when the keyboard asked (Android hands its request here
     * with the screen, Inline.kt).
     */
    private fun handBackList(fields: Fields) = finishWith(Responses.forFields(this, fields, keyboard = Inline.keyboard(this, intent)))

    /**
     * Hands back the picked item's values for the fields; a login's is
     * remembered for the code screen after it. A fill of an organization's
     * item is noted for its event log first, while the vault is still open
     * (with "Immediately" it locks as this finishes).
     */
    private fun finishFilled(fields: Fields, account: String, item: String, kind: Kind) {
        val filled = Responses.filled(this, fields, account, item, kind)
        if (filled != null) {
            if (kind == Kind.LOGIN) Responses.filledLogin(fields, account, item)
            Core.filled(account, item)
        }
        finishWith(filled)
    }

    /**
     * A master password field for PassBundle's own dialogs here: hidden as
     * typed, and kept out of the keyboard's suggestions and learning.
     */
    private fun masterPasswordField() =
        EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            imeOptions = EditorInfo.IME_ACTION_GO or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            hint = "Master password"
        }

    /**
     * Over another app, a master password goes only into PassBundle's own
     * window: out of screenshots and recordings, with nothing drawn over it
     * (Android 12 and later), and no touch counted through anything that is.
     */
    private fun keepPrivate(dialog: AlertDialog, onShow: () -> Unit = {}) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setOnShowListener {
            dialog.window?.decorView?.filterTouchesWhenObscured = true
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.filterTouchesWhenObscured = true
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE)?.filterTouchesWhenObscured = true
            onShow()
        }
    }

    /** An item that asks for the master password again: its dialog, then it fills. */
    private fun askMasterPassword(fields: Fields, account: String, item: String, kind: Kind) {
        val password = masterPasswordField()
        val dialog = AlertDialog.Builder(this)
            .setTitle("PassBundle")
            .setMessage(Unlocking.asks(kind))
            .setPositiveButton("Continue") { _, _ -> confirm(fields, account, item, kind, password) }
            .setNegativeButton("Cancel") { _, _ -> finishWith(null) }
            .setOnCancelListener { finishWith(null) }
            .create()
        dialog.setField(password)
        password.setOnEditorActionListener { _, action, _ ->
            if (action != EditorInfo.IME_ACTION_GO) return@setOnEditorActionListener false
            dialog.dismiss()
            confirm(fields, account, item, kind, password)
            true
        }
        keepPrivate(dialog)
        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
        dialog.show()
        password.requestFocus()
    }

    /** Checks the account's master password off the main thread (the KDF), then fills, unless the person left. */
    private fun confirm(fields: Fields, account: String, item: String, kind: Kind, password: EditText) {
        val typed = password.text.toString()
        password.text.clear()
        Thread {
            val ok = try {
                val answer = JSONObject(Core.confirmMasterPassword(account, item, typed) ?: "{}")
                if (!answer.optBoolean("ok")) {
                    val words = answer.optString("error", "Couldn't check that.")
                    runOnUiThread { Toast.makeText(this, words, Toast.LENGTH_LONG).show() }
                }
                answer.optBoolean("ok")
            } catch (_: RuntimeException) {
                false
            }
            runOnUiThread {
                when {
                    isFinishing || isDestroyed -> Unit
                    ok -> finishFilled(fields, account, item, kind)
                    else -> finishWith(null)
                }
            }
        }.start()
    }

    /**
     * Trusts the app as a browser, if the person says so; then its page's
     * logins. The app's name and the page's domain are made safe to show
     * (Browsers.label, Browsers.domain), the package name is always there,
     * Trust waits a moment before it can be tapped (so a tap meant for the
     * app's own screen doesn't land on it), and touches through anything
     * drawn over this dialog don't count.
     */
    private fun trust(fields: Fields) {
        val domain = Browsers.domain(fields.webDomain) ?: return finishWith(null)
        if (!Browsers.couldBe(this, fields.packageName)) return finishWith(null)
        val app = Browsers.label(this, fields.packageName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        val dialog = AlertDialog.Builder(this)
            .setTitle("Trust $app as a browser?")
            .setMessage(
                "App: ${fields.packageName}\nSays this page is: $domain\n\n" +
                    "PassBundle fills a website's logins only in browsers, because any other app can say " +
                    "it's any website. Trust it only if it's a web browser you use.",
            )
            .setPositiveButton("Trust") { _, _ ->
                if (Browsers.trust(this, fields.packageName)) {
                    handBackList(fields)
                } else {
                    Toast.makeText(this, "Couldn't trust $app.", Toast.LENGTH_LONG).show()
                    finishWith(null)
                }
            }
            .setNegativeButton("Cancel") { _, _ -> finishWith(null) }
            .setOnCancelListener { finishWith(null) }
            .create()
        dialog.setOnShowListener {
            dialog.window?.decorView?.filterTouchesWhenObscured = true
            val trust = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            trust.filterTouchesWhenObscured = true
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).filterTouchesWhenObscured = true
            trust.isEnabled = false
            trust.postDelayed({ trust.isEnabled = true }, 1000)
        }
        dialog.show()
    }

    /**
     * Unlocks the account the screens show (the one autofill offered to
     * unlock), then hands back what fills here to pick from: with its biometric
     * unlock when it's on, else (or when that doesn't unlock, or the person
     * would rather) with its master password, here.
     */
    private fun unlock(fields: Fields, account: String, label: String?) {
        if (account.isEmpty()) return finishWith(null)
        if (Unlocking.way(Biometric.status(this, account)) == Unlocking.Way.MASTER_PASSWORD) {
            return unlockWithMasterPassword(fields, account, label, null)
        }
        Biometric.unlock(this, account) { unlocked, error ->
            if (isFinishing || isDestroyed) return@unlock
            if (unlocked) return@unlock afterUnlock(fields, account)
            // "Use master password", or the biometric unlock is off now.
            unlockWithMasterPassword(fields, account, label, error)
        }
    }

    /**
     * The account's master password, in PassBundle's own dialog over the app
     * being filled (`keepPrivate`). The core unlocks that account with it,
     * off the main thread (the KDF), as the lock screen does; then what
     * fills here, to pick from. A wrong one says so and asks again; Cancel fills
     * nothing.
     */
    private fun unlockWithMasterPassword(fields: Fields, account: String, label: String?, why: String?) {
        val password = masterPasswordField()
        val dialog = AlertDialog.Builder(this)
            .setTitle("Unlock PassBundle")
            .setMessage(Unlocking.message(label, why))
            // Its listener is set once it shows, so a wrong password keeps it open.
            .setPositiveButton("Unlock", null)
            .setNegativeButton("Cancel") { _, _ -> finishWith(null) }
            .setOnCancelListener { finishWith(null) }
            .create()
        dialog.setField(password)
        var unlocking = false
        fun submit() {
            if (unlocking) return
            val typed = password.text.toString()
            password.text.clear()
            if (typed.isEmpty()) return
            unlocking = true
            val button = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            button?.isEnabled = false
            password.isEnabled = false
            Thread {
                val answer = runCatching { JSONObject(Core.unlockWithMasterPassword(account, typed) ?: "{}") }.getOrNull()
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (answer?.optBoolean("ok") == true) {
                        dialog.dismiss()
                        return@runOnUiThread afterUnlock(fields, account)
                    }
                    // What went wrong, said in the dialog itself, and asked again.
                    unlocking = false
                    button?.isEnabled = true
                    password.isEnabled = true
                    val wrong = answer?.optString("error")?.takeIf { it.isNotEmpty() } ?: "Couldn't unlock PassBundle. Try again."
                    dialog.setMessage(Unlocking.message(label, wrong))
                    password.requestFocus()
                }
            }.start()
        }
        // The keyboard's Go, or Enter on a keyboard of keys.
        password.setOnEditorActionListener { _, action, event ->
            val enter = event?.keyCode == KeyEvent.KEYCODE_ENTER
            if (action != EditorInfo.IME_ACTION_GO && !enter) return@setOnEditorActionListener false
            if (!enter || event?.action == KeyEvent.ACTION_DOWN) submit()
            true
        }
        keepPrivate(dialog) {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.setOnClickListener { submit() }
        }
        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
        dialog.show()
        password.requestFocus()
    }

    /** Signed out: there's nothing to fill from until the person signs in, in PassBundle itself. */
    private fun signIn() {
        startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        Toast.makeText(this, "Sign in to PassBundle, then fill this in.", Toast.LENGTH_LONG).show()
        finishWith(null)
    }

    private fun finishWith(result: Parcelable?) {
        if (result == null) {
            setResult(RESULT_CANCELED)
        } else {
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, result))
        }
        finish()
        // With "Immediately" (docs/phones.md, "Locking"): an item's values
        // handed back lock the vault now, and so does an unlock with nothing
        // to pick from; a list to pick from (after unlocking, or trusting a
        // browser) keeps it open for the pick, a minute at most. A fill that
        // didn't happen leaves that wait as it is, for another pick.
        when (intent.getStringExtra(MODE)) {
            FILL -> if (result != null) Core.answered()
            UNLOCK -> if (result != null) Core.offered() else Core.answered()
            TRUST -> if (result != null) Core.offered()
            SIGN_IN -> Unit
        }
    }
}
