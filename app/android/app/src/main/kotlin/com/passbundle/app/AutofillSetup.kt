package com.passbundle.app

import android.app.Activity
import android.app.ActivityOptions
import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.annotation.RequiresApi
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Turning PassBundle on as Android's autofill service and, on Android 14 and
 * later, as a passkey provider, from the app's own screens (docs/phones.md,
 * "Turning it on"; autofill_offer.dart). Nothing here changes a setting:
 * Android asks the person. Autofill opens Android's own request to use
 * PassBundle (ACTION_REQUEST_SET_AUTOFILL_SERVICE, started for a result, which
 * is how Settings knows the app asking is the one named): its list of
 * services, where choosing PassBundle asks "Use PassBundle?". On Android 15
 * and later that list is the one service for passwords, passkeys, and
 * autofill, so the same choice turns on passkeys. Passkeys alone open the
 * system's list of providers (Credential Manager's settings), where the
 * person switches PassBundle on. The app asks again whether each is on when
 * it's back in front, so the answer itself isn't read.
 *
 * Chrome has a switch of its own (since version 135): until the person chooses
 * "Autofill using another service" in Chrome's settings, it fills only what
 * Google has saved, whatever Android's autofill service is. Chrome tells any
 * app whether it's on, and opens the page for it (Google's description:
 * https://android-developers.googleblog.com/2025/02/chrome-3p-autofill-services-update.html).
 */
object AutofillSetup {
    /** Where "Turn on" for autofill goes, tried in order until one opens. */
    enum class Way(val id: String) {
        /** Android's own request to use PassBundle for autofill. */
        PROMPT("prompt"),

        /** Android 14 and later: the page of password, passkey, and autofill services. */
        PROVIDERS("providers"),

        /** Settings itself, where the prompt is missing (some phones' own Settings). */
        SETTINGS("settings"),
    }

    /** The ways to try, best first, on Android [sdk]. */
    fun ways(sdk: Int): List<Way> =
        if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) listOf(Way.PROMPT, Way.PROVIDERS, Way.SETTINGS) else listOf(Way.PROMPT, Way.SETTINGS)

    /** Any request code of the app's own: Android's prompt answers with it, and the answer goes unread. */
    private const val PROMPT_REQUEST = 0x7a1

    /**
     * What the card shows (autofill_offer.dart): `apiLevel`; `autofillSupported`
     * (Android has autofill for this person) and `autofillOn` (PassBundle is the
     * service); `passkeysAvailable` (Android 14 or later, with Credential Manager)
     * and `passkeysOn` (PassBundle's provider is switched on).
     */
    fun status(context: Context): Map<String, Any> {
        val autofill = context.getSystemService(AutofillManager::class.java)?.takeIf { it.isAutofillSupported }
        val passkeys = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) passkeyProvider(context) else null
        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "autofillSupported" to (autofill != null),
            "autofillOn" to (autofill?.hasEnabledAutofillServices() == true),
            "passkeysAvailable" to (passkeys != null),
            "passkeysOn" to (passkeys == true),
        )
    }

    /** Whether PassBundle's passkey provider is on, or null without Credential Manager. Android 14 and later. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun passkeyProvider(context: Context): Boolean? {
        val credentials = context.getSystemService(android.credentials.CredentialManager::class.java) ?: return null
        return try {
            credentials.isEnabledCredentialProviderService(ComponentName(context, PasskeyProvider::class.java))
        } catch (e: RuntimeException) {
            false
        }
    }

    /** Opens the first of [ways] the phone has: the [Way]'s id, or null if none opened. */
    fun turnOnAutofill(activity: Activity): String? =
        ways(Build.VERSION.SDK_INT).firstOrNull { open(activity, it) }?.id

    private fun open(activity: Activity, way: Way): Boolean =
        when (way) {
            Way.PROMPT ->
                start(
                    activity,
                    "autofill",
                    Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${activity.packageName}")),
                    forResult = true,
                )
            Way.PROVIDERS -> Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && sendProviderSettings(activity, "autofill")
            Way.SETTINGS -> start(activity, "autofill", Intent(Settings.ACTION_SETTINGS), forResult = false)
        }

    /** The system's list of passkey providers, Android 14 and later: true if it opened. */
    fun openPasskeySettings(activity: Activity): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && sendProviderSettings(activity, "passkeys")

    /** Whether a Chrome fills from Android's autofill service, by its own switch. */
    enum class ChromeSwitch(val id: String) {
        ON("on"),

        /** Chrome fills only what Google has saved: how it starts out. */
        OFF("off"),

        /** It has the switch, and didn't say, or wouldn't. */
        UNKNOWN("unknown"),

        /** Before version 135: no switch, and no filling from other services. */
        OLD("old"),
    }

    /**
     * Chrome, its test channels, and Chromium, in the order they're asked. Each
     * is in the manifest's queries: without that, Android 11 and later hide it.
     */
    val CHROMES = listOf("com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome")

    /** The first Chrome with the switch. */
    private const val CHROME_WITH_SWITCH = 135

    /** How long the card waits for Chrome, which Android may have to start first. */
    private const val CHROME_WAIT_MS = 3000L

    /**
     * The first Chrome here that doesn't fill from PassBundle, or may not, or
     * null when there's none: from each one's [version] ("159.0.7339.51", null
     * where it isn't on the phone), and what it [says] (1 is on, 0 is off, null
     * is no answer). One is old by its version alone: a Chrome that Android or
     * Chrome itself won't let the app ask hasn't said.
     */
    fun chromeToTurnOn(
        version: (String) -> String?,
        says: (String) -> Int?,
    ): Pair<String, ChromeSwitch>? =
        CHROMES.asSequence().mapNotNull { chrome ->
            val major = (version(chrome) ?: return@mapNotNull null).substringBefore('.').toIntOrNull()
            chrome to
                if (major != null && major < CHROME_WITH_SWITCH) {
                    ChromeSwitch.OLD
                } else {
                    when (says(chrome)) {
                        1 -> ChromeSwitch.ON
                        0 -> ChromeSwitch.OFF
                        else -> ChromeSwitch.UNKNOWN
                    }
                }
        }.firstOrNull { (_, switch) -> switch != ChromeSwitch.ON }

    /**
     * What the card says about Chrome (autofill_offer.dart): the `package` and
     * `name` of [chromeToTurnOn]'s, and its `state`, or null. In a work profile
     * that's the profile's own Chrome, as Android shows no other. Asked off the main
     * thread, since Android may have to start Chrome for it, and answered on it
     * within [CHROME_WAIT_MS]: "unknown" if Chrome hasn't said by then.
     */
    fun chrome(context: Context, answer: (Map<String, String>?) -> Unit) {
        val version = { chrome: String ->
            runCatching {
                context.packageManager.getPackageInfo(chrome, 0).takeIf { it.applicationInfo?.enabled == true }?.let { it.versionName ?: "" }
            }.getOrNull()
        }
        val main = Handler(Looper.getMainLooper())
        val answered = AtomicBoolean(false)
        val say = { says: (String) -> Int? ->
            val found =
                chromeToTurnOn(version, says)?.let { (chrome, switch) ->
                    mapOf("package" to chrome, "name" to Browsers.label(context, chrome), "state" to switch.id)
                }
            main.post { if (answered.compareAndSet(false, true)) answer(found) }
        }
        main.postDelayed({ if (!answered.get()) say { null } }, CHROME_WAIT_MS)
        Thread { say { askChrome(context, it) } }.start()
    }

    /** Chrome's own answer: 1 or 0, or null if it gave none, or Android refused the question. */
    private fun askChrome(context: Context, chrome: String): Int? =
        runCatching {
            val state = "autofill_third_party_state"
            val uri =
                Uri.Builder().scheme(ContentResolver.SCHEME_CONTENT).authority("$chrome.AutofillThirdPartyModeContentProvider")
                    .path("autofill_third_party_mode").build()
            context.contentResolver.query(uri, arrayOf(state), null, null, null)?.use { row ->
                if (row.moveToFirst()) row.getInt(row.getColumnIndexOrThrow(state)) else null
            }
        }.getOrNull()

    /** Chrome's page for its switch: true if it opened. */
    fun openChromeSettings(activity: Activity, chrome: String): Boolean =
        chrome in CHROMES &&
            start(
                activity,
                "chrome",
                Intent(Intent.ACTION_APPLICATION_PREFERENCES)
                    .addCategory(Intent.CATEGORY_DEFAULT)
                    .addCategory(Intent.CATEGORY_APP_BROWSER)
                    .addCategory(Intent.CATEGORY_PREFERENCE)
                    .setPackage(chrome),
                forResult = false,
            )

    private fun start(activity: Activity, what: String, intent: Intent, forResult: Boolean): Boolean {
        if (standIn) {
            opened += mapOf("for" to what, "action" to intent.action, "data" to intent.dataString, "forResult" to forResult)
            return true
        }
        return try {
            if (forResult) activity.startActivityForResult(intent, PROMPT_REQUEST) else activity.startActivity(intent)
            true
        } catch (e: ActivityNotFoundException) {
            false
        } catch (e: SecurityException) {
            false
        }
    }

    /**
     * Credential Manager's settings page (androidx.credentials'
     * createSettingsPendingIntent), sent while the app is on the screen.
     * Android 14 and later.
     */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun sendProviderSettings(activity: Activity, what: String): Boolean {
        val settings =
            try {
                androidx.credentials.CredentialManager.create(activity).createSettingsPendingIntent()
            } catch (e: RuntimeException) {
                return false
            }
        if (standIn) {
            opened += mapOf("for" to what, "pendingIntent" to true, "creator" to settings.creatorPackage, "activity" to settings.isActivity)
            return true
        }
        // The app is in front, sending its own PendingIntent: from Android 14
        // the sender says so, or Android may count it as an app in the
        // background opening a screen.
        val options =
            ActivityOptions.makeBasic().apply {
                @Suppress("DEPRECATION")
                setPendingIntentBackgroundActivityStartMode(ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED)
            }
        return try {
            settings.send(activity, 0, null, null, null, null, options.toBundle())
            true
        } catch (e: PendingIntent.CanceledException) {
            false
        }
    }

    /** Tests only: what would have opened, in order, while the stand-in is on. */
    private val opened = mutableListOf<Map<String, Any?>>()
    private var standIn = false

    /**
     * Tests only: records what "Turn on" would open instead of opening it, so
     * a test checks the intent without Android's real prompt (as Biometric.kt
     * stands in for the biometric prompt). False in a release build.
     */
    fun useStandIn(context: Context, on: Boolean): Boolean {
        if ((context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) return false
        standIn = on
        opened.clear()
        return true
    }

    /** Tests only: what the stand-in recorded. */
    fun openedByStandIn(): List<Map<String, Any?>> = opened.toList()
}
