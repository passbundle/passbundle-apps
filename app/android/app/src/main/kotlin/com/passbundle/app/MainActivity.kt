package com.passbundle.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.print.PageRange
import android.print.PrintAttributes
import android.print.PrintDocumentAdapter
import android.print.PrintDocumentInfo
import android.print.PrintManager
import android.view.WindowManager
import com.passbundle.app.update.Updater
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * The app's one screen, which Flutter draws. What's here is what only Android
 * does (docs/phones.md, "Talking to the OS"): the app's own folder,
 * copying straight from the core to the clipboard, turning on autofill and
 * passkeys, security keys and Duo for two-step login, expiration reminders
 * while the app is closed (Reminders.kt), push for sign-in requests while
 * it's closed (Push.kt), and updates from GitHub.
 */
class MainActivity : FlutterActivity() {
    private var screenOff: BroadcastReceiver? = null
    private var computer: MethodChannel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The vault stays out of screenshots, screen recordings, and the
        // app switcher's preview (docs/phones.md, "Locking").
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // A copy of a file to attach left by a run that stopped partway.
        Picker.forgetLeftOver(this)
        // An export a run that stopped partway left (ExportFile.kt).
        ExportFile.forget(this)
        // Opened by a tapped expiration reminder: Expiring soon, once unlocked.
        Reminders.openedBy(intent)
    }

    override fun onResume() {
        super.onResume()
        // In front: the vault's own prompt shows a sign-in request, so a
        // notification for one goes (Push.kt).
        Push.inFront = true
        Push.clear(this)
    }

    override fun onPause() {
        Push.inFront = false
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        // A reminder tapped while the app runs: the vault shows Expiring soon,
        // now or once it's unlocked (main.dart).
        if (Reminders.openedBy(intent)) computer?.invokeMethod("expiring", null)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        // Android's question about notifications, for expiration reminders.
        Reminders.answered(this, requestCode)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == Picker.REQUEST) Picker.picked(this, resultCode, data)
        if (requestCode == ExportFile.REQUEST) ExportFile.chosen(this, resultCode, data)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        // The phone locking (its screen going off) is the computer sleeping:
        // the app locks if the person chose that (main.dart).
        val computer = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "passbundle/computer")
        this.computer = computer
        screenOff =
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    computer.invokeMethod("sleeping", null)
                }
            }.also {
                val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    registerReceiver(it, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    registerReceiver(it, filter)
                }
            }
        Core.start(applicationContext)
        Biometric.init(applicationContext)
        // Two-step login (two_step.dart): security keys and YubiKey codes
        // held to the phone or plugged in (SecurityKeys.kt), and Duo's way
        // back from the browser (LinkActivity.kt).
        SecurityKeys.activity = this
        val links = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "passbundle/links")
        Links.listener = { link -> runOnUiThread { links.invokeMethod("link", link) } }
        // How an update's download goes, and what Android's installer said (update/Updater.kt).
        val updates = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "passbundle/updates")
        Updater.listener = { what, details -> updates.invokeMethod(what, details) }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "passbundle/platform")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    // Where the core keeps the vault: this app's private files.
                    "filesDir" -> result.success(filesDir.absolutePath)
                    // A sign-in, a card, or an address to save, once: the editor opens with it (vault.dart).
                    "pendingSave" -> result.success(PassBundleAutofill.takeSave())
                    // The server an organization's MDM set (app_restrictions.xml), if any.
                    "managedServer" ->
                        result.success(
                            getSystemService(android.content.RestrictionsManager::class.java)
                                ?.applicationRestrictions
                                ?.getString("server_url")
                                ?.takeIf { it.isNotBlank() },
                        )
                    // The organization key fingerprint the MDM set next to it,
                    // for account recovery at unlock, as it is: the core
                    // decides whether it's one (core.dart, recoveryAtUnlock).
                    // The third, local_vaults, never comes this way: Core.start
                    // hands all three straight to the core, from every
                    // activity and service, before Dart can ask for anything.
                    "managedOrgKey" ->
                        result.success(
                            getSystemService(android.content.RestrictionsManager::class.java)
                                ?.applicationRestrictions
                                ?.getString("org_key_fingerprint")
                                ?.takeIf { it.isNotBlank() },
                        )
                    // Each call about an account names it (core.dart, Core.account).
                    "copy" -> {
                        val account = call.argument<String>("account") ?: ""
                        val id = call.argument<String>("id")
                        val what = call.argument<String>("what")
                        result.success(id != null && what != null && Clipboard.copy(this, account, id, what))
                    }
                    "forgetCopied" -> {
                        Clipboard.forgetCopied(this)
                        result.success(null)
                    }
                    // Unlocking with the phone's biometrics (Biometric.kt), each account's its own.
                    "biometricStatus" ->
                        result.success(
                            mapOf(
                                "status" to Biometric.status(this, call.argument<String>("account") ?: ""),
                                "method" to Biometric.method(this),
                            ),
                        )
                    "biometricEnroll" ->
                        Biometric.enroll(this, call.argument<String>("account") ?: "") { on, error ->
                            result.success(mapOf("ok" to (error == null), "on" to on, "error" to error))
                        }
                    // With "for" "reset", the unlock made for setting a new master
                    // password on this device, and its prompt says so.
                    "biometricUnlock" ->
                        Biometric.unlock(
                            this,
                            call.argument<String>("account") ?: "",
                            if (call.argument<String>("for") == "reset") "Set a new master password" else "Unlock PassBundle",
                            forReset = call.argument<String>("for") == "reset",
                        ) { unlocked, error ->
                            result.success(mapOf("ok" to (error == null), "unlocked" to unlocked, "error" to error))
                        }
                    // Confirming it's the person, to approve a sign-in from another device
                    // (or with "for" "reset", to set a new master password while unlocked).
                    "biometricConfirmApproval" ->
                        Biometric.unlock(
                            this,
                            call.argument<String>("account") ?: "",
                            if (call.argument<String>("for") == "reset") "Set a new master password" else "Approve sign-in",
                            forApproval = true,
                            forReset = call.argument<String>("for") == "reset",
                        ) { confirmed, error ->
                            result.success(mapOf("ok" to (error == null), "confirmed" to confirmed, "error" to error))
                        }
                    // Tests only: debug builds' stand-in for Android's prompt (false in a release build).
                    "biometricStandIn" -> result.success(Biometric.useStandIn(this, call.argument<Boolean>("on") == true))
                    "biometricRemove" -> {
                        Biometric.remove(call.argument<String>("account") ?: "")
                        result.success(mapOf("ok" to true))
                    }
                    // An attachment, into Downloads (Attachments.kt).
                    "saveAttachment" -> {
                        val account = call.argument<String>("account") ?: ""
                        val id = call.argument<String>("id")
                        val attachment = call.argument<String>("attachmentId")
                        val name = call.argument<String>("name")
                        if (id == null || attachment == null || name == null) {
                            result.success(mapOf("ok" to false, "error" to "Couldn't save that."))
                        } else {
                            Attachments.saveToDownloads(this, account, id, attachment, name) { answer -> result.success(answer) }
                        }
                    }
                    // A file to attach (Picker.kt): copied into the app's cache,
                    // up to the size the app attaches, and deleted after.
                    "pickFile" -> Picker.pick(this, call.argument<Number>("limit")?.toLong() ?: 0L, result)
                    // An export (ExportFile.kt): the folder the core writes it
                    // in, then Android's picker for where it's kept.
                    "exportFolder" -> result.success(ExportFile.prepare(this))
                    "exportFile" -> {
                        val path = call.argument<String>("path")
                        val name = call.argument<String>("name")
                        if (path == null || name == null) {
                            result.success(mapOf("ok" to false, "saved" to false))
                        } else {
                            ExportFile.export(this, path, name, result)
                        }
                    }
                    "forgetPicked" -> {
                        Picker.forget(this)
                        result.success(null)
                    }
                    "sheetDate" -> result.success(java.text.DateFormat.getDateInstance().format(java.util.Date()))
                    "openAuthenticator" -> {
                        val uri = call.argument<String>("url")?.let { android.net.Uri.parse(it) }
                        result.success(uri?.scheme == "otpauth" && uri.host == "totp" && try {
                            startActivity(Intent(Intent.ACTION_VIEW, uri))
                            true
                        } catch (_: android.content.ActivityNotFoundException) {
                            false
                        } catch (_: SecurityException) {
                            false
                        })
                    }
                    "printSheet" -> {
                        val pdf = call.argument<ByteArray>("pdf")
                        val manager = getSystemService(PrintManager::class.java)
                        if (pdf == null || manager == null) {
                            result.success(false)
                        } else {
                            val paper = if (call.argument<Int>("width") == 2550) {
                                PrintAttributes.MediaSize.NA_LETTER
                            } else PrintAttributes.MediaSize.ISO_A4
                            try {
                                val attributes = PrintAttributes.Builder().setMediaSize(paper).build()
                                val job = manager.print("PassBundle recovery code", RecoveryPrint(pdf), attributes)
                                result.success(job != null)
                            } catch (_: RuntimeException) {
                                pdf.fill(0)
                                result.success(false)
                            }
                        }
                    }
                    // A login's website, in the browser: only http and https.
                    "openUrl" -> {
                        val uri = call.argument<String>("url")?.let { android.net.Uri.parse(it) }
                        val web = uri != null && (uri.scheme == "https" || uri.scheme == "http")
                        result.success(
                            web &&
                                try {
                                    startActivity(
                                        android.content.Intent(android.content.Intent.ACTION_VIEW, uri)
                                            .addCategory(android.content.Intent.CATEGORY_BROWSABLE),
                                    )
                                    true
                                } catch (e: android.content.ActivityNotFoundException) {
                                    false
                                },
                        )
                    }
                    // Single sign-on in a Custom Tab of the default browser (sso.dart), never a web
                    // view: a plain link to open with Custom Tabs' session extra, which a browser
                    // without them ignores, opening a normal tab. Its own task, as the browser's
                    // would be, so the way back (LinkActivity.kt) brings PassBundle to the front.
                    "openAuthTab" -> {
                        val uri = call.argument<String>("url")?.let { android.net.Uri.parse(it) }
                        val web = uri != null && (uri.scheme == "https" || uri.scheme == "http")
                        result.success(
                            web &&
                                try {
                                    startActivity(
                                        android.content.Intent(android.content.Intent.ACTION_VIEW, uri)
                                            .addCategory(android.content.Intent.CATEGORY_BROWSABLE)
                                            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                                            .putExtras(
                                                Bundle().apply { putBinder("android.support.customtabs.extra.SESSION", null) },
                                            ),
                                    )
                                    true
                                } catch (e: android.content.ActivityNotFoundException) {
                                    false
                                },
                        )
                    }
                    // A YubiKey's code held to the phone, while two-step login shows YubiKey.
                    "yubikeyNfc" -> {
                        val onCode: ((String) -> Unit)? =
                            if (call.argument<Boolean>("on") == true) ({ code: String -> links.invokeMethod("yubikeyOtp", code) }) else null
                        SecurityKeys.readCodes(this, onCode)
                        result.success(true)
                    }
                    // Browsers the person trusted for autofill (Browsers.kt), and stopping.
                    "trustedBrowsers" -> result.success(Browsers.trusted(this))
                    "untrustBrowser" -> {
                        call.argument<String>("package")?.let { Browsers.untrust(this, it) }
                        result.success(true)
                    }
                    // Turning on autofill and passkeys: whether each is on, and
                    // Android's own prompt or settings for them (AutofillSetup.kt).
                    "autofillStatus" -> result.success(AutofillSetup.status(this))
                    "turnOnAutofill" -> result.success(AutofillSetup.turnOnAutofill(this))
                    "openPasskeySettings" -> result.success(AutofillSetup.openPasskeySettings(this))
                    // Chrome's own switch for filling from PassBundle.
                    "chromeAutofill" -> AutofillSetup.chrome(this) { found -> result.success(found) }
                    "openChromeSettings" ->
                        result.success(AutofillSetup.openChromeSettings(this, call.argument<String>("package") ?: ""))
                    // Tests only: debug builds record what would open instead (false in a release build).
                    "autofillSetupStandIn" ->
                        result.success(AutofillSetup.useStandIn(this, call.argument<Boolean>("on") == true))
                    "autofillSetupOpened" -> result.success(AutofillSetup.openedByStandIn())
                    // Expiration reminders while the app is closed (Reminders.kt;
                    // closed_reminders.dart): whether notifications show, Android's
                    // question about them, its settings for them, the plan (dates
                    // and two numbers, never a name), the days said, and a tap.
                    "notificationAccess" -> result.success(Reminders.access(this))
                    "askNotifications" -> Reminders.ask(this) { access -> result.success(access) }
                    "openNotificationSettings" -> result.success(Reminders.openSettings(this))
                    "scheduleReminders" ->
                        result.success(Reminders.schedule(this, ReminderPlan.read(call.argument<List<*>>("days"))))
                    "remindersDelivered" -> result.success(Reminders.said(this))
                    "remindersOpened" -> result.success(Reminders.takeOpened())
                    // Push to phones over UnifiedPush (Push.kt; push.dart): registering the
                    // accounts after signing in or unlocking, dropping one at sign-out, and
                    // what Settings says.
                    "pushSync" -> {
                        val signedIn = call.argument<List<String>>("signedIn") ?: emptyList()
                        val unlocked = call.argument<List<String>>("unlocked") ?: emptyList()
                        Push.sync(this, signedIn, unlocked)
                        result.success(true)
                    }
                    "pushForget" -> {
                        val account = call.argument<String>("account") ?: ""
                        Thread {
                            Push.forget(applicationContext, account)
                            runOnUiThread { result.success(true) }
                        }.start()
                    }
                    "pushStatus" -> result.success(Push.status(this, call.argument<String>("account") ?: ""))
                    // Tests only: a message as the distributor would hand it over (null in a release build).
                    "pushStandInMessage" -> {
                        val account = call.argument<String>("account") ?: ""
                        val content = call.argument<String>("content") ?: ""
                        val decrypted = call.argument<Boolean>("decrypted") != false
                        Thread {
                            val answer = Push.standInMessage(applicationContext, account, content, decrypted)
                            runOnUiThread { result.success(answer) }
                        }.start()
                    }
                    // Updates from PassBundle's GitHub releases (update/Updater.kt).
                    "updateStatus" -> result.success(Updater.status(this))
                    "updateCheck" -> {
                        val quiet = call.argument<Boolean>("quiet") == true
                        Thread {
                            val answer = Updater.check(applicationContext, quiet)
                            runOnUiThread { result.success(answer) }
                        }.start()
                    }
                    "updateInstall" -> Updater.install(this) { answer -> result.success(answer) }
                    "updateAuto" -> {
                        Updater.setAuto(this, call.argument<Boolean>("on") == true)
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        screenOff?.let { unregisterReceiver(it) }
        screenOff = null
        computer = null
        Updater.listener = null
        Links.listener = null
        if (SecurityKeys.activity === this) SecurityKeys.activity = null
        super.cleanUpFlutterEngine(flutterEngine)
    }
}

private class RecoveryPrint(private val pdf: ByteArray) : PrintDocumentAdapter() {
    override fun onLayout(
        oldAttributes: PrintAttributes?, newAttributes: PrintAttributes,
        cancellationSignal: CancellationSignal, callback: LayoutResultCallback, extras: Bundle?,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onLayoutCancelled()
        } else {
            val info = PrintDocumentInfo.Builder("PassBundle recovery code.pdf")
                .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT).setPageCount(1).build()
            callback.onLayoutFinished(info, oldAttributes != newAttributes)
        }
    }

    override fun onWrite(
        pages: Array<out PageRange>, destination: ParcelFileDescriptor,
        cancellationSignal: CancellationSignal, callback: WriteResultCallback,
    ) {
        Thread {
            try {
                ParcelFileDescriptor.AutoCloseOutputStream(destination).use { out ->
                    if (!cancellationSignal.isCanceled) out.write(pdf)
                }
                if (cancellationSignal.isCanceled) callback.onWriteCancelled()
                else callback.onWriteFinished(arrayOf(PageRange.ALL_PAGES))
            } catch (_: java.io.IOException) {
                callback.onWriteFailed("PassBundle couldn't print the sheet.")
            }
        }.start()
    }

    override fun onFinish() {
        pdf.fill(0)
    }
}
