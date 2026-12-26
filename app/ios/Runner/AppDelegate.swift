import AuthenticationServices
import Flutter
import LocalAuthentication
import Security
import UIKit
import UniformTypeIdentifiers
import UserNotifications

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // The organization's managed app configuration, to the core before any
    // Dart runs, and again whenever the MDM changes it (Managed, below).
    Managed.watch()
    Snapshot.cover()
    // Expiration reminders (Reminders.swift): one shown while PassBundle is
    // in front, or tapped, comes here, even when the tap opens the app.
    UNUserNotificationCenter.current().delegate = self
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // The core turns an account's biometric unlock off when signing out of
    // it: Swift deletes that account's Keychain item.
    pb_set_remove_biometric { account in
      guard let account else { return }
      Biometric.remove(account: String(cString: account))
    }
    // Unlocking with a PIN: the core seals what it keeps with the
    // Keychain's key for this phone (DeviceSeal.swift).
    pb_set_device_seal(DeviceSeal.sealCall, DeviceSeal.openCall)
    // The one item a build from before several accounts kept, for its one
    // account (now carried over as an account of its own): it goes, and the
    // app offers Face ID again after the next unlock with the master password.
    Biometric.forgetEarlier()
    // A copy of a file to attach left by a run that stopped partway, and an
    // export (Exporter, below).
    Picker.forget()
    Exporter.forget()
    guard let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "PassBundlePlatform") else { return }
    // What only the phone's own code does (docs/phones.md, "Talking to the OS").
    let channel = FlutterMethodChannel(name: "passbundle/platform", binaryMessenger: registrar.messenger())
    channel.setMethodCallHandler { call, result in
      switch call.method {
      // Where the core keeps the vault: the App Group's folder, which the
      // AutoFill extension reads too (Shared.swift).
      case "filesDir":
        result(Shared.filesDir())
      // The server an organization's MDM set (managed app configuration's
      // `server_url`, as on Android), if any.
      case "managedServer":
        let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
        let server = (managed?["server_url"] as? String)?.trimmingCharacters(in: .whitespaces)
        result(server?.isEmpty == false ? server : nil)
      // The organization key fingerprint the MDM set next to it
      // (`org_key_fingerprint`), for account recovery at unlock, as it is:
      // the core decides whether it's one (core.dart, recoveryAtUnlock).
      // The third, `local_vaults`, never comes this way: Managed hands all
      // three straight to the core as the app launches.
      case "managedOrgKey":
        let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
        let pin = managed?["org_key_fingerprint"] as? String
        result(pin?.isEmpty == false ? pin : nil)
      // Copying straight from the core to the pasteboard: the value never passes through Dart.
      // Each call about an account names it (core.dart, Core.account).
      case "copy":
        let arguments = call.arguments as? [String: Any]
        guard let id = arguments?["id"] as? String, let what = arguments?["what"] as? String else {
          result(false)
          return
        }
        result(Platform.copy(account: arguments?["account"] as? String ?? "", id: id, what: what))
      case "forgetCopied":
        Platform.forgetCopied()
        result(nil)
      case "sheetDate":
        result(DateFormatter.localizedString(from: Date(), dateStyle: .medium, timeStyle: .none))
      case "openAuthenticator":
        guard let text = (call.arguments as? [String: Any])?["url"] as? String,
          let url = URL(string: text), url.scheme == "otpauth", url.host == "totp"
        else { result(false); return }
        UIApplication.shared.open(url) { result($0) }
      case "printSheet":
        guard UIPrintInteractionController.isPrintingAvailable,
          let pdf = (call.arguments as? [String: Any])?["pdf"] as? FlutterStandardTypedData,
          UIPrintInteractionController.canPrint(pdf.data)
        else { result(false); return }
        let printer = UIPrintInteractionController.shared
        let info = UIPrintInfo(dictionary: nil)
        info.jobName = "PassBundle recovery code"
        printer.printInfo = info
        printer.printingItem = pdf.data
        let finish: (UIPrintInteractionController, Bool, Error?) -> Void = { controller, completed, error in
          controller.printingItem = nil
          if error != nil { result(false) } else if completed { result(true) } else { result(nil) }
        }
        let shown: Bool
        if UIDevice.current.userInterfaceIdiom == .pad,
          let window = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
            .flatMap(\.windows).first(where: \.isKeyWindow) {
          shown = printer.present(from: CGRect(x: window.bounds.midX, y: window.bounds.midY,
            width: 1, height: 1), in: window, animated: true, completionHandler: finish)
        } else {
          shown = printer.present(animated: true, completionHandler: finish)
        }
        if !shown { printer.printingItem = nil; result(false) }
      // A login's website, in the browser: only http and https.
      case "openUrl":
        guard let text = (call.arguments as? [String: Any])?["url"] as? String, let url = URL(string: text),
          url.scheme == "https" || url.scheme == "http"
        else {
          result(false)
          return
        }
        UIApplication.shared.open(url) { opened in result(opened) }
      // Duo's Universal Prompt at sign-in (app/lib/two_step.dart): the link
      // it comes back with, or nil if the person gave up.
      case "duoSignIn":
        DuoSession.shared.start((call.arguments as? [String: Any])?["url"] as? String ?? "") { link in
          result(link)
        }
      case "duoCancel":
        DuoSession.shared.cancel()
        result(nil)
      // Single sign-on (app/lib/sso.dart): the link the server's answer
      // comes back with to the app's own scheme, or nil if the person
      // canceled.
      case "ssoSignIn":
        SsoSession.shared.start((call.arguments as? [String: Any])?["url"] as? String ?? "") { link in
          result(link)
        }
      case "ssoCancel":
        SsoSession.shared.cancel()
        result(nil)
      // Unlocking with Face ID or Touch ID (Biometric, below), each account its own.
      case "biometricStatus":
        result(["status": Biometric.status(account: Platform.account(call)), "method": Shared.biometricMethod()])
      case "biometricEnroll":
        Biometric.enroll(account: Platform.account(call)) { on, error in
          result(["ok": error == nil, "on": on, "error": error as Any])
        }
      // With "for" "reset", the unlock made for setting a new master
      // password on this device, and its prompt says so.
      case "biometricUnlock":
        let reset = (call.arguments as? [String: Any])?["for"] as? String == "reset"
        Shared.unlockWithBiometric(
          account: Platform.account(call), reason: reset ? "Set a new master password" : "Unlock PassBundle",
          forReset: reset
        ) { unlocked, error in
          result(["ok": error == nil, "unlocked": unlocked, "error": error as Any])
        }
      // Confirming it's the person, to approve a sign-in from another device
      // (or with "for" "reset", to set a new master password while unlocked).
      case "biometricConfirmApproval":
        let reset = (call.arguments as? [String: Any])?["for"] as? String == "reset"
        Shared.unlockWithBiometric(
          account: Platform.account(call), reason: reset ? "Set a new master password" : "Approve sign-in",
          forApproval: true, forReset: reset
        ) {
          confirmed, error in
          result(["ok": error == nil, "confirmed": confirmed, "error": error as Any])
        }
      // Tests only: debug builds' stand-in for the Face ID prompt (false in a release build).
      case "biometricStandIn":
        let on = (call.arguments as? [String: Any])?["on"] as? Bool ?? false
        result(Biometric.useStandIn(on))
      // The core was given the PIN's seal at start, above.
      case "deviceSeal":
        result(true)
      case "biometricRemove":
        Biometric.remove(account: Platform.account(call))
        result(["ok": true])
      // An attachment, into the app's Documents folder, which Files shows
      // (On My iPhone, PassBundle). The core writes it there itself.
      case "saveAttachment":
        let arguments = call.arguments as? [String: Any]
        guard let id = arguments?["id"] as? String, let attachment = arguments?["attachmentId"] as? String,
          let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        else {
          result(["ok": false, "error": "Couldn't save that."])
          return
        }
        let account = Platform.account(call)
        DispatchQueue.global(qos: .userInitiated).async {
          var answer: [String: Any] = ["ok": false, "error": "Couldn't save that."]
          if let text = pb_save_attachment_in(account, id, attachment, documents.path) {
            defer { pb_free(text) }
            if let parsed = try? JSONSerialization.jsonObject(with: Data(bytes: text, count: strlen(text)))
              as? [String: Any]
            {
              answer = parsed
              if let path = parsed["path"] as? String {
                answer["path"] = "Files, On My iPhone, PassBundle, " + (path as NSString).lastPathComponent
              }
            }
          }
          DispatchQueue.main.async { result(answer) }
        }
      // A file to attach (Picker, below): copied into the app's tmp folder,
      // and deleted after.
      case "pickFile":
        let limit = ((call.arguments as? [String: Any])?["limit"] as? NSNumber)?.int64Value ?? 0
        Picker.shared.pick(limit: limit) { answer in result(answer) }
      case "forgetPicked":
        Picker.forget()
        result(nil)
      // An export (Exporter, below; app/lib/transfer.dart): the folder the
      // core writes it in, then iOS's document picker for where it's kept.
      case "exportFolder":
        result(Exporter.folder())
      case "exportFile":
        guard let path = (call.arguments as? [String: Any])?["path"] as? String else {
          result(["ok": false, "saved": false])
          return
        }
        Exporter.shared.export(path: path) { saved in result(["ok": true, "saved": saved]) }
      // What iOS may suggest above the keyboard, after each sync (Suggestions, below).
      case "suggest":
        Suggestions.update { count, stored in result(["count": count, "stored": stored]) }
      // Whether PassBundle is on for AutoFill in Settings, and Settings'
      // page for turning it on (AutoFillSetup, below).
      case "autofillStatus":
        AutoFillSetup.status { status in result(status) }
      case "turnOnAutofill":
        AutoFillSetup.openSettings { opened in result(opened) }
      case "autofillSetupStandIn":
        let on = (call.arguments as? [String: Any])?["on"] as? Bool ?? false
        result(AutoFillSetup.useStandIn(on))
      case "autofillSetupOpened":
        result(AutoFillSetup.opened)
      // Expiration reminders while the app is closed (Reminders.swift;
      // closed_reminders.dart): whether notifications show, iOS's question
      // about them, Settings' page for them, the plan (dates and two
      // numbers, never a name), the days said, and a tap.
      case "notificationAccess":
        Reminders.access(center: UNUserNotificationCenter.current()) { access in
          DispatchQueue.main.async { result(access) }
        }
      case "askNotifications":
        Reminders.ask(center: UNUserNotificationCenter.current()) { access in
          DispatchQueue.main.async { result(access) }
        }
      case "openNotificationSettings":
        guard let url = URL(string: UIApplication.openNotificationSettingsURLString) else {
          result(false)
          return
        }
        UIApplication.shared.open(url) { opened in result(opened) }
      case "scheduleReminders":
        let days = Reminders.read((call.arguments as? [String: Any])?["days"])
        Reminders.schedule(days, center: UNUserNotificationCenter.current()) { added in
          DispatchQueue.main.async { result(added) }
        }
      case "remindersDelivered":
        Reminders.said(center: UNUserNotificationCenter.current()) { days in
          DispatchQueue.main.async { result(days) }
        }
      case "remindersOpened":
        result(Reminders.opened)
        Reminders.opened = false
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    // The phone locking: iOS's notice that protected data is about to become
    // unavailable. The app locks, if the person chose that (main.dart).
    let computer = FlutterMethodChannel(name: "passbundle/computer", binaryMessenger: registrar.messenger())
    self.computer = computer
    phoneLocks = NotificationCenter.default.addObserver(
      forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main
    ) { _ in
      computer.invokeMethod("sleeping", arguments: nil)
    }
  }

  private var phoneLocks: NSObjectProtocol?
  private var computer: FlutterMethodChannel?

  // An expiration reminder iOS shows while PassBundle is in front: a banner
  // as at any other time, and kept as said, so the vault doesn't say it
  // again (Reminders.swift). Anything else, as Flutter would.
  override func userNotificationCenter(
    _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
  ) {
    let identifier = notification.request.identifier
    guard Reminders.day(of: identifier) != nil else {
      super.userNotificationCenter(center, willPresent: notification, withCompletionHandler: completionHandler)
      return
    }
    Reminders.keepSaid(identifier)
    completionHandler([.banner, .list, .sound])
  }

  // One tapped: kept as said, and the vault shows Expiring soon, now or
  // once it's unlocked (main.dart, vault.dart).
  override func userNotificationCenter(
    _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
    withCompletionHandler completionHandler: @escaping () -> Void
  ) {
    let identifier = response.notification.request.identifier
    guard Reminders.day(of: identifier) != nil else {
      super.userNotificationCenter(center, didReceive: response, withCompletionHandler: completionHandler)
      return
    }
    Reminders.keepSaid(identifier)
    Reminders.opened = true
    computer?.invokeMethod("expiring", arguments: nil)
    completionHandler()
  }
}

/// Picking a file to attach to an item (docs/phones.md, "Attachments"):
/// iOS's own picker copies the file into the app's tmp folder, which only
/// this app can read, and it's moved into tmp/picked (`Shared.scratchFolder`),
/// for the core to read,
/// encrypt, and send. iOS copies the whole file before the app can see its
/// size, so one larger than the app attaches is deleted at once. The copies
/// are deleted once the upload ends, however it ends (`forget`, which
/// attaching.dart calls), and when the app starts.
final class Picker: NSObject, UIDocumentPickerDelegate {
  static let shared = Picker()
  private var done: FlutterResult?
  private var limit: Int64 = 0

  static var folder: URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("picked", isDirectory: true)
  }

  /// Opens the picker: `{path, name}` of the copy, `{tooLarge: true}`, or
  /// nil when the person chose none.
  func pick(limit: Int64, _ done: @escaping FlutterResult) {
    // One at a time: an earlier one that never came back chose nothing.
    finish(nil)
    self.done = done
    self.limit = limit
    let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
    picker.delegate = self
    picker.allowsMultipleSelection = false
    guard let top = Picker.top() else {
      finish(["error": "PassBundle couldn't open the file picker."])
      return
    }
    top.present(picker, animated: true)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    guard let url = urls.first else { return finish(nil) }
    let name = url.lastPathComponent
    let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { Int64($0) } ?? 0
    if size > limit {
      try? FileManager.default.removeItem(at: url)
      return finish(["tooLarge": true])
    }
    do {
      try Shared.scratchFolder(Picker.folder)
      // A name of the app's own, so the file's name never makes the path.
      let copy = Picker.folder.appendingPathComponent(UUID().uuidString)
      try FileManager.default.moveItem(at: url, to: copy)
      Shared.protect(copy)
      finish(["path": copy.path, "name": name])
    } catch {
      try? FileManager.default.removeItem(at: url)
      finish(["error": "PassBundle couldn't read that file. Check that it's still there."])
    }
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    finish(nil)
  }

  private func finish(_ answer: Any?) {
    let done = self.done
    self.done = nil
    done?(answer)
  }

  /// Deletes every copy the picker made.
  static func forget() {
    try? FileManager.default.removeItem(at: folder)
  }

  private static func top() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    var top = scenes.flatMap(\.windows).first(where: \.isKeyWindow)?.rootViewController
    while let shown = top?.presentedViewController { top = shown }
    return top
  }
}

/// Exporting a file (app/lib/transfer.dart; DESIGN.md in the meta repo,
/// "Archive, export, and import in the apps"): the core writes the export in
/// tmp/export, which only this app can read, out of backups and closed while
/// the phone is locked (`Shared.scratchFolder`); iOS's document picker copies it
/// where the person chooses, and it's deleted at once, whatever they chose,
/// and when the app starts if a run that stopped partway left it.
final class Exporter: NSObject, UIDocumentPickerDelegate {
  static let shared = Exporter()
  private var done: ((Bool) -> Void)?
  private var file: URL?

  static var directory: URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("export", isDirectory: true)
  }

  /// The folder the core writes the export in, new and empty: its path.
  static func folder() -> String? {
    forget()
    do {
      try Shared.scratchFolder(directory)
      return directory.path
    } catch {
      return nil
    }
  }

  /// Deletes whatever is in the folder.
  static func forget() {
    try? FileManager.default.removeItem(at: directory)
  }

  /// Asks where to keep the file at `path`, one the core wrote in the
  /// folder: `done(saved)` once the person has chosen.
  func export(path: String, _ done: @escaping (Bool) -> Void) {
    // One at a time: an earlier one that never came back saved nothing.
    finish(false)
    let url = URL(fileURLWithPath: path)
    let inFolder =
      url.deletingLastPathComponent().resolvingSymlinksInPath().path
      == Exporter.directory.resolvingSymlinksInPath().path
    guard inFolder, FileManager.default.fileExists(atPath: url.path) else {
      done(false)
      return
    }
    self.done = done
    file = url
    let picker = UIDocumentPickerViewController(forExporting: [url], asCopy: true)
    picker.delegate = self
    guard let top = Exporter.top() else {
      finish(false)
      return
    }
    top.present(picker, animated: true)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    finish(!urls.isEmpty)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    finish(false)
  }

  private func finish(_ saved: Bool) {
    if let file {
      try? FileManager.default.removeItem(at: file)
    }
    file = nil
    let done = self.done
    self.done = nil
    done?(saved)
  }

  private static func top() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    var top = scenes.flatMap(\.windows).first(where: \.isKeyWindow)?.rootViewController
    while let shown = top?.presentedViewController { top = shown }
    return top
  }
}

/// Duo's Universal Prompt at sign-in (app/lib/two_step.dart), in the
/// system's sign-in sheet (ASWebAuthenticationSession), which hands back the
/// link the server's Duo page opens, `passbundle://duo-callback?...`. So the
/// app needn't take passbundle:// links from anywhere else, and the core
/// checks the link belongs to the sign-in waiting (core/src/two_step.rs).
final class DuoSession: NSObject, ASWebAuthenticationPresentationContextProviding {
  static let shared = DuoSession()
  private var session: ASWebAuthenticationSession?

  func start(_ text: String, done: @escaping (String?) -> Void) {
    guard let url = URL(string: text), url.scheme == "https" else {
      done(nil)
      return
    }
    session?.cancel()
    let session = ASWebAuthenticationSession(url: url, callbackURLScheme: "passbundle") { [weak self] link, _ in
      DispatchQueue.main.async {
        self?.session = nil
        done(link?.absoluteString)
      }
    }
    session.presentationContextProvider = self
    // Nothing kept from Safari, nor shared with it, and no "wants to use" alert.
    session.prefersEphemeralWebBrowserSession = true
    self.session = session
    if !session.start() {
      self.session = nil
      done(nil)
    }
  }

  func cancel() {
    session?.cancel()
  }

  func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    if let key = scenes.flatMap(\.windows).first(where: \.isKeyWindow) { return key }
    if let scene = scenes.first { return UIWindow(windowScene: scene) }
    return ASPresentationAnchor()
  }
}

/// Single sign-on's sign-in sheet (DESIGN.md in the meta repo, "In the
/// desktop and phone apps"): the system's own browser session, never a web
/// view, whose callback scheme is the app's private-use scheme. The sheet
/// takes the answer itself, so no other app that claims the scheme sees it.
/// Unlike Duo's, it shares Safari's cookies, so the organization's Microsoft
/// sign-in (and Conditional Access's view of the device) carries over; iOS
/// asks the person first.
final class SsoSession: NSObject, ASWebAuthenticationPresentationContextProviding {
  static let shared = SsoSession()
  /// The phones' redirect is `com.passbundle.app:/sso` (core/src/sso.rs).
  static let scheme = "com.passbundle.app"
  private var session: ASWebAuthenticationSession?

  func start(_ text: String, done: @escaping (String?) -> Void) {
    guard let url = URL(string: text), url.scheme == "https" || url.scheme == "http" else {
      done(nil)
      return
    }
    session?.cancel()
    let session = ASWebAuthenticationSession(url: url, callbackURLScheme: SsoSession.scheme) { [weak self] link, _ in
      DispatchQueue.main.async {
        self?.session = nil
        done(link?.absoluteString)
      }
    }
    session.presentationContextProvider = self
    session.prefersEphemeralWebBrowserSession = false
    self.session = session
    if !session.start() {
      self.session = nil
      done(nil)
    }
  }

  func cancel() {
    session?.cancel()
  }

  func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    if let key = scenes.flatMap(\.windows).first(where: \.isKeyWindow) { return key }
    if let scene = scenes.first { return UIWindow(windowScene: scene) }
    return ASPresentationAnchor()
  }
}

/// The iOS app's own piece (docs/phones.md): the pasteboard. The data
/// folder is the App Group's (Shared.swift).
enum Platform {
  /// The account a call is about: its id on this device (core.dart, Core.account).
  static func account(_ call: FlutterMethodCall) -> String {
    (call.arguments as? [String: Any])?["account"] as? String ?? ""
  }

  /// Puts an item's value, or what the person selected in a secret field
  /// they showed ("typed", with no id), on the pasteboard for this device
  /// only (not Universal Clipboard). Secrets expire after 30 seconds, which
  /// iOS enforces even if the app is suspended; a username stays.
  static func copy(account: String, id: String, what: String) -> Bool {
    var length = 0
    let bytes = pb_secret(account, id, what, &length)
    guard let value = Shared.string(bytes, length) else { return false }
    var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
    if what != "username" {
      options[.expirationDate] = Date().addingTimeInterval(30)
    }
    UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: value]], options: options)
    copied = what == "username" ? nil : UIPasteboard.general.changeCount
    return true
  }

  /// The pasteboard's count after the secret copied last.
  private static var copied: Int?

  /// Clears that secret now, if nothing was copied since: what it was copied
  /// from is gone. Reading the count asks for nothing on iOS.
  static func forgetCopied() {
    if copied == UIPasteboard.general.changeCount { UIPasteboard.general.items = [] }
    copied = nil
  }
}

/// Unlocking with Face ID or Touch ID (docs/phones.md, "Unlocking with
/// biometrics"). The user key is kept in the Keychain for this device only,
/// readable only after the person's current Face ID or Touch ID: adding a
/// face or a finger voids it. It goes between the core and the Keychain in
/// Swift, never through Dart; the AutoFill extension reads it too
/// (Shared.swift, which also unlocks with it).
///
/// Each account on the phone has its own Keychain item, named by the
/// account's id on this device (DESIGN.md in the meta repo, "Several accounts
/// in the apps"): turning one off, or iOS voiding it, leaves the others'.
///
/// For tests, debug builds have a stand-in for the prompt that says yes,
/// keeping the key without biometrics, as on Android; release builds refuse
/// it. Real prompts are checked by hand on real phones.
enum Biometric {
  /// The one item a build from before several accounts kept.
  private static let earlier = "user-key"

  /// Kept in the app's own defaults, not the vault's folder, so a test that
  /// clears the folder keeps it.
  private static let standInKey = "biometricStandIn"

  private static var standIn: Bool {
    #if DEBUG
      return UserDefaults.standard.bool(forKey: standInKey)
    #else
      return false
    #endif
  }

  /// Tests only: the stand-in, kept across the app's launches. False in a release build.
  static func useStandIn(_ on: Bool) -> Bool {
    #if DEBUG
      removeAll()
      UserDefaults.standard.set(on, forKey: standInKey)
      return true
    #else
      return false
    #endif
  }

  /// For an account: "setUp", "notSetUp", or "unavailable" (no Face ID or Touch ID set up on this phone).
  static func status(account: String) -> String {
    if !standIn && !LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) {
      return "unavailable"
    }
    return Shared.biometricKept(account) ? "setUp" : "notSetUp"
  }

  /// Turns it off for one account: its Keychain item goes, and the others'
  /// stay. The core calls this when signing out of it.
  static func remove(account: String) {
    Shared.removeBiometric(account)
  }

  /// Every account's, for the tests' stand-in.
  private static func removeAll() {
    SecItemDelete(
      [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Shared.biometricService]
        as CFDictionary)
  }

  /// The item a build from before several accounts kept goes (at start).
  static func forgetEarlier() {
    SecItemDelete(
      [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Shared.biometricService,
        kSecAttrAccount as String: earlier,
      ] as CFDictionary)
  }

  /// Turns it on for an account, while it's unlocked: asks for Face ID or
  /// Touch ID, then keeps its user key in its own item. `done(on, error)`:
  /// on is false if the person cancelled.
  static func enroll(account: String, _ done: @escaping (Bool, String?) -> Void) {
    let method = Shared.biometricMethod()
    guard Shared.isAccount(account) else { return done(false, "Couldn't set up unlocking with \(method).") }
    remove(account: account)
    let keep = {
      var length = 0
      guard let bytes = pb_user_key(account, &length) else { return done(false, "Unlock PassBundle first.") }
      // The key is in the core's buffer, which the core wipes as it frees it,
      // once the Keychain has it or has refused it.
      defer { pb_free_secret(bytes, length) }
      var query = Shared.biometricItem(account)
      // No copy of it is made in Swift: this CFData only points at the
      // core's buffer (and never frees it), whatever the key's length.
      // What iOS makes of it on the way into the Keychain is iOS's own, and
      // can't be wiped from here.
      query[kSecValueData as String] = CFDataCreateWithBytesNoCopy(nil, bytes, length, kCFAllocatorNull)
      if standIn {
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      } else {
        guard
          let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)
        else { return done(false, "Couldn't set up unlocking with \(method).") }
        query[kSecAttrAccessControl as String] = access
      }
      guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
        return done(false, "Couldn't set up unlocking with \(method).")
      }
      done(true, nil)
    }
    if standIn { return keep() }
    LAContext().evaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, localizedReason: "Turn on unlocking PassBundle with \(method)"
    ) { agreed, error in
      DispatchQueue.main.async {
        if agreed { return keep() }
        let cancelling: [LAError.Code] = [.userCancel, .appCancel, .systemCancel]
        let cancelled = (error as? LAError).map { cancelling.contains($0.code) } ?? false
        done(false, cancelled ? nil : "Couldn't set up unlocking with \(method).")
      }
    }
  }
}

/// What iOS suggests above the keyboard and in its passkey sheet
/// (docs/phones.md, "Autofill" and "Passkeys"): after each sync the app
/// gives iOS each login's username and the domains it fills on, and each
/// passkey's site, account name, and IDs, from every unlocked account, never
/// a password or a key. Each names its account and item (`<account>/<item>`),
/// so picking one opens the AutoFill extension on that account's login. A
/// locked account's go once another account's change replaces the list, and
/// come back at its next unlock.
enum Suggestions {
  /// Gives iOS the unlocked accounts' suggestions: `done(count, stored)`, on
  /// the main queue once iOS has them (stored is false while PassBundle is
  /// off for AutoFill in Settings).
  static func update(_ done: @escaping (Int, Bool) -> Void) {
    let found = (Shared.answer(pb_suggestions()) as? [[String: Any]]) ?? []
    let logins = found.compactMap { s -> ASPasswordCredentialIdentity? in
      guard let account = s["account"] as? String, let id = s["id"] as? String,
        let user = s["username"] as? String, let domain = s["domain"] as? String
      else { return nil }
      return ASPasswordCredentialIdentity(
        serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain),
        user: user, recordIdentifier: "\(account)/\(id)")
    }
    let passkeys = Shared.passkeyIdentities()
    let identities: [any ASCredentialIdentity] = logins + passkeys
    let store = ASCredentialIdentityStore.shared
    let answer = { (stored: Bool) in DispatchQueue.main.async { done(identities.count, stored) } }
    // Only while PassBundle is turned on for AutoFill in Settings.
    store.getState { state in
      guard state.isEnabled else { return answer(false) }
      store.replaceCredentialIdentities(identities) { stored, _ in answer(stored) }
    }
  }
}

/// Turning PassBundle on for AutoFill (docs/phones.md, "Autofill"): whether
/// iOS has it on, and Settings' own page where the person switches it on
/// (iOS 17 and later). Nothing turns on without the person, in Settings.
///
/// For tests, debug builds record that Settings would open instead of
/// opening it, as Android's AutofillSetup.kt does; release builds refuse it.
enum AutoFillSetup {
  private static let standInKey = "autofillSetupStandIn"
  /// What the stand-in recorded, in order.
  private(set) static var opened: [[String: Any]] = []

  private static var standIn: Bool {
    #if DEBUG
      return UserDefaults.standard.bool(forKey: standInKey)
    #else
      return false
    #endif
  }

  /// Tests only: false in a release build.
  static func useStandIn(_ on: Bool) -> Bool {
    #if DEBUG
      opened = []
      UserDefaults.standard.set(on, forKey: standInKey)
      return true
    #else
      return false
    #endif
  }

  /// `{platform: "ios", autofillSupported, autofillOn}`, on the main queue.
  static func status(_ done: @escaping ([String: Any]) -> Void) {
    ASCredentialIdentityStore.shared.getState { state in
      DispatchQueue.main.async {
        done(["platform": "ios", "autofillSupported": true, "autofillOn": state.isEnabled])
      }
    }
  }

  /// Opens Settings where PassBundle is switched on for AutoFill: "settings"
  /// once it opened, or nil if it couldn't.
  static func openSettings(_ done: @escaping (String?) -> Void) {
    if standIn {
      opened.append(["for": "autofill", "opens": "credentialProviderSettings"])
      return done("settings")
    }
    ASSettingsHelper.openCredentialProviderAppSettings { error in
      DispatchQueue.main.async { done(error == nil ? "settings" : nil) }
    }
  }
}

/// What an organization's MDM set for the app (its managed app
/// configuration, `com.apple.configuration.managed`), which only Swift can
/// read, handed to the core as it is: the server, the organization key
/// fingerprint, and whether vaults that are only on this iPhone are allowed
/// (`local_vaults`), "" for each the MDM didn't set or set as something other
/// than text. The core decides what they mean (managed.rs), and until
/// they're handed it refuses to make, restore, or change a vault that's only
/// on this iPhone (DESIGN.md in the meta repo, "The managed setting (piece
/// 6)"). They go straight to the core, never through Dart. iOS posts
/// `UserDefaults.didChangeNotification` when the MDM changes the
/// configuration while the app runs (and for any other change to the app's
/// settings), so each is handed on again.
@MainActor
enum Managed {
  private static var watching: NSObjectProtocol?

  static func watch() {
    handOn()
    guard watching == nil else { return }
    watching = NotificationCenter.default.addObserver(
      forName: UserDefaults.didChangeNotification, object: nil, queue: .main
    ) { _ in
      MainActor.assumeIsolated { handOn() }
    }
  }

  static func handOn() {
    let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
    let text = { (key: String) -> String in managed?[key] as? String ?? "" }
    pb_set_managed(text("server_url"), text("org_key_fingerprint"), text("local_vaults"))
  }
}

/// The vault stays out of the app switcher's snapshot (docs/phones.md,
/// "Locking"): a plain cover over the window while the app isn't active.
/// Scene notifications, since Flutter's scene delegate handles the scene's
/// own calls.
///
/// And out of screen recordings, mirroring, and AirPlay, as Android's
/// FLAG_SECURE keeps it out of them: iOS doesn't let an app leave itself out
/// of a capture, but it says while the screen is being captured
/// (`sceneCaptureState`, iOS 17), and for that long the cover stays, saying
/// why. A screenshot can't be stopped on an iPhone, by any app.
@MainActor
enum Snapshot {
  private static var covers: [ObjectIdentifier: UIView] = [:]
  /// Scenes whose screen is being recorded, mirrored, or shared now.
  private static var captured: Set<ObjectIdentifier> = []
  private static var watched: Set<ObjectIdentifier> = []

  static func cover() {
    let center = NotificationCenter.default
    // On the main queue, so on the main actor.
    center.addObserver(forName: UIScene.willDeactivateNotification, object: nil, queue: .main) { note in
      MainActor.assumeIsolated {
        guard let scene = note.object as? UIWindowScene else { return }
        show(scene)
      }
    }
    center.addObserver(forName: UIScene.didActivateNotification, object: nil, queue: .main) { note in
      MainActor.assumeIsolated {
        guard let scene = note.object as? UIWindowScene else { return }
        watch(scene)
        if !captured.contains(ObjectIdentifier(scene)) { hide(scene) }
      }
    }
  }

  /// Hears when the scene's screen starts or stops being captured.
  private static func watch(_ scene: UIWindowScene) {
    guard watched.insert(ObjectIdentifier(scene)).inserted else { return }
    scene.registerForTraitChanges([UITraitSceneCaptureState.self]) { (scene: UIWindowScene, _: UITraitCollection) in
      capturing(scene)
    }
    capturing(scene)
  }

  private static func capturing(_ scene: UIWindowScene) {
    let id = ObjectIdentifier(scene)
    if scene.traitCollection.sceneCaptureState == .active {
      captured.insert(id)
      hide(scene)
      show(scene, saying: "PassBundle is hidden while your screen is recorded or shared.")
    } else if captured.remove(id) != nil {
      hide(scene)
      if scene.activationState != .foregroundActive { show(scene) }
    }
  }

  private static func show(_ scene: UIWindowScene, saying words: String? = nil) {
    guard let window = scene.windows.first, covers[ObjectIdentifier(scene)] == nil else { return }
    let view = UIView(frame: window.bounds)
    view.backgroundColor = .systemBackground
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    if let words {
      let label = UILabel()
      label.text = words
      label.textColor = .secondaryLabel
      label.font = .preferredFont(forTextStyle: .body)
      label.numberOfLines = 0
      label.textAlignment = .center
      label.translatesAutoresizingMaskIntoConstraints = false
      view.addSubview(label)
      NSLayoutConstraint.activate([
        label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        label.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
        label.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
      ])
    }
    window.addSubview(view)
    covers[ObjectIdentifier(scene)] = view
  }

  private static func hide(_ scene: UIWindowScene) {
    covers.removeValue(forKey: ObjectIdentifier(scene))?.removeFromSuperview()
  }
}
