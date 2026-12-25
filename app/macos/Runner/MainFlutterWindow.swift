import AuthenticationServices
import Cocoa
import PDFKit
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  /// Tells the app the computer is about to sleep, so it can lock first
  /// (docs/core.md, "Locking by itself").
  private var computer: FlutterMethodChannel?
  private var sleepObserver: NSObjectProtocol?
  /// Updates from PassBundle's GitHub releases (Updater.swift), for Settings
  /// (app/lib/updates.dart): calls on passbundle/platform, and how a
  /// download goes on passbundle/updates.
  private let updater = Updater.forThisApp()
  /// Duo at sign-in (DuoSession, below).
  private let duo = DuoSession()
  private var platform: FlutterMethodChannel?
  private var updates: FlutterMethodChannel?
  /// The window, and the app's top edge in it (app/lib/window_chrome.dart):
  /// the app's look (SystemBars in app/lib/theme.dart), and where its band
  /// is, what in it takes clicks, and where the traffic lights go; full
  /// screen, the other way.
  private var chrome: FlutterMethodChannel?

  /// The app's band along the window's top, and what in it takes clicks,
  /// in points from the window's top left: the rest of the band moves the
  /// window, as a title bar does.
  private var band = NSRect.zero
  private var holes: [NSRect] = []

  /// Where the traffic lights go, from the window's top left: the close
  /// button's left edge, their middle, and the height of the band they sit
  /// in. Until the app says, the strip it draws along the top while
  /// signing in or unlocking.
  private var lights = (x: CGFloat(12), middle: CGFloat(16), height: CGFloat(32))
  private var placingLights = false
  private var observers: [NSObjectProtocol] = []

  /// Where macOS keeps the window's frame between launches.
  private static let frameName = "PassBundle"

  /// The PassBundle menu's Settings… (Command-comma): the app opens Settings
  /// over the vault shown (app/lib/main.dart, `fromComputer`). The menu
  /// finds it through the window, which is first in the responder chain.
  @objc func showSettings(_ sender: Any?) {
    computer?.invokeMethod("settings", arguments: nil)
  }

  /// The Edit menu's Cut and Copy (`sendCutAndCopyToTheApp`): the app does
  /// what Command-X and Command-C do in the field or selection that has
  /// the keyboard (`cut` and `copy` on passbundle/computer; app/lib/main.dart),
  /// so a secret field the person showed copies through the core
  /// (app/lib/secret_copy.dart). AppKit's own `cut:` and `copy:` would go to
  /// Flutter's text input, an NSTextView holding the focused field's text,
  /// a hidden field's too, which would put it on the pasteboard itself.
  @objc func cutInApp(_ sender: Any?) {
    editMenu("cut", or: #selector(NSText.cut(_:)), sender)
  }

  @objc func copyInApp(_ sender: Any?) {
    editMenu("copy", or: #selector(NSText.copy(_:)), sender)
  }

  /// With another window in front (a save panel, an alert), Cut and Copy
  /// do there what they always do.
  private func editMenu(_ method: String, or standard: Selector, _ sender: Any?) {
    guard NSApp.keyWindow === self else {
      _ = NSApp.keyWindow?.firstResponder?.tryToPerform(standard, with: sender)
      return
    }
    computer?.invokeMethod(method, arguments: nil)
  }

  /// Points the Edit menu's Cut and Copy at `cutInApp` and `copyInApp`,
  /// which the menu finds through this window, as it finds Settings….
  private func sendCutAndCopyToTheApp() {
    for item in NSApp.mainMenu?.items ?? [] {
      for entry in item.submenu?.items ?? [] {
        switch entry.action {
        case #selector(NSText.cut(_:)): entry.action = #selector(cutInApp(_:))
        case #selector(NSText.copy(_:)): entry.action = #selector(copyInApp(_:))
        default: break
        }
      }
    }
  }

  override func awakeFromNib() {
    // Out of screenshots, screen recordings, and screen sharing from the
    // start; the app lets it in only if the person allowed that in Settings
    // (`capture`; app/lib/window_chrome.dart).
    sharingType = .none
    let flutterViewController = FlutterViewController()
    self.contentViewController = flutterViewController
    // The app draws the window's top (app/lib/window_chrome.dart): its
    // content goes up under a clear title bar with no title, and the
    // traffic lights go where the app leaves them room.
    titleVisibility = .hidden
    titlebarAppearsTransparent = true
    titlebarSeparatorStyle = .none
    styleMask.insert(.fullSizeContentView)
    // Wide enough for the menu, the list, and an item side by side (the
    // app's wide layout starts at 900 points), within the screen; after
    // that, where and how big the person left it.
    self.contentMinSize = NSSize(width: 400, height: 560)
    if !self.setFrameUsingName(Self.frameName) {
      self.setFrame(self.openingFrame(), display: true)
    }
    _ = self.setFrameAutosaveName(Self.frameName)

    RegisterGeneratedPlugins(registry: flutterViewController)

    let computer = FlutterMethodChannel(
      name: "passbundle/computer",
      binaryMessenger: flutterViewController.engine.binaryMessenger)
    sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
    ) { _ in
      computer.invokeMethod("sleeping", arguments: nil)
    }
    self.computer = computer
    // Once the menu is loaded with the rest of MainMenu.xib.
    DispatchQueue.main.async { [weak self] in self?.sendCutAndCopyToTheApp() }

    let messenger = flutterViewController.engine.binaryMessenger
    let updates = FlutterMethodChannel(name: "passbundle/updates", binaryMessenger: messenger)
    updater.progress = { percent in
      DispatchQueue.main.async { updates.invokeMethod("progress", arguments: ["percent": percent]) }
    }
    let platform = FlutterMethodChannel(name: "passbundle/platform", binaryMessenger: messenger)
    platform.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result, updates: updates)
    }
    self.platform = platform
    self.updates = updates

    let chrome = FlutterMethodChannel(name: "passbundle/window", binaryMessenger: messenger)
    chrome.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(FlutterMethodNotImplemented)
        return
      }
      self.handleChrome(call, result: result)
    }
    self.chrome = chrome
    watchTheTitleBar()

    super.awakeFromNib()
  }

  private func handleChrome(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let arguments = call.arguments as? [String: Any]
    switch call.method {
    case "frame":
      result(frameForTheApp())
    case "look":
      guard let dark = arguments?["dark"] as? Bool, let ground = arguments?["ground"] as? Int else {
        result(FlutterError(code: "arguments", message: "look takes dark and ground", details: nil))
        return
      }
      show(dark: dark, ground: ground)
      result(nil)
    case "chrome":
      band = Self.rect(arguments?["band"]) ?? .zero
      holes = (arguments?["holes"] as? [Any] ?? []).compactMap { Self.rect($0) }
      if let at = arguments?["lights"] as? [NSNumber], at.count == 3 {
        lights = (CGFloat(at[0].doubleValue), CGFloat(at[1].doubleValue), CGFloat(at[2].doubleValue))
        placeLights()
      }
      result(nil)
    // The buttons are the traffic lights, which are AppKit's; as they do.
    case "minimize":
      performMiniaturize(nil)
      result(nil)
    case "maximize":
      performZoom(nil)
      result(nil)
    case "close":
      performClose(nil)
      result(nil)
    // Whether screenshots, screen recordings, and screen sharing may take
    // the window, as the person chose in Settings.
    case "capture":
      guard let allowed = arguments?["allowed"] as? Bool else {
        result(FlutterError(code: "arguments", message: "capture takes allowed", details: nil))
        return
      }
      sharingType = allowed ? .readOnly : .none
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// [left, top, right, bottom], from the window's top left.
  private static func rect(_ value: Any?) -> NSRect? {
    guard let edges = value as? [NSNumber], edges.count == 4 else { return nil }
    let e = edges.map { CGFloat($0.doubleValue) }
    return NSRect(x: e[0], y: e[1], width: e[2] - e[0], height: e[3] - e[1])
  }

  private func frameForTheApp(fullScreen: Bool? = nil) -> [String: Any] {
    [
      "style": "mac",
      "fullScreen": fullScreen ?? styleMask.contains(.fullScreen),
      "maximized": isZoomed,
      "active": isKeyWindow,
    ]
  }

  /// What's left of the frame as the app is, light or dark, whatever the
  /// Mac's own setting (the traffic lights' look), and the app's ground
  /// (0xRRGGBB) behind it, where the window shows before the app draws.
  private func show(dark: Bool, ground: Int) {
    appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    backgroundColor = NSColor(
      srgbRed: CGFloat((ground >> 16) & 0xff) / 255, green: CGFloat((ground >> 8) & 0xff) / 255,
      blue: CGFloat(ground & 0xff) / 255, alpha: 1)
  }

  /// AppKit lays the title bar out again as the window changes (its size,
  /// the screen, full screen, becoming key), and puts the traffic lights
  /// back where a title bar has them: they go back where the app has room
  /// for them each time, before anything's drawn.
  private func watchTheTitleBar() {
    let center = NotificationCenter.default
    for name in [
      NSWindow.didResizeNotification, NSWindow.didEndLiveResizeNotification,
      NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification,
      NSWindow.didChangeBackingPropertiesNotification, NSWindow.didChangeScreenNotification,
    ] {
      observers.append(center.addObserver(forName: name, object: self, queue: .main) { [weak self] _ in
        self?.placeLights()
      })
    }
    // As AppKit moves them, or their title bar: at once, so the lights are
    // never drawn where AppKit had them.
    observers.append(center.addObserver(forName: NSView.frameDidChangeNotification, object: nil, queue: nil) {
      [weak self] note in
      guard let self, let view = note.object as? NSView, view.window === self,
        self.lightViews().contains(where: { $0 === view })
      else { return }
      self.placeLights()
    })
    // Full screen hides the traffic lights: the app drops their room as it
    // goes in, and they come back where they were as it comes out.
    observers.append(center.addObserver(forName: NSWindow.willEnterFullScreenNotification, object: self, queue: .main) {
      [weak self] _ in
      self?.tellTheApp(fullScreen: true)
      // And as it is once it's had time to get there, in case it didn't.
      DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self?.tellTheApp() }
    })
    observers.append(center.addObserver(forName: NSWindow.didEnterFullScreenNotification, object: self, queue: .main) {
      [weak self] _ in self?.tellTheApp()
    })
    observers.append(center.addObserver(forName: NSWindow.didExitFullScreenNotification, object: self, queue: .main) {
      [weak self] _ in
      self?.placeLights()
      self?.tellTheApp(fullScreen: false)
    })
    for name in [NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification] {
      observers.append(center.addObserver(forName: name, object: self, queue: .main) { [weak self] _ in
        self?.tellTheApp()
      })
    }
    placeLights()
  }

  private func tellTheApp(fullScreen: Bool? = nil) {
    chrome?.invokeMethod("frame", arguments: frameForTheApp(fullScreen: fullScreen))
  }

  private func lightButtons() -> [NSButton] {
    [.closeButton, .miniaturizeButton, .zoomButton].compactMap { standardWindowButton($0) }
  }

  /// The traffic lights, their title bar, and its container.
  private func lightViews() -> [NSView] {
    var views: [NSView] = lightButtons()
    if let titlebar = views.first?.superview {
      views.append(titlebar)
      if let container = titlebar.superview { views.append(container) }
    }
    return views
  }

  /// The traffic lights where the app has room for them (`lights`): their
  /// container as tall as the app's band, and the lights in it, at their
  /// own spacing.
  private func placeLights() {
    let buttons = lightButtons()
    guard !placingLights, !styleMask.contains(.fullScreen), buttons.count == 3,
      let titlebar = buttons[0].superview, let container = titlebar.superview,
      let frameView = container.superview
    else { return }
    placingLights = true
    defer { placingLights = false }
    for view in [container, titlebar] + (buttons as [NSView]) where !view.postsFrameChangedNotifications {
      view.postsFrameChangedNotifications = true
    }
    var frame = container.frame
    frame.size.height = lights.height
    frame.origin.y = frameView.bounds.height - lights.height
    if container.frame != frame {
      container.frame = frame
    }
    let pitch = buttons[1].frame.minX - buttons[0].frame.minX
    let windowHeight = frameView.bounds.height
    for (i, button) in buttons.enumerated() {
      let middle = titlebar.convert(
        NSPoint(x: lights.x + CGFloat(i) * (pitch > 0 ? pitch : 20), y: windowHeight - lights.middle), from: nil)
      let origin = NSPoint(x: middle.x.rounded(), y: (middle.y - button.frame.height / 2).rounded())
      if button.frame.origin != origin {
        button.setFrameOrigin(origin)
      }
    }
    titlebar.updateTrackingAreas()
  }

  /// A press on the app's band where nothing of the app's takes it moves
  /// the window, and a double click there does what System Settings says
  /// (`AppleActionOnDoubleClick`), as a title bar would; anything else is
  /// the app's, or AppKit's (the traffic lights).
  override func sendEvent(_ event: NSEvent) {
    if event.type == .leftMouseDown, movesTheWindow(event) {
      if event.clickCount == 2 {
        doubleClicked()
      } else if event.clickCount == 1 {
        if !event.modifierFlags.contains(.command) {
          if !NSApp.isActive { NSApp.activate() }
          if !isKeyWindow { makeKeyAndOrderFront(nil) }
        }
        performDrag(with: event)
      }
      return
    }
    super.sendEvent(event)
  }

  private func movesTheWindow(_ event: NSEvent) -> Bool {
    guard !band.isEmpty, !styleMask.contains(.fullScreen), let view = contentViewController?.view else {
      return false
    }
    for button in lightButtons() where !button.isHidden {
      if button.convert(button.bounds, to: nil).contains(event.locationInWindow) { return false }
    }
    let local = view.convert(event.locationInWindow, from: nil)
    let point = NSPoint(x: local.x, y: view.isFlipped ? local.y : view.bounds.height - local.y)
    return band.contains(point) && !holes.contains { $0.contains(point) }
  }

  /// As System Settings, Desktop & Dock, says a double click on a window's
  /// title bar does: zoom (or fill, which the window does as zoom),
  /// minimize, or nothing.
  private func doubleClicked() {
    let defaults = UserDefaults.standard
    switch defaults.string(forKey: "AppleActionOnDoubleClick") {
    case "Minimize":
      performMiniaturize(nil)
    case "None", "Do Nothing":
      break
    case .none:
      if defaults.bool(forKey: "AppleMiniaturizeOnDoubleClick") {
        performMiniaturize(nil)
      } else {
        performZoom(nil)
      }
    default:
      performZoom(nil)
    }
  }

  /// 1200 by 800 points, or as much of the screen as there is, centered.
  private func openingFrame() -> NSRect {
    let visible = (self.screen ?? NSScreen.main)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
    let chrome = self.frameRect(forContentRect: NSRect(x: 0, y: 0, width: 100, height: 100)).size
    let content = NSSize(
      width: max(self.contentMinSize.width, min(1200, visible.width - 40 - (chrome.width - 100))),
      height: max(self.contentMinSize.height, min(800, visible.height - 40 - (chrome.height - 100))))
    let size = self.frameRect(forContentRect: NSRect(origin: .zero, size: content)).size
    return NSRect(
      x: visible.midX - size.width / 2, y: visible.midY - size.height / 2,
      width: size.width, height: size.height)
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult, updates: FlutterMethodChannel) {
    let arguments = call.arguments as? [String: Any]
    let updater = self.updater
    switch call.method {
    case "sheetDate":
      result(DateFormatter.localizedString(from: Date(), dateStyle: .medium, timeStyle: .none))
    case "openAuthenticator":
      guard let text = arguments?["url"] as? String, let url = URL(string: text),
        url.scheme == "otpauth", url.host == "totp"
      else { result(false); return }
      result(NSWorkspace.shared.open(url))
    case "printSheet":
      guard let pdf = arguments?["pdf"] as? FlutterStandardTypedData,
        let document = PDFDocument(data: pdf.data),
        let operation = document.printOperation(for: NSPrintInfo.shared,
          scalingMode: PDFPrintScalingMode(rawValue: 1)!, autoRotate: true)
      else { result(false); return }
      operation.jobTitle = "PassBundle recovery code"
      operation.runModal(for: self, delegate: nil, didRun: nil, contextInfo: nil)
      result(true)
    // A login's website, in the browser: only http and https.
    case "openUrl":
      guard let text = arguments?["url"] as? String, let url = URL(string: text),
        url.scheme == "https" || url.scheme == "http"
      else {
        result(false)
        return
      }
      result(NSWorkspace.shared.open(url))
    // A file to attach to an item, to send in a file Send ("send": true;
    // app/lib/attaching.dart), to import ("import": true;
    // app/lib/transfer.dart), a local vault's backup to restore
    // ("restore": true; app/lib/local_vault.dart), or a picture for a
    // login's icon ("picture": true; app/lib/picked_icons.dart): its path and name, or nil
    // if the person gave up. The core reads it where it is, so nothing is
    // copied.
    case "pickFile":
      let sending = arguments?["send"] as? Bool ?? false
      let importing = arguments?["import"] as? Bool ?? false
      let restoring = arguments?["restore"] as? Bool ?? false
      let picture = arguments?["picture"] as? Bool ?? false
      let panel = NSOpenPanel()
      panel.canChooseFiles = true
      panel.canChooseDirectories = false
      panel.allowsMultipleSelection = false
      panel.message =
        restoring
        ? "Choose a backup to restore"
        : importing
          ? "Choose a file to import"
          : sending ? "Choose a file to send" : picture ? "Choose a picture" : "Choose a file to attach"
      panel.prompt = restoring || importing || sending || picture ? "Choose" : "Attach"
      panel.beginSheetModal(for: self) { response in
        guard response == .OK, let url = panel.url else { return result(nil) }
        result(["path": url.path, "name": url.lastPathComponent])
      }
    // Where to save an export (app/lib/transfer.dart), a local vault's
    // backup ("backup": true), or the sheet to fill in by hand ("sheet":
    // true; both app/lib/local_vault.dart), with the name it suggests: its
    // path, or nil if the person gave up. The panel asks before replacing a
    // file that's there. The core writes the file itself, or the app the
    // sheet.
    case "saveFile":
      let backingUp = arguments?["backup"] as? Bool ?? false
      let sheet = arguments?["sheet"] as? Bool ?? false
      let panel = NSSavePanel()
      panel.nameFieldStringValue = arguments?["name"] as? String ?? "passbundle_export.json"
      panel.message =
        backingUp ? "Save a backup" : sheet ? "Save the sheet" : "Choose where to save your export"
      panel.prompt = "Save"
      panel.canCreateDirectories = true
      panel.isExtensionHidden = false
      panel.beginSheetModal(for: self) { response in
        guard response == .OK, let url = panel.url else { return result(nil) }
        result(url.path)
      }
    // Duo's Universal Prompt at sign-in (app/lib/two_step.dart): the link
    // it comes back with, or nil if the person gave up.
    case "duoSignIn":
      duo.window = self
      duo.start(arguments?["url"] as? String ?? "") { link in result(link) }
    case "duoCancel":
      duo.cancel()
      result(nil)
    case "updateStatus":
      result(updater.status())
    case "updateCheck":
      let quiet = arguments?["quiet"] as? Bool ?? false
      DispatchQueue.global(qos: .userInitiated).async {
        let answer = updater.check(quiet: quiet)
        DispatchQueue.main.async { result(answer) }
      }
    case "updateInstall":
      DispatchQueue.global(qos: .userInitiated).async {
        let (answer, replaced) = updater.install()
        DispatchQueue.main.async {
          result(answer)
          if let replaced { MainFlutterWindow.restart(replaced, updates: updates) }
        }
      }
    case "updateAuto":
      updater.setAuto(arguments?["on"] as? Bool ?? true)
      result(true)
    case "updateReveal":
      result(updater.reveal())
    // Unlocking with Touch ID (TouchID.swift), each account its own, as the
    // iPhone app's calls are (app/ios/Runner/AppDelegate.swift).
    case "biometricStatus":
      let account = arguments?["account"] as? String ?? ""
      result(["status": core() == nil ? "unsupported" : TouchID.status(account: account), "method": TouchID.method])
    case "biometricEnroll":
      guard let core = core() else { return result(["ok": false, "on": false, "error": TouchID.off]) }
      TouchID.enroll(account: arguments?["account"] as? String ?? "", core: core) { on, error in
        result(["ok": error == nil, "on": on, "error": error as Any])
      }
    // With "for" "reset", the unlock made for setting a new master password
    // on this Mac, and its prompt says so.
    case "biometricUnlock":
      guard let core = core() else { return result(["ok": false, "unlocked": false, "error": TouchID.off]) }
      let reset = arguments?["for"] as? String == "reset"
      TouchID.unlock(
        account: arguments?["account"] as? String ?? "", core: core,
        reason: reset ? "set a new master password" : "unlock your vault", forReset: reset
      ) { unlocked, error in
        result(["ok": error == nil, "unlocked": unlocked, "error": error as Any])
      }
    // Confirming it's the person, to approve a sign-in from another device
    // (or with "for" "reset", to set a new master password while unlocked).
    case "biometricConfirmApproval":
      guard let core = core() else { return result(["ok": false, "confirmed": false, "error": TouchID.off]) }
      let reset = arguments?["for"] as? String == "reset"
      TouchID.unlock(
        account: arguments?["account"] as? String ?? "", core: core,
        reason: reset ? "set a new master password" : "approve a sign-in", forApproval: true,
        forReset: reset
      ) { confirmed, error in
        result(["ok": error == nil, "confirmed": confirmed, "error": error as Any])
      }
    case "biometricRemove":
      TouchID.remove(account: arguments?["account"] as? String ?? "")
      result(["ok": true])
    // Unlocking with a PIN: the core is given this Mac's seal for what it
    // keeps (DeviceSeal.swift) before Dart first asks it about a PIN. False
    // on a Mac without a Secure Enclave, where no PIN is offered.
    case "deviceSeal":
      _ = core()
      result(sealsToDevice)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// The core Dart opened, for Touch ID, found the first time it's needed
  /// (Dart opens it before anything asks): it's told how to turn an
  /// account's Touch ID off, which signing out does, and given this Mac's
  /// seal for what unlocking with a PIN keeps, where the Mac has one.
  private var loadedCore: LoadedCore?
  private var sealsToDevice = false
  private func core() -> LoadedCore? {
    if loadedCore == nil, let found = LoadedCore.find() {
      found.onRemove { account in
        guard let account else { return }
        TouchID.remove(account: String(cString: account))
      }
      sealsToDevice = found.giveDeviceSeal()
      loadedCore = found
    }
    return loadedCore
  }

  /// The new version is in place: the old copy's desktop agent stops (the
  /// new PassBundle starts its own), and PassBundle quits and opens again.
  private static func restart(_ replaced: Updater.Replaced, updates: FlutterMethodChannel) {
    for pid in replaced.helpers { kill(pid, SIGTERM) }
    do {
      try Updater.relaunch(replaced.app, after: [getpid()] + replaced.helpers)
    } catch {
      updates.invokeMethod(
        "installed",
        arguments: ["ok": false, "error": "PassBundle is updated. Quit it and open it again to finish."])
      return
    }
    // A moment for Settings to say so.
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { NSApp.terminate(nil) }
  }
}

/// Duo's Universal Prompt at sign-in (app/lib/two_step.dart), in the
/// system's sign-in window (ASWebAuthenticationSession), which hands back the
/// link the server's Duo page opens, `passbundle://duo-callback?...`. So the
/// app needn't take passbundle:// links from anywhere else, and the core
/// checks the link belongs to the sign-in waiting (core/src/two_step.rs).
final class DuoSession: NSObject, ASWebAuthenticationPresentationContextProviding {
  weak var window: NSWindow?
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
    // Nothing kept from the browser, nor shared with it.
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
    window ?? NSApp.keyWindow ?? ASPresentationAnchor()
  }
}
