import AuthenticationServices
import UIKit

/// Where a hand-off's items come from, as the Credential Exchange Format's
/// JSON. iOS's is `SystemExchange`; the tests stand in for it
/// (AutoFillTests/ExchangeTests.swift).
protocol ExchangeSource {
  func document(for token: UUID) async throws -> Data
}

/// Passwords and passkeys another app on the phone hands over (DESIGN.md in
/// the meta repo, "Straight from another app on the phone"): the person
/// chooses PassBundle in Apple's Passwords app, "Export Data to Another App",
/// and iOS, 26 and later, opens PassBundle with an activity that holds a
/// token for them.
///
/// - **The token waits here**, in memory only, until an account is unlocked
///   (exchange.dart says why PassBundle opened), so nothing is decrypted
///   while PassBundle is locked.
/// - **It's used once:** forgotten before the items are asked for, whatever
///   comes of it.
/// - **The items never pass through Dart,** a file, or a log: from iOS's types
///   to JSON, into the core, and the JSON is overwritten. Apple's own values,
///   and what their encoder used, can't be, and are let go at once.
@MainActor
final class Exchange {
  static let shared = Exchange(source: systemSource())

  init(source: ExchangeSource?) {
    self.source = source
  }

  private let source: ExchangeSource?
  private var token: UUID?

  /// Told when a hand-off arrives while the app runs.
  var arrived: (() -> Void)?

  /// Whether this phone can do it: iOS 26 or later.
  var here: Bool { source != nil }

  /// Whether one waits for an account to be unlocked.
  var waiting: Bool { token != nil }

  /// Takes the activity iOS opened PassBundle with, if it's a hand-off. A
  /// later one replaces one that still waits: its token is the newer.
  func take(_ activity: NSUserActivity) -> Bool {
    guard #available(iOS 26.0, *), activity.activityType == ASCredentialExchangeActivity else { return false }
    guard let token = activity.userInfo?[ASCredentialImportToken] as? UUID else { return true }
    take(token)
    return true
  }

  func take(_ token: UUID) {
    self.token = token
    arrived?()
  }

  /// "Not now": the items are never asked for.
  func forget() {
    token = nil
  }

  /// Reads the hand-off that waits into an account: what the core found in it
  /// (`pb_import_exchange`), to save or give up like a file's, or the words
  /// to show. While the account is locked, or its session has ended, the
  /// token goes on waiting.
  func read(into account: String) async -> [String: Any] {
    guard let source, token != nil else { return Self.refused(Self.gone) }
    // Asked before the token is used: it works only once.
    let open = await Self.core(account, nil)
    guard open["ok"] as? Bool == true else { return open }
    guard let token else { return Self.refused(Self.gone) }
    self.token = nil
    // Straight into what wipes it: a name for it here would keep the bytes.
    guard let document = try? await HandedOver(source.document(for: token)), document.count > 0 else {
      return Self.refused(Self.gone)
    }
    return await Self.core(account, document)
  }

  static let gone = "The other app's items aren't there anymore. Start again in that app."

  nonisolated private static func refused(_ words: String) -> [String: Any] {
    ["ok": false, "error": words]
  }

  /// The core's answer, off the main thread: it may wait for a call that has
  /// the core, such as a sync. With no document, only whether the account can
  /// take one: it's unlocked, and still signed in on the server.
  /// The document is overwritten as soon as the core has read it.
  nonisolated private static func core(_ account: String, _ document: HandedOver?) async -> [String: Any] {
    await withCheckedContinuation { done in
      DispatchQueue.global(qos: .userInitiated).async {
        let text: UnsafeMutablePointer<CChar>?
        if let document {
          text = document.use { bytes, count in pb_import_exchange(account, bytes, count) }
        } else {
          text = pb_import_exchange(account, nil, 0)
        }
        var answer = refused("PassBundle couldn't read what the other app sent.")
        if let text {
          defer { pb_free(text) }
          let json = Data(bytes: text, count: strlen(text))
          if let parsed = try? JSONSerialization.jsonObject(with: json) as? [String: Any] { answer = parsed }
        }
        done.resume(returning: answer)
      }
    }
  }

  private static func systemSource() -> ExchangeSource? {
    if #available(iOS 26.0, *) { return SystemExchange() }
    return nil
  }
}

/// The items' JSON, its bytes overwritten once they're used. A class, so
/// they're never copied: `Data` copies itself when it's changed while
/// something else holds it, and only the copy would be overwritten.
final class HandedOver: @unchecked Sendable {
  private(set) var bytes: Data

  init(_ bytes: consuming Data) {
    self.bytes = bytes
  }

  var count: Int { bytes.count }

  func use<T>(_ call: (UnsafePointer<UInt8>?, Int) -> T) -> T {
    defer { wipe() }
    return bytes.withUnsafeBytes { call($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
  }

  func wipe() {
    bytes.withUnsafeMutableBytes { all in
      if let start = all.baseAddress { _ = memset_s(start, all.count, 0, all.count) }
    }
  }

  deinit { wipe() }
}

/// iOS's: the items for the token, in Apple's types, written as JSON by their
/// own encoder, which is the Credential Exchange Format's but for a few
/// spellings the core reads too.
@available(iOS 26.0, *)
struct SystemExchange: ExchangeSource {
  func document(for token: UUID) async throws -> Data {
    try Self.document(try await ASCredentialImportManager().importCredentials(token: token))
  }

  static func document(_ items: ASExportedCredentialData) throws -> Data {
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .secondsSince1970
    return try encoder.encode(items)
  }
}
