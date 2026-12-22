import AuthenticationServices
import XCTest

/// Passwords another app on the phone hands over (Runner/Exchange.swift,
/// compiled in here with the core linked in), with a made-up token and a
/// made-up source in place of iOS's, on the core's sample vault: the token
/// waits while the account is locked, works once, and is forgotten with "Not
/// now"; a hand-off iOS won't give says so; and items in Apple's own types,
/// through Apple's own encoder, come in as the core's test vectors have
/// them. Only a real hand-off from the Passwords app proves iOS offers
/// PassBundle there.
@MainActor
final class ExchangeTests: XCTestCase {
  /// Stands in for iOS: gives `items` for `token`, once, as iOS does.
  final class Source: ExchangeSource, @unchecked Sendable {
    let token = UUID()
    var items: () throws -> Data
    var asked: [UUID] = []
    /// What happens while iOS hands the items over.
    var meanwhile: (@MainActor () async -> Void)?

    init(_ items: @escaping () throws -> Data) { self.items = items }

    func document(for token: UUID) async throws -> Data {
      asked.append(token)
      guard token == self.token, asked.count == 1 else { throw CocoaError(.userCancelled) }
      await meanwhile?()
      return try items()
    }
  }

  static let account = "0123456789abcdef0123456789abcdef"

  override func setUp() async throws {
    continueAfterFailure = false
    let folder = try XCTUnwrap(Shared.filesDir())
    let files = FileManager.default
    for name in (try? files.contentsOfDirectory(atPath: folder)) ?? [] {
      try files.removeItem(atPath: "\(folder)/\(name)")
    }
    let sample = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .appendingPathComponent("../../test/sample").standardizedFileURL
    let kept = "\(folder)/accounts/\(Self.account)"
    try files.createDirectory(atPath: kept, withIntermediateDirectories: true)
    for name in ["settings.json", "sync.json"] {
      try files.copyItem(atPath: sample.appendingPathComponent(name).path, toPath: "\(kept)/\(name)")
    }
    try """
      {"device": "00000000-0000-4000-8000-000000000000", "active": "\(Self.account)", "accounts": [
        {"id": "\(Self.account)", "name": "Work", "tone": "emerald"}]}
      """.write(toFile: "\(folder)/accounts.json", atomically: true, encoding: .utf8)
    _ = Shared.answer(pb_autofill_open(folder))
  }

  override func tearDown() async throws {
    _ = Shared.answer(pb_autofill_close())
  }

  private func unlock() throws {
    let answer = try XCTUnwrap(Shared.answer(pb_unlock(Self.account, AutoFillTests.password)) as? [String: Any])
    XCTAssertEqual(answer["ok"] as? Bool, true)
  }

  /// The core's test vectors (core/tests/vectors/credential-exchange-v1.json).
  private func vectors() throws -> [String: Any] {
    let path = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .appendingPathComponent("../../../core/tests/vectors/credential-exchange-v1.json").standardizedFileURL
    return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: Any])
  }

  private func bytes(_ value: Any?) throws -> Data {
    var text = try XCTUnwrap(value as? String)
      .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while text.count % 4 != 0 { text += "=" }
    return try XCTUnwrap(Data(base64Encoded: text))
  }

  private func count(_ answer: [String: Any], _ name: String) -> Int? {
    (answer["kinds"] as? [String: Any])?[name] as? Int
  }

  func testTheTokenWaitsForTheAccountAndWorksOnce() async throws {
    let document = try XCTUnwrap((vectors()["documents"] as? [String: [String: Any]])?["apple"]?["document"])
    let source = Source { try JSONSerialization.data(withJSONObject: document) }
    let exchange = Exchange(source: source)
    XCTAssertTrue(exchange.here)
    XCTAssertFalse(exchange.waiting)
    var arrivals = 0
    exchange.arrived = { arrivals += 1 }
    exchange.take(source.token)
    XCTAssertEqual(arrivals, 1)

    // Locked: nothing is asked for, and it goes on waiting.
    var answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["ok"] as? Bool, false)
    XCTAssertEqual(answer["unlocked"] as? Bool, false)
    XCTAssertEqual(source.asked, [])
    XCTAssertTrue(exchange.waiting)

    try unlock()
    answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer["error"] ?? "")")
    XCTAssertEqual(source.asked, [source.token])
    XCTAssertFalse(exchange.waiting)
    XCTAssertEqual(answer["from"] as? String, "Passwords")
    XCTAssertEqual(count(answer, "login"), 7)
    XCTAssertEqual(count(answer, "sshKey"), 1)
    XCTAssertEqual(answer["passkeys"] as? Int, 4)
    // Only counts, and names of folders: nothing anyone could sign in with.
    let said = String(decoding: try JSONSerialization.data(withJSONObject: answer), as: UTF8.self)
    for secret in ["JBSWY3DPEHPK3PXP", "4111111111111111", "harbor-books", "correct horse"] {
      XCTAssertFalse(said.contains(secret))
    }

    // Used: asking again asks iOS for nothing.
    answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["error"] as? String, Exchange.gone)
    XCTAssertEqual(source.asked.count, 1)
  }

  func testNotNowForgetsIt() async throws {
    try unlock()
    let source = Source { Data("{}".utf8) }
    let exchange = Exchange(source: source)
    exchange.take(source.token)
    exchange.forget()
    XCTAssertFalse(exchange.waiting)
    let answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["error"] as? String, Exchange.gone)
    XCTAssertEqual(source.asked, [])
  }

  func testAHandOffIOSWontGiveSaysSoAndIsForgotten() async throws {
    try unlock()
    for items in [{ throw CocoaError(.userCancelled) }, { Data() }] as [() throws -> Data] {
      let source = Source(items)
      let exchange = Exchange(source: source)
      exchange.take(source.token)
      let answer = await exchange.read(into: Self.account)
      XCTAssertEqual(answer["error"] as? String, Exchange.gone)
      XCTAssertFalse(exchange.waiting)
    }
    // What isn't the format is refused in the core's words.
    let source = Source { Data("{}".utf8) }
    let exchange = Exchange(source: source)
    exchange.take(source.token)
    let answer = await exchange.read(into: Self.account)
    XCTAssertTrue((answer["error"] as? String ?? "").hasPrefix("PassBundle couldn't read"))
  }

  /// The core holds nothing to import: saving says so before anything else.
  private func nothingPending() -> Bool {
    let answer = Shared.answer(pb_import_save(Self.account, "personal")) as? [String: Any]
    return (answer?["error"] as? String ?? "").hasPrefix("Choose a file to import first")
  }

  func testNotNowWhileTheItemsComeLeavesNothingInTheCore() async throws {
    try unlock()
    let document = try XCTUnwrap((vectors()["documents"] as? [String: [String: Any]])?["apple"]?["document"])
    let source = Source { try JSONSerialization.data(withJSONObject: document) }
    let exchange = Exchange(source: source)
    source.meanwhile = { exchange.forget() }
    exchange.take(source.token)
    let answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["ok"] as? Bool, false)
    XCTAssertEqual(answer["error"] as? String, Exchange.gone)
    XCTAssertFalse(exchange.waiting)
    // A summary would have come back had the core read them.
    XCTAssertNil(answer["kinds"])
    XCTAssertTrue(nothingPending())
  }

  func testLockedWhileTheItemsComeLeavesNothingInTheCore() async throws {
    try unlock()
    let document = try XCTUnwrap((vectors()["documents"] as? [String: [String: Any]])?["apple"]?["document"])
    let source = Source { try JSONSerialization.data(withJSONObject: document) }
    let exchange = Exchange(source: source)
    let folder = try XCTUnwrap(Shared.filesDir())
    // Every account locks, as when the phone locks.
    source.meanwhile = {
      _ = Shared.answer(pb_autofill_close())
      _ = Shared.answer(pb_autofill_open(folder))
    }
    exchange.take(source.token)
    let answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["error"] as? String, Exchange.lockedMeanwhile)
    XCTAssertNil(answer["kinds"])
  }

  func testOneReadAtATime() async throws {
    try unlock()
    let document = try XCTUnwrap((vectors()["documents"] as? [String: [String: Any]])?["apple"]?["document"])
    let source = Source { try JSONSerialization.data(withJSONObject: document) }
    let exchange = Exchange(source: source)
    var second: [String: Any] = [:]
    source.meanwhile = { second = await exchange.read(into: Self.account) }
    exchange.take(source.token)
    let first = await exchange.read(into: Self.account)
    XCTAssertEqual(first["ok"] as? Bool, true, "\(first["error"] ?? "")")
    XCTAssertEqual(second["error"] as? String, Exchange.busy)
    XCTAssertEqual(source.asked.count, 1)
    _ = Shared.answer(pb_import_cancel(Self.account))
  }

  func testAPhoneThatCantHasNothingWaiting() async {
    let exchange = Exchange(source: nil)
    XCTAssertFalse(exchange.here)
    let answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["error"] as? String, Exchange.gone)
  }

  func testItsBytesAreOverwrittenOnceRead() {
    let document = HandedOver(Data("a password".utf8))
    XCTAssertEqual(document.use { _, count in count }, 10)
    XCTAssertEqual(document.bytes, Data(count: 10))
  }

  func testOnlyTheHandOffsActivityIsTaken() throws {
    guard #available(iOS 26.0, *) else { throw XCTSkip("iOS 26 and later") }
    let exchange = Exchange(source: Source { Data() })
    XCTAssertFalse(exchange.take(NSUserActivity(activityType: NSUserActivityTypeBrowsingWeb)))
    XCTAssertFalse(exchange.waiting)
    let activity = NSUserActivity(activityType: ASCredentialExchangeActivity)
    XCTAssertTrue(exchange.take(activity))
    XCTAssertFalse(exchange.waiting, "no token in it")
    activity.userInfo = [ASCredentialImportToken: UUID()]
    XCTAssertTrue(exchange.take(activity))
    XCTAssertTrue(exchange.waiting)
    // What the app says it opens for (Runner/Info.plist) is this activity.
    let plist = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .appendingPathComponent("../Runner/Info.plist").standardizedFileURL
    let info = try XCTUnwrap(NSDictionary(contentsOf: plist))
    XCTAssertEqual(info["NSUserActivityTypes"] as? [String], [ASCredentialExchangeActivity])
  }

  /// Apple's types, as the Passwords app fills them in, written by Apple's
  /// encoder: the spellings the core was made to read.
  func testItemsInApplesOwnTypesComeIn() async throws {
    guard #available(iOS 26.0, *) else { throw XCTSkip("iOS 26 and later") }
    try unlock()
    let vector = try XCTUnwrap((vectors()["passkeys"] as? [[String: Any]])?.first?["credential"] as? [String: Any])
    let text = { (value: String) in ASImportableEditableField(id: nil, fieldType: .string, value: value) }
    let hidden = { (value: String) in ASImportableEditableField(id: nil, fieldType: .concealedString, value: value) }
    let login = ASImportableItem(
      id: Data([1]), created: Date(timeIntervalSince1970: 1_705_142_400), lastModified: Date(), title: "Harbor Books",
      scope: ASImportableCredentialScope(urls: [URL(string: "https://harbor-books.test/sign-in")!]),
      credentials: [
        .basicAuthentication(.init(userName: text("ana@example.test"), password: hidden("a password"))),
        .passkey(
          .init(
            credentialID: try bytes(vector["credentialId"]), relyingPartyIdentifier: "harbor-books.test",
            userName: "ana@example.test", userDisplayName: "Ana", userHandle: try bytes(vector["userHandle"]),
            key: try bytes(vector["key"]))),
        .totp(
          .init(
            secret: Data("12345678901234567890".utf8), period: 30, digits: 6, userName: "ana", algorithm: .sha1,
            issuer: "Harbor")),
        .note(.init(content: text("On the pier"))),
      ])
    let wifi = ASImportableItem(
      id: Data([2]), created: Date(), lastModified: Date(), title: "Home",
      credentials: [
        .wifi(.init(ssid: text("Harbor 5G"), networkSecurityType: nil, passphrase: hidden("correct horse")))
      ])
    let inner = ASImportableCollection(
      id: Data([4]), created: nil, lastModified: nil, title: "Online", items: [.init(item: Data([1]))])
    let items = ASExportedCredentialData(
      accounts: [
        ASImportableAccount(
          id: Data([0]), userName: "", email: "",
          collections: [
            ASImportableCollection(
              id: Data([3]), created: nil, lastModified: nil, title: "Shops", items: [], subcollections: [inner])
          ], items: [login, wifi])
      ], formatVersion: .v1, exporterRelyingPartyIdentifier: "apple.com", exporterDisplayName: "Passwords",
      timestamp: Date())
    let source = Source { try SystemExchange.document(items) }
    let exchange = Exchange(source: source)
    exchange.take(source.token)
    let answer = await exchange.read(into: Self.account)
    XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer["error"] ?? "")")
    XCTAssertEqual(count(answer, "login"), 1)
    XCTAssertEqual(count(answer, "note"), 1)
    XCTAssertEqual(answer["passkeys"] as? Int, 1)
    // "Shops" and "Shops/Online".
    XCTAssertEqual(answer["folders"] as? Int, 2)
    XCTAssertEqual((answer["leftOut"] as? [Any])?.count, 0, "\(answer["leftOut"] ?? "")")
  }
}
