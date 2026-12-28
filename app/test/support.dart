// Shared by the app's tests: the real fonts (tests otherwise draw boxes), the
// core opened on a folder of the test's own, waiting for slow calls, which
// run on real isolates outside the test's fake clock, and a phone stood in
// for on this computer.
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/material.dart' show LinearProgressIndicator;
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/icons.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/vault.dart';

/// The sample vault's master password (the core's test vectors).
const samplePassword = 'correct horse battery staple 1';

Future<void> loadFonts() async {
  await (FontLoader(
    'Google Sans Flex',
  )..addFont(rootBundle.load('assets/fonts/GoogleSansFlex-wght.ttf'))).load();
  await (FontLoader(
    'MaterialIcons',
  )..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'))).load();
}

/// The core on a new, empty folder: signed out. The app opens on the
/// sign-in screen, as on a device past its first start (local_vault.dart,
/// `isFirstStart`), which these tests are about; with [firstStart], on the
/// first screen, as the first time it opens.
String openEmpty({bool lockOnSleep = false, bool firstStart = false}) {
  final dir = Directory.systemTemp.createTempSync('pb-app-test-').path;
  Core().openAt(dir);
  debugFirstStart = firstStart ? null : false;
  machineDoesntLock(lockOnSleep);
  return dir;
}

/// The core on a new folder holding the sample vault (test/sample): locked.
/// It's the core's test vectors' vault, with what PassBundle's server says
/// with each item and shared folder (`edit`, `viewPassword`, `permissions`,
/// `readOnly`, `hidePasswords`, `manage`): the person may do anything.
/// With `policies`, its kept sync has them, as the server sends them; the
/// items in `asking` ask for the master password again, as the web vault
/// sets it; `changed` items (by id) and shared folders have those of the
/// server's plain fields (`edit`, `viewPassword`, `permissions`, a shared
/// folder's `keykeeper` grid) set as given; the profile has the fields in
/// `profile` set as given (`premium`, say); and `folders` are shared folders
/// it has besides the sample's one, each with that one's other fields.
String openSample({
  bool lockOnSleep = false,
  List<Map<String, dynamic>>? policies,
  Set<String> asking = const {},
  Map<String, Map<String, dynamic>> changed = const {},
  Map<String, dynamic> profile = const {},
  List<Map<String, dynamic>> folders = const [],
}) {
  final dir = Directory.systemTemp.createTempSync('pb-app-test-').path;
  for (final name in ['settings.json', 'sync.json']) {
    File('test/sample/$name').copySync('$dir/$name');
  }
  if (policies != null ||
      asking.isNotEmpty ||
      changed.isNotEmpty ||
      profile.isNotEmpty ||
      folders.isNotEmpty) {
    final sync = File('$dir/sync.json');
    final json = jsonDecode(sync.readAsStringSync()) as Map<String, dynamic>;
    (json['profile'] as Map<String, dynamic>).addAll(profile);
    for (final cipher
        in (json['ciphers'] as List).cast<Map<String, dynamic>>()) {
      if (asking.contains(cipher['id'])) cipher['reprompt'] = 1;
      cipher.addAll(changed[cipher['id']] ?? const {});
    }
    final collections = (json['collections'] as List)
        .cast<Map<String, dynamic>>();
    collections.addAll([
      for (final folder in folders) {...collections.first, ...folder},
    ]);
    for (final collection in collections) {
      collection.addAll(changed[collection['id']] ?? const {});
    }
    sync.writeAsStringSync(
      jsonEncode({...json, 'policies': policies ?? json['policies']}),
    );
  }
  Core().openAt(dir);
  machineDoesntLock(lockOnSleep);
  return dir;
}

/// The sample vault's "Gate code", which only the personal account of
/// [openAccounts] has.
const gateCode = '60718293-a4b5-4c63-def4-05162738495a';

/// Accounts signed in on this device side by side (accounts.dart), all
/// locked, each in its own folder as the core keeps them: the sample vault
/// as a work account, ana.lopez@example.test on vault.example.test, without
/// "Gate code"; as a personal one, ana@home.example.test on
/// vault.home.example.test, with only "Gate code"; and [more] others, like
/// the work one, as more1@example.test and on. Each opens with the sample's
/// master password, and none locks when the computer sleeps. The work
/// account is shown. Their ids on this device, in that order. The work
/// account's and the personal one's shared folders (by id) have the fields
/// in [work] and [personal] set as given, such as a `keykeeperLook`, and
/// the personal one's kept profile those in [personalProfile] (such as
/// "This wasn't me"'s `keykeeperMustChangePassword`).
List<String> openAccounts({
  int more = 0,
  Map<String, Map<String, dynamic>> work = const {},
  Map<String, Map<String, dynamic>> personal = const {},
  Map<String, dynamic> personalProfile = const {},
}) {
  final dir = Directory.systemTemp.createTempSync('pb-app-test-').path;
  final settings =
      jsonDecode(File('test/sample/settings.json').readAsStringSync())
          as Map<String, dynamic>;
  final sync =
      jsonDecode(File('test/sample/sync.json').readAsStringSync())
          as Map<String, dynamic>;
  final ciphers = (sync['ciphers'] as List).cast<Map<String, dynamic>>();
  final collections = (sync['collections'] as List)
      .cast<Map<String, dynamic>>();
  final ids = <String>[];
  void keep(
    String email,
    String server, {
    required bool gate,
    Map<String, Map<String, dynamic>> changed = const {},
    Map<String, dynamic> profile = const {},
  }) {
    final id = '${ids.length}'.padLeft(32, 'a');
    ids.add(id);
    final folder = Directory('$dir/accounts/$id')..createSync(recursive: true);
    File('${folder.path}/settings.json').writeAsStringSync(
      jsonEncode({...settings, 'email': email, 'server': server}),
    );
    File('${folder.path}/sync.json').writeAsStringSync(
      jsonEncode({
        ...sync,
        'profile': {...sync['profile'] as Map<String, dynamic>, ...profile},
        'ciphers': [
          for (final c in ciphers)
            if ((c['id'] == gateCode) == gate) c,
        ],
        'collections': [
          for (final c in collections) {...c, ...?changed[c['id']]},
        ],
      }),
    );
    File('${folder.path}/preferences.json').writeAsStringSync(
      jsonEncode({'lockAfterMinutes': 15, 'lockOnSleep': false}),
    );
  }

  keep(
    'ana.lopez@example.test',
    'https://vault.example.test',
    gate: false,
    changed: work,
  );
  keep(
    'ana@home.example.test',
    'https://vault.home.example.test',
    gate: true,
    changed: personal,
    profile: personalProfile,
  );
  for (var i = 1; i <= more; i++) {
    keep('more$i@example.test', 'https://vault.example.test', gate: false);
  }
  File('$dir/accounts.json').writeAsStringSync(
    jsonEncode({
      'accounts': [
        for (final id in ids) {'id': id},
      ],
      'active': ids.first,
    }),
  );
  Core().openAt(dir);
  machineDoesntLock(false);
  return ids;
}

/// For screenshots: the fuller sample vault core/examples/showcase.rs
/// writes (folders in folders, shared folders, templates), from the folder
/// PB_SHOWCASE names, with the websites' icons in its `icons` folder, if
/// any (`<host>.png`), which the core then answers with as if its server
/// had sent them ([showcaseIcons]); the sample vault without it. The same
/// account and master password either way.
String openShowcase() {
  showcaseIcons.clear();
  final from = Platform.environment['PB_SHOWCASE'];
  if (from == null) return openSample();
  final dir = Directory.systemTemp.createTempSync('pb-app-test-').path;
  for (final name in ['settings.json', 'sync.json']) {
    File('$from/$name').copySync('$dir/$name');
  }
  Core().openAt(dir);
  machineDoesntLock(false);
  final icons = Directory('$from/icons');
  if (icons.existsSync()) {
    final found = {
      for (final f in icons.listSync().whereType<File>())
        if (f.path.endsWith('.png'))
          f.uri.pathSegments.last.replaceFirst(RegExp(r'\.png$'), ''): f
              .readAsBytesSync(),
    };
    Core().testIcons(found);
    showcaseIcons.addAll(found.keys);
    showIcons(true);
  }
  return dir;
}

/// The hosts whose icons [openShowcase] gave the core.
final showcaseIcons = <String>[];

/// The core reads the real computer's screen: on a test machine whose screen
/// is locked (no one at it), the vault would lock in the middle of a test. So
/// tests start with "Lock when the computer sleeps" off, unless they're about it.
void machineDoesntLock(bool lockOnSleep) {
  final answer = Core().setPreferences({
    'lockAfterMinutes': 15,
    'lockOnSleep': lockOnSleep,
  });
  if (!answer.ok) throw StateError('${answer.error}');
  // And no websites' icons, which would ask the sample's server (which
  // isn't there): tests that want them turn them on, and say what the
  // server would send (Core.testIcons).
  Core().testIcons(const {});
  showIcons(false);
  // And nothing given an expiration date by an earlier test.
  Core().testExpiration(const {});
  // And Have I Been Pwned is never asked from a test: making an account
  // asks a port with nothing on it here instead, as if offline, so the
  // master password is taken (master_password.dart). Tests about the check
  // start a stand-in for it (master_password_test.dart).
  Core().testPwnedPasswords(noPwnedPasswords);
}

/// Where tests ask Pwned Passwords when they don't stand in for it: a port
/// on this computer with nothing on it.
const noPwnedPasswords = 'http://127.0.0.1:9/range/';

/// "YYYY-MM-DD" for today and some days, where this computer is.
String isoInDays(int days) {
  final now = DateTime.now();
  final day = DateTime(now.year, now.month, now.day + days);
  String two(int n) => n.toString().padLeft(2, '0');
  return '${day.year}-${two(day.month)}-${two(day.day)}';
}

/// Websites' icons on or off, as Settings turns them.
void showIcons(bool on) {
  final answer = Core().setAppearance({'showIcons': on});
  if (!answer.ok) throw StateError('${answer.error}');
  siteIcons.turn(on);
}

/// What the generator shows: its digits and symbols are spans of their own
/// colors (generator.dart, GeneratedText), read here as one string.
String generatedText(WidgetTester tester) {
  final text = tester.widget<Text>(find.byKey(const Key('generated')));
  return text.data ?? text.textSpan!.toPlainText();
}

/// A phone's vault, which scrolls (the row of kinds inside it scrolls
/// sideways, and is a Scrollable of its own).
Finder get vaultScroll => find
    .descendant(
      of: find.byKey(const ValueKey('vault-scroll')),
      matching: find.byType(Scrollable),
    )
    .first;

/// An entry of a computer's menu, scrolled into view: the menu's list
/// scrolls, and its tools come after its folders and the trash.
Future<Finder> menuEntry(WidgetTester tester, String label) async {
  final menu = find.byType(Sidebar);
  final entry = find.descendant(of: menu, matching: find.text(label));
  await tester.scrollUntilVisible(
    entry,
    100,
    scrollable: find.descendant(of: menu, matching: find.byType(Scrollable)).first,
  );
  await tester.pump();
  return entry;
}

/// Keeps the core busy, as a slow call (a sync, say) does, until
/// [letCoreGo], or until this test ends, however it ends. So whether a
/// screen waited for the core is told by the order of events, not by a
/// clock: what doesn't wait shows while the core is still held
/// ([expectNoWait]), however slow the computer is, and what does wait only
/// shows once the hold has ended by itself, after [_heldAtMost].
///
/// Pumps first: what the screens asked for before this has its answer now,
/// so what they do with it isn't taken for the next tap's.
Future<void> holdCore(WidgetTester tester) async {
  await tester.pump();
  Core().testHold(_heldAtMost);
  addTearDown(Core().testLetGo);
}

/// Far longer than the slowest computer takes to draw what a tap shows.
const _heldAtMost = Duration(seconds: 30);

/// What was just done, a tap and the frame after it, say, didn't wait for
/// the core: it's still held ([holdCore]).
void expectNoWait() =>
    expect(Core().testHeld(), isTrue, reason: 'the tap waited for the core');

/// Lets go of the core, which nothing may have waited for until now
/// ([expectNoWait]), and gives what waits for it elsewhere a moment, outside
/// the test's clock.
Future<void> letCoreGo(WidgetTester tester) async {
  expect(Core().testLetGo(), isTrue, reason: 'the tap waited for the core');
  await tester.runAsync(
    () => Future<void>.delayed(const Duration(milliseconds: 200)),
  );
}

/// Lets go of the core in a moment, from an isolate of its own, for a tap
/// that does wait for the core: this isolate stands still until then.
Future<void> letCoreGoSoon(WidgetTester tester) => tester.runAsync(() async {
  final started = ReceivePort();
  await Isolate.spawn((SendPort port) {
    port.send(null);
    sleep(const Duration(milliseconds: 300));
    Core().testLetGo();
  }, started.sendPort);
  await started.first;
});

/// The longest a tap may keep the screens still.
const quickTap = Duration(milliseconds: 800);

/// Every tap that [round] makes is quicker than [limit], by the clock: it
/// says how long each took. The first round isn't judged: the test run
/// compiles the screens then, which takes as long as the computer is slow.
/// Nor is one slow tap after it, as the computer may be busy with something
/// else: the round is made again, six times at most, and each tap's quickest
/// counts. One that's slow of itself is slow each time. The log has the
/// times, so a computer that comes near the limit shows before one fails.
Future<void> expectQuick(
  Future<Map<String, Duration>> Function() round, {
  Duration limit = quickTap,
}) async {
  String times(Map<String, Duration> taps) => [
    for (final MapEntry(key: tap, value: took) in taps.entries)
      '$tap ${took.inMilliseconds} ms',
  ].join(', ');
  final first = await round();
  final quickest = <String, Duration>{};
  for (var again = 0; again < 6; again++) {
    for (final MapEntry(key: tap, value: took) in (await round()).entries) {
      final before = quickest[tap];
      if (before == null || took < before) quickest[tap] = took;
    }
    if (quickest.values.every((took) => took < limit)) {
      debugPrint(
        'Taps, the first time: ${times(first)}. '
        'After that, at best: ${times(quickest)} (the limit is ${limit.inMilliseconds}).',
      );
      return;
    }
  }
  quickest.removeWhere((_, took) => took < limit);
  fail('Slow each time (the limit is $limit): $quickest');
}

/// How often the app asks the core whether it locked (main.dart, `watch`).
/// While a slow call has the core it isn't told, and asks again the next
/// time, so a test that locks the core waits for the lock screen with this
/// as [pumpUntil]'s step: without one, the test's clock stands still and no
/// next time comes.
const askedIfLocked = Duration(seconds: 2);

/// Pumps until something shows up, giving slow core calls real time. [step]
/// moves the test's own clock on each time as well, for what only shows once
/// a timer of the app's has run ([askedIfLocked]).
Future<void> pumpUntil(
  WidgetTester tester,
  Finder finder, {
  Duration timeout = const Duration(seconds: 20),
  Duration step = Duration.zero,
}) async {
  final end = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(end)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(step);
    if (finder.evaluate().isNotEmpty) return;
  }
  throw TestFailure('Never showed up: $finder');
}

/// Pumps until something is gone (a spinner, say), giving slow core calls
/// real time. [step] moves the test's own clock on each time as well, for
/// what only goes after an animation (a page closing, say).
Future<void> pumpUntilGone(
  WidgetTester tester,
  Finder finder, {
  Duration timeout = const Duration(seconds: 20),
  Duration step = Duration.zero,
}) async {
  final end = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(end)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(step);
    if (finder.evaluate().isEmpty) return;
  }
  throw TestFailure('Never went: $finder');
}

/// A phone, on this computer: the phone's words and screens, with a stand-in
/// for its own code (MainActivity.kt, AppDelegate.swift) that answers about
/// biometrics as a phone with a fingerprint set up would. `enrolled` counts
/// the times turning it on was asked for; each asks for the fingerprint, and
/// the stand-in gives it unless [biometricAnswers] says no. With [android],
/// it's an Android phone, which helps turn on autofill (autofill_offer.dart);
/// with [iphone], an iPhone, which helps turn on AutoFill and is given what
/// iOS may suggest above the keyboard. With [notifications], it answers
/// about PassBundle's notifications and takes the expiration reminders it's
/// handed (closed_reminders.dart); without, it doesn't answer, as before.
/// With [mac], it's the Mac app instead, a computer whose Touch ID is its
/// own (MainFlutterWindow.swift, TouchID.swift), answering the same calls.
class PhoneStandIn {
  PhoneStandIn(
    WidgetTester tester, {
    this.status = 'notSetUp',
    String? method,
    this.android,
    this.iphone,
    this.notifications,
    this.push,
    bool mac = false,
  }) : method = method ?? (mac ? 'Touch ID' : 'fingerprint') {
    if (mac) {
      debugMac = true;
      addTearDown(() => debugMac = null);
    } else {
      debugPhone = true;
      addTearDown(() => debugPhone = null);
    }
    if (android != null) {
      debugAndroid = true;
      addTearDown(() => debugAndroid = null);
    }
    if (iphone != null) {
      debugIPhone = true;
      addTearDown(() => debugIPhone = null);
    }
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(Core.platform, (call) async {
      switch (call.method) {
        case 'biometricStatus':
          return {'status': status, 'method': this.method};
        case 'biometricEnroll':
          enrolled++;
          final yes = biometricAnswers.isEmpty || biometricAnswers.removeAt(0);
          if (yes) status = 'setUp';
          return {'ok': true, 'on': yes};
        case 'biometricRemove':
          status = 'notSetUp';
          return {'ok': true};
        // The phone's prompt, which the lock screen starts by itself as the
        // app opens: the person cancels it unless [unlocks] gives it.
        case 'biometricUnlock':
          unlockPrompts++;
          prompted.add(Map<String, dynamic>.from(call.arguments as Map));
          if (unlocks case final unlocked?) return unlocked();
          return {'ok': true, 'unlocked': false};
        case 'biometricConfirmApproval':
          confirmPrompts++;
          prompted.add(Map<String, dynamic>.from(call.arguments as Map));
          return {'ok': true, 'confirmed': false};
        case 'copy':
          // As Android's own code: nothing while the core is busy with a
          // slower call, which it doesn't wait for (it says it couldn't).
          if (Core().accountsNow() == null) return false;
          if (copyFails) throw PlatformException(code: 'copy');
          copied.add(Map<String, dynamic>.from(call.arguments as Map));
          return true;
        case 'forgetCopied':
          forgotCopied++;
          return null;
        // The phone's picker: each pick answers what [picks] has next
        // (null: the person chose none).
        case 'pickFile':
          pickedWith.add(Map<String, dynamic>.from(call.arguments as Map));
          return picks.isEmpty ? null : picks.removeAt(0);
        case 'forgetPicked':
          forgotten++;
          return null;
        // The folder an export, a backup, or the sheet is written in
        // (ExportFile.kt, `prepare`): emptied first.
        case 'exportFolder':
          final folder = Directory('${exports.path}/export');
          if (folder.existsSync()) folder.deleteSync(recursive: true);
          folder.createSync();
          return folder.path;
        // The phone's picker, handed it: it keeps a copy where [keeps] says
        // (in [exports], by its name), and leaves the file where it was, so
        // a test sees the app delete it.
        case 'exportFile':
          final args = Map<String, dynamic>.from(call.arguments as Map);
          handedOn.add(args['name'] as String);
          if (keeps) {
            File(
              args['path'] as String,
            ).copySync('${exports.path}/${args['name']}');
          }
          return {'ok': true, 'saved': keeps};
        case 'autofillStatus':
          return android?.status ?? iphone?.status;
        case 'turnOnAutofill':
          return android?.turnOnAutofill() ?? iphone?.turnOnAutofill();
        case 'suggest':
          return iphone?.suggest();
        case 'openPasskeySettings':
          return android?.openPasskeySettings();
        case 'chromeAutofill':
          return android?.askChrome();
        case 'openChromeSettings':
          return android?.openChromeSettings(
            (call.arguments as Map)['package'] as String,
          );
        case 'notificationAccess':
          return notifications?.access;
        case 'askNotifications':
          return notifications?.ask();
        case 'openNotificationSettings':
          return notifications?.openSettings();
        case 'scheduleReminders':
          return notifications?.schedule(call.arguments);
        case 'remindersDelivered':
          return notifications?.delivered;
        case 'remindersOpened':
          return notifications?.takeOpened();
        case 'pushSync':
          push?.synced.add(Map<String, dynamic>.from(call.arguments as Map));
          return push == null ? null : true;
        case 'pushForget':
          push?.forgotten.add((call.arguments as Map)['account'] as String);
          return push == null ? null : true;
        case 'pushStatus':
          return push?.status();
        default:
          return null;
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(Core.platform, null));
  }

  /// "setUp", "notSetUp", or "unavailable", as Biometric.status() says.
  String status;
  final String method;
  var enrolled = 0;

  /// The times unlocking with it was asked for (each one cancelled, unless
  /// [unlocks] gives it).
  var unlockPrompts = 0;

  /// What the person's biometric does at the unlock prompt, where it's
  /// given: what the phone's or the Mac's own code answers once it has
  /// opened the vault with the key it kept (the test unlocks the core in
  /// its place).
  Future<Map<String, Object?>> Function()? unlocks;

  /// The times confirming an approval with it was asked for (each one
  /// cancelled).
  var confirmPrompts = 0;

  /// What each unlock and confirmation prompt was asked with, in turn
  /// (`account`, and `for` "reset" for a reset's own prompt).
  final prompted = <Map<String, dynamic>>[];

  /// What the person does at each biometric prompt: true gives it.
  final biometricAnswers = <bool>[];

  /// What was copied, as the phone's code was asked: `{account, id, what}`.
  final copied = <Map<String, dynamic>>[];

  /// The phone's code fails to copy, once the core is free.
  var copyFails = false;

  /// How many times a copied secret was told to leave the clipboard.
  int forgotCopied = 0;

  /// What the phone's picker answers, in turn, and what it was asked with
  /// (`{limit, send}`); how many times its copies were deleted.
  final picks = <Map<String, Object?>?>[];
  final pickedWith = <Map<String, dynamic>>[];
  var forgotten = 0;

  /// Where the phone's picker keeps what it's handed (an export, a backup),
  /// and whether it keeps it; the names it was handed, in turn.
  final exports = Directory.systemTemp.createTempSync('pb-phone-exports-');
  var keeps = true;
  final handedOn = <String>[];

  /// Android's autofill and passkeys, on an Android phone.
  final AndroidStandIn? android;

  /// iOS's AutoFill, on an iPhone.
  final IPhoneStandIn? iphone;

  /// The phone's notifications, for expiration reminders while closed.
  final NotificationsStandIn? notifications;

  /// Android's push for sign-in requests while closed (Push.kt).
  final PushStandIn? push;
}

/// What Android's push for sign-in requests says (Push.kt, push.dart):
/// whether a UnifiedPush distributor is installed, its name, and whether the
/// account shown is registered. It keeps what it's told: the accounts signed
/// in and unlocked ([synced], `{signedIn, unlocked}`), and the accounts
/// signed out of ([forgotten]).
class PushStandIn {
  PushStandIn({
    this.installed = true,
    this.distributor = 'ntfy',
    this.registered = true,
  });

  bool installed;
  String? distributor;
  bool registered;

  final synced = <Map<String, dynamic>>[];
  final forgotten = <String>[];

  Map<String, Object?> status() => {
    'installed': installed,
    'distributor': distributor,
    'registered': registered,
  };
}

/// What the phone says about PassBundle's notifications (Reminders.kt,
/// Reminders.swift): [access] is `allowed`, `refused`, or `notAsked`; asked,
/// the person allows them unless [allow] is false. It keeps each plan of
/// reminders it's handed ([scheduled], each a list of `{date, soon,
/// expired}`), says which days it said a reminder on ([delivered]), and
/// whether one was tapped ([opened], once).
class NotificationsStandIn {
  NotificationsStandIn({
    this.access = 'notAsked',
    this.allow = true,
    List<String> delivered = const [],
  }) : delivered = [...delivered];

  String access;
  bool allow;
  final List<String> delivered;
  bool opened = false;

  /// How many times the phone asked the person, and opened its settings.
  var asked = 0;
  var settingsOpened = 0;

  /// Each plan handed to the phone, in order; the last is what's waiting.
  final scheduled = <List<Map<String, dynamic>>>[];

  List<Map<String, dynamic>>? get waiting =>
      scheduled.isEmpty ? null : scheduled.last;

  String ask() {
    asked++;
    if (access == 'notAsked') access = allow ? 'allowed' : 'refused';
    return access;
  }

  bool openSettings() {
    settingsOpened++;
    return true;
  }

  bool schedule(Object? arguments) {
    scheduled.add([
      for (final day in (arguments as Map)['days'] as List)
        Map<String, dynamic>.from(day as Map),
    ]);
    return true;
  }

  bool takeOpened() {
    final was = opened;
    opened = false;
    return was;
  }
}

/// What iOS says about PassBundle's AutoFill (AppDelegate.swift,
/// AutoFillSetup), and Settings' page for it: it opens unless [opens] is
/// false, and the person switches PassBundle on there unless [yes] is false,
/// which iOS tells the app once it's back in front. [suggested] counts the
/// times the app gave iOS its suggestions.
class IPhoneStandIn {
  IPhoneStandIn({this.autofillOn = false, this.opens = true});

  bool autofillOn;
  bool opens;
  bool yes = true;
  var suggested = 0;

  /// What "Turn on" opened: Settings.
  final opened = <String>[];

  Map<String, dynamic> get status => {
    'platform': 'ios',
    'autofillSupported': true,
    'autofillOn': autofillOn,
  };

  String? turnOnAutofill() {
    if (!opens) return null;
    opened.add('settings');
    if (yes) autofillOn = true;
    return 'settings';
  }

  Map<String, dynamic> suggest() {
    suggested++;
    return {'count': 0, 'stored': autofillOn};
  }
}

/// What Android says about PassBundle's autofill and passkeys
/// (AutofillSetup.kt), and its own screens for turning them on: each opens
/// unless [opens] is false, and the person says [yes] there, which Android
/// tells the app once it's back in front.
class AndroidStandIn {
  AndroidStandIn({
    this.apiLevel = 34,
    this.autofillSupported = true,
    this.autofillOn = false,
    this.passkeysAvailable = true,
    this.passkeysOn = false,
    this.opens = true,
  });

  int apiLevel;
  bool autofillSupported;
  bool autofillOn;
  bool passkeysAvailable;
  bool passkeysOn;
  bool opens;
  bool yes = true;

  /// What Chrome's own switch says: "off", "unknown", or "old"; null where
  /// there's no Chrome, or its switch is on (AutofillSetup.kt).
  String? chrome;

  /// Which Chrome it is: its package and its name.
  (String, String) chromeApp = ('com.android.chrome', 'Chrome');

  /// How often Chrome was asked.
  int chromeAsked = 0;

  Map<String, dynamic>? askChrome() {
    chromeAsked++;
    final state = chrome;
    return state == null
        ? null
        : {'package': chromeApp.$1, 'name': chromeApp.$2, 'state': state};
  }

  bool openChromeSettings(String package) {
    if (!opens) return false;
    opened.add('chrome $package');
    if (yes) chrome = null;
    return true;
  }

  /// What "Turn on" opened, in order: autofill (Android's prompt), chrome
  /// (its page for its own switch), or passkeys (the system's passkey
  /// settings).
  final opened = <String>[];

  Map<String, dynamic> get status => {
    'apiLevel': apiLevel,
    'autofillSupported': autofillSupported,
    'autofillOn': autofillOn,
    'passkeysAvailable': passkeysAvailable,
    'passkeysOn': passkeysOn,
  };

  String? turnOnAutofill() {
    if (!opens) return null;
    opened.add('autofill');
    if (yes) autofillOn = true;
    return 'prompt';
  }

  bool openPasskeySettings() {
    if (!opens) return false;
    opened.add('passkeys');
    if (yes) passkeysOn = true;
    return true;
  }
}

/// Continue through sign-up in tests of the server's registration answer.
Future<void> chooseStrict(WidgetTester tester) async {
  await pumpUntil(tester, find.text('Strict: no way back'),
      timeout: const Duration(seconds: 60));
  for (final label in [
    'Strict: no way back',
    'I understand nobody can get me back in',
    'Turn on Strict',
  ]) {
    final target = find.text(label);
    await tester.ensureVisible(target);
    await tester.pumpAndSettle();
    await tester.tap(target);
    await tester.pump();
    if (label == 'Strict: no way back') {
      await pumpUntilGone(tester, find.byType(LinearProgressIndicator));
    }
  }
}
