// The app on a real phone, an Android emulator, or an iPhone simulator
// (docs/phones.md, "Order and tests"), with the real core: the MDM's
// managed configuration reaches the core before Dart asks; it opens the vault
// kept in the app's own folder, unlocks it, copies a password straight from
// the core to the clipboard through the app's Kotlin or Swift (and, before
// unlocking, part of the master password typed and shown), locks, and
// checks certificates with the OS's own verifier. Run it with
// tools/android-app-test.sh or tools/ios-app-test.sh, which make
// fixtures.g.dart (the sample vault and a throwaway self-signed certificate).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

import 'package:passbundle/autofill_offer.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/theme.dart';
import 'package:passbundle/unlock_offer.dart';

import 'fixtures.g.dart';

/// Pumps until something shows up, giving slow core calls real time.
Future<void> pumpUntil(
  WidgetTester tester,
  Finder finder, {
  Duration timeout = const Duration(seconds: 30),
}) async {
  final end = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(end)) {
    await tester.pump(const Duration(milliseconds: 100));
    if (finder.evaluate().isNotEmpty) return;
  }
  final shown = find
      .byType(Text)
      .evaluate()
      .map((e) => (e.widget as Text).data)
      .whereType<String>()
      .join(' | ');
  throw TestFailure('Never showed up: $finder\nOn screen: $shown');
}

/// Taps something once the screen has stopped moving under it: it can be
/// hit, and it's in the same place for a few frames (a keyboard closing
/// moves the screen after a field is typed in, and a tap mid-move misses).
///
/// With [inList], it's a row of a list that scrolls (Settings, on CI's small
/// screen), and it's scrolled into view whenever it can't be hit: rows above
/// it fill in as their answers come from the phone (the autofill card, the
/// biometric row), and each one pushes it down, out of view.
Future<void> tapWhenStill(
  WidgetTester tester,
  Finder finder, {
  bool inList = false,
}) async {
  Offset? last;
  var still = 0;
  final end = DateTime.now().add(const Duration(seconds: 30));
  while (still < 3 && DateTime.now().isBefore(end)) {
    await tester.pump(const Duration(milliseconds: 100));
    final found = finder.hitTestable().evaluate();
    if (found.isEmpty && inList && finder.evaluate().isNotEmpty) {
      await tester.ensureVisible(finder);
    }
    final at = found.isEmpty ? null : tester.getCenter(finder);
    still = at != null && at == last ? still + 1 : 0;
    last = at;
  }
  if (still < 3) {
    final why = finder.evaluate().isEmpty
        ? 'not there'
        : last == null
        ? 'there, but never where a tap reaches it'
        : 'still moving, last at $last';
    throw TestFailure('Never held still ($why): $finder');
  }
  await tester.tap(finder);
}

/// Unlocks once the keyboard is away and the screen holds still: the lock
/// screen moves as the keyboard opens for its field (iOS's slowest the
/// first time), and a tap mid-move misses.
Future<void> unlockWhenStill(WidgetTester tester) async {
  FocusManager.instance.primaryFocus?.unfocus();
  await tapWhenStill(tester, find.text('Unlock'));
}

/// Opens an item from the vault: found by searching for its name's first
/// word, since on a phone the vault starts with its kinds, and the item may
/// be further down than the screen.
Future<void> openItem(WidgetTester tester, String name) async {
  await tester.enterText(
    find.byType(TextField),
    name.split(' ').first.toLowerCase(),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await pumpUntil(tester, find.text(name));
  await tapWhenStill(tester, find.text(name));
}

/// After the master password, a phone with biometrics set up offers to
/// unlock with them next time (unlock_offer.dart), and an Android phone
/// offers to turn on autofill (autofill_offer.dart). These tests (but the
/// ones about those) aren't about that, so they were declined just now, as
/// "Not now" and "Later" do.
void declinedTheOffer() {
  declineOffer();
  putOffAutofill();
}

/// Where an iPhone's test saves the screens it draws (tools/ios-app-test.sh),
/// for looking at: CI's artifacts.
const shots = String.fromEnvironment('PB_SHOTS');

/// The screen as it is, saved where [shots] says, on an iPhone. Never fails
/// a test: a screen that can't be saved is only said.
Future<void> shot(WidgetTester tester, String name) async {
  if (!Platform.isIOS || shots.isEmpty) return;
  try {
    await tester.pump(const Duration(milliseconds: 600));
    final bytes = await IntegrationTestWidgetsFlutterBinding.instance
        .takeScreenshot(name);
    Directory(shots).createSync(recursive: true);
    File('$shots/app-$name.png').writeAsBytesSync(bytes);
  } catch (e) {
    debugPrint('Couldn\'t save the screen $name: $e');
  }
}

// A real server the phone reaches (tools/android-app-test.sh, with
// PB_TEST_SERVER), and an account on it with one login.
const server = String.fromEnvironment('PB_TEST_SERVER');
const email = String.fromEnvironment('PB_TEST_EMAIL');
const password = String.fromEnvironment('PB_TEST_PASSWORD');
// A device of that account's that has signed in (this computer, as
// tools/android-app-test.sh made the account), which may ask to sign in
// with a device: the push test's request comes from it.
const knownDevice = String.fromEnvironment('PB_TEST_KNOWN_DEVICE');
const knownDeviceType = String.fromEnvironment('PB_TEST_KNOWN_DEVICE_TYPE');

/// A request's public key, a quantum-safe one (the core's vectors,
/// docs/vectors/device-approval-v2.json in the meta repo): the server takes
/// no other.
const requestPublicKey =
    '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'
    'nZPRbHe1ob6emwVqiUSq';

/// The PIN these tests set. Its file is searched for it, and the file holds a
/// random vault id and random base64, which held "2580" by chance once: "#"
/// and "!" are in neither.
const _pin = '2580#pin!';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    "the MDM's managed configuration reaches the core from Kotlin or Swift before Dart asks",
    (tester) async {
      // Android's Core.start and the iPhone's app delegate read the app's
      // managed configuration and hand it to the core as the app starts,
      // before any Dart runs (DESIGN.md in the meta repo, "The managed
      // setting (piece 6)"). Until then the core says "notRead" and allows
      // no vault that's only on this device. CI's emulator and simulator
      // have no MDM, so nothing is set, and they're allowed: what was read
      // and handed on is nothing. Setting a value there would take an MDM
      // (a device owner app), which they don't have; the core's tests take
      // each value through the same rule.
      expect(Core().localVaultsAllowed(), {
        'ok': true,
        'allowed': true,
        'why': null,
      });
    },
  );

  testWidgets(
    'unlocks the kept vault, copies straight from the core, locks, and refuses an untrusted server',
    (tester) async {
      // The sample vault, kept in the app's own folder as if signed in.
      final dir = await Core.platform.invokeMethod<String>('filesDir');
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.openOnThisDevice();
      declinedTheOffer();
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock PassBundle'));

      // A shown master password's Copy (secret_copy.dart) goes the same
      // way: the core keeps what's selected, and the app's Kotlin or Swift
      // takes it from the core, once. Copy from the keyboard, as the field's
      // menu does it too.
      final field = find.byType(TextField);
      await tester.enterText(field, 'not-a-real-password-14');
      await tapWhenStill(tester, find.byTooltip('Show'));
      final editable = tester.state<EditableTextState>(
        find.descendant(of: field, matching: find.byType(EditableText)),
      );
      editable.userUpdateTextEditingValue(
        editable.textEditingValue.copyWith(
          selection: const TextSelection(baseOffset: 0, extentOffset: 7),
        ),
        SelectionChangedCause.toolbar,
      );
      await tester.pump(const Duration(milliseconds: 100));
      Actions.invoke(
        FocusManager.instance.primaryFocus!.context!,
        CopySelectionTextIntent.copy,
      );
      await pumpUntil(tester, find.text('Copied. It clears in 30 seconds.'));
      final typedCopied = await Clipboard.getData(Clipboard.kTextPlain);
      expect(typedCopied?.text, 'not-a-r');
      ScaffoldMessenger.of(tester.element(field)).removeCurrentSnackBar();

      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      // No refresh token is kept yet on Android, so syncing asks to sign in again.
      await pumpUntil(tester, find.textContaining('Sign in again'));

      await openItem(tester, 'Backup service');
      // The item's own page, past its slide-in.
      await pumpUntil(tester, find.byTooltip('Copy password'));
      await tester.pump(const Duration(milliseconds: 500));
      await tester.tap(find.byTooltip('Copy password'));
      await pumpUntil(
        tester,
        find.text('Copied the password. It clears in 30 seconds.'),
      );
      // Read back here only to check it; the app itself never has it in Dart.
      final copied = await Clipboard.getData(Clipboard.kTextPlain);
      expect(copied?.text, samplePasswordOfBackupService);
      final copiedAt = DateTime.now();

      // Back to the list, where the header has Lock.
      await tester.pageBack();
      // Past the way back (iOS's is slower), where Lock can be tapped.
      await pumpUntil(tester, find.byTooltip('Lock').hitTestable());
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(find.text('Backup service'), findsNothing);
      expect(find.text('Logins'), findsNothing);

      // Android's own verifier checks the server's certificate: a self-signed
      // one is refused, rather than the core stopping for want of its setup.
      final context = SecurityContext()
        ..useCertificateChainBytes(certificatePem.codeUnits)
        ..usePrivateKeyBytes(privateKeyPem.codeUnits);
      final server = await HttpServer.bindSecure('localhost', 0, context);
      server.listen((request) => request.response.close());
      try {
        await tapWhenStill(tester, find.text('Sign out').first);
        await pumpUntil(tester, find.text('Sign out?'));
        await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));
        await pumpUntil(tester, find.text('Sign in to PassBundle'));
        // The sample vault's server isn't PassBundle's, so its field shows.
        await tester.enterText(
          find.widgetWithText(TextField, 'Server'),
          'https://localhost:${server.port}',
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Email'),
          'ana@example.test',
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Master password'),
          'anything',
        );
        // The keyboard away, and past the sign-out dialog's way out, where
        // Sign in can be tapped.
        FocusManager.instance.primaryFocus?.unfocus();
        await tapWhenStill(tester, find.text('Sign in'));
        await pumpUntil(tester, find.textContaining('certificate'));
        // Said once, under the server field, with what to do.
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('server')),
            matching: find.textContaining('isn\'t trusted on this device'),
          ),
          findsOneWidget,
        );
      } finally {
        await server.close(force: true);
      }

      // 30 seconds after copying, the password is off the clipboard.
      final waited = DateTime.now().difference(copiedAt);
      await Future<void>.delayed(const Duration(seconds: 32) - waited);
      final later = await Clipboard.getData(Clipboard.kTextPlain);
      expect(later?.text ?? '', isEmpty);
    },
  );

  testWidgets(
    'signs in to a real server, and the Keystore or Keychain keeps the session across a restart',
    (tester) async {
      // From nothing kept on the phone.
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      await Core.openOnThisDevice();
      declinedTheOffer();
      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      // A first start on Android opens on the first screen
      // (local_vault.dart): Sign in from it. An iPhone's is the sign-in
      // screen.
      if (localVaultsHere) {
        await tapWhenStill(tester, find.byKey(const ValueKey('first-sign-in')));
      }
      await pumpUntil(tester, find.text('Sign in to PassBundle'));
      await tester.tap(find.text('Self-hosted?'));
      await tester.pump();
      await tester.enterText(find.widgetWithText(TextField, 'Server'), server);
      await tester.enterText(find.widgetWithText(TextField, 'Email'), email);
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        password,
      );
      FocusManager.instance.primaryFocus?.unfocus();
      await tapWhenStill(tester, find.text('Sign in'));
      await pumpUntil(tester, find.text('Logins'));
      if (Platform.isIOS) {
        // Kept where the AutoFill extension reads it too, and iOS may suggest
        // the logins with a website, by their usernames and domains (the
        // test account's other tests add more).
        expect(dir, contains('/Shared/AppGroup/'));
        expect((await Core.suggest())['count'], greaterThanOrEqualTo(1));
        await shot(tester, '1-vault');
      }

      if (Platform.isAndroid) {
        // Kept sealed by the Keystore: one file, of the IV, ciphertext, and
        // tag, not the token (which is printable base64) as text.
        final tokens = Directory('$dir/tokens').listSync();
        expect(tokens, hasLength(1));
        final sealed = (tokens.single as File).readAsBytesSync();
        expect(sealed.length, greaterThan(12 + 16));
        expect(sealed.any((b) => b < 0x20 || b > 0x7e), isTrue);
      } else {
        // In the Keychain, never in the app's folder.
        expect(Directory('$dir/tokens').existsSync(), isFalse);
      }

      // Its attachment saves to the phone's own Downloads (Android) or Files
      // (iPhone): the core downloads it, opens it, and writes it there itself.
      await openItem(tester, 'Saved before the phone signed in');
      // Past the way in (iOS's slides from the right), where Save can be tapped.
      await pumpUntil(tester, find.byTooltip('Save notes.txt').hitTestable());
      await tester.tap(find.byTooltip('Save notes.txt'));
      await pumpUntil(
        tester,
        find.textContaining(
          Platform.isAndroid
              ? 'Saved to Downloads/notes'
              : 'Saved to Files, On My iPhone, PassBundle, notes',
        ),
      );

      // A restart: the core opens again from only what's kept. The vault
      // unlocks, and it syncs with the kept session, without signing in.
      await Core.openOnThisDevice();
      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.enterText(find.byType(TextField), password);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      await pumpUntil(tester, find.byTooltip('Sync'));
      await openItem(tester, 'Saved before the phone signed in');
      expect(find.textContaining('Sign in again'), findsNothing);
    },
    skip: server.isEmpty,
  );

  testWidgets(
    'offers biometric unlock after the master password, turns it on with the biometric, unlocks with it, and signing out turns it off',
    (tester) async {
      // Debug builds' stand-in for the phone's prompt says yes; the real
      // prompt is checked by hand on a real phone (docs/phones.md).
      expect(await Core.useBiometricStandIn(true), isTrue);
      addTearDown(() => Core.useBiometricStandIn(false));
      final method = (await Core.biometricStatus())['method'] as String;
      final unlockWith = 'Unlock with $method';
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.removeBiometric();
      await Core.openOnThisDevice();
      // The sample, carried over as the one account: biometric unlock is
      // each account's own, kept under its id on this device.
      final account = Core.account;
      expect(account, hasLength(32));
      // Not about autofill (the next test is).
      putOffAutofill();
      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));

      // Unlocked with the master password and not on yet: the phone offers
      // it. Turning it on asks for the biometric (the stand-in, here), and
      // only then is the user key sealed.
      await pumpUntil(tester, find.textContaining('next time?'));
      expect((await Core.biometricStatus())['status'], 'notSetUp');
      // Once the sheet has slid up.
      await tapWhenStill(tester, find.text('Turn on'));
      await pumpUntil(tester, find.text('Unlocking with $method is on.'));
      // Sealed by the Keystore in the app's folder, or in the Keychain:
      // this account's own.
      if (Platform.isAndroid) {
        expect(File('$dir/biometric-$account.sealed').existsSync(), isTrue);
      }
      expect((await Core.biometricStatus())['status'], 'setUp');

      // Settings shows it on.
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(
        tester,
        find.byWidgetPredicate(
          (w) =>
              w is SwitchListTile &&
              w.key == const ValueKey('biometric') &&
              w.value,
        ),
      );
      await tester.tap(find.byTooltip('Items'));
      await tester.pump(const Duration(milliseconds: 400));

      // Unlocking with it: no master password, and nothing offered.
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, find.text(unlockWith));
      await shot(tester, '2-lock-screen');
      await tester.tap(find.text(unlockWith));
      await pumpUntil(tester, find.text('Logins'));
      await tester.pump(const Duration(seconds: 1));
      expect(find.textContaining('next time?'), findsNothing);

      // Signing out turns it off: the core asks Kotlin to delete the key and the sealed user key.
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, find.text('Sign out'));
      await tapWhenStill(tester, find.text('Sign out').first);
      await pumpUntil(tester, find.text('Sign out?'));
      await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));
      await pumpUntil(tester, find.text('Sign in to PassBundle'));
      if (Platform.isAndroid) {
        expect(File('$dir/biometric-$account.sealed').existsSync(), isFalse);
      }
      expect((await Core.biometricStatus(account))['status'], 'notSetUp');
    },
  );

  testWidgets(
    'on Android, offers to turn on autofill as the vault opens, and its buttons open Android\'s own prompt and passkey settings',
    (tester) async {
      // Debug builds record what would open instead of opening it, so this
      // checks what's asked of Android without its real prompt
      // (AutofillSetup.kt).
      expect(await Core.useAutofillSetupStandIn(true), isTrue);
      addTearDown(() => Core.useAutofillSetupStandIn(false));
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.openOnThisDevice();
      declineOffer();

      // A new install: Android has autofill, and PassBundle isn't its
      // service yet. Android 14 and later have Credential Manager.
      final status = AutofillStatus.from((await Core.autofillStatus())!);
      expect(status.autofillSupported, isTrue);
      expect(status.autofillOn, isFalse);
      final passkeys = status.apiLevel >= passkeysSinceApi;
      expect(status.passkeysAvailable, passkeys);
      expect(status.passkeysOn, isFalse);
      // The phone's own Chrome, if it has one: Android's answer about it.
      final chrome = await Core.chromeAutofill();
      expect(chrome?['state'], anyOf(isNull, 'off', 'unknown', 'old'));

      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      await pumpUntil(tester, find.text('Turn on autofill'));
      expect(find.text('Use PassBundle for autofill'), findsOneWidget);
      expect(
        find.text('Use PassBundle for passkeys'),
        passkeys ? findsOneWidget : findsNothing,
      );

      // Android's own prompt, for a result, naming this app.
      await tapWhenStill(
        tester,
        find.byKey(const ValueKey('turn-on-autofill')),
      );
      await tester.pump(const Duration(milliseconds: 300));
      expect(await Core.autofillSetupOpened(), [
        {
          'for': 'autofill',
          'action': 'android.settings.REQUEST_SET_AUTOFILL_SERVICE',
          'data': 'package:com.passbundle.app',
          'forResult': true,
        },
      ]);

      // Android 14 and later: Credential Manager's own settings page, made by
      // androidx.credentials for this app.
      if (passkeys) {
        await tapWhenStill(
          tester,
          find.byKey(const ValueKey('turn-on-passkeys')),
        );
        await tester.pump(const Duration(milliseconds: 300));
        final opened = await Core.autofillSetupOpened();
        expect(opened, hasLength(2));
        expect(opened.last, {
          'for': 'passkeys',
          'pendingIntent': true,
          'creator': 'com.passbundle.app',
          'activity': true,
        });
      }

      // Nothing turned on without the person: "Later" closes it, and
      // Settings has the same card.
      expect((await Core.autofillStatus())!['autofillOn'], isFalse);
      await tapWhenStill(tester, find.text('Later'));
      // Gone once it has slid away (what's under it can be tapped sooner).
      for (var i = 0; i < 50; i++) {
        await tester.pump(const Duration(milliseconds: 100));
        if (find.text('Turn on autofill').evaluate().isEmpty) break;
      }
      expect(find.text('Turn on autofill'), findsNothing);
      expect(autofillPutOff(), isTrue);
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.byKey(const ValueKey('setup-autofill')));
      expect(find.text('Autofill'), findsOneWidget);
      await tester.tap(find.byTooltip('Items'));
      await tester.pump(const Duration(milliseconds: 400));
    },
    skip: !Platform.isAndroid,
  );

  testWidgets(
    'on an iPhone, offers to turn on AutoFill as the vault opens, and its button opens Settings\' AutoFill page',
    (tester) async {
      // Debug builds record that Settings would open instead of opening it
      // (AppDelegate.swift, AutoFillSetup); iOS's own answer says whether
      // PassBundle is on, which it isn't on a new simulator.
      expect(await Core.useAutofillSetupStandIn(true), isTrue);
      addTearDown(() => Core.useAutofillSetupStandIn(false));
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.openOnThisDevice();
      declineOffer();

      final status = AutofillStatus.from((await Core.autofillStatus())!);
      expect(status.ios, isTrue);
      expect(status.autofillOn, isFalse);

      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      await pumpUntil(tester, find.text('Turn on AutoFill'));
      expect(find.text('Use PassBundle for AutoFill'), findsOneWidget);
      await shot(tester, '3-turn-on-autofill');
      expect(find.text('Use PassBundle for passkeys'), findsNothing);

      await tapWhenStill(
        tester,
        find.byKey(const ValueKey('turn-on-autofill')),
      );
      await tester.pump(const Duration(milliseconds: 300));
      expect(await Core.autofillSetupOpened(), [
        {'for': 'autofill', 'opens': 'credentialProviderSettings'},
      ]);

      // Nothing turned on without the person: "Later" closes it, and
      // Settings has the same card.
      expect((await Core.autofillStatus())!['autofillOn'], isFalse);
      await tapWhenStill(tester, find.text('Later'));
      for (var i = 0; i < 50; i++) {
        await tester.pump(const Duration(milliseconds: 100));
        if (find.text('Turn on AutoFill').evaluate().isEmpty) break;
      }
      expect(find.text('Turn on AutoFill'), findsNothing);
      expect(autofillPutOff(), isTrue);
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.byKey(const ValueKey('setup-autofill')));
      expect(find.text('AutoFill'), findsOneWidget);
      await shot(tester, '4-settings');
      await tester.tap(find.byTooltip('Items'));
      await tester.pump(const Duration(milliseconds: 400));
    },
    skip: !Platform.isIOS,
  );

  // Graphite glass on the phone's own renderer: the ground's washes and the
  // translucent cards, edges, and shadows (theme.dart), drawn on each screen.
  testWidgets(
    'dark mode draws the vault, an item, the editor, the generator, and settings',
    (tester) async {
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.openOnThisDevice();
      declinedTheOffer();
      await tester.pumpWidget(
        PassBundleApp(key: UniqueKey(), themeMode: ThemeMode.dark),
      );
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(find.byType(Ground), findsNWidgets(2));
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      await tester.pump(const Duration(seconds: 1));
      await shot(tester, '5-dark-vault');

      await openItem(tester, 'Backup service');
      await pumpUntil(tester, find.byTooltip('Copy password'));
      await tester.pump(const Duration(seconds: 1));
      await shot(tester, '6-dark-item');
      await tester.pageBack();
      await pumpUntil(tester, find.byTooltip('New item').hitTestable());

      await tester.tap(find.byTooltip('New item'));
      await pumpUntil(tester, find.text('What are you saving?'));
      await tapWhenStill(tester, find.text('Login'));
      await pumpUntil(tester, find.text('New login'));
      await tester.pump(const Duration(seconds: 1));
      await tapWhenStill(tester, find.byTooltip('Cancel'));
      await pumpUntil(tester, find.byTooltip('Generator').hitTestable());

      await tester.tap(find.byTooltip('Generator'));
      // Its Copy is below the fold on a small screen.
      await pumpUntil(tester, find.text('Passphrase'));
      await tester.pump(const Duration(seconds: 1));
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.text('Lock when the phone locks'));
      await tester.pump(const Duration(seconds: 1));
      await tester.tap(find.byTooltip('Items'));
      await pumpUntil(tester, find.byTooltip('Lock').hitTestable());
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('chosen "Immediately", leaving the app locks it', (tester) async {
    final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
    for (final kept in Directory(dir).listSync()) {
      kept.deleteSync(recursive: true);
    }
    File('$dir/settings.json').writeAsStringSync(sampleSettings);
    File('$dir/sync.json').writeAsStringSync(sampleSync);
    await Core.openOnThisDevice();
    declinedTheOffer();
    await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
    await pumpUntil(tester, find.text('Unlock PassBundle'));
    await tester.enterText(find.byType(TextField), samplePassword);
    await unlockWhenStill(tester);
    await pumpUntil(tester, find.text('Logins'));
    // No refresh token is kept yet on Android, so syncing asks to sign in
    // again: past that notice, which moves the screen when it shows.
    await pumpUntil(tester, find.textContaining('Sign in again'));

    // A phone's own words and choices: 5 minutes away by default.
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.text('Lock when the phone locks'));
    // Settings fills in as Android answers: on Android, the autofill card
    // above Locking shows once Android says whether PassBundle is its
    // service, and pushes the rows under it down (out of view on CI's small
    // screen, where Settings scrolls).
    if (Platform.isAndroid) {
      await pumpUntil(tester, find.text('Use PassBundle for autofill'));
    }
    // The same on an iPhone, once iOS says whether PassBundle is on for
    // AutoFill.
    if (Platform.isIOS) {
      await pumpUntil(tester, find.text('Use PassBundle for AutoFill'));
    }
    // Tapped once it's in view and holds still: a tap while the tab is still
    // coming in lands on what's over it, and the menu never opens.
    await tapWhenStill(tester, find.text('5 minutes'), inList: true);
    await pumpUntil(tester, find.text('Immediately'));
    expect(find.text('Away from PassBundle'), findsOneWidget);
    await tapWhenStill(tester, find.text('Immediately').last);
    await tester.pump(const Duration(milliseconds: 500));
    expect(Core().preferences()['lockAfterMinutes'], 0);
    await tester.tap(find.byTooltip('Items'));
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('Logins'), findsOneWidget);

    // Home, or the app switcher: the app leaves the screen. It locks right
    // then (no frame comes while it's hidden, so nothing is pumped here).
    final binding = tester.binding;
    binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    expect(Core().state()['state'], 'locked');
    binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await pumpUntil(tester, find.text('Unlock PassBundle'));
  });

  testWidgets(
    'a PIN set with the master password is sealed with the phone\'s own key, unlocks, and five wrong tries turn it off',
    (tester) async {
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      File('$dir/settings.json').writeAsStringSync(sampleSettings);
      File('$dir/sync.json').writeAsStringSync(sampleSync);
      await Core.openOnThisDevice();
      declinedTheOffer();
      await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
      await pumpUntil(tester, find.textContaining('Sign in again'));

      // The phone keeps one: the Keystore's key on Android, the Keychain's
      // on an iPhone (DESIGN.md in the meta repo, "Unlock with a PIN").
      expect((await Core.pinStatus())['status'], 'off');
      expect(
        (await Core.setPin('not the master password', _pin)).ok,
        isFalse,
      );
      expect((await Core.setPin(samplePassword, _pin)).ok, isTrue);
      expect((await Core.pinStatus())['status'], 'on');
      File? kept() {
        final found = Directory(dir)
            .listSync(recursive: true)
            .whereType<File>()
            .where((f) => f.uri.pathSegments.last == 'pin.json');
        return found.isEmpty ? null : found.single;
      }

      expect(kept()!.readAsStringSync(), isNot(contains(_pin)));

      // Locked: the PIN's field. A wrong one counts; the right one opens.
      final field = find.byKey(const ValueKey('unlock-pin'));
      Future<void> tryPin(String pin) async {
        await tester.enterText(field, pin);
        await unlockWhenStill(tester);
      }

      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, field);
      await tryPin('0000');
      await pumpUntil(tester, find.text("That PIN isn't right. 4 tries left."));
      await tryPin(_pin);
      await pumpUntil(tester, find.text('Logins'));
      // A PIN unlock doesn't bring up the offer of biometrics.
      await tester.pump(const Duration(seconds: 1));
      expect(find.textContaining('next time?'), findsNothing);

      // Five wrong in a row: it's off, and the master password is asked for.
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, field);
      for (final left in ['4 tries', '3 tries', '2 tries', '1 try']) {
        await tryPin('0000');
        await pumpUntil(tester, find.text("That PIN isn't right. $left left."));
      }
      await tryPin('0000');
      await pumpUntil(tester, find.textContaining('was turned off after 5'));
      expect(field, findsNothing);
      expect(kept(), isNull);
      expect((await Core.pinStatus())['status'], 'off');
      await tester.enterText(find.byType(TextField), samplePassword);
      await unlockWhenStill(tester);
      await pumpUntil(tester, find.text('Logins'));
    },
  );

  // Push for sign-in requests while PassBundle is closed (Push.kt; DESIGN.md
  // in the meta repo, "Push to phones"). A message as the distributor's
  // library hands one over: the phone asks the account's real server, with
  // the vault locked, and shows the notification only for a sign-in that
  // waits. Last: the request it makes waits 15 minutes on the server.
  testWidgets(
    'a push message makes the phone ask the server while locked, and show the notification for a waiting sign-in',
    (tester) async {
      final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
      for (final kept in Directory(dir).listSync()) {
        kept.deleteSync(recursive: true);
      }
      await Core.openOnThisDevice();
      final signedIn = await Core.signIn(server, email, password);
      expect(signedIn.ok, isTrue, reason: signedIn.error);
      final core = Core();
      final account = core.accounts()['active'] as String;
      core.lock(account);
      expect(core.state(account)['state'], 'locked');
      // Whether Android shows PassBundle's notifications: Android 13 and
      // later ask first, and nothing has asked on a new emulator.
      final shows =
          await Core.platform.invokeMethod<String>('notificationAccess') ==
          'allowed';

      Future<Map<Object?, Object?>> message(
        String content, {
        bool decrypted = true,
      }) async =>
          (await Core.platform.invokeMethod<Map>('pushStandInMessage', {
            'account': account,
            'content': content,
            'decrypted': decrypted,
          }))!;

      // Nothing waits yet: it asks, and shows nothing.
      var handled = await message('{"kind":"sign-in"}');
      expect(handled['asked'], isTrue);
      expect(handled['requests'], 0);
      expect(handled['checks'], 0);
      expect(handled['notify'], isFalse);
      expect(handled['shown'], isFalse);

      // Another of the account's devices asks to sign in with a device.
      final client = HttpClient();
      try {
        final request = await client.postUrl(
          Uri.parse('$server/api/auth-requests'),
        );
        request.headers
          ..contentType = ContentType.json
          ..set('Device-Type', knownDeviceType);
        request.write(
          jsonEncode({
            'email': email,
            'deviceIdentifier': knownDevice,
            'publicKey': requestPublicKey,
            'accessCode': 'ABCDEFGHJKLMNPQRSTUVWXYZa',
            'type': 0,
          }),
        );
        final response = await request.close();
        final body = await response.transform(utf8.decoder).join();
        expect(response.statusCode, 200, reason: body);
      } finally {
        client.close();
      }

      // Now the phone hears of it, shows the notification, and stays locked.
      handled = await message('{"kind":"sign-in"}');
      expect(handled['asked'], isTrue);
      expect(handled['requests'], 1);
      expect(handled['notify'], isTrue);
      expect(handled['shown'], shows);
      expect(core.state(account)['state'], 'locked');

      // A message that isn't PassBundle's, or that didn't open, asks nothing.
      handled = await message('{"kind":"something-else"}');
      expect(handled['asked'], isFalse);
      handled = await message('{"kind":"sign-in"}', decrypted: false);
      expect(handled['asked'], isFalse);
    },
    skip: server.isEmpty || knownDevice.isEmpty || !Platform.isAndroid,
  );
}
