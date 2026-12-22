// A vault that stays on this device, with a PIN and biometrics, and
// "Checking it's remembered" (local_vault.dart, settings.dart, pin.dart;
// DESIGN.md in the meta repo, "PIN and biometrics (piece 8)"), against the
// real core (PB_CORE_LIB, built with its test hooks), whose test store
// stands in for the device's seal (Core.useDeviceSeal): the setting in "This
// vault"; setting a PIN, its master password sent as bytes (the vault made
// composed, typed decomposed); the lock screen with the PIN, the way back to
// the master password, the wrong tries, and the fifth; a new master password
// turning the PIN off, saying so, and offering it again; "Checking it's
// remembered" at its dates, "Not now", and passed; biometrics through the
// desktop agent's stand-in for Windows Hello (PB_TEST_AGENT), turned on,
// used, turned off by a new master password, and offered again; the Mac's
// Touch ID and a phone's fingerprint with their stand-ins (support.dart), the
// offer after the master password and none after a PIN; and the network
// recorder recording nothing.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/unlock_offer.dart';
import 'package:passbundle/vault.dart';

import 'local_vault_backup_test.dart' show tapInSettings, vaultWith;
import 'local_vault_test.dart'
    show composed, decomposed, wide, recordNetwork, recorded;
import 'pin_test.dart' show fillSetup, turnedOff;
import 'support.dart';

const pin = '2580';

/// The setting's switches, in "This vault", and the lock screen's fields.
const pinSwitch = ValueKey('pin');
const biometricSwitch = ValueKey('biometric');
const pinField = ValueKey('local-unlock-pin');
const passwordField = ValueKey('local-unlock-password');
const thisVault = ValueKey('settings-local-vault');

/// A new master password, strong, for the vault.
const newPassword = 'Hx7\$kTq2-Rn5!wBz8mc pacific';

File pinFile(String dir, String id) => File('$dir/local/$id/pin.json');
File rememberedFile(String dir, String id) =>
    File('$dir/local/$id/remembered.json');

Finder pinSwitchedTo(bool on) => find.byWidgetPredicate(
  (w) => w is SwitchListTile && w.key == pinSwitch && w.value == on,
);

Finder biometricSwitchedTo(bool on) => find.byWidgetPredicate(
  (w) => w is SwitchListTile && w.key == biometricSwitch && w.value == on,
);

/// Settings on a computer, once [row] shows in "This vault".
Future<void> openSettings(WidgetTester tester, {Key row = pinSwitch}) async {
  await tester.tap(find.byTooltip('Settings'));
  await tester.pump();
  await pumpUntil(
    tester,
    find.descendant(of: find.byKey(thisVault), matching: find.byKey(row)),
  );
  await tester.pumpAndSettle();
}

Future<void> closeSettings(WidgetTester tester) async {
  await tester.tap(find.text('Close'));
  await tester.pumpAndSettle();
}

/// The lock screen's PIN field, tried.
Future<void> tryPin(WidgetTester tester, String typed) async {
  await tester.enterText(find.byKey(pinField), typed);
  await tester.tap(find.text('Unlock'));
  await tester.pump();
  await pumpUntilGone(tester, find.byType(CircularProgressIndicator));
}

/// The lock screen's master password field, tried.
Future<void> tryPassword(WidgetTester tester, String typed) async {
  await tester.enterText(find.byKey(passwordField), typed);
  await tester.tap(find.text('Unlock'));
  await tester.pump();
}

/// A PIN set on the vault shown through the core, as Settings' sheet sets
/// it, with its master password as bytes.
Future<void> setPin(WidgetTester tester) async {
  final set = await tester.runAsync(() => Core.setPin(decomposed, pin));
  expect(set!.ok, isTrue, reason: set.error);
}

/// "Checking it's remembered"'s dates, as the core keeps them, with the
/// wait begun [ago] and the last "Not now" [notNowAgo] (none if null).
void remembered(
  String dir,
  String id, {
  required Duration ago,
  int passed = 0,
  Duration? notNowAgo,
}) {
  final now = DateTime.now().millisecondsSinceEpoch;
  rememberedFile(dir, id).writeAsStringSync(
    jsonEncode({
      'from': now - ago.inMilliseconds,
      'passed': passed,
      'notNow': ?(notNowAgo == null ? null : now - notNowAgo.inMilliseconds),
    }),
  );
}

Map<String, dynamic> rememberedNow(String dir, String id) =>
    jsonDecode(rememberedFile(dir, id).readAsStringSync())
        as Map<String, dynamic>;

/// On a phone: a phone's window.
void phoneSize(WidgetTester tester) {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

void main() {
  setUpAll(loadFonts);
  // The core's test store stands in for a device that can keep a PIN.
  setUp(() => Core().useDeviceSeal(true));
  tearDown(() => Core().useDeviceSeal(false));

  testWidgets(
    'a PIN set in "This vault" with the master password typed decomposed: the lock screen asks for it, goes back to the master password, and turning it off asks first',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await openSettings(tester);
      expect(find.text('Unlock with a PIN'), findsOneWidget);
      expect(
        find.text('Instead of your master password, on this device'),
        findsOneWidget,
      );
      expect(pinSwitchedTo(false), findsOneWidget);

      await tester.tap(find.byKey(pinSwitch));
      await tester.pumpAndSettle();
      // A wrong master password: the core's words, and nothing kept.
      await fillSetup(tester, password: 'not it at all');
      await pumpUntil(tester, find.text("That master password isn't right."));
      expect(pinFile(dir, id).existsSync(), isFalse);
      // Typed decomposed, it's the master password the vault was made
      // with, composed: it crosses as bytes, and the core puts it in NFC.
      await fillSetup(tester, password: decomposed);
      await pumpUntil(tester, pinSwitchedTo(true));
      expect(pinFile(dir, id).readAsStringSync(), isNot(contains(pin)));
      await closeSettings(tester);

      // Locked: the PIN's field, and the way to the master password and back.
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      expect(find.text('Unlock Home'), findsOneWidget);
      expect(find.text('Use your master password instead'), findsOneWidget);
      await tryPin(tester, '2581');
      await pumpUntil(tester, find.text("That PIN isn't right. 4 tries left."));
      await tester.tap(find.text('Use your master password instead'));
      await tester.pumpAndSettle();
      expect(find.byKey(passwordField), findsOneWidget);
      expect(find.byKey(pinField), findsNothing);
      await tester.tap(find.text('Use your PIN instead'));
      await tester.pumpAndSettle();
      await tryPin(tester, pin);
      await pumpUntil(tester, find.byType(VaultScreen));

      // Off again, after asking: the lock screen asks for the master password.
      await openSettings(tester);
      await tester.tap(find.byKey(pinSwitch));
      await tester.pumpAndSettle();
      expect(find.text('Turn off unlocking with a PIN?'), findsOneWidget);
      await tester.tap(find.text('Turn off'));
      await pumpUntil(tester, pinSwitchedTo(false));
      expect(pinFile(dir, id).existsSync(), isFalse);
      await closeSettings(tester);
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.byKey(passwordField));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(seconds: 1)),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(pinField), findsNothing);
      expect(find.text('Use your PIN instead'), findsNothing);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'the fifth wrong PIN turns it off, and the master password still opens the vault',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      await setPin(tester);
      Core().lock(id);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      for (final left in ['4 tries', '3 tries', '2 tries', '1 try']) {
        await tryPin(tester, '0000');
        await pumpUntil(
          tester,
          find.text("That PIN isn't right. $left left."),
        );
      }
      await tryPin(tester, '0000');
      await pumpUntil(tester, find.text(turnedOff));
      expect(find.byKey(pinField), findsNothing);
      expect(find.byKey(passwordField), findsOneWidget);
      expect(find.text('Use your PIN instead'), findsNothing);
      expect(pinFile(dir, id).existsSync(), isFalse);
      await tryPassword(tester, composed);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a new master password turns the PIN off, says so, and offers it again',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      await setPin(tester);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-change-password');
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('current-password')),
        composed,
      );
      await tester.enterText(
        find.byKey(const ValueKey('new-password')),
        newPassword,
      );
      await tester.enterText(
        find.byKey(const ValueKey('new-password-again')),
        newPassword,
      );
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('new-password-change')));
      await pumpUntil(tester, find.text('Changed the master password.'));
      expect(
        find.text(
          'Unlocking with a PIN is off now, since it opened the old master password.',
        ),
        findsOneWidget,
      );
      expect(pinFile(dir, id).existsSync(), isFalse);
      // Offered again: its sheet, with the new master password.
      await tester.tap(find.byKey(const ValueKey('new-password-pin-again')));
      await tester.pumpAndSettle();
      await fillSetup(tester, password: newPassword);
      await pumpUntil(tester, find.text('Unlocking with a PIN is on.'));
      expect(pinFile(dir, id).existsSync(), isTrue);
      expect(
        find.byKey(const ValueKey('new-password-pin-again')),
        findsNothing,
      );
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();
      await closeSettings(tester);
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      await tryPin(tester, pin);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    '"Checking it\'s remembered": at its date the master password first, "Not now" waits a day, and only the master password passes it',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      await setPin(tester);
      // Made 4 days ago, as far as its dates go.
      remembered(dir, id, ago: const Duration(days: 4));
      Core().lock(id);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text(rememberedWords));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 500)),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(passwordField), findsOneWidget);
      expect(find.byKey(pinField), findsNothing);
      expect(find.text('Not now'), findsOneWidget);

      // "Not now": the PIN, as on any other day, and not again today.
      await tester.tap(find.text('Not now'));
      await tester.pumpAndSettle();
      expect(find.text(rememberedWords), findsNothing);
      expect(find.byKey(pinField), findsOneWidget);
      expect(rememberedNow(dir, id)['notNow'], isA<int>());
      await tryPin(tester, pin);
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      expect(find.text(rememberedWords), findsNothing);

      // A day later it asks again. A PIN doesn't pass it.
      remembered(
        dir,
        id,
        ago: const Duration(days: 4),
        notNowAgo: const Duration(hours: 25),
      );
      await tryPin(tester, pin);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(rememberedNow(dir, id)['passed'], 0);
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text(rememberedWords));
      await tester.pumpAndSettle();

      // The master password passes it: the next a month after.
      await tryPassword(tester, decomposed);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(rememberedNow(dir, id)['passed'], 1);
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      expect(find.text(rememberedWords), findsNothing);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'with neither a PIN nor biometrics on, the check doesn\'t show, and the master password passes it',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      remembered(dir, id, ago: const Duration(days: 4));
      Core().lock(id);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byKey(passwordField));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 500)),
      );
      await tester.pumpAndSettle();
      expect(find.text(rememberedWords), findsNothing);
      expect(find.text('Not now'), findsNothing);
      await tryPassword(tester, composed);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(rememberedNow(dir, id)['passed'], 1);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'the Mac\'s Touch ID for a vault on this device: the lock screen\'s button, asked by itself as the app opens, but not while the check asks for the master password',
    (tester) async {
      wide(tester);
      final mac = PhoneStandIn(tester, mac: true, status: 'setUp');
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      Core().lock(id);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock with Touch ID'));
      await tester.pumpAndSettle();
      // Asked for by itself, once (the stand-in cancels): the field stays.
      expect(mac.unlockPrompts, 1);
      expect(find.byKey(passwordField), findsOneWidget);
      await tryPassword(tester, decomposed);
      await pumpUntil(tester, find.byType(VaultScreen));
      // In "This vault": on, instead of the master password.
      await openSettings(tester, row: biometricSwitch);
      expect(biometricSwitchedTo(true), findsOneWidget);
      expect(find.text('Instead of your master password'), findsOneWidget);
      await closeSettings(tester);

      // Its check due: the master password first, and no prompt by itself.
      remembered(dir, id, ago: const Duration(days: 4));
      Core().lock(id);
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text(rememberedWords));
      await tester.pumpAndSettle();
      expect(mac.unlockPrompts, 1);
      expect(find.text('Unlock with Touch ID'), findsNothing);
      await tester.tap(find.text('Not now'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock with Touch ID'), findsOneWidget);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'on a phone, the fingerprint is offered after the master password opens a vault on this device, and never after its PIN',
    (tester) async {
      phoneSize(tester);
      addTearDown(() => offerClock = DateTime.now);
      const offer = 'Unlock with fingerprint next time?';
      final phone = PhoneStandIn(tester);
      openEmpty();
      recordNetwork();
      final id = await vaultWith(tester);
      await setPin(tester);
      Core().lock(id);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      // The PIN: no offer.
      await tryPin(tester, pin);
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.pumpAndSettle();
      expect(find.text(offer), findsNothing);

      // The master password: offered; not now.
      await tester.tap(find.byTooltip('Lock'));
      await pumpUntil(tester, find.byKey(pinField));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Use your master password instead'));
      await tester.pumpAndSettle();
      await tryPassword(tester, composed);
      await pumpUntil(tester, find.text(offer));
      // Once the sheet has slid up.
      await tester.pumpAndSettle();
      await tester.tap(find.text('Not now'));
      await tester.pumpAndSettle();
      expect(phone.enrolled, 0);

      // In Settings, "This vault" has it, and the PIN.
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      await pumpUntil(tester, find.text('Unlock with fingerprint'));
      // The PIN's row comes on its own, after the core answers.
      await pumpUntil(tester, find.text('Unlock with a PIN'));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'Windows Hello through the desktop agent for a vault on this device: on in "This vault", the lock screen unlocks with it, and a new master password turns it off and offers it again',
    (tester) async {
      wide(tester);
      final home = (Platform.isWindows ? Directory.systemTemp : Directory('/tmp'))
          .createTempSync('pb-ag-')
          .path;
      final agent = (await tester.runAsync(
        () => Process.start(
          agentProgram!,
          ['--serve'],
          environment: {
            'HOME': home,
            'USERPROFILE': home,
            'LOCALAPPDATA': home,
            'PASSBUNDLE_AGENT_TEST_HOME': home,
            'PASSBUNDLE_AGENT_TEST_AUTHENTICATOR': home,
            // This test is the app: the agent answers only what's installed with it.
            'PASSBUNDLE_AGENT_TEST_PEER': Platform.resolvedExecutable,
          },
        ),
      ))!;
      addTearDown(agent.kill);
      void answer(String answers) =>
          File('$home/answers').writeAsStringSync(answers);
      openEmpty();
      recordNetwork();
      Core().useAgentHome(home, agentProgram!);
      await vaultWith(tester);
      for (var i = 0; i < 100; i++) {
        final status = await tester.runAsync(Core.biometricStatus);
        if (!const {'noAgent', 'unsupported'}.contains(status!['status'])) {
          break;
        }
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 100)),
        );
      }
      final method =
          (await tester.runAsync(Core.biometricStatus))!['method'] as String;
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await openSettings(tester, row: biometricSwitch);
      expect(biometricSwitchedTo(false), findsOneWidget);
      answer('yes');
      await tester.tap(find.byKey(biometricSwitch));
      await pumpUntil(tester, biometricSwitchedTo(true));
      // The agent's prompt names the vault, where an account's names its
      // email.
      expect(
        File('$home/prompts').readAsStringSync(),
        contains('Home in the PassBundle app'),
      );
      await closeSettings(tester);

      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text('Unlock with $method'));
      answer('yes');
      await tester.tap(find.text('Unlock with $method'));
      await pumpUntil(tester, find.byType(VaultScreen));

      // A new master password turns it off, and offers it again.
      await tapInSettings(tester, 'settings-change-password');
      await tester.pumpAndSettle();
      for (final (key, text) in [
        ('current-password', composed),
        ('new-password', newPassword),
        ('new-password-again', newPassword),
      ]) {
        await tester.enterText(find.byKey(ValueKey(key)), text);
      }
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('new-password-change')));
      await pumpUntil(tester, find.text('Changed the master password.'));
      expect(
        find.text(
          'Unlocking with $method is off now, since it opened the old master password.',
        ),
        findsOneWidget,
      );
      // On a Mac the core removes it where the Mac app keeps it, with its
      // own Touch ID (its Swift, which these tests don't have): the agent is
      // only a computer's stand-in there, and keeps it.
      if (!Platform.isMacOS) {
        expect(
          (await tester.runAsync(Core.biometricStatus))!['status'],
          'notSetUp',
        );
      }
      answer('yes');
      await tester.tap(
        find.byKey(const ValueKey('new-password-biometric-again')),
      );
      await pumpUntil(tester, find.text('Unlocking with $method is on.'));
      expect((await tester.runAsync(Core.biometricStatus))!['status'], 'setUp');
      expect(recorded(), isEmpty);
    },
    skip: agentProgram == null,
  );
}

final agentProgram = Platform.environment['PB_TEST_AGENT'];
