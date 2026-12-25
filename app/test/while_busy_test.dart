// The app stays usable on a slow connection: what the person does while the
// core is busy with a slower call (a sync, say) shows at once, and nothing of
// the vault shows where it shouldn't meanwhile. The core is kept busy on
// purpose here (`Core.testBusy`, a test hook).

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';

import 'support.dart';

const _work = 'ana.lopez@example.test';

void _wide(WidgetTester tester) {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// Waits, outside the test's clock, for the core's own busy call to end.
Future<void> _letItEnd(WidgetTester tester, int ms) => tester.runAsync(
  () => Future<void>.delayed(Duration(milliseconds: ms)),
);

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'Sign out covers the vault with Signing out... from the tap, while the core is busy, until it\'s done',
    (tester) async {
      _wide(tester);
      openAccounts();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.byTooltip('Accounts'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Sign out of $_work'));
      await pumpUntil(tester, find.text('Sign out?'));
      await tester.pumpAndSettle();

      Core().testBusy(1500);
      await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));
      await tester.pump();
      expect(find.byKey(const Key('signing-out')), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);

      await _letItEnd(tester, 1700);
      // The other account shows, locked.
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(find.byKey(const Key('signing-out')), findsNothing);
      expect(find.text('Example Mail'), findsNothing);
    },
  );

  testWidgets(
    'a vault unlocked while the core is busy says Syncing..., with Lock and the account menu, and opens once its flags are read, asked again if that fails',
    (tester) async {
      _wide(tester);
      openSample();
      var asked = 0;
      debugFlagsBusyOnce = true;
      debugReadFlags = (id) async {
        if (asked++ == 0) throw StateError('stopped');
        return Core.recoveryFlags(id);
      };
      addTearDown(() {
        debugFlagsBusyOnce = false;
        debugReadFlags = Core.recoveryFlags;
      });
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.byKey(const Key('unlock-syncing')));
      expect(find.text('Backup service'), findsNothing);
      expect(find.text('Lock'), findsOneWidget);
      expect(find.byTooltip('Accounts'), findsOneWidget);

      // The first read failed: it's asked again, and the vault opens.
      await pumpUntil(
        tester,
        find.text('Backup service'),
        step: const Duration(milliseconds: 500),
      );
      expect(asked, 2);
      expect(find.byKey(const Key('unlock-syncing')), findsNothing);
    },
  );

  testWidgets(
    'Lock on the Syncing... of a vault unlocked while the core is busy locks it',
    (tester) async {
      _wide(tester);
      openSample();
      debugFlagsBusyOnce = true;
      debugReadFlags = (id) => Completer<Answer>().future;
      addTearDown(() {
        debugFlagsBusyOnce = false;
        debugReadFlags = Core.recoveryFlags;
      });
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.byKey(const Key('unlock-syncing')));
      await tester.tap(find.text('Lock'));
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(Core().state()['state'], 'locked');
    },
  );

  /// The sample unlocked on a phone with biometrics on, then locked while
  /// the core is busy: the lock screen, opened while it doesn't know yet
  /// whether the remember check is due.
  Future<PhoneStandIn> lockedWhileBusy(WidgetTester tester) async {
    final phone = PhoneStandIn(tester, status: 'setUp');
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await pumpUntil(tester, find.widgetWithText(TextField, 'Master password'));
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password'),
      samplePassword,
    );
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Logins'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
    Core().testBusy(1500);
    await tester.tap(find.byTooltip('Lock'));
    await tester.pump();
    expect(find.text('Unlock PassBundle'), findsOneWidget);
    return phone;
  }

  testWidgets(
    'the lock screen opened while the core is busy asks for the master password without saying the check is due, then offers biometrics by itself',
    (tester) async {
      await lockedWhileBusy(tester);
      // Once the phone has said its biometrics are on.
      await tester.pump();
      await tester.pump();
      expect(find.byKey(const ValueKey('remember-check')), findsNothing);
      expect(find.text('Not now'), findsNothing);
      expect(find.widgetWithText(TextField, 'Master password'), findsOneWidget);
      expect(find.text('Unlock with fingerprint'), findsNothing);

      await _letItEnd(tester, 1700);
      await pumpUntil(tester, find.text('Unlock with fingerprint'));
      expect(find.byKey(const ValueKey('remember-check')), findsNothing);
    },
  );

  /// The sample unlocked on a computer that keeps a PIN, with one set, then
  /// locked while the core is busy.
  Future<void> lockedWithPinWhileBusy(WidgetTester tester) async {
    _wide(tester);
    // This computer keeps a PIN as a phone does (a test's stand-in).
    Core().useDeviceSeal(true);
    addTearDown(() => Core().useDeviceSeal(false));
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Backup service'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
    final set = await tester.runAsync(
      () => Core.setPin(samplePassword, '2580'),
    );
    expect(set?.ok, isTrue, reason: set?.error);
    Core().testBusy(1500);
    await tester.tap(find.text('Lock'));
    await tester.pump();
    expect(find.byKey(const ValueKey('unlock-pin')), findsNothing);
    expect(find.byKey(const ValueKey('remember-check')), findsNothing);
  }

  testWidgets(
    'what was typed on the lock screen while the core was busy stays once it isn\'t, where it would switch to the PIN',
    (tester) async {
      await lockedWithPinWhileBusy(tester);
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        'typed so far',
      );

      await _letItEnd(tester, 1700);
      await pumpUntil(
        tester,
        find.byKey(const ValueKey('pin-or-password')),
      );
      expect(find.byKey(const ValueKey('unlock-pin')), findsNothing);
      expect(find.text('typed so far'), findsOneWidget);
    },
  );

  testWidgets(
    'the lock screen opened while the core is busy switches to the PIN by itself once it knows it may',
    (tester) async {
      await lockedWithPinWhileBusy(tester);

      await _letItEnd(tester, 1700);
      await pumpUntil(tester, find.byKey(const ValueKey('unlock-pin')));
      expect(find.byKey(const ValueKey('remember-check')), findsNothing);
    },
  );
}
