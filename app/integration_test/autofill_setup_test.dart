// The app's half of the autofill test (tools/android-autofill-test.sh): signs
// in to the test server, turns on biometric unlock, and locks, as someone's
// phone would be. Then it waits while the script fills another app's sign-in
// form from it (the test runner uninstalls the app when its tests end), saves
// what the script signs in with, chooses "Immediately", unlocks, locks, and
// syncs when the script asks, until the script says it's done. Run only by
// that script.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

import 'package:passbundle/autofill_offer.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/unlock_offer.dart';

const server = String.fromEnvironment('PB_TEST_SERVER');
const email = String.fromEnvironment('PB_TEST_EMAIL');
const password = String.fromEnvironment('PB_TEST_PASSWORD');
const setUp = bool.fromEnvironment('PB_AUTOFILL_SETUP');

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
  throw TestFailure('Never showed up: $finder');
}

/// Taps once the screen holds still: hit-testable, and in the same place for
/// a few frames (the keyboard going away moves the screen, and on a small
/// screen it covers what's under it).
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
  FocusManager.instance.primaryFocus?.unfocus();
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

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('signs in and turns on biometric unlock, for the autofill test', (
    tester,
  ) async {
    final dir = (await Core.platform.invokeMethod<String>('filesDir'))!;
    for (final kept in Directory(dir).listSync()) {
      kept.deleteSync(recursive: true);
    }
    await Core.openOnThisDevice();
    // A phone with biometrics set up would offer them after signing in; this
    // turns them on in Settings instead, so it's been declined just now.
    declineOffer();
    // The script turns on autofill itself (adb), so the vault's offer to
    // turn it on was put off too (autofill_offer.dart; phone_test.dart
    // checks it).
    putOffAutofill();
    await tester.pumpWidget(PassBundleApp(key: UniqueKey()));
    // A first start on Android opens on the first screen
    // (local_vault.dart): Sign in from it.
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
    await tapWhenStill(tester, find.text('Sign in'));
    await pumpUntil(tester, find.text('Logins'));

    // Debug builds' stand-in for Android's prompt says yes, here and when
    // autofill unlocks later (it's kept for the app's next process).
    expect(await Core.useBiometricStandIn(true), isTrue);
    final unlockWith =
        'Unlock with ${(await Core.biometricStatus())['method']}';
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.text(unlockWith));
    await tester.tap(find.text(unlockWith));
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
    await tester.tap(find.byTooltip('Lock'));
    await pumpUntil(tester, find.text(unlockWith));
    // Sealed for the account signed in to: its own key, by its id here.
    expect(File('$dir/biometric-${Core.account}.sealed').existsSync(), isTrue);

    // The script fills the other app now. Then it signs in there with
    // something new and accepts Android's offer to save it: this app opens
    // its editor, filled in, which is saved here. It learns how far this half
    // got from files (run-as): the test runner may hold printed lines back
    // until the test ends.
    File('$dir/autofill-ready').writeAsStringSync('');
    await pumpUntil(
      tester,
      find.widgetWithText(TextField, 'new@example.test'),
      timeout: const Duration(minutes: 6),
    );
    expect(
      find.widgetWithText(TextField, 'not-a-real-password-new'),
      findsOneWidget,
    );
    expect(find.text('New login'), findsOneWidget);
    await tester.tap(find.text('Save'));
    await pumpUntil(tester, find.text('Saved'));
    // Saved for the app it was signed in to (checked in the vault: on a small
    // screen the editor's website row is below what it builds).
    final saved = Core()
        .list('')
        .where((i) => i['subtitle'] == 'new@example.test');
    expect(saved, hasLength(1));
    expect(Core().item(saved.single['id'] as String)!['uris'], [
      'androidapp://com.passbundle.autofilltest',
    ]);
    File('$dir/autofill-saved').writeAsStringSync('');

    // Then a new password for that sign-in: the same login opens, with it.
    await pumpUntil(
      tester,
      find.widgetWithText(TextField, 'not-a-real-password-changed'),
      timeout: const Duration(minutes: 6),
    );
    expect(find.text('Edit login'), findsOneWidget);
    expect(find.widgetWithText(TextField, 'new@example.test'), findsOneWidget);
    await tester.tap(find.text('Save'));
    await pumpUntil(tester, find.text('Saved the changes'));
    final logins = Core()
        .list('')
        .where((i) => i['subtitle'] == 'new@example.test')
        .toList();
    expect(logins, hasLength(1));
    expect(
      Core().reveal(logins.single['id'] as String, 'password'),
      'not-a-real-password-changed',
    );
    File('$dir/autofill-updated').writeAsStringSync('');

    // Where the script trusted the test app as a browser earlier (Android
    // 11 and later), Settings lists it, and stopping trusting it there takes
    // it off; elsewhere the script goes on to the end.
    final untrust = File('$dir/autofill-untrust');
    final done = File('$dir/autofill-done');
    final immediately = File('$dir/autofill-immediately');
    var end = DateTime.now().add(const Duration(minutes: 2));
    while (!untrust.existsSync() &&
        !immediately.existsSync() &&
        !done.existsSync() &&
        DateTime.now().isBefore(end)) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(seconds: 1)),
      );
    }
    if (untrust.existsSync()) {
      // Back in front: the cover the app shows while it's away fades.
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.text('Browsers you trust for autofill'));
      expect(find.text('com.passbundle.autofilltest'), findsOneWidget);
      // Down Settings as far as it (a small screen shows only the top),
      // once the autofill card above has come in and pushed it down.
      await pumpUntil(tester, find.text('Use PassBundle for autofill'));
      await tapWhenStill(tester, find.text('Stop trusting'), inList: true);
      for (var i = 0; i < 50; i++) {
        await tester.pump(const Duration(milliseconds: 100));
        if (find.text('Browsers you trust for autofill').evaluate().isEmpty) {
          break;
        }
      }
      expect(find.text('Browsers you trust for autofill'), findsNothing);
      await tester.tap(find.byTooltip('Items'));
      await tester.pump(const Duration(milliseconds: 400));
      File('$dir/autofill-untrusted').writeAsStringSync('');
    }

    // Then "Immediately" (docs/phones.md, "Locking"), as the script asks
    // with files: `autofill-immediately` chooses it here and locks;
    // `autofill-unlock` unlocks, as the app's own screens would, while the
    // script's app is in front. The script checks a fill or a passkey handed
    // back locks it. Then it leaves `autofill-done` (run-as), and this ends.
    final unlock = File('$dir/autofill-unlock');
    final noBiometric = File('$dir/autofill-no-biometric');
    final lock = File('$dir/autofill-lock');
    final sync = File('$dir/autofill-sync');
    // Long enough for the passkeys and asking again (D38), on Android 14.
    end = DateTime.now().add(const Duration(minutes: 14));
    while (!done.existsSync() && DateTime.now().isBefore(end)) {
      if (immediately.existsSync()) {
        immediately.deleteSync();
        // The screen going off doesn't lock it here, so only the hand-back can.
        final chosen = Core().setPreferences({
          'lockAfterMinutes': 0,
          'lockOnSleep': false,
        });
        expect(chosen.ok, isTrue, reason: chosen.error);
        Core().lock();
        expect(Core().state()['state'], 'locked');
        // In front (Android 13 and earlier here), the app's screens show it
        // locked at their next check (main.dart, every two seconds) before
        // the script sends the app home. Otherwise, still showing the vault,
        // they'd tell the core the app left, and heard during the unlock
        // asked for next, that would lock it again ("Immediately", ffi.rs's
        // notices). Away (Android 14, after the passkeys), nothing waits:
        // Android freezes an app left in the background for a while, and
        // this half would miss the script's next ask.
        if (WidgetsBinding.instance.lifecycleState ==
            AppLifecycleState.resumed) {
          await pumpUntil(tester, find.text(unlockWith));
        }
        File('$dir/autofill-immediately-chosen').writeAsStringSync('');
      }
      if (unlock.existsSync()) {
        unlock.deleteSync();
        final unlocked = await tester.runAsync(() => Core.unlock(password));
        expect(unlocked!.ok, isTrue, reason: unlocked.error);
        expect(Core().state()['state'], 'unlocked');
        File('$dir/autofill-unlocked').writeAsStringSync('');
      }
      // `autofill-lock`: locked, so Android's passkey sheet offers "Unlock
      // PassBundle" first.
      if (lock.existsSync()) {
        lock.deleteSync();
        Core().lock();
        expect(Core().state()['state'], 'locked');
        File('$dir/autofill-locked').writeAsStringSync('');
      }
      // `autofill-sync`: unlocked if it isn't, then synced, as the next
      // unlock would, so what the account's organization changed is here
      // (asking again before a passkey sign-in, D38). It leaves what each
      // organization asks, one to a line, for the script to read.
      if (sync.existsSync()) {
        sync.deleteSync();
        if (Core().state()['state'] != 'unlocked') {
          final unlocked = await tester.runAsync(() => Core.unlock(password));
          expect(unlocked!.ok, isTrue, reason: unlocked.error);
        }
        final synced = await tester.runAsync(Core.sync);
        expect(synced!.ok, isTrue, reason: synced.error);
        final asks = Core().passkeyAskAgain().body['organizations'] as List?;
        File(
          '$dir/autofill-synced',
        ).writeAsStringSync((asks ?? const []).join('\n'));
      }
      // `autofill-no-biometric`: biometric unlock off, and locked, so
      // autofill asks for the master password itself.
      if (noBiometric.existsSync()) {
        noBiometric.deleteSync();
        final removed = await tester.runAsync(Core.removeBiometric);
        expect(removed!.ok, isTrue, reason: removed.error);
        expect((await Core.biometricStatus())['status'], isNot('setUp'));
        Core().lock();
        expect(Core().state()['state'], 'locked');
        File('$dir/autofill-no-biometric-done').writeAsStringSync('');
      }
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(seconds: 1)),
      );
    }
    expect(
      done.existsSync(),
      isTrue,
      reason: 'the script never said it was done',
    );
  }, skip: !setUp);
}
