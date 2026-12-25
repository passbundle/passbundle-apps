// The app stays usable on a slow connection: Lock, and locking by itself,
// show the lock screen at once while the core is busy with a slower call (a
// sync, say), and the core locks the vault as soon as that call is done,
// before anything can read it. The core is kept busy on purpose here
// (`Core.testBusy`, a test hook).

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

Future<void> unlockSample(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  openSample();
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Backup service'));
  // The sync on opening is done (there's no server), so the core is free.
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
}

/// Waits, outside the test's clock, for the core's own busy call to end.
Future<void> letItEnd(WidgetTester tester, int ms) => tester.runAsync(
  () => Future<void>.delayed(Duration(milliseconds: ms)),
);

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'Lock shows the lock screen at once while the core is busy, and the vault is locked when it\'s done',
    (tester) async {
      await unlockSample(tester);
      Core().testBusy(1500);
      final tapped = Stopwatch()..start();
      await tester.tap(find.text('Lock'));
      await tester.pump();
      tapped.stop();
      // Well under the 1.5 seconds the core is busy for.
      expect(tapped.elapsed, lessThan(const Duration(milliseconds: 800)));
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.byType(VaultScreen), findsNothing);
      expect(find.text('Backup service'), findsNothing);

      await letItEnd(tester, 1700);
      // The app asks the core again on its next look, and it says locked.
      await tester.pump(askedIfLocked);
      await tester.pump();
      expect(Core().state()['state'], 'locked');
      expect(find.text('Unlock PassBundle'), findsOneWidget);
    },
  );

  testWidgets(
    'locking by itself while the core is busy shows the lock screen on time',
    (tester) async {
      await unlockSample(tester);
      final set = Core().setPreferences({
        'lockAfterMinutes': 1,
        'lockOnSleep': false,
      });
      expect(set.ok, isTrue);
      Core().testOsQuiet(true);
      addTearDown(() => Core().testOsQuiet(false));
      Core().testUsedAgo(61);
      Core().testBusy(2500);
      // The app's next look, while the core is still busy.
      await tester.pump(askedIfLocked);
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.byType(VaultScreen), findsNothing);

      await letItEnd(tester, 2700);
      expect(Core().state()['state'], 'locked');
    },
  );
}
