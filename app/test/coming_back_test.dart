// Coming back to the app while the core is busy with a slower call (a sync
// whose server doesn't answer, say): nothing waits for that call, so the
// window never stands still, and whoever should be locked by now shows
// locked from the first frame. "Busy" is never taken for "still unlocked".
// The core is kept busy on purpose here, until the test lets go of it
// (support.dart, `holdCore`).
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

Future<void> unlockSample(
  WidgetTester tester, {
  List<Map<String, dynamic>>? policies,
}) async {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  openSample(policies: policies);
  Core().testOsQuiet(true);
  addTearDown(() => Core().testOsQuiet(false));
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Backup service'));
  // The sync on opening is done (there's no server), so the core is free.
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
}

void prefer({required int minutes, bool sleep = false}) => expect(
  Core().setPreferences({'lockAfterMinutes': minutes, 'lockOnSleep': sleep}).ok,
  isTrue,
);

void leave(WidgetTester tester) => [
  AppLifecycleState.inactive,
  AppLifecycleState.hidden,
].forEach(tester.binding.handleAppLifecycleStateChanged);

void comeBack(WidgetTester tester) => [
  AppLifecycleState.inactive,
  AppLifecycleState.resumed,
].forEach(tester.binding.handleAppLifecycleStateChanged);

/// What the app says when the engine asks whether it may end, as it does when
/// the window closes, or on Quit.
Future<dynamic> askedToEnd(WidgetTester tester) async {
  const codec = JSONMethodCodec();
  ByteData? answer;
  await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
    'flutter/platform',
    codec.encodeMethodCall(const MethodCall('System.requestAppExit')),
    (data) => answer = data,
  );
  return codec.decodeEnvelope(answer!);
}

/// The lock screen is what's drawn, with nothing of the vault.
void expectLocked() {
  expect(find.text('Unlock PassBundle'), findsOneWidget);
  expect(find.byType(VaultScreen), findsNothing);
  expect(find.text('Backup service'), findsNothing);
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'coming back while the core is busy doesn\'t wait for it, and the vault goes on',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 15);
      leave(tester);
      await holdCore(tester);
      comeBack(tester);
      expectNoWait();
      await tester.pump();
      expectNoWait();
      expect(find.text('Backup service'), findsOneWidget);
      // Nor does looking again meanwhile.
      await tester.pump(const Duration(seconds: 3));
      expectNoWait();
      await letCoreGo(tester);
      await tester.pump(const Duration(seconds: 1));
      expect(find.text('Backup service'), findsOneWidget);
    },
  );

  testWidgets(
    'closing it asks the core once to clear a copied password, and the slower call isn\'t waited for',
    (tester) async {
      await unlockSample(tester);
      var asked = 0;
      Core.debugEnding = () => asked++;
      addTearDown(() => Core.debugEnding = null);
      leave(tester);
      comeBack(tester);
      expect(asked, 0);
      await holdCore(tester);
      final answer = await askedToEnd(tester);
      expectNoWait();
      expect(asked, 1);
      expect(answer, {'response': 'exit'});
      await letCoreGo(tester);
    },
  );

  testWidgets(
    'it closes even when the core can\'t be asked to clear a copied password',
    (tester) async {
      await unlockSample(tester);
      var asked = 0;
      Core.debugEnding = () {
        asked++;
        throw ArgumentError('no such call');
      };
      addTearDown(() => Core.debugEnding = null);
      expect(await askedToEnd(tester), {'response': 'exit'});
      expect(asked, 1);
    },
  );

  testWidgets(
    'its time to lock passed while away: the first frame back is the lock screen, with the core busy',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 1);
      leave(tester);
      Core().testUsedAgo(61);
      await holdCore(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expectLocked();
      await letCoreGo(tester);
      await tester.pump(const Duration(seconds: 1));
      expect(Core().state()['state'], 'locked');
      expectLocked();
    },
  );

  testWidgets(
    'an organization locks "Immediately", and the app left during the slower call: locked from the first frame back',
    (tester) async {
      await unlockSample(
        tester,
        policies: [
          {
            'id': 'p-lock',
            'organizationId': 'o',
            'type': 9,
            'enabled': true,
            'data': {'type': 'immediately', 'action': 'lock'},
            'object': 'policy',
          },
        ],
      );
      prefer(minutes: 15);
      await holdCore(tester);
      leave(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expectLocked();
      await letCoreGo(tester);
      await tester.pump(const Duration(seconds: 1));
      expect(Core().state()['state'], 'locked');
      expectLocked();
    },
  );

  testWidgets(
    'the computer went to sleep during the slower call: locked at once',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 15, sleep: true);
      await holdCore(tester);
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
        'passbundle/computer',
        const StandardMethodCodec().encodeMethodCall(
          const MethodCall('sleeping'),
        ),
        (_) {},
      );
      await tester.pump();
      expectNoWait();
      expectLocked();
      await letCoreGo(tester);
      expect(Core().state()['state'], 'locked');
    },
  );

  testWidgets(
    'locked some other way while away, which the screens didn\'t hear: never shown as still unlocked while the core is busy',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 15);
      leave(tester);
      // As Android's autofill does in this process, once the time is up.
      Core().lock();
      await holdCore(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expectLocked();
      await letCoreGo(tester);
      await tester.pump(const Duration(seconds: 1));
      expectLocked();
    },
  );

  testWidgets(
    'unlocked some other way while away: the vault shows once the core says so, not before',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 15);
      await tester.tap(find.text('Lock'));
      await tester.pumpAndSettle();
      expectLocked();
      leave(tester);
      // As Android's autofill does in this process.
      final unlocked = await tester.runAsync(() => Core.unlock(samplePassword));
      expect(unlocked?.ok, isTrue);
      await holdCore(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expectLocked();
      await letCoreGo(tester);
      await pumpUntil(tester, find.text('Backup service'));
    },
  );

  testWidgets(
    'removed from this device while away: locked while the core is busy, then the sign-in screen',
    (tester) async {
      await unlockSample(tester);
      prefer(minutes: 15);
      leave(tester);
      // Not from these screens, which still have it.
      final id = Core.account;
      await tester.runAsync(() => Core.signOutInBackground(id));
      Core.account = id;
      await holdCore(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expect(find.byType(VaultScreen), findsNothing);
      expect(find.text('Backup service'), findsNothing);
      await letCoreGo(tester);
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
      expect(Core().accounts()['accounts'], isEmpty);
      expect(find.text('Unlock PassBundle'), findsNothing);
      expect(find.byType(VaultScreen), findsNothing);
      expect(find.widgetWithText(TextField, 'Email'), findsOneWidget);
    },
  );
}
