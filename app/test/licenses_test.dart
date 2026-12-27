// The licenses, from the row at the end of Settings (settings.dart), against
// the real core (PB_CORE_LIB): the build lists what tools/licenses.py writes
// beside what Flutter lists itself; the page opens with no account, in a
// vault that stays on this device; locking closes it as it closes everything
// over the vault; it changes nothing about screenshots; it's a dialog on a
// computer and a page on a phone; and it fits a small phone at the largest
// text size, light and dark.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/window_chrome.dart';

import 'local_vault_test.dart' show makeVault, standInUpdates, wide;
import 'support.dart';

final row = find.byKey(const ValueKey('licenses'));

/// The build's own list, which the app reads the same way. Flutter's test
/// binding leaves it out (its initLicenses).
Future<List<LicenseEntry>> builtLicenses() async {
  final notices = await rootBundle.load('NOTICES.Z');
  final text = utf8.decode(gzip.decode(notices.buffer.asUint8List()));
  return [
    for (final part in text.split('\n${'-' * 80}\n'))
      if (part.indexOf('\n\n') case final split when split >= 0)
        LicenseEntryWithLineBreaks(
          part.substring(0, split).split('\n'),
          part.substring(split + 2),
        ),
  ];
}

/// With [builtLicenses] in the app's list.
Future<void> withLicenses(WidgetTester tester) async {
  final licenses = (await tester.runAsync(builtLicenses))!;
  LicenseRegistry.addLicense(() => Stream.fromIterable(licenses));
  addTearDown(LicenseRegistry.reset);
}

/// From the vault on a computer, Settings and its last row; the list is read
/// outside the test's clock.
Future<void> openLicenses(WidgetTester tester) async {
  if (row.evaluate().isEmpty) {
    await tester.tap(find.byTooltip('Settings'));
    await tester.pump();
    await pumpUntil(tester, find.text('Lock after'));
  }
  await tester.pump(const Duration(milliseconds: 400));
  await tester.ensureVisible(row);
  await tester.pump(const Duration(milliseconds: 400));
  await tester.tap(row);
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 600));
  await pumpUntil(tester, find.text('Powered by Flutter'));
  // The first names, once the list is read. With large text they start below
  // the edge.
  await pumpUntilGone(tester, find.byType(CircularProgressIndicator));
  await tester.scrollUntilVisible(
    find.text('adler2'),
    100,
    scrollable: find
        .descendant(
          of: find.byType(LicensePage),
          matching: find.byType(Scrollable),
        )
        .first,
  );
}

void main() {
  setUpAll(loadFonts);

  test('the build has the list tools/licenses.py writes', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final names = {
      for (final entry in await builtLicenses()) ...entry.packages,
    };
    final file = File('assets/licenses.txt').readAsStringSync();
    for (final part in file.split('\n${'-' * 80}\n')) {
      expect(names, containsAll(part.split('\n\n').first.split('\n')));
    }
    expect(names, containsAll(['PassBundle', 'rustls', 'AndroidX', 'flutter']));
  });

  testWidgets(
    'with no account, a vault that stays on this device has them, with nothing sent and nothing changed about screenshots; locking closes them',
    (tester) async {
      await withLicenses(tester);
      wide(tester);
      openEmpty(firstStart: true);
      standInUpdates();
      Core().testNetwork(true);
      addTearDown(() => Core().testNetwork(false));
      final told = <String>[];
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(WindowFrameKeeper.channel, (
        call,
      ) async {
        told.add(call.method);
        return null;
      });
      addTearDown(
        () =>
            messenger.setMockMethodCallHandler(WindowFrameKeeper.channel, null),
      );
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester);

      await openLicenses(tester);
      // A dialog, as Settings is: a whole page would have its Back under a
      // Mac's window buttons.
      final dialog = find.ancestor(
        of: find.byType(LicensePage),
        matching: find.byType(Dialog),
      );
      expect(dialog, findsOneWidget);
      expect(find.text('PassBundle'), findsWidgets);
      expect(find.textContaining('General Public License'), findsOneWidget);
      expect(told, isNot(contains('capture')));
      expect(Core().screenshotsAllowed(), isFalse);
      expect(Core().testNetwork(true), isEmpty);

      // One of them, and then locked, as when the time runs out.
      await tester.tap(find.text('adler2'));
      await tester.pumpAndSettle();
      Core().lock();
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(find.byType(LicensePage), findsNothing);
      expect(find.text('adler2'), findsNothing);
      expect(find.text('Unlock'), findsOneWidget);
    },
  );

  for (final brightness in Brightness.values) {
    testWidgets(
      'on a small phone at the largest text size, ${brightness.name}: the row, the list, a license, and back to Settings',
      (tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1;
        tester.platformDispatcher
          ..textScaleFactorTestValue = 3.2
          ..platformBrightnessTestValue = brightness;
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearAllTestValues);
        await withLicenses(tester);
        openSample();
        await tester.pumpWidget(const PassBundleApp());
        await tester.enterText(find.byType(TextField), samplePassword);
        await tester.ensureVisible(find.text('Unlock'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Unlock'));
        await pumpUntil(tester, find.text('Logins'));
        await openLicenses(tester);
        expect(
          Theme.of(tester.element(find.byType(LicensePage))).brightness,
          brightness,
        );
        expect(find.byType(Dialog), findsNothing);
        await tester.ensureVisible(find.text('adler2'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('adler2'));
        await tester.pumpAndSettle();
        await pumpUntil(tester, find.textContaining('Permission is hereby'));
        await tester.pageBack();
        await tester.pumpAndSettle();
        await tester.pageBack();
        await tester.pumpAndSettle();
        expect(find.byType(LicensePage), findsNothing);
        expect(row, findsOneWidget);
      },
    );
  }
}
