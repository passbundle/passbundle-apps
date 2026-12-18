// The browser extensions on a computer, for the organizations that see them
// (meta DESIGN.md, "Browser extension management"): after a sync the core
// tells the server which extensions are in the browsers' profiles here, only
// while an organization the person has joined sees them, which it asks the
// server first (`seen-by`). A computer's Settings says so, for every profile
// on a computer the install command set up and for work profiles elsewhere,
// and says nothing while nobody sees them. The sample vault has no server
// behind it, so the core's test hook gives what its last `seen-by` answer
// would have (core/tests/extension_inventory.rs has the core asking a
// stand-in for the server, and the meta repo's end-to-end test a real one).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/extension_inventory.dart';

import 'launch_fixes_test.dart' show unlock;
import 'support.dart';

const everyProfile =
    'Your organization sees which browser extensions are on this computer, '
    'for every profile. Never what you do in the browser.';
const workProfiles =
    'Your organization sees which browser extensions are in your work '
    'profiles on this computer. Never what you do in the browser.';

/// What the core says about who sees the inventory, until the test ends.
void seenBy(List<String> names, {required bool everyProfile}) {
  Core().testExtensionInventorySeenBy(names, everyProfile: everyProfile);
  addTearDown(() => Core().testExtensionInventorySeenBy(null));
}

/// A computer's window.
const wide = Size(1280, 1100);

Future<void> openSettings(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Settings'));
  await tester.pump();
  await pumpUntil(tester, find.text('Lock after'));
}

void main() {
  setUpAll(loadFonts);

  test('says it for every profile on a managed computer, and for work profiles elsewhere', () {
    expect(extensionInventoryLine(const [], everyProfile: true), isNull);
    expect(
      extensionInventoryLine(const ['Harbor Dental'], everyProfile: true),
      everyProfile,
    );
    expect(
      extensionInventoryLine(const ['Harbor Dental'], everyProfile: false),
      workProfiles,
    );
  });

  testWidgets(
    'a computer\'s Settings says its organization sees the browser extensions on it',
    (tester) async {
      seenBy(const ['Harbor Dental'], everyProfile: true);
      await unlock(tester, wide);
      await openSettings(tester);
      final row = find.byKey(const ValueKey('settings-extension-inventory'));
      expect(row, findsOneWidget);
      expect(
        find.descendant(of: row, matching: find.text(everyProfile)),
        findsOneWidget,
      );
      expect(find.text('Browser extensions'), findsOneWidget);
    },
  );

  testWidgets(
    'on a computer nobody manages, it says work profiles',
    (tester) async {
      seenBy(const ['Harbor Dental'], everyProfile: false);
      await unlock(tester, wide);
      await openSettings(tester);
      expect(find.text(workProfiles), findsOneWidget);
      expect(find.text(everyProfile), findsNothing);
    },
  );

  testWidgets(
    'Settings says nothing of it while no organization sees them',
    (tester) async {
      seenBy(const [], everyProfile: true);
      await unlock(tester, wide);
      await openSettings(tester);
      expect(
        find.byKey(const ValueKey('settings-extension-inventory')),
        findsNothing,
      );
      expect(find.textContaining('browser extensions'), findsNothing);
    },
  );
}
