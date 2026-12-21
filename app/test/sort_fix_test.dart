// Fixing a sort in "All accounts" (core/src/sort_fix.rs; DESIGN.md in the
// meta repo, "Work and personal", "Fixing a sort"), against the real core
// (PB_CORE_LIB): a login an import sorted into the person's own folder in
// the work account offers "Move to Personal" in All accounts, with both
// accounts unlocked, for 7 days after the import; its question names the
// organization and its event log, and Cancel changes nothing. Not after
// the 7 days, not outside All accounts, and not with the personal account
// locked. One that can't move whole says why instead. (The move itself,
// against stand-ins for both servers, is the core's test,
// core/tests/sort_fix.rs.)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';

import 'support.dart';

/// The sample's organization, its shared folder IT, and Office Wi-Fi in it.
const contoso = '8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b';
const it = '2c3d4e5f-6071-4829-9ab0-c1d2e3f40516';
const officeWifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';

const removeIndividualVault = <String, dynamic>{
  'id': 'p-keeps-out',
  'organizationId': contoso,
  'type': 5,
  'enabled': true,
  'data': null,
  'object': 'policy',
};

void wideWindow(WidgetTester tester) {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

Future<void> unlockShown(WidgetTester tester, String shows) async {
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text(shows));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  await tester.pumpAndSettle();
}

/// The work account, IT the person's own folder in Contoso and Office
/// Wi-Fi in it sorted [daysAgo] days ago, and the personal one, unlocked
/// when [personal] says so; the work account shown. Their ids.
Future<List<String>> sortedAgo(
  WidgetTester tester, {
  required int daysAgo,
  bool personal = true,
  Map<String, dynamic> has = const {},
}) async {
  final sorted = DateTime.now()
      .toUtc()
      .subtract(Duration(days: daysAgo))
      .toIso8601String();
  final [w, p] = openAccounts(
    workPolicies: [removeIndividualVault],
    work: {
      it: {'type': 1, 'defaultUserCollectionEmail': null},
    },
    workItems: {
      officeWifi: {'keykeeperSortedAt': sorted, ...has},
    },
  );
  await tester.pumpWidget(const PassBundleApp());
  await unlockShown(tester, 'Example Mail');
  if (personal) {
    await tester.tap(find.byTooltip('Accounts'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(ValueKey('account-$p')));
    await tester.pumpAndSettle();
    await unlockShown(tester, 'Gate code');
    await switchToUnlocked(tester, w);
  }
  return [w, p];
}

final move = find.byKey(const ValueKey('move-sorted'));

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'in All accounts, a login sorted into Work in the last 7 days offers Move to Personal, and asks first',
    (tester) async {
      wideWindow(tester);
      await sortedAgo(tester, daysAgo: 1);
      // Not in the account's own items.
      await tester.tap(find.text('Office Wi-Fi').first);
      await tester.pumpAndSettle();
      expect(move, findsNothing);
      await tester.tap(find.text('All accounts').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Office Wi-Fi').first);
      await tester.pumpAndSettle();
      expect(move, findsOneWidget);
      expect(
        find.descendant(of: move, matching: find.text('Move to Personal')),
        findsOneWidget,
      );
      await tester.tap(move);
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Move Office Wi-Fi to your personal account? It goes to Contoso\'s trash, where its owners and admins can restore it, and Contoso\'s event log shows that one of your items moved to your personal account.',
        ),
        findsOneWidget,
      );
      // Cancel: nothing changes, and it's still offered.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.text('Office Wi-Fi'), findsWidgets);
      expect(move, findsOneWidget);
    },
  );

  testWidgets('one with attachments says why it stays, with nothing to tap', (
    tester,
  ) async {
    wideWindow(tester);
    await sortedAgo(
      tester,
      daysAgo: 1,
      has: {
        'attachments': [
          {'id': 'a1', 'fileName': '2.x|y|z', 'key': null, 'size': 1},
        ],
      },
    );
    await tester.tap(find.text('All accounts').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Office Wi-Fi').first);
    await tester.pumpAndSettle();
    expect(move, findsNothing);
    expect(
      find.text(
        'This login has attachments, which can\'t move with it, so it stays in this account.',
      ),
      findsOneWidget,
    );
  });

  testWidgets('after 7 days, nothing is offered', (tester) async {
    wideWindow(tester);
    await sortedAgo(tester, daysAgo: 8);
    await tester.tap(find.text('All accounts').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Office Wi-Fi').first);
    await tester.pumpAndSettle();
    expect(move, findsNothing);
  });

  testWidgets('with the personal account locked, nothing is offered', (
    tester,
  ) async {
    wideWindow(tester);
    final [_, p] = await sortedAgo(tester, daysAgo: 1);
    Core().lock(p);
    await tester.tap(find.text('All accounts').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Office Wi-Fi').first);
    await tester.pumpAndSettle();
    expect(move, findsNothing);
  });
}
