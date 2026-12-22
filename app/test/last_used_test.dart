// When each login was last used, in the app (meta DESIGN.md, "When a login
// was last used", and Health's "Not used in the last 30, 90 or 180 days";
// core/src/last_used.rs, core/src/app/last_used.rs): a login's view says
// when it was last used on any of the account's devices, copying its
// password makes it today, and Health lists the logins not used in the span
// picked (90 days first) in a report of their own, outside the count of
// items to fix, with what the core says over the list. The sample vault has
// no server behind it, so its days are kept on this device as the core keeps
// them (core/tests/last_used.rs has them going to a server and back).
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/last_used.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/vault.dart' show ItemRow, PhoneItemRow;

import 'launch_fixes_test.dart' show computer, phone, setSize;
import 'own_health_test.dart' show inMenu, wide;
import 'support.dart';

/// The sample vault's logins: "Example Mail", "Backup service" (both the
/// person's own), and the organization's "Office Wi-Fi".
const mail = '3d4e5f60-7182-4930-abc1-d2e3f4051627';
const backup = '5f607182-93a4-4b52-cde3-f40516273849';
const wifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';

/// The report's name, on its choice over Health's list.
const report = 'Not used in the last 30, 90 or 180 days';

/// A day as the core keeps it: "YYYY-MM-DD", here.
String dayOf(DateTime day) =>
    '${day.year.toString().padLeft(4, '0')}-'
    '${day.month.toString().padLeft(2, '0')}-'
    '${day.day.toString().padLeft(2, '0')}';

/// The day [days] days before today, here, by the calendar.
String daysAgo(int days) {
  final now = DateTime.now();
  return dayOf(DateTime(now.year, now.month, now.day - days));
}

/// Last-used days kept on this device for the sample's account, as the core
/// keeps them (`accounts/<id>/last-used.json`, sealed with the account's
/// key, from the first time it reads them unlocked): counting since [since],
/// with each item's day.
void keepDays({required String since, Map<String, String> items = const {}}) {
  Core().testLastUsed({
    'type': 'passbundle.last-used',
    'since': since,
    'items': items,
  });
  addTearDown(() => Core().testLastUsed(null));
}

/// What the core keeps on disk of the days, once it has read them.
Future<String> keptOnDisk(WidgetTester tester, String dir) async {
  final folders = Directory('$dir/accounts').listSync().whereType<Directory>();
  final file = File('${folders.single.path}/last-used.json');
  final end = DateTime.now().add(const Duration(seconds: 20));
  while (!file.existsSync() && DateTime.now().isBefore(end)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
  return file.readAsStringSync();
}

/// The sample's three logins made long ago, so what's listed doesn't hang on
/// when the test runs.
const madeLongAgo = {
  mail: {'creationDate': '2025-01-01T00:00:00.000Z'},
  backup: {'creationDate': '2025-01-01T00:00:00.000Z'},
  wifi: {'creationDate': '2025-01-01T00:00:00.000Z'},
};

/// Counted for 400 days: Mail last used 60 days ago, Backup 120, and the
/// Wi-Fi today. So 30 days lists Mail and Backup, 90 Backup, 180 nothing.
Map<String, String> spread() => {
  mail: daysAgo(60),
  backup: daysAgo(120),
  wifi: daysAgo(0),
};

/// The sample vault, unlocked on a window of [size], with [items]' days
/// kept, counting since [since] (today unless given).
Future<void> unlockWith(
  WidgetTester tester,
  Size size, {
  Map<String, String> items = const {},
  String? since,
  Map<String, Map<String, dynamic>> changed = const {},
}) async {
  setSize(tester, size);
  final dir = openSample(changed: changed);
  keepDays(since: since ?? daysAgo(0), items: items);
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Example Mail'));
  // The background sync finishes (offline: no server behind the sample).
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  // Kept only encrypted: no item's id, and no day.
  final kept = await keptOnDisk(tester, dir);
  for (final told in [mail, backup, wifi, since ?? daysAgo(0)]) {
    expect(kept.contains(told), isFalse, reason: told);
  }
}

/// Whether Health's list has a login, by name, on a computer.
Finder row(String name) => find.widgetWithText(ItemRow, name);

/// The same on a phone, whose rows are its own.
Finder phoneRow(String name) => find.widgetWithText(PhoneItemRow, name);

void main() {
  setUpAll(loadFonts);

  test('Health shows each span\'s items and the core\'s heading for it', () {
    final judged = <String, Map<String, dynamic>>{
      mail: {
        'id': mail,
        'weak': false,
        'reused': 0,
        'unsecured': false,
        'expires': null,
        'notUsed': {'30': 'Last used October 2026', '90': null, '180': null},
      },
      backup: {
        'id': backup,
        'weak': true,
        'reused': 0,
        'unsecured': false,
        'expires': null,
        'notUsed': {'30': null, '90': null, '180': null},
      },
    };
    expect(defaultNotUsedSpan, 90);
    expect(notUsedSpans, [30, 90, 180]);
    expect(anyNotUsed(judged), isTrue);
    // 90: Mail isn't in it, and Backup is there for its weak password.
    final ninety = healthForSpan(judged, 90);
    expect(ninety.keys, [backup]);
    expect(ninety[backup]!['notUsed'], isNull);
    // 30: Mail too, saying when it was last used.
    final thirty = healthForSpan(judged, 30);
    expect(thirty.keys, [mail, backup]);
    expect(thirty[mail]!['notUsed'], 'Last used October 2026');
    expect(anyNotUsed({backup: judged[backup]!}), isFalse);
    final lastUsed = {
      'since': '2026-12-05',
      'spans': {
        '30': {
          'full': false,
          'heading': 'Not used since December 5, 2026 (12 days)',
        },
        '90': {
          'full': false,
          'heading': 'Not used since December 5, 2026 (12 days)',
        },
        '180': {
          'full': false,
          'heading': 'Not used since December 5, 2026 (12 days)',
        },
      },
    };
    expect(
      notUsedHeading(lastUsed, 30),
      'Not used since December 5, 2026 (12 days)',
    );
    expect(notUsedSettling(lastUsed, 30), isNull);
    expect(notUsedSettlingOffered(lastUsed), isFalse);
    // Counting's first week: the empty list says when it fills in, and the
    // report is offered with nothing in it.
    const settlingWords =
        'Counting started on December 14. This list fills in after a week.';
    final settling = {
      'since': '2026-12-14',
      'settling': true,
      'spans': {
        for (final days in notUsedSpans)
          '$days': {'full': false, 'heading': settlingWords},
      },
    };
    expect(notUsedHeading(settling, 90), isNull);
    expect(notUsedSettling(settling, 90), settlingWords);
    expect(notUsedSettlingOffered(settling), isTrue);
    // A local vault keeps no days: nothing to say.
    expect(notUsedHeading(null, 90), isNull);
    expect(notUsedSettling(null, 90), isNull);
  });

  testWidgets(
    'a login\'s view says when it was last used, and copying its password makes it today',
    (tester) async {
      await unlockWith(tester, computer);
      await tester.tap(find.text('Example Mail').last);
      await tester.pumpAndSettle();
      expect(find.text('Last used: Not used yet'), findsOneWidget);

      // Copied: today, whether or not this computer's clipboard took it
      // (CI's Linux has no display), since the core was asked for it.
      await tester.tap(find.byTooltip('Copy password'));
      await tester.pumpAndSettle();
      expect(find.text('Last used: Today'), findsOneWidget);
      expect(find.text('Last used: Not used yet'), findsNothing);
    },
  );

  testWidgets('a login used long ago says the month', (tester) async {
    await unlockWith(
      tester,
      computer,
      items: {mail: '2025-01-15'},
      since: '2025-01-01',
    );
    await tester.tap(find.text('Example Mail').last);
    await tester.pumpAndSettle();
    expect(find.text('Last used: January 2025'), findsOneWidget);
  });

  testWidgets(
    'a computer\'s Health picks 90 days first, and switching the span changes the list and what it says',
    (tester) async {
      await unlockWith(
        tester,
        wide,
        items: spread(),
        since: daysAgo(400),
        changed: madeLongAgo,
      );
      // The sample's passwords are strong and used once: nothing to fix,
      // so no count beside Health.
      expect(find.byKey(const ValueKey('health-count')), findsNothing);
      await tester.tap(inMenu(find.text('Health')));
      await tester.pumpAndSettle();
      expect(find.text(report), findsOneWidget);
      // 90 days, before the report is picked: Backup alone.
      expect(row('Backup service'), findsOneWidget);
      expect(row('Example Mail'), findsNothing);
      expect(find.byKey(const ValueKey('not-used-span')), findsNothing);

      await tester.tap(find.text(report));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('not-used-span')), findsOneWidget);
      expect(find.text('Not used in the last 90 days'), findsOneWidget);
      expect(row('Backup service'), findsOneWidget);
      expect(row('Example Mail'), findsNothing);
      expect(row('Office Wi-Fi'), findsNothing);

      await tester.tap(find.text('30 days'));
      await tester.pumpAndSettle();
      expect(find.text('Not used in the last 30 days'), findsOneWidget);
      expect(find.text('Not used in the last 90 days'), findsNothing);
      expect(row('Backup service'), findsOneWidget);
      expect(row('Example Mail'), findsOneWidget);
      expect(row('Office Wi-Fi'), findsNothing);

      await tester.tap(find.text('180 days'));
      await tester.pumpAndSettle();
      expect(find.text('Not used in the last 180 days'), findsOneWidget);
      expect(row('Backup service'), findsNothing);
      expect(row('Example Mail'), findsNothing);
      expect(find.text(notUsedNone), findsOneWidget);
      // Still offered, so another span can be picked.
      expect(find.text(report), findsOneWidget);
      expect(find.byKey(const ValueKey('health-count')), findsNothing);
    },
  );

  testWidgets(
    'until it has counted for the span, Health says since when, and lists every login not used since',
    (tester) async {
      await unlockWith(
        tester,
        wide,
        items: {wifi: daysAgo(0)},
        since: daysAgo(12),
        changed: madeLongAgo,
      );
      await tester.tap(inMenu(find.text('Health')));
      await tester.pumpAndSettle();
      await tester.tap(find.text(report));
      await tester.pumpAndSettle();
      expect(
        find.textContaining(RegExp(r'^Not used since .+ \(12 days\)$')),
        findsOneWidget,
      );
      expect(row('Backup service'), findsOneWidget);
      expect(row('Example Mail'), findsOneWidget);
      expect(row('Office Wi-Fi'), findsNothing);
    },
  );

  testWidgets(
    'in counting\'s first week, Health offers the report, lists nothing, and says when it fills in',
    (tester) async {
      await unlockWith(tester, wide, since: daysAgo(3), changed: madeLongAgo);
      await tester.tap(inMenu(find.text('Health')));
      await tester.pumpAndSettle();
      await tester.tap(find.text(report));
      await tester.pumpAndSettle();
      expect(
        find.textContaining(
          RegExp(
            r'^Counting started on [A-Z][a-z]+ \d{1,2}\. This list fills in after a week\.$',
          ),
        ),
        findsOneWidget,
      );
      expect(find.text(notUsedNone), findsNothing);
      expect(row('Backup service'), findsNothing);
      expect(row('Example Mail'), findsNothing);
      expect(row('Office Wi-Fi'), findsNothing);
    },
  );

  testWidgets('a phone\'s Health has the report and its span too', (
    tester,
  ) async {
    // Biometrics already on, so nothing is offered over the vault.
    PhoneStandIn(tester, status: 'setUp');
    setSize(tester, phone);
    openSample(changed: madeLongAgo);
    keepDays(since: daysAgo(400), items: spread());
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Logins'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
    await tester.pumpAndSettle();
    final card = find.byKey(const ValueKey('health'));
    await tester.ensureVisible(card);
    await tester.pumpAndSettle();
    // Nothing to fix: the card has no count.
    expect(
      find.descendant(of: card, matching: find.textContaining('to fix')),
      findsNothing,
    );
    await tester.tap(card);
    await tester.pumpAndSettle();
    await tester.tap(find.text(report));
    await tester.pumpAndSettle();
    expect(find.text('Not used in the last 90 days'), findsOneWidget);
    expect(phoneRow('Backup service'), findsOneWidget);
    expect(phoneRow('Example Mail'), findsNothing);
    await tester.tap(find.text('30 days'));
    await tester.pumpAndSettle();
    expect(find.text('Not used in the last 30 days'), findsOneWidget);
    expect(phoneRow('Backup service'), findsOneWidget);
    expect(phoneRow('Example Mail'), findsOneWidget);
    expect(phoneRow('Office Wi-Fi'), findsNothing);
  });
}
