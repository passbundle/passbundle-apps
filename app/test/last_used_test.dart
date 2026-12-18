// When each login was last used, in the app (meta DESIGN.md, "When a login
// was last used", and Health's "Not used in 6 months"; core/src/last_used.rs,
// core/src/app/last_used.rs): a login's view says when it was last used on
// any of the account's devices, copying its password makes it today, and
// Health lists the logins not used in 6 months in a report of their own,
// outside the count of items to fix, saying when the account started
// counting until it has counted for 6 months. The sample vault has no
// server behind it, so its days are kept on this device as the core keeps
// them (core/tests/last_used.rs has them going to a server and back).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/last_used.dart';
import 'package:passbundle/main.dart';

import 'launch_fixes_test.dart' show computer, phone, setSize;
import 'own_health_test.dart' show inMenu, wide;
import 'support.dart';

/// The sample vault's "Example Mail", a login of the person's own.
const mail = '3d4e5f60-7182-4930-abc1-d2e3f4051627';

/// A day as the core keeps it: "YYYY-MM-DD", here.
String dayOf(DateTime day) =>
    '${day.year.toString().padLeft(4, '0')}-'
    '${day.month.toString().padLeft(2, '0')}-'
    '${day.day.toString().padLeft(2, '0')}';

/// Last-used days kept on this device for the sample's account, as the core
/// keeps them (`accounts/<id>/last-used.json`): counting since [since], with
/// each item's day.
void keepDays(
  String dir, {
  required String since,
  Map<String, String> items = const {},
}) {
  final folders = Directory('$dir/accounts').listSync().whereType<Directory>();
  final settings =
      jsonDecode(File('test/sample/settings.json').readAsStringSync())
          as Map<String, dynamic>;
  File('${folders.single.path}/last-used.json').writeAsStringSync(
    jsonEncode({
      'account': '${settings['server']}\n${settings['email']}',
      'days': {'type': 'passbundle.last-used', 'since': since, 'items': items},
    }),
  );
}

/// The sample vault, unlocked on a window of [size], with [items]' days
/// kept, counting since today.
Future<void> unlockWith(
  WidgetTester tester,
  Size size, {
  Map<String, String> items = const {},
}) async {
  setSize(tester, size);
  final dir = openSample();
  keepDays(dir, since: dayOf(DateTime.now()), items: items);
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Example Mail'));
  // The background sync finishes (offline: no server behind the sample).
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
}

void main() {
  setUpAll(loadFonts);

  test('Health says when the account started counting, until it has counted for 6 months', () {
    expect(notUsedCountingLine(null), isNull);
    expect(
      notUsedCountingLine(const {
        'full': true,
        'sinceWords': 'June 1, 2026',
        'fullFromWords': 'December 1, 2026',
      }),
      isNull,
    );
    expect(
      notUsedCountingLine(const {
        'full': false,
        'sinceWords': null,
        'fullFromWords': null,
      }),
      isNull,
    );
    expect(
      notUsedCountingLine(const {
        'full': false,
        'sinceWords': 'December 17, 2026',
        'fullFromWords': 'June 17, 2027',
      }),
      'PassBundle started counting on December 17, 2026. Logins never used '
      'since then show here from June 17, 2027.',
    );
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
    await unlockWith(tester, computer, items: {mail: '2025-01-15'});
    await tester.tap(find.text('Example Mail').last);
    await tester.pumpAndSettle();
    expect(find.text('Last used: January 2025'), findsOneWidget);
  });

  testWidgets(
    'a computer\'s Health lists a login not used in 6 months in a report of its own, outside the count',
    (tester) async {
      await unlockWith(tester, wide, items: {mail: '2025-01-15'});
      // The sample's passwords are strong and used once: nothing to fix,
      // so no count beside Health.
      expect(find.byKey(const ValueKey('health-count')), findsNothing);
      await tester.tap(inMenu(find.text('Health')));
      await tester.pumpAndSettle();
      expect(find.text('Not used in 6 months'), findsOneWidget);
      expect(find.text('Last used January 2025'), findsOneWidget);
      // Counting started today, so a login never used isn't listed yet.
      expect(find.text('Not used yet'), findsNothing);
      expect(find.byKey(const ValueKey('not-used-counting')), findsNothing);

      // The report on its own says since when it has counted.
      await tester.tap(find.text('Not used in 6 months'));
      await tester.pumpAndSettle();
      expect(find.text('Last used January 2025'), findsOneWidget);
      expect(find.byKey(const ValueKey('not-used-counting')), findsOneWidget);
      expect(
        find.textContaining('PassBundle started counting on '),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'a phone\'s Health lists it too',
    (tester) async {
      // Biometrics already on, so nothing is offered over the vault.
      PhoneStandIn(tester, status: 'setUp');
      setSize(tester, phone);
      final dir = openSample();
      keepDays(dir, since: dayOf(DateTime.now()), items: {mail: '2025-01-15'});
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
      expect(find.text('Not used in 6 months'), findsOneWidget);
      expect(find.text('Last used January 2025'), findsOneWidget);
    },
  );
}
