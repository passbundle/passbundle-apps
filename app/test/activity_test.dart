// What the apps tell an organization's event log (meta DESIGN.md, "Activity
// from the apps"): opening an organization's item, showing its password, and
// copying it are noted for its log, and wait on this device until they're
// sent; nothing is noted for the person's own items, or while the
// organization keeps no events. Settings says so under the account while
// one of its organizations keeps events, and nothing while none does. The
// sample vault has no server behind it, so what's noted waits
// (core/tests/activity.rs has the core sending it).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/vault.dart';

import 'launch_fixes_test.dart' show setSize;
import 'support.dart';

/// The sample's login in its organization, Contoso.
const officeWifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';

/// A computer's window.
const wide = Size(1280, 1100);

/// What Settings says while Contoso sees what the person does with its items.
const contosoSees =
    'Admins at Contoso see when you view, copy, or fill their items.';

/// The sample's profile, with Contoso keeping events or not (upstream's
/// `useEvents`).
Map<String, dynamic> contoso({required bool events}) {
  final sync =
      jsonDecode(File('test/sample/sync.json').readAsStringSync())
          as Map<String, dynamic>;
  final organizations = ((sync['profile'] as Map)['organizations'] as List)
      .cast<Map<String, dynamic>>();
  return {
    'organizations': [
      for (final o in organizations) {...o, 'useEvents': events},
    ],
  };
}

/// What waits for the account's server, as the core keeps it in the
/// account's folder: each event's type and item.
List<(int, String?)> waiting(String dir) {
  final files = Directory('$dir/accounts')
      .listSync()
      .whereType<Directory>()
      .map((d) => File('${d.path}/events.json'))
      .where((f) => f.existsSync())
      .toList();
  if (files.isEmpty) return const [];
  final queue =
      jsonDecode(files.single.readAsStringSync()) as Map<String, dynamic>;
  return [
    for (final e in (queue['events'] as List).cast<Map<String, dynamic>>())
      (e['type'] as int, e['cipherId'] as String?),
  ];
}

/// The sample vault, unlocked on a computer, with Contoso keeping events or
/// not: its folder.
Future<String> unlocked(WidgetTester tester, {required bool events}) async {
  setSize(tester, wide);
  final dir = openSample(profile: contoso(events: events));
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Example Mail'));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  return dir;
}

/// Opens an item, shows its password, hides it, and copies it.
Future<void> useThePassword(WidgetTester tester, String name) async {
  await tester.tap(find.widgetWithText(ItemRow, name));
  await tester.pump();
  await tester.tap(find.byTooltip('Reveal').first);
  await tester.pump();
  await tester.tap(find.byTooltip('Hide').first);
  await tester.pump();
  await tester.tap(find.byTooltip('Copy password'));
  await tester.pump();
}

void main() {
  setUpAll(loadFonts);

  test('names the organizations that see it, as the own-passwords line does', () {
    expect(activityLine(const []), isNull);
    expect(activityLine(const ['Contoso']), contosoSees);
    expect(
      activityLine(const ['Contoso', 'Harbor Dental']),
      'Admins at Contoso and Harbor Dental see when you view, copy, or fill '
      'their items.',
    );
    expect(
      activityLine(const ['Contoso', 'Fabrikam', 'Harbor Dental']),
      'Admins at Contoso, Fabrikam, and Harbor Dental see when you view, '
      'copy, or fill their items.',
    );
  });

  testWidgets(
    'an organization\'s login, opened, its password shown and copied, waits for its event log; the person\'s own don\'t',
    (tester) async {
      final dir = await unlocked(tester, events: true);
      expect(waiting(dir), isEmpty);

      await tester.tap(find.widgetWithText(ItemRow, 'Office Wi-Fi'));
      await tester.pump();
      expect(waiting(dir), [(1107, officeWifi)]);
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.text('not-a-real-password-2'), findsOneWidget);
      expect(waiting(dir), [(1107, officeWifi), (1108, officeWifi)]);
      // Hiding it again says nothing.
      await tester.tap(find.byTooltip('Hide').first);
      await tester.pump();
      expect(waiting(dir), hasLength(2));
      // Copied through the core, which notes it as it copies (a computer
      // with no clipboard, as CI's Linux, still has it noted: the core took
      // the value to copy).
      await tester.tap(find.byTooltip('Copy password'));
      await tester.pump();
      expect(waiting(dir), [
        (1107, officeWifi),
        (1108, officeWifi),
        (1111, officeWifi),
      ]);

      // The person's own login: nothing.
      await useThePassword(tester, 'Example Mail');
      expect(waiting(dir), hasLength(3));

      // Settings says so, under the account.
      await tester.tap(find.byTooltip('Settings'));
      await tester.pump();
      await pumpUntil(
        tester,
        find.byKey(const ValueKey('settings-activity-seen')),
      );
      expect(find.text(contosoSees), findsOneWidget);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'while no organization keeps events, nothing is noted and Settings says nothing',
    (tester) async {
      final dir = await unlocked(tester, events: false);
      await useThePassword(tester, 'Office Wi-Fi');
      expect(find.byTooltip('Copy password'), findsOneWidget);
      expect(waiting(dir), isEmpty);

      await tester.tap(find.byTooltip('Settings'));
      await tester.pump();
      await pumpUntil(tester, find.byKey(const ValueKey('show-icons')));
      expect(
        find.byKey(const ValueKey('settings-activity-seen')),
        findsNothing,
      );
      expect(find.textContaining('see when you view'), findsNothing);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
    },
  );
}
