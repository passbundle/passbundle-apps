// No master password hint (DESIGN.md in the meta repo, "No master password
// hint (D64)"), against the real core: making an account, signing in, and an
// account's lock screen neither ask for one nor offer one, on a computer and
// a phone; and how tall making an account is on the smallest iPhone with the
// keyboard up.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/main.dart';
import 'package:passbundle/master_password.dart';

import 'support.dart';

void setSize(WidgetTester tester, Size size) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// Anything on screen that says "hint", a field's label and help included.
final hint = find.textContaining(RegExp('hint', caseSensitive: false));

/// The labels of the fields on screen, from the top.
List<String?> fields(WidgetTester tester) => [
  for (final field in tester.widgetList<TextField>(find.byType(TextField)))
    field.decoration?.labelText,
];

void main() {
  setUpAll(loadFonts);

  for (final (name, size, phone) in const [
    ('a computer', Size(1280, 1000), false),
    ('a phone', Size(390, 844), true),
  ]) {
    testWidgets('signing in and making an account have no hint on $name', (
      tester,
    ) async {
      setSize(tester, size);
      if (phone) PhoneStandIn(tester);
      openEmpty();
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      expect(fields(tester), ['Email', 'Master password']);
      expect(hint, findsNothing);

      await tester.ensureVisible(find.text('Create account'));
      await tester.tap(find.text('Create account'));
      await tester.pumpAndSettle();
      expect(find.text('Create a PassBundle account'), findsOneWidget);
      expect(fields(tester), [
        'Email',
        'Name (optional)',
        'Master password',
        'Master password again',
      ]);
      expect(hint, findsNothing);
    });

    testWidgets('an account\'s lock screen has no hint on $name', (
      tester,
    ) async {
      setSize(tester, size);
      if (phone) PhoneStandIn(tester);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      await tester.pumpAndSettle();
      expect(find.text('Sign out'), findsOneWidget);
      expect(hint, findsNothing);
    });
  }

  testWidgets(
    'making an account on an iPhone SE with the keyboard up: every field and the button can be scrolled to',
    (tester) async {
      setSize(tester, const Size(375, 667));
      PhoneStandIn(tester);
      openEmpty();
      await tester.pumpWidget(const PassBundleApp());
      await tester.ensureVisible(find.text('Create account'));
      await tester.tap(find.text('Create account'));
      await tester.pumpAndSettle();
      // The status bar, and the keyboard with its row of suggestions.
      tester.view.padding = const FakeViewPadding(top: 20);
      tester.view.viewPadding = const FakeViewPadding(top: 20);
      tester.view.viewInsets = const FakeViewPadding(bottom: 260);
      await tester.pumpAndSettle();

      final page = find.ancestor(
        of: find.text(masterPasswordGuide),
        matching: find.byType(SingleChildScrollView),
      );
      final position = tester
          .state<ScrollableState>(
            find.descendant(of: page, matching: find.byType(Scrollable)).first,
          )
          .position;
      final shown = position.viewportDimension;
      final tall = position.maxScrollExtent + shown;
      // For whoever reads the log: the page, what's shown of it, and the
      // guide's own height.
      // ignore: avoid_print
      print(
        'iPhone SE, making an account: the page is ${tall.round()} tall, '
        '${shown.round()} of it shown over the keyboard; the guide is '
        '${tester.getSize(find.text(masterPasswordGuide)).height.round()}',
      );
      // At most two and a half screens of it.
      expect(tall, lessThan(shown * 2.5));

      for (final target in [
        for (final label in const [
          'Email',
          'Name (optional)',
          'Master password',
          'Master password again',
        ])
          find.widgetWithText(TextField, label),
        find.widgetWithText(FilledButton, 'Create account'),
      ]) {
        await tester.ensureVisible(target);
        await tester.pumpAndSettle();
        final at = tester.getRect(target);
        expect(at.top, greaterThanOrEqualTo(0));
        expect(at.bottom, lessThanOrEqualTo(667 - 260));
      }
      expect(tester.takeException(), isNull);
    },
  );
}
