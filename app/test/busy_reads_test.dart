// The app stays usable on a slow connection: what a tap reads while the core
// is busy with a slower call (a sync, say) doesn't wait for it. An item,
// Settings and the generator open at once and say "Syncing..." where their
// content goes, and fill in once the core is free; Reveal and Copy say
// they're on their way, then happen once, or not at all if the person has
// left, locked, switched accounts or signed out meanwhile. Edit and New item
// say so, and open once the core is free. The core is kept busy on purpose
// here (`Core.testBusy`, a test hook).

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/vault.dart' show ItemPane;

import 'support.dart';

const _mail = 'backup@example.test';

/// The item's username, in its own pane or page (the list shows it too).
Finder get _shown =>
    find.descendant(of: find.byType(ItemPane), matching: find.text(_mail));
const _secret = 'not-a-real-password-3';
const _syncing = Key('item-syncing');

/// A little longer than the screens wait between tries (widgets.dart,
/// WhenFree.every).
const _nextTry = Duration(milliseconds: 300);

/// The sample, unlocked in a window as wide as a computer's, once the sync
/// on opening is done (there's no server behind it).
Future<void> _onComputer(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  openSample();
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Backup service'));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
}

/// The same on a phone, its logins listed. Its biometrics are on already,
/// so nothing offers them after the master password.
Future<PhoneStandIn> _onPhone(WidgetTester tester) async {
  final phone = PhoneStandIn(tester, status: 'setUp');
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  openSample();
  await tester.pumpWidget(const PassBundleApp());
  await pumpUntil(tester, find.widgetWithText(TextField, 'Master password'));
  await tester.enterText(
    find.widgetWithText(TextField, 'Master password'),
    samplePassword,
  );
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Logins'));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  await tester.tap(find.text('Logins'));
  await tester.pumpAndSettle();
  return phone;
}

/// Taps, and says how long the screens stood still for it.
Future<Duration> _tap(WidgetTester tester, Finder finder) async {
  final took = Stopwatch()..start();
  await tester.tap(finder);
  await tester.pump();
  return took.elapsed;
}

/// Well under the time the core is kept busy.
final _atOnce = lessThan(const Duration(milliseconds: 800));

/// Waits, outside the test's clock, for the core's own busy call to end,
/// then lets the screens try again.
Future<void> _whenFree(WidgetTester tester, int ms) async {
  await tester.runAsync(() => Future<void>.delayed(Duration(milliseconds: ms)));
  await tester.pump(_nextTry);
  await tester.pump();
}

/// A button's spinner: what it was pressed for waits for the core.
Finder _waiting(String tooltip) => find.descendant(
  of: find.byTooltip(tooltip),
  matching: find.byType(CircularProgressIndicator),
);

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'an item opened while the core is busy says Syncing... at once, and shows itself once the core is free',
    (tester) async {
      await _onComputer(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Backup service')), _atOnce);
      expect(find.byKey(_syncing), findsOneWidget);
      expect(_shown, findsNothing);
      // The list beside it still scrolls and answers.
      await tester.drag(find.text('Example Mail'), const Offset(0, -40));
      await tester.pump();

      await _whenFree(tester, 1700);
      await pumpUntil(tester, _shown, step: _nextTry);
      expect(find.byKey(_syncing), findsNothing);
    },
  );

  testWidgets(
    'Reveal pressed while the core is busy says so, and shows the secret once, once the core is free',
    (tester) async {
      await _onComputer(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('Reveal').first), _atOnce);
      expect(find.text(_secret), findsNothing);
      expect(_waiting('Reveal'), findsOneWidget);

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.text(_secret), step: _nextTry);
      expect(find.text(_secret), findsOneWidget);
      expect(_waiting('Reveal'), findsNothing);
    },
  );

  testWidgets(
    'Reveal pressed while the core is busy, then Lock: the lock screen at once, and the secret never shows',
    (tester) async {
      await _onComputer(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('Reveal').first), _atOnce);
      expect(await _tap(tester, find.text('Lock')), _atOnce);
      expect(find.text('Unlock PassBundle'), findsOneWidget);

      await _whenFree(tester, 1700);
      await tester.pump(askedIfLocked);
      await tester.pump();
      expect(Core().state()['state'], 'locked');
      expect(find.text(_secret), findsNothing);
      expect(_shown, findsNothing);
    },
  );

  testWidgets(
    'an item that waits for the core, then Lock: the lock screen at once, and nothing of the item after',
    (tester) async {
      await _onComputer(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Backup service')), _atOnce);
      expect(find.byKey(_syncing), findsOneWidget);
      expect(await _tap(tester, find.text('Lock')), _atOnce);

      await _whenFree(tester, 1700);
      await tester.pump(askedIfLocked);
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(_shown, findsNothing);
      expect(Core().state()['state'], 'locked');
    },
  );

  testWidgets(
    'Copy pressed on a phone while the core is busy says so, and copies once, once the core is free',
    (tester) async {
      final phone = await _onPhone(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pumpAndSettle();
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('Copy password')), _atOnce);
      expect(_waiting('Copy password'), findsOneWidget);
      expect(phone.copied, isEmpty);
      // Pressed again meanwhile: still once.
      await tester.tap(find.byTooltip('Copy password'));
      await tester.pump();

      await _whenFree(tester, 1700);
      await pumpUntil(
        tester,
        find.textContaining('It clears in 30 seconds'),
        step: _nextTry,
      );
      expect(phone.copied, [
        {'account': Core.account, 'id': _backup, 'what': 'password'},
      ]);
      expect(find.textContaining('It clears in 30 seconds'), findsOneWidget);
      expect(_waiting('Copy password'), findsNothing);
    },
  );

  testWidgets(
    'Copy pressed on a phone while the core is busy, then Back: the list at once, and nothing is copied',
    (tester) async {
      final phone = await _onPhone(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pumpAndSettle();
      Core().testBusy(1500);
      await _tap(tester, find.byTooltip('Copy password'));
      expect(_waiting('Copy password'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text('Office Wi-Fi'), findsOneWidget);

      await _whenFree(tester, 1700);
      await tester.pump(_nextTry);
      expect(phone.copied, isEmpty);
    },
  );

  testWidgets(
    'an item opened on a phone while the core is busy, then Back: the list at once, and the item doesn\'t come back',
    (tester) async {
      await _onPhone(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Backup service')), _atOnce);
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.byKey(_syncing), findsOneWidget);
      await tester.pageBack();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Office Wi-Fi'), findsOneWidget);

      // The core is free while the page is still on its way out: nothing
      // is read into it.
      await _whenFree(tester, 1700);
      expect(_shown, findsNothing);
      await tester.pumpAndSettle();
      expect(find.byKey(_syncing), findsNothing);
      expect(_shown, findsNothing);
      expect(find.text('Office Wi-Fi'), findsOneWidget);
    },
  );

  testWidgets(
    'Settings opened on a phone while the core is busy says Syncing... at once, and fills in once the core is free',
    (tester) async {
      await _onPhone(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('Settings')), _atOnce);
      expect(find.byKey(const Key('settings-syncing')), findsOneWidget);
      expect(find.text('Lock after'), findsNothing);

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.text('Lock after'));
      expect(find.byKey(const Key('settings-syncing')), findsNothing);
    },
  );

  testWidgets(
    'the generator opened on a phone while the core is busy says Syncing... at once, and makes one once the core is free',
    (tester) async {
      await _onPhone(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('Generator')), _atOnce);
      expect(find.byKey(const Key('generator-syncing')), findsOneWidget);

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.byKey(const Key('generated')), step: _nextTry);
      expect(find.byKey(const Key('generator-syncing')), findsNothing);
      expect(generatedText(tester), hasLength(20));
    },
  );

  testWidgets(
    'the generator\'s Copy pressed on a phone while the core is busy says so, and copies once, once the core is free',
    (tester) async {
      final phone = await _onPhone(tester);
      await tester.tap(find.byTooltip('Generator'));
      await tester.pumpAndSettle();
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Copy password')), _atOnce);
      expect(
        find.descendant(
          of: find.widgetWithText(FilledButton, 'Copy password'),
          matching: find.byType(CircularProgressIndicator),
        ),
        findsOneWidget,
      );
      expect(phone.copied, isEmpty);

      await _whenFree(tester, 1700);
      await pumpUntil(
        tester,
        find.textContaining('It clears in 30 seconds'),
        step: _nextTry,
      );
      expect(phone.copied, [
        {'account': Core.account, 'id': '', 'what': 'generated'},
      ]);
    },
  );

  testWidgets(
    'Edit pressed while the core is busy says so at once, leaves the item as it is, and opens once the core is free',
    (tester) async {
      await _onComputer(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      Core().testBusy(1500);
      expect(
        await _tap(tester, find.widgetWithText(OutlinedButton, 'Edit')),
        _atOnce,
      );
      expect(find.text('Syncing... It opens in a moment.'), findsOneWidget);
      expect(find.text('Edit login'), findsNothing);
      expect(find.byKey(_syncing), findsNothing);
      expect(_shown, findsWidgets);

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.text('Edit login'), step: _nextTry);
    },
  );

  testWidgets(
    'New item pressed while the core is busy says so at once, and opens once the core is free',
    (tester) async {
      await _onComputer(tester);
      Core().testBusy(1500);
      expect(await _tap(tester, find.byTooltip('New item')), _atOnce);
      expect(find.text('Syncing... It opens in a moment.'), findsOneWidget);
      expect(find.text('What are you saving?'), findsNothing);

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.text('What are you saving?'), step: _nextTry);
    },
  );

  testWidgets(
    'an item that waits for the core, then another account: nothing of the first account\'s item shows',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final [_, personal] = openAccounts();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Backup service')), _atOnce);
      expect(find.byKey(_syncing), findsOneWidget);
      await tester.tap(find.byTooltip('Accounts'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(ValueKey('account-$personal')));
      await tester.pump();

      await _whenFree(tester, 1700);
      await tester.pumpAndSettle();
      expect(Core.account, personal);
      expect(find.byKey(_syncing), findsNothing);
      expect(_shown, findsNothing);
    },
  );

  testWidgets(
    'an item that waits for the core, then Sign out: nothing of the item shows after',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openAccounts();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      Core().testBusy(1500);
      expect(await _tap(tester, find.text('Backup service')), _atOnce);
      expect(find.byKey(_syncing), findsOneWidget);
      await tester.tap(find.byTooltip('Accounts'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Sign out of ana.lopez@example.test'));
      await pumpUntil(tester, find.text('Sign out?'));
      await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));

      await _whenFree(tester, 1700);
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(find.byKey(_syncing), findsNothing);
      expect(_shown, findsNothing);
    },
  );

  testWidgets(
    'Copy pressed on a phone while the core is busy, then failing once it\'s free: Copy says so, and can be pressed again',
    (tester) async {
      final phone = await _onPhone(tester);
      await tester.tap(find.text('Backup service'));
      await tester.pumpAndSettle();
      phone.copyFails = true;
      Core().testBusy(1500);
      await _tap(tester, find.byTooltip('Copy password'));
      expect(_waiting('Copy password'), findsOneWidget);

      // Its own words, or the phone's if the core was busy again for a
      // moment as it tried: either way it says it couldn't.
      await _whenFree(tester, 1700);
      await pumpUntil(
        tester,
        find.textContaining('Couldn\'t copy'),
        step: _nextTry,
      );
      expect(_waiting('Copy password'), findsNothing);
      expect(phone.copied, isEmpty);

      phone.copyFails = false;
      await tester.tap(find.byTooltip('Copy password'));
      await tester.pump();
      expect(phone.copied, [
        {'account': Core.account, 'id': _backup, 'what': 'password'},
      ]);
    },
  );
}

/// The sample's "Backup service".
const _backup = '5f607182-93a4-4b52-cde3-f40516273849';
