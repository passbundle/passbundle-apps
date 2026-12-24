// Vaults that stay on this device, in the app (local_vault.dart; DESIGN.md
// in the meta repo, "The screens (piece 7)"), against the real core
// (PB_CORE_LIB, built with its test hooks): the first screen sends nothing
// until someone picks, and Sign in or Create account does what the app did;
// making a vault, each password problem said in the core's words, "Suggest
// one", the tick box holding the save back, and the update check's
// question; the password crossing as bytes, composed and decomposed the
// same, and characters counted as the core counts them; unlocking with a
// wrong and a right password, and locking; an item made, edited, archived,
// trashed, and restored; deleting a vault both ways; the account menu with
// an account beside it, five in all and the sixth; the managed setting's
// words, and a vault already here read-only; what a local vault doesn't
// show; the sheet; and the network recorder recording nothing.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/theme.dart';
import 'package:passbundle/updates.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

/// A strong master password, with "e" acute (U+00E9) and "n" tilde (U+00F1)
/// composed.
const composed = 'Zr4#p\u00E9Lq8-vWm2!xKt9s\u00F1b';

/// The same, with both decomposed (e and U+0301, n and U+0303).
const decomposed = 'Zr4#pe\u0301Lq8-vWm2!xKt9sn\u0303b';

const tooShort = 'Use at least 12 characters.';
const notStrong =
    'This password is too easy to guess. Make it longer, or use Suggest one.';
const unknownCharacter =
    'This password has a character PassBundle doesn\'t know yet. Use another.';
const brokenText =
    'This password has a character that can\'t be used. Type it again.';
const notTheSame = 'The two master passwords don\'t match.';
const wrongPassword = 'That master password isn\'t right.';

/// The updater, stood in for (updates.dart): what was asked of it.
class StandInUpdates implements UpdatePlatform {
  final checks = <bool>[];
  bool? auto;

  @override
  Future<Map<String, dynamic>> status() async => {
    'version': '0.1.4',
    'store': null,
    'auto': true,
    'restarts': true,
  };

  @override
  Future<Map<String, dynamic>> check({required bool quiet}) async {
    checks.add(quiet);
    return {'ok': true, 'available': false};
  }

  @override
  Future<Map<String, dynamic>> install() async => {'ok': false};

  @override
  Future<bool> reveal() async => false;

  @override
  Future<void> setAuto(bool on) async => auto = on;

  @override
  set onEvent(void Function(String, Map<String, dynamic>) handler) {}
}

/// A computer's window, tall enough for the making page without scrolling.
void wide(WidgetTester tester) {
  tester.view.physicalSize = const Size(1280, 1600);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// The updater stood in for, until the test ends.
StandInUpdates standInUpdates() {
  final standIn = StandInUpdates();
  updates = Updates(standIn);
  addTearDown(() => updates = null);
  return standIn;
}

/// The network recorder, refusing everything, until the test ends; what
/// it wrote down so far.
void recordNetwork() {
  Core().testNetwork(true);
  addTearDown(() => Core().testNetwork(false));
}

List<Map<String, dynamic>> recorded() => Core().testNetwork(true);

/// Gives slow calls real time, a little at a time, until [done].
Future<void> waitFor(WidgetTester tester, bool Function() done) async {
  final end = DateTime.now().add(const Duration(seconds: 20));
  while (!done() && DateTime.now().isBefore(end)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
  expect(done(), isTrue);
}

/// Whether "Make vault" can be pressed.
bool mayMake(WidgetTester tester) =>
    tester
        .widget<FilledButton>(
          find.descendant(
            of: find.byKey(const ValueKey('make-vault')),
            matching: find.byType(FilledButton),
          ),
        )
        .onPressed !=
    null;

Future<void> typePasswords(
  WidgetTester tester,
  String password, [
  String? again,
]) async {
  await tester.enterText(
    find.byKey(const ValueKey('vault-password')),
    password,
  );
  await tester.enterText(
    find.byKey(const ValueKey('vault-password-again')),
    again ?? password,
  );
  await tester.pump();
}

/// On the making screen: a name, the password twice, the tick, "Don't
/// check" where it's asked; then made, and opened, past the page with the
/// sheet. The vault doesn't lock as the computer's screen does (support.dart,
/// `machineDoesntLock`).
Future<void> makeVault(
  WidgetTester tester, {
  String name = '',
  String password = composed,
}) async {
  Future<void> tap(Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.pumpAndSettle();
    await tester.tap(finder);
    await tester.pump();
  }

  await tester.enterText(find.byKey(const ValueKey('vault-name')), name);
  await typePasswords(tester, password);
  await tap(find.byKey(const ValueKey('understand-no-reset')));
  if (find.byKey(const ValueKey('updates-dont')).evaluate().isNotEmpty) {
    await tap(find.byKey(const ValueKey('updates-dont')));
  }
  await tap(find.byKey(const ValueKey('make-vault')));
  await pumpUntil(tester, find.text('Your vault is ready'));
  expect(
    Core().setPreferences({'lockAfterMinutes': 15, 'lockOnSleep': false}).ok,
    isTrue,
  );
  await tester.tap(find.byKey(const ValueKey('open-vault')));
  await pumpUntil(tester, find.byType(VaultScreen));
  await tester.pumpAndSettle();
}

/// Takes the message showing away, as its time running out would: the
/// test's clock doesn't move by itself, so one that waits behind it (a
/// SnackBar queues) would never show.
Future<void> dismissMessages(WidgetTester tester) async {
  for (final messenger in tester.stateList<ScaffoldMessengerState>(
    find.byType(ScaffoldMessenger),
  )) {
    messenger.removeCurrentSnackBar();
  }
  await tester.pump();
}

/// The account menu, from the name at the foot of the menu.
Future<void> openMenu(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Accounts'));
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(loadFonts);
  tearDown(() {
    Core().testManaged(null);
    debugSheetPath = null;
  });

  testWidgets(
    'the first screen sends nothing until someone picks, and Sign in or Create account does what the app did, update check included',
    (tester) async {
      wide(tester);
      openEmpty(firstStart: true);
      final standIn = standInUpdates();
      recordNetwork();
      // What main does as the app starts.
      checkOnStart(Core().accounts());
      await tester.pumpWidget(const PassBundleApp());
      await tester.pump();
      expect(find.text('Sign in'), findsOneWidget);
      expect(find.text('Create account'), findsOneWidget);
      expect(find.text('Use PassBundle without an account'), findsOneWidget);
      expect(find.text('A vault that stays on this device'), findsOneWidget);
      expect(find.text('Sign in to PassBundle'), findsNothing);
      // Real time for anything that would be sent: nothing is.
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 500)),
      );
      await tester.pump();
      expect(standIn.checks, isEmpty);
      expect(recorded(), isEmpty);

      // Sign in: the sign-in screen, and the check as the app starts it.
      await tester.tap(find.text('Sign in'));
      await tester.pump();
      expect(find.text('Sign in to PassBundle'), findsOneWidget);
      await waitFor(tester, () => standIn.checks.isNotEmpty);
      expect(standIn.checks, [true]);
      // Back to the first screen.
      await tester.tap(find.text('Back'));
      await tester.pump();
      expect(find.text('Use PassBundle without an account'), findsOneWidget);
      // Create account: the form, and its way back.
      await tester.tap(find.text('Create account'));
      await tester.pump();
      expect(find.text('Create a PassBundle account'), findsOneWidget);
      await tester.tap(find.text('Back'));
      await tester.pump();
      expect(find.text('Use PassBundle without an account'), findsOneWidget);
    },
  );

  testWidgets(
    'making a vault: the sentences, each password problem in the core\'s words, Suggest one, the tick box holding the save back, and the update question\'s answer kept',
    (tester) async {
      wide(tester);
      final dir = openEmpty(firstStart: true);
      final standIn = standInUpdates();
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      for (final sentence in vaultSentences) {
        expect(find.text(sentence), findsOneWidget);
      }
      await pumpUntil(tester, find.text(updatesQuestion));

      // Each problem, in the core's words, and only the first.
      await typePasswords(tester, 'Zr4#p');
      expect(find.text(tooShort), findsOneWidget);
      await typePasswords(tester, 'password password');
      expect(find.text(notStrong), findsOneWidget);
      // U+FDD0 is a noncharacter, which never gets one: said before it's
      // too short.
      await typePasswords(tester, 'Zr4\uFDD0');
      expect(find.text(unknownCharacter), findsOneWidget);
      expect(find.text(tooShort), findsNothing);
      await typePasswords(tester, composed, 'Hx7\$kTq2-Rn5!wBz8mc');
      expect(find.text(notTheSame), findsOneWidget);
      // The same, typed composed then decomposed: the same in NFC.
      await typePasswords(tester, composed, decomposed);
      expect(find.text(notTheSame), findsNothing);
      expect(find.text(tooShort), findsNothing);

      // Nothing is saved until the box is ticked, and the question answered.
      expect(mayMake(tester), isFalse);
      await tester.tap(find.byKey(const ValueKey('understand-no-reset')));
      await tester.pump();
      expect(mayMake(tester), isFalse, reason: 'the question isn\'t answered');
      await tester.tap(find.byKey(const ValueKey('updates-check')));
      await tester.pump();
      expect(mayMake(tester), isTrue);
      await tester.tap(find.byKey(const ValueKey('understand-no-reset')));
      await tester.pump();
      expect(mayMake(tester), isFalse);
      expect(Directory('$dir/local').existsSync(), isFalse);
      expect(standIn.checks, isEmpty, reason: 'nothing before the vault');

      // Suggest one: six words in both fields, which the core takes.
      await tester.tap(find.byKey(const ValueKey('suggest-one')));
      await tester.pump();
      final suggested = tester
          .widget<TextField>(find.byKey(const ValueKey('vault-password')))
          .controller!
          .text;
      // Six words between hyphens (a few of the list's words have one too).
      expect(suggested.split('-').length, greaterThanOrEqualTo(6));
      expect(
        tester
            .widget<TextField>(
              find.byKey(const ValueKey('vault-password-again')),
            )
            .controller!
            .text,
        suggested,
      );
      expect(Core().localCheckPassword(suggested, suggested).ok, isTrue);
      for (final problem in [tooShort, notStrong, notTheSame]) {
        expect(find.text(problem), findsNothing);
      }

      await tester.enterText(find.byKey(const ValueKey('vault-name')), 'Home');
      await tester.tap(find.byKey(const ValueKey('vault-tone-ruby')));
      await tester.tap(find.byKey(const ValueKey('understand-no-reset')));
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('make-vault')));
      await pumpUntil(tester, find.text('Your vault is ready'));
      // The answer is the updater's own setting, and with it the check runs.
      expect(standIn.auto, isTrue);
      await waitFor(tester, () => standIn.checks.isNotEmpty);
      expect(standIn.checks, [true]);
      // Named and colored, in local.json, and shown.
      final listed = (Core().accounts()['accounts'] as List).single as Map;
      expect(listed['local'], isTrue);
      expect(listed['name'], 'Home');
      expect(listed['tone'], 'ruby');
      expect(Core.isLocal(listed['id'] as String), isTrue);

      // The sheet: its bytes, where the save dialog said.
      debugSheetPath = '$dir/PassBundle sheet.pdf';
      await tester.tap(find.byKey(const ValueKey('save-sheet')));
      await pumpUntil(
        tester,
        find.text('Saved the sheet to PassBundle sheet.pdf.'),
      );
      final asset = await rootBundle.load(sheetAsset);
      expect(
        File(debugSheetPath!).readAsBytesSync(),
        asset.buffer.asUint8List(),
      );
      await tester.tap(find.byKey(const ValueKey('open-vault')));
      await pumpUntil(tester, find.text('Nothing saved yet'));
      expect(recorded(), isEmpty);
    },
  );

  test(
    'the password goes to the core as its bytes and their count: never cut at a zero, broken text refused, and characters counted in NFC',
    () {
      openEmpty();
      final core = Core();
      String? said(String password) =>
          core.localCheckPassword(password, password).error;
      // A zero byte in it: as text, the core would have seen eight
      // characters and said too short; as bytes, it's text it can't use.
      expect(said('Zr4#pLq8\u0000-vWm2!xKt9s'), brokenText);
      // Half of a surrogate pair: it can't be UTF-8, so it's broken text.
      expect(said('Zr4#pLq8-vWm2!xK\uD800'), brokenText);
      // An emoji of one code point is one character: Dart's length counts
      // two for it, and twelve here would be eleven to the core.
      const face = '\u{1F600}';
      expect(said('Zr4#pLq8-v$face'), tooShort);
      expect('Zr4#pLq8-v$face'.length, 12);
      expect(said('Zr4#pLq8-vW$face'), isNot(tooShort));
      // A family joined from seven code points is seven characters, though
      // it's one on the screen.
      const family =
          '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}\u200D\u{1F466}';
      expect(said('Zr4#$family'), tooShort);
      expect(said('Zr4#p$family'), isNot(tooShort));
      // "e" acute either way is one, and the two entries are the same in NFC.
      expect(core.localCheckPassword(composed, decomposed).ok, isTrue);
    },
  );

  testWidgets(
    'a local vault unlocks with its master password typed either way, says a wrong one, locks, and its items are made, edited, archived, trashed, and restored',
    (tester) async {
      wide(tester);
      openEmpty(firstStart: true);
      standInUpdates();
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Home');
      // Its name where an account has its email, with "On this device only".
      expect(find.text('Home'), findsWidgets);
      expect(find.text(onThisDeviceOnly), findsWidgets);

      // Locked: its own lock screen, by its name.
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text('Unlock Home'));
      expect(find.text('Nothing saved yet'), findsNothing);
      expect(find.textContaining(RegExp('hint', caseSensitive: false)), findsNothing);
      await tester.enterText(
        find.byKey(const ValueKey('local-unlock-password')),
        'not it at all',
      );
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text(wrongPassword));
      // Typed decomposed, it opens what was made composed.
      await tester.enterText(
        find.byKey(const ValueKey('local-unlock-password')),
        decomposed,
      );
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Nothing saved yet'));

      // An item made.
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Login'));
      await tester.pumpAndSettle();
      await tester.enterText(find.widgetWithText(TextField, 'Name'), 'Mail');
      await tester.enterText(
        find.widgetWithText(TextField, 'Username'),
        'ana@example.test',
      );
      await tester.tap(find.text('Save'));
      await pumpUntil(tester, find.text('Saved'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(ItemRow, 'Mail'), findsOneWidget);
      // Edited.
      await tester.tap(find.widgetWithText(ItemRow, 'Mail'));
      await tester.pump();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(TextField, 'Mail'),
        'Home mail',
      );
      // "Saved" is still showing; this one would wait behind it.
      await dismissMessages(tester);
      await tester.tap(find.text('Save'));
      await pumpUntil(tester, find.text('Saved the changes'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(ItemRow, 'Home mail'), findsOneWidget);
      // No version history or attachments: a local vault has neither yet.
      expect(find.text('Version history'), findsNothing);
      expect(find.text('Attach a file'), findsNothing);
      // Archived, and back.
      await tester.tap(find.byKey(const ValueKey('archive-item')));
      await pumpUntil(tester, find.text('Moved Home mail to Archive.'));
      expect(find.widgetWithText(ItemRow, 'Home mail'), findsNothing);
      await tester.tap(await menuEntry(tester, 'Archive'));
      await tester.pump();
      await tester.tap(find.widgetWithText(ItemRow, 'Home mail'));
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('archive-item')));
      await pumpUntil(tester, find.text('Moved Home mail out of Archive.'));
      // Trashed, and restored.
      await tester.tap(await menuEntry(tester, 'All items'));
      await tester.pump();
      await tester.tap(find.widgetWithText(ItemRow, 'Home mail'));
      await tester.pump();
      await tester.tap(find.byTooltip('Move to trash'));
      await tester.pumpAndSettle();
      await dismissMessages(tester);
      await tester.tap(find.widgetWithText(FilledButton, 'Move to trash'));
      await pumpUntil(tester, find.text('Moved Home mail to the trash.'));
      expect(find.widgetWithText(ItemRow, 'Home mail'), findsNothing);
      await tester.tap(await menuEntry(tester, 'Trash'));
      await tester.pump();
      await tester.tap(find.widgetWithText(ItemRow, 'Home mail'));
      await tester.pump();
      await tester.tap(find.byTooltip('Restore'));
      await pumpUntil(tester, find.text('Restored Home mail.'));
      await tester.tap(await menuEntry(tester, 'All items'));
      await tester.pump();
      expect(find.widgetWithText(ItemRow, 'Home mail'), findsOneWidget);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'what a local vault doesn\'t have isn\'t shown: Send, Sync, imports, websites\' icons, sign-in requests, plans, and an account\'s settings',
    (tester) async {
      wide(tester);
      openEmpty(firstStart: true);
      standInUpdates();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Home');
      final menu = find.byType(Sidebar);
      for (final gone in ['Send', 'Import', 'Import from browsers', 'All accounts']) {
        expect(
          find.descendant(of: menu, matching: find.text(gone)),
          findsNothing,
          reason: gone,
        );
      }
      expect(find.byTooltip('Sync'), findsNothing);
      expect(find.text('Import a file'), findsNothing);
      expect(
        find.descendant(of: menu, matching: find.text('Export')),
        findsOneWidget,
      );
      expect(
        find.descendant(of: menu, matching: find.text('Save the sheet')),
        findsOneWidget,
      );
      // New item offers no kinds "in the web vault".
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      expect(find.text('In the web vault'), findsNothing);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
      // Settings: its own group, and none of an account's.
      await tester.tap(find.byTooltip('Settings'));
      await tester.pumpAndSettle();
      expect(find.text('This vault'), findsOneWidget);
      expect(find.text('Delete this vault'), findsOneWidget);
      for (final gone in [
        'Show website icons',
        'Account settings',
        'Unlock with a PIN',
        'Plan',
        'Delete account',
      ]) {
        expect(find.text(gone), findsNothing, reason: gone);
      }
      expect(find.textContaining('sign-in'), findsNothing);
    },
  );

  testWidgets(
    'deleting a vault: with its master password and its name, or without the password, with its name and "delete"',
    (tester) async {
      wide(tester);
      final dir = openEmpty(firstStart: true);
      standInUpdates();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Home');
      final id = Core.account;
      bool mayDelete() =>
          tester
              .widget<FilledButton>(find.byKey(const ValueKey('delete-vault')))
              .onPressed !=
          null;

      await openMenu(tester);
      await tester.tap(find.text('Delete this vault'));
      await tester.pumpAndSettle();
      expect(find.text('Delete Home?'), findsOneWidget);
      expect(find.text('It was never backed up on this device.'), findsOneWidget);
      // Not until its name is typed too.
      await tester.enterText(
        find.byKey(const ValueKey('delete-password')),
        'not it at all',
      );
      await tester.pump();
      expect(mayDelete(), isFalse);
      await tester.enterText(find.byKey(const ValueKey('delete-name')), ' home ');
      await tester.pump();
      expect(mayDelete(), isTrue);
      await tester.tap(find.byKey(const ValueKey('delete-vault')));
      await pumpUntil(tester, find.text(wrongPassword));
      expect(Directory('$dir/local/$id').existsSync(), isTrue);
      await tester.enterText(
        find.byKey(const ValueKey('delete-password')),
        decomposed,
      );
      // The wrong one was cleared, so Delete waits for this one to be drawn.
      await tester.pump();
      expect(mayDelete(), isTrue);
      await tester.tap(find.byKey(const ValueKey('delete-vault')));
      // Gone, and with nothing else here, the first screen again.
      await pumpUntil(tester, find.text('Use PassBundle without an account'));
      expect(Directory('$dir/local/$id').existsSync(), isFalse);

      // Forgotten: from its lock screen, its name and "delete".
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Travel');
      final travel = Core.account;
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text('Unlock Travel'));
      await tester.tap(find.byKey(const ValueKey('local-delete')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('forgot-master-password')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Nobody can open this vault without its master password'),
        findsOneWidget,
      );
      expect(find.byKey(const ValueKey('delete-password')), findsNothing);
      await tester.enterText(find.byKey(const ValueKey('delete-name')), 'Travel');
      await tester.enterText(find.byKey(const ValueKey('delete-word')), 'remove');
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('delete-vault')));
      await pumpUntil(
        tester,
        find.text('Type the vault\'s name and the word delete, as shown, to delete it.'),
      );
      expect(Directory('$dir/local/$travel').existsSync(), isTrue);
      await tester.enterText(find.byKey(const ValueKey('delete-word')), 'delete');
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('delete-vault')));
      await pumpUntil(tester, find.text('Use PassBundle without an account'));
      expect(Directory('$dir/local/$travel').existsSync(), isFalse);
    },
  );

  testWidgets(
    'the account menu lists a local vault beside an account, and five in all: the sixth is refused, with words that count both',
    (tester) async {
      wide(tester);
      final [work, _, _, _] = openAccounts(more: 2);
      standInUpdates();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      // Past the sync as it opens (there's no server behind the sample).
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      await openMenu(tester);
      expect(find.text('Up to 5 accounts on this device'), findsNothing);
      await tester.tap(find.text('New vault on this device'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Home');
      final home = Core.account;

      // Its name and color, "On this device only", and Delete this vault
      // where an account has Sign out.
      await openMenu(tester);
      expect(find.byKey(ValueKey('account-$home')), findsOneWidget);
      expect(find.text(onThisDeviceOnly), findsWidgets);
      expect(find.text('Delete this vault'), findsOneWidget);
      // Five in all: adding either waits.
      expect(find.text('Up to 5 accounts and vaults on this device'), findsOneWidget);
      expect(find.text('Add account'), findsNothing);
      expect(find.text('New vault on this device'), findsNothing);
      // To the account, still open, and Sign out names it.
      await tester.tap(find.byKey(ValueKey('account-$work')));
      await pumpUntil(tester, find.text('Example Mail'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      expect(Core.account, work);
      await openMenu(tester);
      expect(find.text('Sign out of ana.lopez@example.test'), findsOneWidget);
      // Back to the vault, still open.
      await tester.tap(find.byKey(ValueKey('account-$home')));
      await pumpUntil(tester, find.text('Nothing saved yet'));
      expect(Core.account, home);

      // A sixth account is refused before anything is sent, and so is a
      // sixth vault.
      recordNetwork();
      const sixth =
          'PassBundle keeps up to 5 accounts and vaults on this device. Delete a vault or sign out of an account to add another.';
      final signedIn = await tester.runAsync(
        () => Core.signIn('https://vault.example.test', 'six@example.test', 'pw'),
      );
      expect(signedIn!.error, sixth);
      final made = await tester.runAsync(() => Core.localMake('', composed));
      expect(made!.error, sixth);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'where an organization doesn\'t allow local vaults, the first screen and the making screen say why in the core\'s words, and a vault here opens read-only with its words',
    (tester) async {
      wide(tester);
      openEmpty(firstStart: true);
      standInUpdates();
      for (final (given, words) in [
        (
          {'ServerUrl': 'https://vault.example.test'},
          'Your organization manages PassBundle on this device and doesn\'t allow vaults that are only on this device.',
        ),
        (
          {'LocalVaults': 'off'},
          'Vaults that are only on this device are turned off here by an administrator.',
        ),
        (
          {'notRead': true},
          'PassBundle hasn\'t read this device\'s settings yet, so it can\'t make or change a vault that\'s only on this device. Close PassBundle and open it again.',
        ),
      ]) {
        Core().testManaged(given);
        await tester.pumpWidget(const SizedBox());
        await tester.pumpWidget(const PassBundleApp());
        await tester.pump();
        expect(find.text('Use PassBundle without an account'), findsNothing);
        expect(find.text(words), findsOneWidget, reason: '$given');
        // The making screen, reached another way, says the same.
        await tester.pumpWidget(
          MaterialApp(
            theme: passBundleTheme(Brightness.light),
            home: MakeVaultScreen(onMade: () {}, onCancel: () {}),
          ),
        );
        await tester.pump();
        expect(find.text(words), findsOneWidget, reason: '$given');
        expect(find.byKey(const ValueKey('make-vault')), findsNothing);
      }

      // A vault made while allowed, then not allowed: it opens, says why,
      // and offers nothing that would change it.
      Core().testManaged(null);
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await makeVault(tester, name: 'Home');
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Login'));
      await tester.pumpAndSettle();
      await tester.enterText(find.widgetWithText(TextField, 'Name'), 'Mail');
      await tester.tap(find.text('Save'));
      await pumpUntil(tester, find.text('Saved'));
      await tester.pumpAndSettle();
      Core().testManaged({'ServerUrl': 'https://vault.example.test'});
      const here =
          'Your organization manages PassBundle on this device and doesn\'t allow vaults that are only on this device, so this one can\'t be changed. You can still open it, back it up, export it, or delete it.';
      // The app hears it within two seconds, as it asks the core whether to
      // lock: the words over its items.
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      await pumpUntil(tester, find.byKey(const ValueKey('read-only')));
      expect(find.text(here), findsOneWidget);
      // On its lock screen too, and it opens.
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text('Unlock Home'));
      expect(find.byKey(const ValueKey('read-only-words')), findsOneWidget);
      expect(find.text(here), findsOneWidget);
      await tester.enterText(
        find.byKey(const ValueKey('local-unlock-password')),
        composed,
      );
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.byKey(const ValueKey('read-only')));
      expect(find.text(here), findsOneWidget);
      // Nothing that would change it.
      expect(find.text('New'), findsNothing);
      expect(find.byTooltip('New folder'), findsNothing);
      expect(find.text('Select'), findsNothing);
      await tester.tap(find.widgetWithText(ItemRow, 'Mail'));
      await tester.pump();
      for (final gone in [
        'Move to trash',
        'Archive',
        'Add to favorites',
        'Save as template',
      ]) {
        expect(find.byTooltip(gone), findsNothing, reason: gone);
      }
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsNothing);
      // Its choices still change, and it still locks and opens.
      expect(
        Core().setPreferences({'lockAfterMinutes': 5, 'lockOnSleep': false}).ok,
        isTrue,
      );
    },
  );

  testWidgets(
    'on a phone, a local vault has no Send tab and no Sync, and Settings has the sheet and Delete this vault',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      PhoneStandIn(tester);
      openEmpty(firstStart: true);
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      // No updater here: no question.
      expect(find.text(updatesQuestion), findsNothing);
      await makeVault(tester, name: 'Phone');
      expect(find.text('Items'), findsWidgets);
      expect(find.text('Send'), findsNothing);
      expect(find.byTooltip('Sync'), findsNothing);
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      expect(find.text('This vault'), findsOneWidget);
      expect(find.text('Save the sheet'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.text('Delete this vault'),
        200,
        scrollable: find
            .descendant(
              of: find.byType(SettingsPage),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      expect(find.text('Delete this vault'), findsOneWidget);
    },
  );
}
