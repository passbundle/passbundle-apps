// A vault that stays on this device, its second half (local_vault.dart;
// DESIGN.md in the meta repo, "The screens (piece 7)", "The second half"),
// against the real core (PB_CORE_LIB, built with its test hooks), with the
// pickers stood in for by test-only paths as the sheet's test does: a backup
// saved where a computer's save dialog says, and refused over a file that's
// there; a phone's way, counted once its picker kept it, its copy gone either
// way; the reminder, "Not now", and Settings' last backup; restoring a
// damaged file, with a wrong password, one this device has never seen, one
// restored as its own vault and listed, one replacing the vault here, one
// replacing it under another master password, the vault here kept under a
// name of its own and its PIN turned off (D45), a sixth, and leaving at each
// step letting it go; restoring offered or not by the managed setting; a new
// master password; All accounts with an account and a local vault; a new
// item asking where; and a vault that doesn't open offering a restore. Then
// what followed piece 7: a vault restored as its own listed by its backup's
// name; a vault that doesn't open offering its newest earlier copy by its
// date, none where no copy is whole, and still offered where local vaults
// aren't allowed; the reminder's words for a vault changed since an old
// backup; a backup whose time couldn't be noted; a new master password the
// disk didn't confirm (the core's test hook); and a computer's dialogs told
// they're for a backup or the sheet. Every password crosses as bytes, typed
// composed in one place and decomposed in the other, and the network
// recorder records nothing.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/accounts.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/transfer.dart' show vaultChanged;
import 'package:passbundle/vault.dart';

import 'local_vault_test.dart'
    show
        composed,
        decomposed,
        wide,
        recordNetwork,
        recorded,
        dismissMessages,
        waitFor;
import 'support.dart';

/// The words the core says, as the screens show them.
const thereAlready =
    'There\'s already a file with that name there, so the backup wasn\'t saved. Choose another name.';
const notWhole =
    'This file isn\'t whole: part of it is missing. Try another copy of this backup.';
const wrongForBackup = 'That master password doesn\'t open this backup.';
const neverSeen =
    'Only open a vault you made. PassBundle will offer its logins on the sites they name.';
const sixth =
    'PassBundle keeps up to 5 accounts and vaults on this device. Delete a vault or sign out of an account to add another.';
const nothingHeld = 'Choose a backup and type its master password first.';
const handedOnWords =
    'Saved the backup. Open it from where you saved it to check it.';
const keptNothing =
    'The backup wasn\'t saved anywhere, so PassBundle deleted it.';
const neverBackedUp = 'It was never backed up on this device.';
const earlierCopyWords =
    'This vault\'s file is damaged or missing. PassBundle can open its newest earlier copy instead.';
const noEarlierCopy =
    'This vault\'s file is damaged or missing, and there\'s no earlier copy of it here. Restore a backup of it.';
const notNoted =
    'PassBundle couldn\'t note when it was made, so Settings won\'t show it.';
const newPasswordNotConfirmed =
    'Your new master password is the one in use, but this device didn\'t confirm the save. If the power goes before you change something else, the old master password may open the vault instead.';

/// Changes the last byte of a vault's file, as a failing disk could: it's
/// damaged, which the core finds before any password. Its bytes now.
List<int> damage(String path) {
  final bytes = File(path).readAsBytesSync();
  bytes[bytes.length - 1] ^= 1;
  File(path).writeAsBytesSync(bytes);
  return bytes;
}

/// A computer's own save and open dialogs, stood in for until the test
/// ends: the save dialog answers [saveTo], and the open dialog nothing. What
/// each was asked, in turn.
List<MethodCall> dialogsStoodIn(WidgetTester tester, {String? saveTo}) {
  final asked = <MethodCall>[];
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(Core.platform, (call) async {
    switch (call.method) {
      case 'saveFile':
        asked.add(call);
        return saveTo;
      case 'pickFile':
        asked.add(call);
        return null;
    }
    throw MissingPluginException();
  });
  addTearDown(() => messenger.setMockMethodCallHandler(Core.platform, null));
  return asked;
}

/// On a local vault's lock screen: [password] typed, and Unlock.
Future<void> tryToUnlock(WidgetTester tester, String password) async {
  await tester.enterText(
    find.byKey(const ValueKey('local-unlock-password')),
    password,
  );
  await tester.tap(find.text('Unlock'));
  await tester.pump();
}

/// A login saved in the vault shown, through the core.
Future<void> addLogin(WidgetTester tester, String name) async {
  final saved = await tester.runAsync(
    () => Core.save(null, {
      'name': name,
      'username': 'ana@example.test',
      'collectionIds': <String>[],
    }),
  );
  expect(saved!.ok, isTrue, reason: saved.error);
}

/// A local vault made through the core, named [name], with [items] logins:
/// open and shown, and it doesn't lock by itself while the test runs. Its id.
Future<String> vaultWith(
  WidgetTester tester, {
  String name = 'Home',
  List<String> items = const [],
}) async {
  final made = await tester.runAsync(() => Core.localMake(name, composed));
  expect(made!.ok, isTrue, reason: made.error);
  expect(
    Core().setPreferences({'lockAfterMinutes': 15, 'lockOnSleep': false}).ok,
    isTrue,
  );
  for (final item in items) {
    await addLogin(tester, item);
  }
  return made.body['id'] as String;
}

/// A backup of a vault named Home with these logins, made on another device
/// (a folder of its own), in a folder of the test's own: its path. The core
/// is then on a new, empty folder that has never seen it ([firstStart]: as
/// the first time the app opens).
Future<String> backupFromElsewhere(
  WidgetTester tester, {
  List<String> items = const ['Mail', 'Bank'],
  bool firstStart = false,
}) async {
  openEmpty();
  final id = await vaultWith(tester, items: items);
  final path =
      '${Directory.systemTemp.createTempSync('pb-backups-').path}/Home.pbvault';
  final saved = await tester.runAsync(() => Core.localBackup(id, path));
  expect(saved!.ok, isTrue, reason: saved.error);
  openEmpty(firstStart: firstStart);
  return path;
}

/// The bytes of a local vault's own file.
List<int> vaultFile(String dir, String id) =>
    File('$dir/local/$id/vault').readAsBytesSync();

/// On the restore page: the file the picker answers.
Future<void> pick(WidgetTester tester, String path) async {
  debugPickBackup = () async => {
    'path': path,
    'name': path.split('/').last,
  };
  await tester.tap(find.byKey(const ValueKey('restore-choose')));
  await tester.pump();
}

/// On the restore page: [path] picked, [password] typed, and Open.
Future<void> pickAndOpen(
  WidgetTester tester,
  String path,
  String password,
) async {
  await pick(tester, path);
  await pumpUntil(tester, find.byKey(const ValueKey('restore-password')));
  await tester.enterText(
    find.byKey(const ValueKey('restore-password')),
    password,
  );
  await tester.tap(find.byKey(const ValueKey('restore-open')));
  await pumpUntil(tester, find.byKey(const ValueKey('restore-name')));
}

/// Settings on a computer, from the gear, scrolled to [key] and tapped.
Future<void> tapInSettings(WidgetTester tester, String key) async {
  if (find.byType(SettingsList).evaluate().isEmpty) {
    await tester.tap(find.byTooltip('Settings'));
    await tester.pumpAndSettle();
  }
  await tester.scrollUntilVisible(
    find.byKey(ValueKey(key)),
    100,
    scrollable: find
        .descendant(
          of: find.byType(SettingsDialog),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await tester.tap(find.byKey(ValueKey(key)));
  await tester.pump();
}

/// Whether the core holds a backup to restore: restoring with nothing held
/// says so; with one held, a vault that isn't here is refused, and the
/// backup is still held.
Future<bool> held(WidgetTester tester) async {
  final answer = await tester.runAsync(
    () => Core.localRestore('no-such-vault'),
  );
  return answer!.error != nothingHeld;
}

/// A vault restored doesn't lock by itself while the test runs, as one
/// made doesn't ([vaultWith]).
void keepOpen() => expect(
  Core().setPreferences({'lockAfterMinutes': 15, 'lockOnSleep': false}).ok,
  isTrue,
);

/// The names of the items in the vault shown.
List<String> names() => [
  for (final item in Core().list('')) item['name'] as String,
]..sort();

void main() {
  setUpAll(loadFonts);
  tearDown(() {
    Core().testManaged(null);
    Core().localRestoreCancel();
    debugBackupPath = null;
    debugHandOn = null;
    debugPickBackup = null;
  });

  testWidgets(
    'a computer saves a backup where its save dialog says, the vault\'s own bytes, never over a file that\'s there, and Settings says when',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;

      // From the vault's menu, with no master password asked.
      debugBackupPath = '$out/Home.pbvault';
      await tester.tap(await menuEntry(tester, 'Save a backup'));
      await pumpUntil(tester, find.text('Saved a backup to Home.pbvault.'));
      expect(File('$out/Home.pbvault').readAsBytesSync(), vaultFile(dir, id));

      // Where the save dialog said "Replace": the core's words, and the
      // file that's there as it was.
      File('$out/Taken.pbvault').writeAsStringSync('someone else\'s');
      debugBackupPath = '$out/Taken.pbvault';
      await dismissMessages(tester);
      await tester.tap(await menuEntry(tester, 'Save a backup'));
      await pumpUntil(tester, find.text(thereAlready));
      expect(
        File('$out/Taken.pbvault').readAsStringSync(),
        'someone else\'s',
      );

      // Settings says when the last one was, and saves another.
      final before = Core().localBackupStatus(id)['lastBackup'] as num;
      debugBackupPath = '$out/Again.pbvault';
      await dismissMessages(tester);
      await tapInSettings(tester, 'settings-backup');
      expect(
        find.textContaining('Last backed up on this device on '),
        findsOneWidget,
      );
      await pumpUntil(tester, find.text('Saved a backup to Again.pbvault.'));
      expect(File('$out/Again.pbvault').readAsBytesSync(), vaultFile(dir, id));
      expect(
        Core().localBackupStatus(id)['lastBackup'] as num,
        greaterThanOrEqualTo(before),
      );
      expect(recorded(), isEmpty);
    },
  );

  test(
    'a backup\'s file name keeps only the vault name\'s letters, digits, spaces, hyphens, and underscores, so a name never makes a path',
    () {
      final day = DateTime(2026, 12, 3);
      expect(backupFileName('Home', day), 'Home backup 2026-12-03.pbvault');
      expect(
        backupFileName('../Work/..\\x: y_z-1', day),
        'Workx y_z-1 backup 2026-12-03.pbvault',
      );
      expect(
        backupFileName(null, day),
        'On this device backup 2026-12-03.pbvault',
      );
      expect(backupFileName('/:*?', day), 'PassBundle backup 2026-12-03.pbvault');
      // Letters and their marks of any script stay.
      expect(
        backupFileName('Cafe\u0301 \u5BB6', day),
        'Cafe\u0301 \u5BB6 backup 2026-12-03.pbvault',
      );
    },
  );

  testWidgets(
    'the page that says a vault was made, and the delete dialog while it\'s open, offer a backup; the delete dialog then says when it was',
    (tester) async {
      wide(tester);
      openEmpty(firstStart: true);
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Use PassBundle without an account'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const ValueKey('vault-name')), 'Home');
      await tester.enterText(
        find.byKey(const ValueKey('vault-password')),
        composed,
      );
      await tester.enterText(
        find.byKey(const ValueKey('vault-password-again')),
        composed,
      );
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const ValueKey('understand-no-reset')),
      );
      await tester.tap(find.byKey(const ValueKey('understand-no-reset')));
      await tester.pump();
      await tester.ensureVisible(find.byKey(const ValueKey('make-vault')));
      await tester.tap(find.byKey(const ValueKey('make-vault')));
      await pumpUntil(tester, find.text('Your vault is ready'));
      keepOpen();
      final id = Core.account;
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      debugBackupPath = '$out/First.pbvault';
      await tester.tap(find.byKey(const ValueKey('ready-backup')));
      await pumpUntil(tester, find.text('Saved a backup to First.pbvault.'));
      expect(File('$out/First.pbvault').existsSync(), isTrue);
      await tester.tap(find.byKey(const ValueKey('open-vault')));
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.pumpAndSettle();

      // The delete dialog: "Save a backup first", then the line about the
      // last one says it; nothing is deleted.
      await tester.tap(find.byTooltip('Accounts'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete this vault'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Last backed up on this device on '),
        findsOneWidget,
      );
      debugBackupPath = '$out/Before deleting.pbvault';
      await tester.tap(find.byKey(const ValueKey('backup-first')));
      await pumpUntil(
        tester,
        find.text('Saved a backup to Before deleting.pbvault.'),
      );
      expect(File('$out/Before deleting.pbvault').existsSync(), isTrue);
      expect(
        find.textContaining('Last backed up on this device on '),
        findsOneWidget,
      );
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(Core().localBackupStatus(id)['lastBackup'], isNotNull);

      // Locked, the dialog from its lock screen has none: it can't be
      // saved until it's opened.
      await tester.tap(find.text('Lock'));
      await pumpUntil(tester, find.text('Unlock Home'));
      await tester.tap(find.byKey(const ValueKey('local-delete')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('backup-first')), findsNothing);
      expect(
        find.textContaining('Last backed up on this device on '),
        findsOneWidget,
      );
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a vault whose body lists attachments: its backup says they aren\'t in it yet, and a backup cut in one says how many are missing',
    (tester) async {
      wide(tester);
      // The vectors' vault (core/tests/vectors), which lists two
      // attachments, found as the app opens, then opened.
      final vectors =
          jsonDecode(
                File(
                  '../core/tests/vectors/local-vault-v1.json',
                ).readAsStringSync(),
              )['vault']
              as Map<String, dynamic>;
      final dir = openEmpty();
      const id = '0123456789abcdef0123456789abcdef';
      Directory('$dir/local/$id').createSync(recursive: true);
      File(
        '$dir/local/$id/vault',
      ).writeAsBytesSync(base64.decode(vectors['file'] as String));
      Core().openAt(dir);
      expect(Core().switchTo(id).ok, isTrue);
      final password = utf8.decode(
        base64.decode(vectors['passwordBytes'] as String),
      );
      final opened = await tester.runAsync(() => Core.localOpen(password));
      expect(opened!.ok, isTrue, reason: opened.error);
      keepOpen();
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      debugBackupPath = '$out/Vectors.pbvault';
      await tester.tap(await menuEntry(tester, 'Save a backup'));
      await pumpUntil(
        tester,
        find.text(
          'Saved a backup to Vectors.pbvault. 2 attachments aren\'t in it: backups don\'t have attachments yet.',
        ),
      );

      // The vectors' own backup, with both, cut in its last: its items
      // open, and one is missing.
      final whole = base64.decode(vectors['backup'] as String);
      final cut = '$out/Cut.pbvault';
      File(cut).writeAsBytesSync(whole.sublist(0, whole.length - 10));
      await dismissMessages(tester);
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await pickAndOpen(tester, cut, password);
      expect(find.text('1 of its 2 attachments is missing.'), findsOneWidget);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a phone hands the backup to its picker: counted once it\'s kept, not when it isn\'t, and its copy in the app\'s folder gone either way',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final phone = PhoneStandIn(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      final tile = find.byKey(const ValueKey('settings-backup'));
      final scroll = find
          .descendant(
            of: find.byType(SettingsPage),
            matching: find.byType(Scrollable),
          )
          .first;
      await tester.scrollUntilVisible(tile, 100, scrollable: scroll);
      // It stops once the row is built, which can be just below the screen,
      // and jumps to it: the next frame lays it out where it shows.
      await tester.pumpAndSettle();
      expect(find.text(neverBackedUp), findsOneWidget);
      List<FileSystemEntity> leftHere() =>
          Directory('${phone.exports.path}/export').listSync();

      // The picker keeps nothing: nothing counted, and the copy goes.
      phone.keeps = false;
      await tester.tap(tile);
      await pumpUntil(tester, find.text(keptNothing));
      expect(phone.handedOn.single, endsWith('.pbvault'));
      expect(phone.handedOn.single, startsWith('Home backup '));
      expect(leftHere(), isEmpty);
      expect(Core().localBackupStatus(id)['lastBackup'], isNull);
      expect(find.text(neverBackedUp), findsOneWidget);

      // Kept: the vault's own bytes where the picker put them, counted
      // once, and the copy here gone.
      phone.keeps = true;
      await dismissMessages(tester);
      await tester.tap(tile);
      await pumpUntil(tester, find.text(handedOnWords));
      final kept = File('${phone.exports.path}/${phone.handedOn.last}');
      expect(kept.readAsBytesSync(), vaultFile(dir, id));
      expect(leftHere(), isEmpty);
      expect(Core().localBackupStatus(id)['lastBackup'], isNotNull);
      expect(
        find.textContaining('Last backed up on this device on '),
        findsOneWidget,
      );
      expect(
        Core().localBackupHandedOn(id).error,
        'There\'s no backup waiting to be saved. Make the backup again.',
        reason: 'counted once',
      );
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'the reminder comes at five items, "Save a backup" and "Not now" take it away, and four aren\'t enough',
    (tester) async {
      wide(tester);
      openEmpty();
      recordNetwork();
      await vaultWith(tester, items: ['One', 'Two', 'Three', 'Four']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(find.byKey(const ValueKey('backup-reminder')), findsNothing);
      // The fifth: the vault reads itself again, and reminds.
      await addLogin(tester, 'Five');
      vaultChanged.value++;
      await pumpUntil(tester, find.byKey(const ValueKey('backup-reminder')));
      expect(
        find.text(
          'Save a backup of this vault. If you lose this device or delete the app, a backup is the only way to get it back.',
        ),
        findsOneWidget,
      );
      // Saved from the reminder: it goes.
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      debugBackupPath = '$out/Home.pbvault';
      await tester.tap(find.byKey(const ValueKey('backup-save')));
      await pumpUntil(tester, find.text('Saved a backup to Home.pbvault.'));
      expect(find.byKey(const ValueKey('backup-reminder')), findsNothing);

      // Another vault, with five: "Not now" waits a week. The app hears it
      // was made within two seconds.
      final travel = await vaultWith(
        tester,
        name: 'Travel',
        items: ['One', 'Two', 'Three', 'Four', 'Five'],
      );
      await tester.pump(const Duration(seconds: 2));
      await pumpUntil(tester, find.byKey(ValueKey('vault $travel')));
      await pumpUntil(tester, find.byKey(const ValueKey('backup-reminder')));
      await tester.tap(find.byKey(const ValueKey('backup-not-now')));
      await tester.pump();
      expect(find.byKey(const ValueKey('backup-reminder')), findsNothing);
      expect(Core().localBackupStatus(travel)['remind'], isFalse);
      await addLogin(tester, 'Six');
      vaultChanged.value++;
      await tester.pump();
      expect(find.byKey(const ValueKey('backup-reminder')), findsNothing);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'restoring from the first screen: a damaged file and a wrong password said in the core\'s words, the warning for a file never seen, then a vault of its own, listed and shown; then replacing it',
    (tester) async {
      wide(tester);
      final backup = await backupFromElsewhere(tester, firstStart: true);
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.byKey(const ValueKey('first-restore')));
      await tester.pumpAndSettle();
      expect(find.text('Restore a backup'), findsOneWidget);

      // A file cut short: not whole, before any password.
      final bytes = File(backup).readAsBytesSync();
      final cut = '${File(backup).parent.path}/Cut.pbvault';
      File(cut).writeAsBytesSync(bytes.sublist(0, bytes.length - 10));
      await pick(tester, cut);
      await pumpUntil(tester, find.text(notWhole));
      expect(find.byKey(const ValueKey('restore-password')), findsNothing);

      // The whole one: a wrong password, then the right one typed
      // decomposed (it was made composed).
      await pick(tester, backup);
      await pumpUntil(tester, find.byKey(const ValueKey('restore-password')));
      await tester.enterText(
        find.byKey(const ValueKey('restore-password')),
        'not it at all',
      );
      await tester.tap(find.byKey(const ValueKey('restore-open')));
      await pumpUntil(tester, find.text(wrongForBackup));
      await tester.enterText(
        find.byKey(const ValueKey('restore-password')),
        decomposed,
      );
      await tester.tap(find.byKey(const ValueKey('restore-open')));
      await pumpUntil(tester, find.byKey(const ValueKey('restore-name')));
      expect(find.text('Home'), findsOneWidget);
      expect(find.text('2 items'), findsOneWidget);
      // Never seen here: the design's warning, word for word.
      expect(find.text(neverSeen), findsOneWidget);
      expect(find.byKey(const ValueKey('restore-replace')), findsNothing);

      // Restored as its own: open, shown, and listed as one made here is,
      // by the name the page showed, in the first color free.
      await tester.tap(find.byKey(const ValueKey('restore-own')));
      await pumpUntil(tester, find.byType(VaultScreen));
      keepOpen();
      final listed = (Core().accounts()['accounts'] as List).single as Map;
      final restored = listed['id'] as String;
      expect(
        (listed['local'], listed['name'], listed['tone'], listed['state']),
        (true, 'Home', 'sapphire', 'unlocked'),
      );
      expect(Core.account, restored);
      expect(names(), ['Bank', 'Mail']);
      expect(await held(tester), isFalse, reason: 'let go once restored');

      // Changed here since; then the same backup again, from Settings: both,
      // and Replace.
      await addLogin(tester, 'Since');
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await pickAndOpen(tester, backup, composed);
      expect(find.text('This vault is on this device already.'), findsOneWidget);
      expect(find.text('This backup: 2 items'), findsOneWidget);
      // The vault here by the name it has here, the backup's.
      expect(find.text('On this device, Home: 3 items'), findsOneWidget);
      expect(
        find.text('The vault on this device has 1 more save than this backup.'),
        findsOneWidget,
      );
      expect(find.text(neverSeen), findsNothing);
      expect(find.byKey(const ValueKey('restore-own')), findsNothing);
      // What Replace keeps (D45); the same master password, so nothing more.
      expect(find.text(replaceKeeps), findsOneWidget);
      expect(find.text(replaceOtherPassword), findsNothing);
      await tester.tap(find.byKey(const ValueKey('restore-replace')));
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(Core.account, restored);
      expect(names(), ['Bank', 'Mail']);
      expect((Core().accounts()['accounts'] as List), hasLength(1));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a new master password: its sentence first, the current one typed again, the new one checked by the core; then the vault opens only with the new one, and an older backup replaces it, keeping it under a name of its own and turning its PIN off (D45)',
    (tester) async {
      wide(tester);
      // The core's test store stands in for a device that can keep a PIN,
      // set before the core opens: its store is made then.
      Core().useDeviceSeal(true);
      addTearDown(() => Core().useDeviceSeal(false));
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      final old = await tester.runAsync(
        () => Core.localBackup(id, '$out/Old.pbvault'),
      );
      expect(old!.ok, isTrue, reason: old.error);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-change-password');
      await tester.pumpAndSettle();
      // The design's sentence, before any field.
      expect(find.text(oldBackupsSentence), findsOneWidget);
      final sentence = tester.getTopLeft(find.text(oldBackupsSentence)).dy;
      expect(
        tester.getTopLeft(find.byKey(const ValueKey('current-password'))).dy,
        greaterThan(sentence),
      );
      const newPassword = 'Hx7\$kTq2-Rn5!wBéz8mc';
      const newDecomposed = 'Hx7\$kTq2-Rn5!wBéz8mc';
      Future<void> type(String key, String text) async {
        await tester.enterText(find.byKey(ValueKey(key)), text);
        await tester.pump();
      }

      // The first half's checks, in the core's words.
      await type('current-password', decomposed);
      await type('new-password', 'Zr4#p');
      expect(find.text('Use at least 12 characters.'), findsOneWidget);
      await type('new-password', newPassword);
      await type('new-password-again', 'Hx7\$kTq2-Rn5!wBz8m');
      expect(find.text('The two master passwords don\'t match.'), findsOneWidget);
      // Typed again decomposed: the same.
      await type('new-password-again', newDecomposed);
      expect(find.text('The two master passwords don\'t match.'), findsNothing);
      // A wrong current one, in the core's words, under its field.
      await type('current-password', 'not it at all');
      await tester.tap(find.byKey(const ValueKey('new-password-change')));
      await pumpUntil(tester, find.text('That master password isn\'t right.'));
      // The current one typed decomposed (it was made composed).
      await type('current-password', decomposed);
      await type('new-password', newPassword);
      await type('new-password-again', newDecomposed);
      await tester.tap(find.byKey(const ValueKey('new-password-change')));
      await pumpUntil(tester, find.text('Changed the master password.'));
      // A backup is offered then.
      debugBackupPath = '$out/New.pbvault';
      await tester.tap(find.byKey(const ValueKey('new-password-save-backup')));
      await pumpUntil(tester, find.text('Saved a backup to New.pbvault.'));
      expect(File('$out/New.pbvault').readAsBytesSync(), vaultFile(dir, id));
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();

      // Locked, it opens only with the new one, typed decomposed.
      Core().lock(id);
      expect((await tester.runAsync(() => Core.localOpen(composed)))!.ok, isFalse);
      expect(
        (await tester.runAsync(() => Core.localOpen(newDecomposed)))!.ok,
        isTrue,
      );

      // A PIN for it, set with the new one.
      final pinned = await tester.runAsync(
        () => Core.setPin(newDecomposed, '2580'),
      );
      expect(pinned!.ok, isTrue, reason: pinned.error);
      expect(File('$dir/local/$id/pin.json').existsSync(), isTrue);
      final newer = vaultFile(dir, id);

      // The backup from before: shown beside it, with Replace, which keeps
      // the vault here under a name of its own and says what changes (D45).
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      await dismissMessages(tester);
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await pickAndOpen(tester, '$out/Old.pbvault', composed);
      expect(find.text('This vault is on this device already.'), findsOneWidget);
      expect(find.text(replaceKeeps), findsOneWidget);
      expect(find.text(replaceOtherPassword), findsOneWidget);
      expect(find.byKey(const ValueKey('restore-why')), findsNothing);
      expect(find.byKey(const ValueKey('restore-own')), findsNothing);
      expect(find.text('Keep both'), findsNothing);
      await tester.tap(find.byKey(const ValueKey('restore-replace')));
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(Core.account, id);
      expect(names(), ['Mail']);
      // The vault that was here, byte for byte, under a name of its own in
      // its folder; its PIN opened the newer master password, so it's off.
      final kept = [
        for (final file in Directory('$dir/local/$id').listSync())
          if (file.uri.pathSegments.last.startsWith('replaced-'))
            file.uri.pathSegments.last,
      ];
      expect(kept, hasLength(1));
      expect(File('$dir/local/$id/${kept.single}').readAsBytesSync(), newer);
      expect(File('$dir/local/$id/pin.json').existsSync(), isFalse);
      final status = await tester.runAsync(() => Core.pinStatus(id));
      expect(status!['status'], 'off');
      // It opens with the backup's master password now, typed decomposed.
      Core().lock(id);
      expect(
        (await tester.runAsync(() => Core.localOpen(newDecomposed)))!.ok,
        isFalse,
      );
      expect(
        (await tester.runAsync(() => Core.localOpen(decomposed)))!.ok,
        isTrue,
      );
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'restoring a sixth is refused in the core\'s words, at five accounts and vaults',
    (tester) async {
      wide(tester);
      final backup = await backupFromElsewhere(tester);
      openAccounts(more: 2);
      recordNetwork();
      await vaultWith(tester, name: 'Fifth');
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await pickAndOpen(tester, backup, composed);
      await tester.tap(find.byKey(const ValueKey('restore-own')));
      await pumpUntil(tester, find.text(sixth));
      expect(Core().accounts()['accounts'], hasLength(5));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'leaving the restore page at any step lets go of the backup, and a phone\'s picked copy is deleted once the core has read it, or as the page goes',
    (tester) async {
      wide(tester);
      final backup = await backupFromElsewhere(tester, firstStart: true);
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      Future<void> restorePage() async {
        await tester.tap(find.byKey(const ValueKey('first-restore')));
        await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      }

      Future<void> leave() async {
        await tester.tap(find.byKey(const ValueKey('restore-cancel')));
        await pumpUntil(tester, find.byKey(const ValueKey('first-restore')));
      }

      // Choosing, then left.
      await restorePage();
      await leave();
      expect(await held(tester), isFalse);
      // At its password, after a wrong one, then left.
      await restorePage();
      await pick(tester, backup);
      await pumpUntil(tester, find.byKey(const ValueKey('restore-password')));
      await tester.enterText(
        find.byKey(const ValueKey('restore-password')),
        'not it at all',
      );
      await tester.tap(find.byKey(const ValueKey('restore-open')));
      await pumpUntil(tester, find.text(wrongForBackup));
      await leave();
      expect(await held(tester), isFalse);
      // Opened and shown, then left: the core held it, and lets it go.
      await restorePage();
      await pickAndOpen(tester, backup, composed);
      expect(await held(tester), isTrue);
      await leave();
      expect(await held(tester), isFalse);
      expect(Core().accounts()['accounts'], isEmpty);

      // A phone: the picker's copy, deleted once the core has opened it,
      // once it isn't a vault, and as the page goes before that.
      tester.view.physicalSize = const Size(390, 844);
      final phone = PhoneStandIn(tester);
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      debugPickBackup = null;
      final copy = '${Directory.systemTemp.createTempSync('pb-picked-').path}/x';
      File(backup).copySync(copy);
      // Not a vault: its copy goes at once.
      final notVault = '${File(copy).parent.path}/not';
      File(notVault).writeAsStringSync('not a vault');
      phone.picks.add({'path': notVault, 'name': 'not.pbvault'});
      await restorePage();
      await tester.tap(find.byKey(const ValueKey('restore-choose')));
      await pumpUntil(tester, find.text('This file isn\'t a PassBundle vault.'));
      expect(phone.forgotten, 1);
      expect(phone.pickedWith.single['limit'], largestBackup);
      // Picked, then left at its password: the copy goes as the page does.
      phone.picks.add({'path': copy, 'name': 'Home.pbvault'});
      await tester.tap(find.byKey(const ValueKey('restore-choose')));
      await pumpUntil(tester, find.byKey(const ValueKey('restore-password')));
      expect(phone.forgotten, 1);
      await leave();
      expect(phone.forgotten, 2);
      // Picked and opened: the copy goes once the core has it, not later.
      phone.picks.add({'path': copy, 'name': 'Home.pbvault'});
      await restorePage();
      await tester.tap(find.byKey(const ValueKey('restore-choose')));
      await pumpUntil(tester, find.byKey(const ValueKey('restore-password')));
      await tester.enterText(
        find.byKey(const ValueKey('restore-password')),
        decomposed,
      );
      await tester.tap(find.byKey(const ValueKey('restore-open')));
      await pumpUntil(tester, find.byKey(const ValueKey('restore-name')));
      expect(phone.forgotten, 3);
      await leave();
      expect(phone.forgotten, 3);
      expect(await held(tester), isFalse);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'restoring is offered where this device allows local vaults, and its words take its place where it doesn\'t: the first screen, Settings, the page itself, and a damaged vault\'s lock screen',
    (tester) async {
      wide(tester);
      final dir = openEmpty(firstStart: true);
      const off =
          'Vaults that are only on this device are turned off here by an administrator.';
      await tester.pumpWidget(const PassBundleApp());
      expect(find.byKey(const ValueKey('first-restore')), findsOneWidget);
      Core().testManaged({'LocalVaults': 'off'});
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      expect(find.byKey(const ValueKey('first-restore')), findsNothing);
      expect(find.text(off), findsOneWidget);
      // The page, reached another way, says the same.
      await tester.pumpWidget(
        MaterialApp(home: RestoreScreen(onRestored: (_) {}, onCancel: () {})),
      );
      await tester.pump();
      expect(find.byKey(const ValueKey('restore-off')), findsOneWidget);
      expect(find.text(off), findsOneWidget);
      expect(find.byKey(const ValueKey('restore-choose')), findsNothing);

      // Settings, with a vault shown: off, with the words, then on.
      Core().testManaged(null);
      final id = await vaultWith(tester);
      Core().testManaged({'LocalVaults': 'off'});
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-restore');
      final restoreTile = tester.widget<ListTile>(
        find.byKey(const ValueKey('settings-restore')),
      );
      expect(restoreTile.enabled, isFalse);
      // Read-only, its master password can't be changed either; a backup
      // still can be.
      expect(
        tester
            .widget<ListTile>(
              find.byKey(const ValueKey('settings-change-password')),
            )
            .enabled,
        isFalse,
      );
      expect(
        tester
            .widget<ListTile>(find.byKey(const ValueKey('settings-backup')))
            .enabled,
        isTrue,
      );
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('settings-restore')),
          matching: find.text(off),
        ),
        findsOneWidget,
      );
      expect(find.byKey(const ValueKey('restore-choose')), findsNothing);
      Core().testManaged(null);
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await tester.tap(find.byKey(const ValueKey('restore-cancel')));
      await pumpUntil(tester, find.byType(VaultScreen));

      // A vault whose file isn't whole: its lock screen offers a restore
      // once the core says so, whatever password; off, its words instead.
      Core().lock(id);
      File('$dir/local/$id/vault').writeAsStringSync('damaged');
      await tester.pump(const Duration(seconds: 2));
      await pumpUntil(tester, find.text('Unlock Home'));
      expect(find.byKey(const ValueKey('local-restore')), findsNothing);
      await tester.enterText(
        find.byKey(const ValueKey('local-unlock-password')),
        composed,
      );
      await tester.tap(find.text('Unlock'));
      await pumpUntil(
        tester,
        find.text(
          'This vault\'s file is damaged or missing, and there\'s no earlier copy of it here. Restore a backup of it.',
        ),
      );
      expect(find.byKey(const ValueKey('local-restore')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('local-restore')));
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await tester.tap(find.byKey(const ValueKey('restore-cancel')));
      await pumpUntil(tester, find.text('Unlock Home'));
      // Off: the words in its place.
      Core().testManaged({'LocalVaults': 'off'});
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock Home'));
      await tester.enterText(
        find.byKey(const ValueKey('local-unlock-password')),
        composed,
      );
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.textContaining('damaged or missing'));
      expect(find.byKey(const ValueKey('read-only-words')), findsOneWidget);
      expect(find.byKey(const ValueKey('local-restore')), findsNothing);
    },
  );

  testWidgets(
    'asking where a new item goes offers an unlocked local vault, never a read-only one, and autofill\'s saving asks among accounts only',
    (tester) async {
      await tester.pumpWidget(const MaterialApp(home: Scaffold()));
      // Where the dialog opens from.
      BuildContext here() => tester.element(find.byType(Scaffold));
      AccountsMenu menu(List<Map<String, dynamic>> accounts) =>
          AccountsMenu.from(
            {'accounts': accounts, 'active': 'work'},
            onSwitch: (_) {},
            onAdd: () {},
            onSignOut: () {},
          );
      const work = {
        'id': 'work',
        'email': 'ana@example.test',
        'server': 'https://vault.example.test',
        'state': 'unlocked',
      };
      const home = {
        'id': 'home',
        'local': true,
        'name': 'Home',
        'state': 'unlocked',
      };
      // Where it goes, when nothing need be asked: a dialog that asks
      // fails here, rather than waiting for an answer.
      Future<String?> without(AccountsMenu menu, {bool withLocal = true}) async {
        String? chosen;
        var answered = false;
        unawaited(
          chooseAccount(here(), menu, withLocal: withLocal).then((id) {
            chosen = id;
            answered = true;
          }),
        );
        await tester.pumpAndSettle();
        expect(find.byType(SimpleDialog), findsNothing, reason: 'it asked');
        expect(answered, isTrue);
        return chosen;
      }

      // An account and a local vault: asked, the local vault among them.
      String? chosen;
      unawaited(
        chooseAccount(
          here(),
          menu([work, home]),
          withLocal: true,
        ).then((id) => chosen = id),
      );
      await tester.pumpAndSettle();
      expect(find.text('Save it in which account or vault?'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('choose-account-home')));
      await tester.pumpAndSettle();
      expect(chosen, 'home');
      // Read-only: not offered, so the account, without asking.
      expect(
        await without(
          menu([
            work,
            {...home, 'readOnlyWords': 'Can\'t be changed.'},
          ]),
        ),
        'work',
      );
      // Autofill's saving (no withLocal): accounts only, without asking.
      expect(await without(menu([work, home]), withLocal: false), 'work');
      // Only a local vault unlocked: there, without asking.
      expect(
        await without(
          menu([
            {...work, 'state': 'locked'},
            home,
          ]),
        ),
        'home',
      );
      expect(find.byType(SimpleDialog), findsNothing);
    },
  );

  testWidgets(
    'All accounts lists an account\'s items and a local vault\'s together, each opening in its own, and a new item there asks which account or vault, while in the vault\'s own items it doesn\'t (D33)',
    (tester) async {
      wide(tester);
      final [w, ...] = openAccounts();
      // The work account unlocked, through the core, then a local vault.
      final unlocked = await tester.runAsync(() => Core.unlock(samplePassword));
      expect(unlocked!.ok, isTrue, reason: unlocked.error);
      final home = await vaultWith(tester, items: ['Home mail']);
      recordNetwork();
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(Core.account, home);
      // In the local vault's own items, with the account unlocked too: a new
      // item is the vault's, without asking (D33).
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      expect(find.text('Save it in which account or vault?'), findsNothing);
      expect(find.text('What are you saving?'), findsOneWidget);
      expect(Core.account, home);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
      await tester.tap(await menuEntry(tester, 'All accounts'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(ItemRow, 'Home mail'), findsOneWidget);
      expect(find.widgetWithText(ItemRow, 'Example Mail'), findsOneWidget);
      expect(find.widgetWithText(AccountBadge, 'Home'), findsOneWidget);

      // A new item there: which account or vault, the local vault's with
      // "On this device only".
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      expect(find.text('Save it in which account or vault?'), findsOneWidget);
      expect(find.byKey(ValueKey('choose-account-$w')), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(ValueKey('choose-account-$home')),
          matching: find.text(onThisDeviceOnly),
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(ValueKey('choose-account-$home')));
      await pumpUntil(tester, find.text('What are you saving?'));
      expect(Core.account, home);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();

      // The account's item opens in the account (which tries to sync as
      // it opens, with nothing behind the sample).
      await tester.tap(find.widgetWithText(ItemRow, 'Example Mail'));
      await pumpUntil(tester, find.widgetWithText(OutlinedButton, 'Edit'));
      expect(Core.account, w);
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      // From there, the local vault's item opens in the local vault.
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(ItemRow, 'Home mail'));
      await pumpUntil(tester, find.byKey(ValueKey('vault $home')));
      await tester.pumpAndSettle();
      expect(Core.account, home);

      // With only the local vault unlocked, a new item goes there without
      // asking.
      Core().lock(w);
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      expect(find.text('Save it in which account or vault?'), findsNothing);
      expect(find.text('What are you saving?'), findsOneWidget);
      expect(Core.account, home);
      // Only the account's own sync went out (refused), to its own server:
      // nothing for the local vault, whose items were only read.
      expect(
        recorded().where((c) => c['host'] != 'vault.example.test'),
        isEmpty,
      );
    },
  );

  testWidgets(
    'a vault that doesn\'t open offers its newest earlier copy by its date beside restoring a backup; chosen, that copy is the vault, the damaged file kept, and it opens with its master password',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      // Made, then Mail, then Bank: the earlier copy has Mail.
      final id = await vaultWith(tester, items: ['Mail', 'Bank']);
      Core().lock(id);
      final folder = '$dir/local/$id';
      final damaged = damage('$folder/vault');
      final copy = File('$folder/previous-1');
      final copyBytes = copy.readAsBytesSync();
      final day = madeOn(copy.lastModifiedSync().toIso8601String());
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock Home'));
      final offered = find.byKey(const ValueKey('local-earlier-copy'));
      expect(offered, findsNothing);
      await tryToUnlock(tester, composed);
      await pumpUntil(tester, find.text(earlierCopyWords));
      // Beside "Restore a backup", by its date; nothing changed yet.
      expect(find.byKey(const ValueKey('local-restore')), findsOneWidget);
      expect(
        find.descendant(
          of: offered,
          matching: find.text('Open the copy from $day'),
        ),
        findsOneWidget,
      );
      expect(File('$folder/vault').readAsBytesSync(), damaged);
      expect(File('$folder/damaged-1').existsSync(), isFalse);
      // Chosen: the copy is the vault, and the damaged file is kept.
      await tester.tap(offered);
      await pumpUntil(
        tester,
        find.byKey(const ValueKey('local-earlier-copy-note')),
      );
      expect(
        find.text(
          'PassBundle put back the copy from $day. Changes made after it aren\'t in it. Type the master password to open it.',
        ),
        findsOneWidget,
      );
      expect(offered, findsNothing);
      expect(find.byKey(const ValueKey('local-restore')), findsNothing);
      expect(File('$folder/vault').readAsBytesSync(), copyBytes);
      expect(File('$folder/damaged-1').readAsBytesSync(), damaged);
      // It opens with its master password as usual, typed decomposed.
      await tryToUnlock(tester, decomposed);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(names(), ['Mail']);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'with no whole earlier copy none is offered, only restoring a backup',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      // Made, and never saved again: it has no earlier copy.
      final bare = await vaultWith(tester, name: 'Bare');
      Core().lock(bare);
      damage('$dir/local/$bare/vault');
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock Bare'));
      await tryToUnlock(tester, composed);
      await pumpUntil(tester, find.text(noEarlierCopy));
      expect(find.byKey(const ValueKey('local-earlier-copy')), findsNothing);
      expect(find.byKey(const ValueKey('local-restore')), findsOneWidget);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'where local vaults aren\'t allowed, a read-only vault that doesn\'t open still offers its earlier copy and puts it back, and restoring a backup isn\'t offered',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final home = await vaultWith(tester, items: ['Mail', 'Bank']);
      Core().lock(home);
      final folder = '$dir/local/$home';
      final damaged = damage('$folder/vault');
      final copyBytes = File('$folder/previous-1').readAsBytesSync();
      Core().testManaged({'LocalVaults': 'off'});
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.text('Unlock Home'));
      expect(find.byKey(const ValueKey('read-only-words')), findsOneWidget);
      await tryToUnlock(tester, composed);
      await pumpUntil(tester, find.text(earlierCopyWords));
      // The copy, since putting back an earlier save changes nothing in the
      // vault; no restore, which would.
      expect(find.byKey(const ValueKey('local-earlier-copy')), findsOneWidget);
      expect(find.byKey(const ValueKey('local-restore')), findsNothing);
      await tester.tap(find.byKey(const ValueKey('local-earlier-copy')));
      await pumpUntil(
        tester,
        find.byKey(const ValueKey('local-earlier-copy-note')),
      );
      expect(File('$folder/vault').readAsBytesSync(), copyBytes);
      expect(File('$folder/damaged-1').readAsBytesSync(), damaged);
      // It opens, read-only.
      await tryToUnlock(tester, decomposed);
      await pumpUntil(tester, find.byType(VaultScreen));
      expect(names(), ['Mail']);
      expect(find.byKey(const ValueKey('read-only')), findsOneWidget);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'the reminder says when the last backup was once the vault changed since and that backup is over 30 days old',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(
        tester,
        items: ['One', 'Two', 'Three', 'Four', 'Five'],
      );
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      final saved = await tester.runAsync(
        () => Core.localBackup(id, '$out/Home.pbvault'),
      );
      expect(saved!.ok, isTrue, reason: saved.error);
      // That backup 40 days ago: when it was is in local.json, in the
      // test's own folder.
      final list = File('$dir/local.json');
      final listed = jsonDecode(list.readAsStringSync()) as Map<String, dynamic>;
      final entry = (listed['vaults'] as List)
          .cast<Map<String, dynamic>>()
          .singleWhere((vault) => vault['id'] == id);
      final then = DateTime.now().subtract(const Duration(days: 40));
      (entry['lastBackup'] as Map)['at'] = then.millisecondsSinceEpoch;
      list.writeAsStringSync(jsonEncode(listed));
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      // Not changed since: no reminder, however old the backup.
      expect(find.byKey(const ValueKey('backup-reminder')), findsNothing);
      await addLogin(tester, 'Six');
      vaultChanged.value++;
      await pumpUntil(tester, find.byKey(const ValueKey('backup-reminder')));
      expect(
        find.text(
          'This vault has changed since its last backup, on ${madeOn(then.toIso8601String())}. Save a new one.',
        ),
        findsOneWidget,
      );
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a backup PassBundle couldn\'t note the time of (its list of vaults isn\'t a form it reads) is saved, and says Settings won\'t show it',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      // local.json, in the test's own folder, as something the core never
      // writes over.
      final list = File('$dir/local.json');
      list.writeAsStringSync('[]');
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      debugBackupPath = '$out/Home.pbvault';
      await tester.tap(await menuEntry(tester, 'Save a backup'));
      await pumpUntil(
        tester,
        find.text('Saved a backup to Home.pbvault. $notNoted'),
      );
      expect(File('$out/Home.pbvault').readAsBytesSync(), vaultFile(dir, id));
      expect(list.readAsStringSync(), '[]');
      expect(Core().localBackupStatus(id)['lastBackup'], isNull);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a phone\'s backup the picker kept, whose time PassBundle couldn\'t note, says Settings won\'t show it',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final phone = PhoneStandIn(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      final tile = find.byKey(const ValueKey('settings-backup'));
      await tester.scrollUntilVisible(
        tile,
        100,
        scrollable: find
            .descendant(
              of: find.byType(SettingsPage),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      // It stops once the row is built, which can be just below the screen,
      // and jumps to it: the next frame lays it out where it shows.
      await tester.pumpAndSettle();
      File('$dir/local.json').writeAsStringSync('[]');
      await tester.tap(tile);
      await pumpUntil(tester, find.text('$handedOnWords $notNoted'));
      expect(
        File(
          '${phone.exports.path}/${phone.handedOn.single}',
        ).readAsBytesSync(),
        vaultFile(dir, id),
      );
      expect(Core().localBackupStatus(id)['lastBackup'], isNull);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a new master password the disk didn\'t confirm says so in the core\'s words, is the one in use, and offers a backup',
    (tester) async {
      wide(tester);
      openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-change-password');
      await tester.pumpAndSettle();
      const newPassword = 'Hx7\$kTq2-Rn5!wBéz8mc';
      for (final (key, text) in [
        ('current-password', composed),
        ('new-password', newPassword),
        ('new-password-again', newPassword),
      ]) {
        await tester.enterText(find.byKey(ValueKey(key)), text);
        await tester.pump();
      }
      // The core's test hook: this vault's next save isn't confirmed.
      Core().testUnconfirmed(id);
      await tester.tap(find.byKey(const ValueKey('new-password-change')));
      await pumpUntil(tester, find.byKey(const ValueKey('new-password-done')));
      expect(find.text(newPasswordNotConfirmed), findsOneWidget);
      expect(find.text('Changed the master password.'), findsNothing);
      expect(find.text(oldBackupsSentence), findsOneWidget);
      expect(
        find.byKey(const ValueKey('new-password-save-backup')),
        findsOneWidget,
      );
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();
      // In use: locked, it opens with the new one, not the old one.
      Core().lock(id);
      expect(
        (await tester.runAsync(() => Core.localOpen(composed)))!.ok,
        isFalse,
      );
      expect(
        (await tester.runAsync(() => Core.localOpen(newPassword)))!.ok,
        isTrue,
      );
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a computer\'s save dialog is told it\'s for a backup, not an export',
    (tester) async {
      wide(tester);
      final dir = openEmpty();
      recordNetwork();
      final id = await vaultWith(tester, items: ['Mail']);
      final out = Directory.systemTemp.createTempSync('pb-backups-').path;
      final asked = dialogsStoodIn(tester, saveTo: '$out/Chosen.pbvault');
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.tap(await menuEntry(tester, 'Save a backup'));
      await pumpUntil(tester, find.text('Saved a backup to Chosen.pbvault.'));
      final save = Map<String, dynamic>.from(
        asked.singleWhere((c) => c.method == 'saveFile').arguments as Map,
      );
      expect(save['backup'], isTrue);
      expect(save['name'], startsWith('Home backup '));
      expect(File('$out/Chosen.pbvault').readAsBytesSync(), vaultFile(dir, id));
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a computer\'s save dialog for the sheet is told it\'s for the sheet, not an export',
    (tester) async {
      wide(tester);
      openEmpty();
      recordNetwork();
      await vaultWith(tester);
      final out = Directory.systemTemp.createTempSync('pb-sheet-').path;
      final asked = dialogsStoodIn(tester, saveTo: '$out/Chosen.pdf');
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tester.tap(await menuEntry(tester, 'Save the sheet'));
      await pumpUntil(tester, find.text('Saved the sheet to Chosen.pdf.'));
      final save = Map<String, dynamic>.from(
        asked.singleWhere((c) => c.method == 'saveFile').arguments as Map,
      );
      expect(save, {'name': 'PassBundle sheet.pdf', 'sheet': true});
      expect(File('$out/Chosen.pdf').existsSync(), isTrue);
      expect(recorded(), isEmpty);
    },
  );

  testWidgets(
    'a computer\'s open dialog is told it\'s for a backup to restore, not an import',
    (tester) async {
      wide(tester);
      openEmpty();
      recordNetwork();
      await vaultWith(tester, items: ['Mail']);
      final asked = dialogsStoodIn(tester);
      await tester.pumpWidget(const PassBundleApp());
      await pumpUntil(tester, find.byType(VaultScreen));
      await tapInSettings(tester, 'settings-restore');
      await pumpUntil(tester, find.byKey(const ValueKey('restore-choose')));
      await tester.tap(find.byKey(const ValueKey('restore-choose')));
      await waitFor(tester, () => asked.any((c) => c.method == 'pickFile'));
      expect(
        Map<String, dynamic>.from(
          asked.singleWhere((c) => c.method == 'pickFile').arguments as Map,
        ),
        {'limit': largestBackup, 'restore': true},
      );
      expect(recorded(), isEmpty);
    },
  );
}
