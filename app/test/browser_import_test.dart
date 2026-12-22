// Importing from this computer's browsers (browser_import.dart), through the
// real core (PB_CORE_LIB, built with its test hooks) and made-up browser
// profiles with known fake passwords in a throwaway folder (the core's
// pb_test_browsers), never the real ones: a core with test hooks looks at no
// others. Signed in to a stand-in for the server on this computer that
// keeps what it's sent, so every request can be checked for plain text.
//
// The made-up computer (core/src/browser_import.rs, `make_sample`): Chrome's
// default profile "Person 1" (signed in to nothing), "Work" (signed in with
// the account's email, and Chrome syncs its password saving with it), and
// "Home" (another account), and Firefox's default profile, with a Primary
// Password the core made up for the test.
//
// In a work account (`work`), the sample's organization, Contoso, keeps
// items out of Personal and the person is a member there, with its shared
// folder as their own (DESIGN.md, "Work and personal"): the import sorts.
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';

import 'support.dart';

const email = 'ana.lopez@example.test';

/// The stand-in server, in an isolate of its own: signing in (the sample
/// vault's keys), the sample vault's sync with what's been imported, and new
/// folders and imports, each request logged to the file it's given.
Future<void> _standIn(List<Object> args) async {
  final (port, log) = (args[0] as SendPort, File(args[1] as String));
  final sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final work = args[2] as String;
  final company = args[3] as bool;
  // The sample's organization keeps items out of Personal: with `company`,
  // its person owns it, so it doesn't bind them, but a company is involved;
  // with `work`, they're a member it binds.
  if (work.isNotEmpty || company) {
    final organizations = (sync['profile'] as Map)['organizations'] as List;
    final contoso = organizations.first as Map;
    if (work.isNotEmpty) contoso['type'] = 2;
    sync['policies'] = [
      {
        'id': 'p1',
        'organizationId': contoso['id'],
        'type': 5,
        'enabled': true,
        'data': null,
      },
    ];
    if (work == 'ownFolder') {
      final folder = (sync['collections'] as List).first as Map;
      folder['type'] = 1;
      folder['defaultUserCollectionEmail'] = null;
    }
  }
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  port.send(server.port);
  var made = 0;
  await for (final request in server) {
    final body = await utf8.decoder.bind(request).join();
    final path = request.uri.path;
    log.writeAsStringSync(
      '${request.method} $path $body\n',
      mode: FileMode.append,
      flush: true,
    );
    final response = request.response..headers.contentType = ContentType.json;
    if (path == '/identity/accounts/prelogin') {
      response.write(jsonEncode({'kdf': 0, 'kdfIterations': 600000}));
    } else if (path == '/identity/connect/token') {
      response.write(
        jsonEncode({
          'access_token': 'a.b.c',
          'refresh_token': 'refresh',
          'expires_in': 3600,
          'token_type': 'Bearer',
          'Key': sync['profile']['key'],
          'PrivateKey': sync['profile']['privateKey'],
          'Kdf': 0,
          'KdfIterations': 600000,
        }),
      );
    } else if (path == '/api/sync') {
      response.write(jsonEncode(sync));
    } else if (path == '/api/folders' && request.method == 'POST') {
      made++;
      final folder = {
        'id': 'f0000000-0000-4000-8000-${'$made'.padLeft(12, '0')}',
        'name': (jsonDecode(body) as Map)['name'],
        'object': 'folder',
        'revisionDate': '2026-11-09T10:00:00.000Z',
      };
      (sync['folders'] as List).add(folder);
      response.write(jsonEncode(folder));
    } else if (path == '/api/ciphers/import') {
      final import = jsonDecode(body) as Map<String, dynamic>;
      final folderOf = {
        for (final r in (import['folderRelationships'] as List).cast<Map>())
          r['key'] as int: r['value'] as int,
      };
      final ciphers = (import['ciphers'] as List).cast<Map<String, dynamic>>();
      for (var i = 0; i < ciphers.length; i++) {
        made++;
        final folder = folderOf[i];
        (sync['ciphers'] as List).add({
          ...ciphers[i],
          'id': 'c0000000-0000-4000-8000-${'$made'.padLeft(12, '0')}',
          'object': 'cipherDetails',
          'edit': true,
          'viewPassword': true,
          'revisionDate': '2026-11-09T10:00:00.000Z',
          'folderId': folder == null
              ? null
              : (import['folders'] as List)[folder]['id'],
        });
      }
    } else if (path == '/api/ciphers/import-organization') {
      final import = jsonDecode(body) as Map<String, dynamic>;
      final organization = request.uri.queryParameters['organizationId'];
      final collection = ((import['collections'] as List).first as Map)['id'];
      for (final cipher
          in (import['ciphers'] as List).cast<Map<String, dynamic>>()) {
        made++;
        (sync['ciphers'] as List).add({
          ...cipher,
          'id': 'c0000000-0000-4000-8000-${'$made'.padLeft(12, '0')}',
          'organizationId': organization,
          'collectionIds': [collection],
          'object': 'cipherDetails',
          'edit': true,
          'viewPassword': true,
          'revisionDate': '2026-11-09T10:00:00.000Z',
        });
      }
    } else if (path == '/api/keykeeper/ciphers/sorted') {
      response.write(jsonEncode({'marked': (jsonDecode(body) as Map)['ids']}));
    } else {
      response.statusCode = 404;
    }
    await response.close();
  }
}

/// Signs in to the stand-in with the sample vault's email and master
/// password; answers what it was sent so far, as one text.
///
/// [work] makes it a work account: "member" (no own folder yet) or
/// "ownFolder". [company] has a company involved that doesn't bind them.
Future<String Function()> signIn(
  WidgetTester tester, {
  String work = '',
  bool company = false,
}) async {
  final log = File(
    '${Directory.systemTemp.createTempSync('pb-browser-import-').path}/sent.txt',
  );
  final (standIn, port) = (await tester.runAsync(() async {
    final ports = ReceivePort();
    final standIn = await Isolate.spawn(_standIn, [
      ports.sendPort,
      log.path,
      work,
      company,
    ]);
    return (standIn, await ports.first as int);
  }))!;
  addTearDown(standIn.kill);
  await tester.pumpWidget(const PassBundleApp());
  await tester.tap(find.text('Self-hosted?'));
  await tester.pump();
  await tester.enterText(
    find.widgetWithText(TextField, 'Server'),
    'http://127.0.0.1:$port',
  );
  await tester.enterText(find.widgetWithText(TextField, 'Email'), email);
  await tester.enterText(
    find.widgetWithText(TextField, 'Master password'),
    samplePassword,
  );
  await tester.tap(find.text('Sign in'));
  return () => log.existsSync() ? log.readAsStringSync() : '';
}

/// Whether a profile's box is checked, by its name.
bool checked(WidgetTester tester, String name) => tester
    .widget<CheckboxListTile>(
      find.ancestor(
        of: find.text(name),
        matching: find.byType(CheckboxListTile),
      ),
    )
    .value!;

void main() {
  setUpAll(loadFonts);
  late String root;
  setUp(() {
    root = Directory.systemTemp.createTempSync('pb-browsers-').path;
  });
  tearDown(() {
    Core().testBrowsers('');
    // What this test read isn't the next one's.
    Core().testBrowsersRead();
    Directory(root).deleteSync(recursive: true);
  });

  testWidgets(
    'offered once after signing in: every profile chosen with no company involved, only the ones left checked read, a Primary Password used once, everything encrypted before it\'s sent, and password saving turned off where that stays on this computer',
    (tester) async {
      // Tall enough for the whole menu, Send too.
      tester.view.physicalSize = const Size(1280, 1080);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openEmpty();
      final core = Core();
      final primary = core.testBrowsers(root, platform: 'linux', email: email);
      final sent = await signIn(tester);

      await pumpUntil(tester, find.text('Import from your browsers'));
      // Then the profiles, found away from the screen.
      await pumpUntil(tester, find.text('Not now'));
      // Every profile, which is which, and all of them chosen, said once.
      // Each browser by the name people call it.
      expect(find.text('Chrome'), findsOneWidget);
      expect(find.text('Firefox'), findsOneWidget);
      expect(find.text('Google Chrome'), findsNothing);
      expect(
        find.text(
          'PassBundle chose every profile, so all your passwords come in. Uncheck any you don\'t want: it reads nothing until you choose Import.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('Signed in as $email'), findsOneWidget);
      expect(
        find.textContaining('Signed in as ana.home@mail.example.test'),
        findsOneWidget,
      );
      expect(find.textContaining('Chosen:'), findsNothing);
      expect(find.textContaining('work'), findsNothing);
      // Firefox's own name for its default profile reads as "Default".
      for (final name in ['Person 1', 'Work', 'Home', 'Default']) {
        expect(checked(tester, name), isTrue, reason: name);
      }
      expect(find.text('default-release'), findsNothing);
      // The person leaves two out.
      for (final name in ['Person 1', 'Home']) {
        await tester.tap(find.text(name));
        await tester.pump();
        expect(checked(tester, name), isFalse, reason: name);
      }
      // Nothing is read before Import.
      expect(core.testBrowsersRead(), isEmpty);

      await tester.tap(find.widgetWithText(FilledButton, 'Import'));
      // Chrome's Work profile is read; Firefox's asks for its Primary Password.
      await pumpUntil(tester, find.text('Firefox\'s Primary Password'));
      await tester.enterText(
        find.byKey(const ValueKey('primary password')),
        'not-the-primary-password',
      );
      await tester.tap(find.text('Continue'));
      await pumpUntil(
        tester,
        find.text('That isn\'t this profile\'s Primary Password.'),
      );
      await tester.enterText(
        find.byKey(const ValueKey('primary password')),
        primary,
      );
      await tester.tap(find.text('Continue'));
      await pumpUntil(tester, find.text('Imported from your browsers'));

      // The Work profile's mail login has another password than the vault's
      // "Example Mail", so it's in the folder to compare.
      expect(find.text('2 new passwords are in your vault.'), findsOneWidget);
      // The one to compare is besides the new ones, never among them.
      expect(
        find.text(
          '1 more has a different password from a login you already have, so it\'s in "Check these: from Google Chrome" for you to compare.',
        ),
        findsOneWidget,
      );
      expect(find.text('Chrome: Work'), findsOneWidget);
      expect(find.text('Firefox: Default'), findsOneWidget);
      // Firefox's is off; Chrome's Work profile follows its account, which
      // PassBundle never changes, so it doesn't say it's off.
      expect(
        find.text('1 saved password. Password saving is off now.'),
        findsOneWidget,
      );
      expect(
        find.text(
          '2 saved passwords. PassBundle didn\'t turn off password saving here, because the change could reach your other computers through your Google account. To turn it off on this computer only, open PassBundle\'s extension in Chrome, go to Settings, then Autofill, and choose Make PassBundle your default password manager. Turning it off in Chrome\'s own settings can reach your other computers too.',
        ),
        findsOneWidget,
      );
      expect(find.text('Turn off'), findsNothing);

      // Only the profiles left checked were read (Firefox's each time it was
      // asked: without, with the wrong, and with the right Primary
      // Password), and none of what they hold went to the server as it is;
      // nor did the Primary Password.
      final read = core.testBrowsersRead();
      expect(read, hasLength(4), reason: '$read');
      expect(read.where((id) => id.endsWith('/Profile 1')), hasLength(1));
      expect(read.where((id) => id.startsWith('firefox:')), hasLength(3));
      final everything = sent();
      expect(everything, contains('POST /api/ciphers/import'));
      for (final plain in [
        'work-mail-password-2',
        'work-crm-password-3',
        'firefox-password-5',
        'personal-password-4',
        'person-one-password-1',
        'crm.example.test',
        'Check these',
        primary,
      ]) {
        expect(everything, isNot(contains(plain)), reason: plain);
      }

      await tester.tap(find.text('Done'));
      await pumpUntil(tester, find.text('crm.example.test'));
      expect(find.text('wiki.example.test'), findsOneWidget);

      // Offered once: locked and unlocked again, it isn't; it's in the menu.
      await tester.tap(find.text('Lock'));
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('crm.example.test'));
      expect(await tester.runAsync(Core.browserImportOffer), isFalse);
      expect(find.text('Import from your browsers'), findsNothing);
      await tester.tap(await menuEntry(tester, 'Import from browsers'));
      await pumpUntil(tester, find.text('Import from your browsers'));
      // Then the profiles, found away from the screen.
      await pumpUntil(tester, find.text('Not now'));
      await tester.tap(find.text('Not now'));
      await tester.pumpAndSettle();
      expect(core.testBrowsersRead(), isEmpty);
    },
  );

  testWidgets(
    'with a company involved, the profiles for work are chosen, each with why, and a personal one isn\'t; and a company\'s policy on password saving is said and followed',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 1080);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openEmpty();
      final core = Core();
      final primary = core.testBrowsers(root, platform: 'linux', email: email);
      // The company's policies on this made-up computer: Chrome's password
      // saving off, and Firefox's kept on.
      for (final (path, policies) in [
        (
          'etc/opt/chrome/policies/managed/company.json',
          {'PasswordManagerEnabled': false},
        ),
        (
          'etc/firefox/policies/policies.json',
          {
            'policies': {'OfferToSaveLogins': true},
          },
        ),
      ]) {
        File('$root/$path')
          ..createSync(recursive: true)
          ..writeAsStringSync(jsonEncode(policies));
      }
      await signIn(tester, company: true);
      await pumpUntil(tester, find.text('Import from your browsers'));
      await pumpUntil(tester, find.text('Not now'));
      for (final why in [
        'Chosen: your PassBundle email',
        'Chosen: the default profile',
        'Another account, so it\'s not chosen',
        'PassBundle chose the profiles below for you.',
      ]) {
        expect(find.textContaining(why), findsOneWidget, reason: why);
      }
      expect(checked(tester, 'Work'), isTrue);
      expect(checked(tester, 'Person 1'), isFalse);
      expect(checked(tester, 'Home'), isFalse);
      expect(checked(tester, 'Default'), isTrue);

      await tester.tap(find.widgetWithText(FilledButton, 'Import'));
      await pumpUntil(tester, find.text('Firefox\'s Primary Password'));
      await tester.enterText(
        find.byKey(const ValueKey('primary password')),
        primary,
      );
      await tester.tap(find.text('Continue'));
      await pumpUntil(tester, find.text('Imported from your browsers'));
      expect(
        find.text(
          '2 saved passwords. Your company already turned off password saving here.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          '1 saved password. Your company keeps password saving on here, so PassBundle can\'t turn it off.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('Password saving is off now.'), findsNothing);
      // Only the ones for work were read (Firefox's without its Primary
      // Password, then with it).
      final read = core.testBrowsersRead();
      expect(read, hasLength(3), reason: '$read');
      expect(read.where((id) => id.endsWith('/Profile 1')), hasLength(1));
      expect(read.where((id) => id.startsWith('firefox:')), hasLength(2));
    },
  );

  testWidgets(
    'Not now reads nothing, and a browser that keeps its passwords to itself goes to its own Export, said in plain words',
    (tester) async {
      // Tall enough for the whole menu, Send too.
      tester.view.physicalSize = const Size(1280, 1080);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openEmpty();
      final core = Core();
      // A Windows computer's layout: Edge's passwords there only Edge opens.
      core.testBrowsers(root, platform: 'windows', email: email);
      await signIn(tester);
      await pumpUntil(tester, find.text('Import from your browsers'));
      // Then the profiles, found away from the screen.
      await pumpUntil(tester, find.text('Not now'));
      await tester.tap(find.text('Not now'));
      await tester.pumpAndSettle();
      expect(core.testBrowsersRead(), isEmpty);

      await tester.tap(await menuEntry(tester, 'Import from browsers'));
      await pumpUntil(tester, find.text('Import from your browsers'));
      // Then the profiles, found away from the screen.
      await pumpUntil(tester, find.text('Not now'));
      expect(find.text('Edge'), findsOneWidget);
      // Only Edge's default profile: nothing else to read.
      for (final name in ['Person 1', 'Work', 'Home', 'Default']) {
        await tester.tap(find.text(name));
      }
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Import'));
      // Nothing was: the title doesn't say it was.
      await pumpUntil(tester, find.text('Nothing was imported.'));
      expect(find.text('Imported from your browsers'), findsNothing);
      expect(find.text('Import from your browsers'), findsOneWidget);
      expect(
        find.text(
          'Edge protects its passwords on this computer so that only Edge can read them, and PassBundle doesn\'t get around that. Export them from Edge instead.',
        ),
        findsOneWidget,
      );
      expect(find.text('Import with its own Export'), findsOneWidget);
      expect(find.text('Nothing was imported.'), findsOneWidget);

      // Its own Export, then that file imported here, with Edge chosen and
      // the steps to export from it.
      await tester.tap(find.text('Import with its own Export'));
      await tester.pumpAndSettle();
      expect(find.text('Export from Microsoft Edge'), findsOneWidget);
      expect(find.byKey(const ValueKey('import-choose-file')), findsOneWidget);
    },
  );

  testWidgets(
    'in a work account it sorts: work logins to My items, the rest on one review, and the last screen says where each went',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 1080);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openEmpty();
      final core = Core();
      core.testBrowsers(root, platform: 'linux', email: email);
      final sent = await signIn(tester, work: 'ownFolder');
      await pumpUntil(tester, find.text('Import from your browsers'));
      await pumpUntil(tester, find.text('Not now'));
      // Chrome's Work profile and its default, not Firefox's.
      await tester.tap(find.text('Person 1'));
      await tester.tap(find.text('Default'));
      await tester.pump();
      expect(checked(tester, 'Person 1'), isTrue);
      expect(checked(tester, 'Default'), isFalse);
      await tester.tap(find.widgetWithText(FilledButton, 'Import'));

      // The forum login: nothing says which, so it's asked about,
      // starting at Skip; with no personal account here, there's no
      // Personal to choose. Nothing is saved yet.
      await pumpUntil(tester, find.text('Work or personal?'));
      expect(
        find.text(
          'PassBundle couldn\'t tell where these go. Check each one, then choose Import.',
        ),
        findsOneWidget,
      );
      expect(find.text('forum.example.org'), findsOneWidget);
      expect(find.text('someone'), findsOneWidget);
      final choices = find.byType(SegmentedButton<String>);
      expect(
        find.descendant(of: choices, matching: find.text('Personal')),
        findsNothing,
      );
      expect(
        tester
            .widget<SegmentedButton<String>>(
              find.byType(SegmentedButton<String>),
            )
            .selected,
        {'skip'},
      );
      expect(sent(), isNot(contains('/api/ciphers/import')));
      await tester.tap(
        find.descendant(of: choices, matching: find.text('Work')),
      );
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Import'));

      await pumpUntil(tester, find.text('Imported from your browsers'));
      // Chrome's mail login (another password than the vault's "Example
      // Mail"), crm, intranet, and the forum, all in the own folder.
      expect(find.text('4 went to My items in Contoso.'), findsOneWidget);
      expect(
        find.text(
          '1 differs from a login you already have: compare them in My items.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('went to your personal account'), findsNothing);
      expect(find.textContaining('weren\'t imported'), findsNothing);

      // Into the organization, under its key; nothing to Personal; marked
      // sorted; nothing as it was.
      final everything = sent();
      expect(everything, contains('POST /api/ciphers/import-organization'));
      expect(everything, isNot(contains('POST /api/ciphers/import {')));
      expect(everything, contains('POST /api/keykeeper/ciphers/sorted'));
      for (final plain in [
        'work-mail-password-2',
        'work-crm-password-3',
        'person-one-password-1',
        'forum-password-7',
        'forum.example.org',
      ]) {
        expect(everything, isNot(contains(plain)), reason: plain);
      }
    },
  );

  testWidgets(
    'in a work account whose own folder isn\'t made yet, it says so and reads nothing',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 1080);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openEmpty();
      final core = Core();
      core.testBrowsers(root, platform: 'linux', email: email);
      await signIn(tester, work: 'member');
      await pumpUntil(tester, find.text('Import from your browsers'));
      await pumpUntil(
        tester,
        find.text(
          'Your folder in Contoso isn\'t ready yet. It\'s made the next time an owner or admin has PassBundle open. Try again later.',
        ),
      );
      expect(find.widgetWithText(FilledButton, 'Import'), findsNothing);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      expect(core.testBrowsersRead(), isEmpty);
    },
  );
}
