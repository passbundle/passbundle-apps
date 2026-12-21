// Deleting the account from Settings (delete_account.dart; meta DESIGN.md,
// "Deleting an account (R6, decided)", "In our apps"), through the real core
// to a stand-in for PassBundle's server on this computer: the dialog says
// what goes and that it can't be undone, and waits for the master password;
// a wrong one is said and nothing is sent; while the server keeps the
// account for an organization's only owner, the dialog names the
// organization and opens the web vault, and nothing changes; offline,
// nothing changes either; once it's deleted, the sign-in screen shows, with
// nothing of the account left on this device. On a phone the same is in
// Settings' Accounts group. The core's own tests (core/tests/delete_account.rs,
// core/tests/server.rs) have the rest.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/delete_account.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/sign_in.dart';
import 'package:passbundle/theme.dart';

import 'support.dart';

/// A stand-in for PassBundle's server: the sample vault's account, deleted
/// on `DELETE /api/accounts` unless it [keeps] it, as the server does for an
/// organization's only owner. [deletes] has each delete's body.
class StandIn {
  StandIn._(this._server);

  final HttpServer _server;
  final deletes = <Map<String, dynamic>>[];
  bool keeps = false;
  bool _stopped = false;
  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  String get url => 'http://127.0.0.1:${_server.port}';

  static Future<StandIn> start(WidgetTester tester) async {
    final standIn = (await tester.runAsync(() async {
      final made = StandIn._(
        await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
      );
      made._server.listen(made._answer);
      return made;
    }))!;
    addTearDown(() => tester.runAsync(standIn.stop));
    return standIn;
  }

  /// Gone, as a server that can't be reached.
  Future<void> stop() async {
    if (_stopped) return;
    _stopped = true;
    await _server.close(force: true);
  }

  Future<void> _answer(HttpRequest request) async {
    final path = request.uri.path;
    final body = await utf8.decodeStream(request);
    void json(int status, Object? value) {
      request.response.statusCode = status;
      request.response.headers.contentType = ContentType.json;
      if (value != null) request.response.write(jsonEncode(value));
    }

    switch (path) {
      case '/api/config':
        json(200, {'version': '2026.6.0'});
      case '/identity/accounts/prelogin':
        json(200, {
          'kdf': 0,
          'kdfIterations': 600000,
          'kdfMemory': null,
          'kdfParallelism': null,
        });
      case '/identity/connect/token':
        json(200, {
          'access_token': 'a.b.c',
          'expires_in': 3600,
          'refresh_token': 'refresh',
          'token_type': 'Bearer',
          'Key': (sync['profile'] as Map)['key'],
        });
      case '/api/sync':
        json(200, sync);
      case '/api/accounts' when request.method == 'DELETE':
        deletes.add(jsonDecode(body) as Map<String, dynamic>);
        if (keeps) {
          json(400, {'message': 'Can\'t delete last owner', 'object': 'error'});
        } else {
          json(200, null);
        }
      default:
        json(404, null);
    }
    await request.response.close();
  }
}

/// The browser, stood in for: the addresses it was asked to open.
List<String> browser() {
  final opened = <String>[];
  Core.debugOpenWebsite = (url) async {
    opened.add(url);
    return true;
  };
  addTearDown(() => Core.debugOpenWebsite = null);
  return opened;
}

void main() {
  setUpAll(loadFonts);

  const computer = Size(1280, 1100);
  const phone = Size(390, 844);

  /// Signed in to a stand-in for the server at [size], with the vault's
  /// first sync in. The app's folder.
  Future<(StandIn, String)> signIn(
    WidgetTester tester, {
    Size size = computer,
  }) async {
    final standIn = await StandIn.start(tester);
    final dir = openEmpty();
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(const PassBundleApp());
    await tester.tap(find.text('Self-hosted?'));
    await tester.pump();
    await tester.enterText(
      find.widgetWithText(TextField, 'Server'),
      standIn.url,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Email'),
      'ana.lopez@example.test',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password'),
      samplePassword,
    );
    await tester.tap(find.text('Sign in'));
    await pumpUntil(tester, find.text('Example Mail'));
    await pumpUntil(tester, find.byTooltip('Sync'));
    return (standIn, dir);
  }

  /// Settings, on a computer, scrolled to Delete account.
  Future<void> openSettings(WidgetTester tester) async {
    await tester.tap(find.byTooltip('Settings'));
    await tester.pump();
    // Its Unlock group waits on the desktop agent (a real call): a spinner
    // until it answers, which the test's own clock never lets settle.
    await pumpUntil(tester, find.text('Lock after'));
    await pumpUntilGone(tester, find.byKey(const ValueKey('unlock-loading')));
    await tester.pump(const Duration(milliseconds: 400));
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('settings-delete-account')),
      100,
      scrollable: find
          .descendant(
            of: find.byType(SettingsDialog),
            matching: find.byType(Scrollable),
          )
          .first,
    );
    await tester.pumpAndSettle();
  }

  Future<void> typePassword(WidgetTester tester, String password) async {
    await tester.enterText(
      find.byKey(const ValueKey('delete-account-password')),
      password,
    );
    await tester.pump();
  }

  final confirm = find.byKey(const ValueKey('delete-account-confirm'));

  bool mayDelete(WidgetTester tester) =>
      tester.widget<FilledButton>(confirm).onPressed != null;

  testWidgets(
    'on a computer, Delete account says what goes, a wrong master password is said on the device, an only owner is told what to do, and once it\'s deleted nothing of it is left here',
    (tester) async {
      final opened = browser();
      final (standIn, dir) = await signIn(tester);
      final id = Core.account;
      expect(Directory('$dir/accounts/$id').existsSync(), isTrue);
      await openSettings(tester);
      // Under the account, after signing out of it.
      expect(
        tester
            .getTopLeft(find.byKey(const ValueKey('settings-delete-account')))
            .dy,
        greaterThan(
          tester.getTopLeft(find.byKey(const ValueKey('settings-sign-out'))).dy,
        ),
      );

      await tester.tap(find.byKey(const ValueKey('settings-delete-account')));
      await tester.pumpAndSettle();
      expect(find.text('Delete your account?'), findsOneWidget);
      final host = Uri.parse(standIn.url).host;
      expect(
        find.text(
          'This deletes ana.lopez@example.test on $host, and everything '
          'that\'s yours in it: every item, attachment, and Send. Items in '
          'an organization\'s shared folders stay with the organization.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          'If you own an organization, first make someone else an owner of '
          'it, or delete it, in the web vault.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('It can\'t be undone.'), findsOneWidget);
      // Not until the master password is typed.
      expect(mayDelete(tester), isFalse);

      // A wrong one: said, and nothing sent.
      await typePassword(tester, 'not it at all');
      expect(mayDelete(tester), isTrue);
      await tester.tap(confirm);
      await pumpUntil(tester, find.text('That master password isn\'t right.'));
      expect(standIn.deletes, isEmpty);

      // The only owner of Contoso: the server keeps it, the dialog says what
      // to do, and the web vault is a tap away. Nothing changes here.
      standIn.keeps = true;
      await typePassword(tester, samplePassword);
      await tester.tap(confirm);
      await pumpUntil(
        tester,
        find.textContaining('because you\'re the only owner of Contoso.'),
      );
      expect(standIn.deletes, hasLength(1));
      await tester.tap(find.byKey(const ValueKey('delete-account-web-vault')));
      await tester.pump();
      expect(opened, ['${standIn.url}/#/vault']);
      expect(Core().accounts()['accounts'], hasLength(1));
      expect(Directory('$dir/accounts/$id').existsSync(), isTrue);

      // Deleted: the sign-in screen, with no account here, nothing of its
      // folder, and no email to fill in.
      standIn.keeps = false;
      await typePassword(tester, samplePassword);
      await tester.tap(confirm);
      await pumpUntil(tester, find.byType(SignInScreen));
      await tester.pumpAndSettle();
      expect(find.byType(DeleteAccountDialog), findsNothing);
      expect(standIn.deletes, hasLength(2));
      final hash = standIn.deletes.last['masterPasswordHash'];
      expect(hash, isA<String>());
      expect(hash, isNot(contains(samplePassword)));
      expect(Core().accounts()['accounts'], isEmpty);
      expect(Core.account, '');
      expect(Directory('$dir/accounts/$id').existsSync(), isFalse);
      expect(Core().state()['email'], isNull);
    },
  );

  testWidgets('offline, nothing changes, and the dialog says why', (
    tester,
  ) async {
    final (standIn, dir) = await signIn(tester);
    final id = Core.account;
    await openSettings(tester);
    await tester.tap(find.byKey(const ValueKey('settings-delete-account')));
    await tester.pumpAndSettle();

    await tester.runAsync(standIn.stop);
    await typePassword(tester, samplePassword);
    await tester.tap(confirm);
    await pumpUntil(
      tester,
      find.textContaining('Check that this device is online'),
    );
    expect(
      find.byKey(const ValueKey('delete-account-web-vault')),
      findsNothing,
    );
    expect(Core().accounts()['accounts'], hasLength(1));
    expect(Core.account, id);
    expect(Directory('$dir/accounts/$id').existsSync(), isTrue);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(DeleteAccountDialog), findsNothing);
    expect(find.byType(SettingsDialog), findsOneWidget);
  });

  testWidgets(
    'on a phone, Delete account is in Settings\' Accounts group, and deleting the only account shows the sign-in screen',
    (tester) async {
      PhoneStandIn(tester, status: 'unavailable');
      final (standIn, dir) = await signIn(tester, size: phone);
      final id = Core.account;
      await tester.tap(
        find.descendant(
          of: find.byType(NavigationBar),
          matching: find.text('Settings'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const ValueKey('settings-delete-account')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      final row = find.byKey(const ValueKey('settings-delete-account'));
      // In the Accounts group, after adding one and signing out.
      expect(
        find.ancestor(
          of: row,
          matching: find.byWidgetPredicate(
            (w) => w is SettingsGroup && w.title == 'Accounts',
          ),
        ),
        findsOneWidget,
      );

      await tester.tap(row);
      await tester.pumpAndSettle();
      expect(find.text('Delete your account?'), findsOneWidget);
      await typePassword(tester, samplePassword);
      await tester.tap(confirm);
      await pumpUntil(tester, find.byType(SignInScreen));
      expect(standIn.deletes, hasLength(1));
      expect(Core().accounts()['accounts'], isEmpty);
      expect(Directory('$dir/accounts/$id').existsSync(), isFalse);
    },
  );
}
