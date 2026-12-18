// Asking again before a passkey sign-in in the app's Settings (meta
// DESIGN.md, "Asking again before a passkey sign-in (D38)"): an account's
// "Passkeys" group shows the person's own setting from the last sync, and
// each organization that asks for more, by name; changing it takes the
// master password, which the core checks on the device and then sends as the
// server's hash, with the chosen sites checked and encrypted with the user
// key; a line that isn't a site, or a wrong master password, is said in the
// dialog and nothing is sent. Against the real core, and a stand-in for the
// server on this computer.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/main.dart';
import 'package:passbundle/passkey_ask_again.dart';
import 'package:passbundle/settings.dart';

import 'support.dart';

/// A stand-in for PassBundle's server: the sample vault's account, keeping
/// the person's setting as the server's endpoint does. [asked] has each
/// call, and [sent] each setting's body.
class StandIn {
  StandIn._(this._server);

  final HttpServer _server;
  final asked = <String>[];
  final sent = <Map<String, dynamic>>[];
  final Map<String, dynamic> sync =
      jsonDecode(File('test/sample/sync.json').readAsStringSync())
          as Map<String, dynamic>;

  String get url => 'http://127.0.0.1:${_server.port}';

  Map<String, dynamic> get profile => sync['profile'] as Map<String, dynamic>;

  static Future<StandIn> start(WidgetTester tester) async {
    final standIn = (await tester.runAsync(() async {
      final made = StandIn._(
        await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
      );
      made._server.listen(made._answer);
      return made;
    }))!;
    addTearDown(
      () => tester.runAsync(() => standIn._server.close(force: true)),
    );
    return standIn;
  }

  Future<void> _answer(HttpRequest request) async {
    final path = request.uri.path;
    asked.add('${request.method} $path');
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
          'Key': profile['key'],
        });
      case '/api/sync':
        json(200, sync);
      case '/api/keykeeper/accounts/passkey-ask-again'
          when request.method == 'PUT':
        final setting = jsonDecode(body) as Map<String, dynamic>;
        sent.add(setting);
        profile['keykeeperPasskeyAskAgain'] = {
          'mode': setting['mode'],
          'encryptedSites': setting['encryptedSites'],
        };
        json(200, profile['keykeeperPasskeyAskAgain']);
      default:
        json(404, null);
    }
    await request.response.close();
  }
}

void main() {
  setUpAll(loadFonts);

  /// Signed in to a stand-in for the server, on a computer, with Settings
  /// open at its Passkeys group.
  Future<StandIn> signIn(
    WidgetTester tester, {
    Map<String, dynamic>? organizationAsks,
  }) async {
    final standIn = await StandIn.start(tester);
    if (organizationAsks != null) {
      ((standIn.profile['organizations'] as List).first
              as Map<String, dynamic>)['keykeeperPasskeyAskAgain'] =
          organizationAsks;
    }
    openEmpty();
    tester.view.physicalSize = const Size(1280, 1100);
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
    await tester.tap(find.byTooltip('Settings'));
    await tester.pump();
    // Its Unlock group waits on the desktop agent (a real call): a spinner
    // until it answers, which the test's own clock never lets settle.
    await pumpUntil(tester, find.text('Lock after'));
    await pumpUntilGone(tester, find.byKey(const ValueKey('unlock-loading')));
    await tester.pump(const Duration(milliseconds: 400));
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('settings-passkey-ask-again')),
      100,
      scrollable: find
          .descendant(
            of: find.byType(SettingsDialog),
            matching: find.byType(Scrollable),
          )
          .first,
    );
    await tester.pumpAndSettle();
    return standIn;
  }

  Future<void> type(WidgetTester tester, String key, String text) async {
    await tester.enterText(find.byKey(ValueKey(key)), text);
    await tester.pump();
  }

  Future<void> saveAndWait(WidgetTester tester, Finder until) async {
    await tester.tap(find.byKey(const ValueKey('passkey-ask-again-save')));
    await pumpUntil(tester, until);
  }

  testWidgets(
    'the person\'s own setting is off at first, and changes to chosen sites with the master password, sent as its hash with the sites encrypted',
    (tester) async {
      final standIn = await signIn(tester);
      expect(find.text('Passkeys'), findsOneWidget);
      expect(find.text('No, an unlocked vault is enough'), findsOneWidget);

      await tester.tap(
        find.byKey(const ValueKey('settings-passkey-ask-again')),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('passkey-ask-again-chosenSites')),
      );
      await tester.pumpAndSettle();

      // A line that isn't a site: said, and nothing sent.
      await type(tester, 'passkey-sites', 'Bank.test\nnot a site');
      await type(tester, 'passkey-master-password', samplePassword);
      await saveAndWait(
        tester,
        find.text('Line 2 isn\'t a site, such as example.com.'),
      );
      // A wrong master password: said, and nothing sent.
      await type(tester, 'passkey-sites', 'Bank.test\n\nhttps://mail.test/login');
      await type(tester, 'passkey-master-password', 'not it at all');
      await saveAndWait(tester, find.text('That master password isn\'t right.'));
      expect(standIn.sent, isEmpty);

      await type(tester, 'passkey-master-password', samplePassword);
      await saveAndWait(
        tester,
        find.text(askAgainSaved['chosenSites']!),
      );
      await tester.pumpAndSettle();
      expect(find.byType(PasskeyAskAgainDialog), findsNothing);
      expect(standIn.sent, hasLength(1));
      final sent = standIn.sent.single;
      expect(sent['mode'], 'chosenSites');
      expect(sent['masterPasswordHash'], isA<String>());
      expect(sent['masterPasswordHash'], isNot(samplePassword));
      expect(sent['encryptedSites'], startsWith('2.'));
      expect(sent['encryptedSites'], isNot(contains('bank.test')));
      // The sync that followed brought it back, opened with the user key.
      expect(find.text('On bank.test, mail.test'), findsOneWidget);
    },
  );

  testWidgets(
    'an organization that asks is named under it, and every site or off sends no sites',
    (tester) async {
      final standIn = await signIn(
        tester,
        organizationAsks: {'mode': 'everySite', 'sites': <String>[]},
      );
      expect(find.text('Contoso asks on every site.'), findsOneWidget);

      await tester.tap(
        find.byKey(const ValueKey('settings-passkey-ask-again')),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('passkey-ask-again-everySite')),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('passkey-sites')), findsNothing);
      await type(tester, 'passkey-master-password', samplePassword);
      await saveAndWait(tester, find.text(askAgainSaved['everySite']!));
      await tester.pumpAndSettle();
      expect(standIn.sent.single['mode'], 'everySite');
      expect(standIn.sent.single['encryptedSites'], isNull);
      expect(find.text('On every site'), findsOneWidget);
    },
  );
}
