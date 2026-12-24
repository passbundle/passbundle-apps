// An invite or referral code when making an account (sign_in.dart; DESIGN.md
// in the meta repo, "Perks, referral codes and the price lock"), against the
// real core (PB_CORE_LIB) and a stand-in for PassBundle's server on this
// computer, which makes the account and lets it in as the server does. The
// field is folded behind its link until it's asked for; leaving it checks
// the code once, and what the code gives, or the server's own refusal, is
// said under it; the account is made without a code, without one the server
// refused, and with one it took, which goes with the account; and a code the
// server couldn't use after all (used up while the form was open) is said
// before the vault opens.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/main.dart';
import 'package:passbundle/sign_in.dart';

import 'support.dart';

// The words, as DESIGN.md's "Words on each screen" has them.
const haveACode = 'Have an invite or referral code?';
const givesPremium = 'This code gives you Premium, free for life.';
const givesFamilies = 'This code gives you Families, free for life.';
const locksPrice = 'This code locks your price for life.';
const referred = 'We\'ll note who referred you.';
const notUsed = 'Your account is ready, but the code couldn\'t be used: ';

// PassBundle's server's refusals of a code, as DESIGN.md has them.
const usedUp = 'That code has been used up.';
const turnedOff = 'That code has been turned off.';
const notValid = 'That code isn\'t valid.';

/// Making an account: the master key, twice, and a key pair.
const slow = Duration(seconds: 60);

/// A stand-in for PassBundle's server, as far as a code and a new account
/// go: its configuration; the code check, by the code in capitals; the two
/// steps of making the account; and signing in to it, with its first sync
/// an empty vault under the keys the app made. [checked] has each code
/// checked, and [finished] the account as the app sent it.
class CodeServer {
  CodeServer._(this._server);

  final HttpServer _server;
  final checked = <String>[];
  Map<String, dynamic>? finished;

  /// What the server says became of the code sent with the account, as its
  /// answer to the second step has it; null says nothing, as when none was
  /// sent.
  Map<String, dynamic>? codeUsed;

  String get url => 'http://127.0.0.1:${_server.port}';

  /// Started, and answering, outside the test's fake clock.
  static Future<CodeServer> start(WidgetTester tester) async {
    final server = (await tester.runAsync(() async {
      final made = CodeServer._(
        await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
      );
      made._server.listen(made._answer);
      return made;
    }))!;
    addTearDown(() => tester.runAsync(() => server._server.close(force: true)));
    return server;
  }

  /// A refusal, as PassBundle's server sends one: its one sentence.
  static Map<String, dynamic> refusal(String message) => {
    'message': message,
    'validationErrors': {
      '': [message],
    },
    'errorModel': {'message': message, 'object': 'error'},
    'object': 'error',
  };

  /// What the server answers a code check with.
  (int, Object) check(String code) => switch (code.toUpperCase()) {
    'FOUNDERS' => (200, {'kind': 'perk', 'perk': 'premium', 'code': 'FOUNDERS'}),
    'FAMILY' => (200, {'kind': 'perk', 'perk': 'families', 'code': 'FAMILY'}),
    'LOCKED' => (200, {'kind': 'perk', 'perk': 'priceLock', 'code': 'LOCKED'}),
    'ABCD2345' => (200, {'kind': 'referral', 'code': 'ABCD2345'}),
    'USEDUP' => (400, refusal(usedUp)),
    'SWITCHEDOFF' => (400, refusal(turnedOff)),
    'TOOMANY' => (429, {'message': 'Too many requests'}),
    _ => (400, refusal(notValid)),
  };

  Future<void> _answer(HttpRequest request) async {
    final path = request.uri.path;
    final text = await utf8.decoder.bind(request).join();
    Object? sent;
    try {
      sent = jsonDecode(text);
    } on FormatException {
      // A form (signing in), or nothing.
    }
    var (int status, Object? body) = (404, null);
    switch (path) {
      case '/api/config':
        (status, body) = (200, {'version': '2026.6.0'});
      case '/api/keykeeper/codes/check':
        final code = (sent as Map)['code'] as String;
        checked.add(code);
        (status, body) = check(code);
      case '/identity/accounts/register/send-verification-email':
        // The token, as a server that doesn't email it answers.
        (status, body) = (200, 'a.b.c');
      case '/identity/accounts/register/finish':
        finished = Map<String, dynamic>.from(sent as Map);
        (status, body) = (
          200,
          {'object': 'register', 'keykeeperCode': ?codeUsed},
        );
      case '/identity/connect/token':
        (status, body) = (
          200,
          {
            'access_token': 'a.b.c',
            'expires_in': 3600,
            'refresh_token': 'refresh',
            'token_type': 'Bearer',
            'Key': finished?['userSymmetricKey'],
          },
        );
      case '/api/sync':
        final account = finished ?? const <String, dynamic>{};
        final keys = account['userAsymmetricKeys'];
        (status, body) = (
          200,
          {
            'object': 'sync',
            'profile': {
              'id': '0e1d2c3b-4a59-4687-9a8b-7c6d5e4f3a21',
              'email': account['email'],
              'key': account['userSymmetricKey'],
              'privateKey': keys is Map ? keys['encryptedPrivateKey'] : null,
              'organizations': [],
            },
            'folders': [],
            'collections': [],
            'ciphers': [],
            'policies': [],
            'sends': [],
          },
        );
    }
    request.response.statusCode = status;
    request.response.headers.contentType = ContentType.json;
    if (body != null) request.response.write(jsonEncode(body));
    await request.response.close();
  }
}

void main() {
  setUpAll(loadFonts);

  setUp(() {
    openEmpty();
    addTearDown(() => debugServers = null);
  });

  final codeField = find.byKey(const ValueKey('sign-up-code'));

  /// Under the code's field.
  Finder under(String words) =>
      find.descendant(of: codeField, matching: find.text(words));

  /// The form for making an account, on [server] as PassBundle's own.
  Future<void> openForm(WidgetTester tester, CodeServer server) async {
    debugServers = {'ours': server.url, 'managed': null, 'contactPage': null};
    tester.view.physicalSize = const Size(1280, 1400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(const PassBundleApp());
    await tester.tap(find.text('Create account'));
    await tester.pump();
    expect(find.text('Create a PassBundle account'), findsOneWidget);
  }

  Future<void> openCode(WidgetTester tester) async {
    await tester.tap(find.text(haveACode));
    await tester.pump();
  }

  Future<void> typeCode(WidgetTester tester, String code) async {
    await tester.enterText(codeField, code);
    await tester.pump();
  }

  /// Leaves the code's field for another, which checks the code.
  Future<void> leaveCode(WidgetTester tester) async {
    await tester.tap(find.widgetWithText(TextField, 'Name (optional)'));
    await tester.pump();
  }

  /// The rest of the form, filled in.
  Future<void> fillForm(WidgetTester tester) async {
    await tester.enterText(
      find.widgetWithText(TextField, 'Email'),
      'ana@example.test',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password'),
      'correct horse battery',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password again'),
      'correct horse battery',
    );
    await tester.pump();
  }

  /// Real time, for a request that would have gone by now.
  Future<void> settle(WidgetTester tester) async {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 300)),
    );
    await tester.pump();
  }

  testWidgets(
    'the code\'s field is folded until asked for, and says under it what each code gives, or why not',
    (tester) async {
      final server = await CodeServer.start(tester);
      await openForm(tester, server);
      // Folded: the link, and no field.
      expect(codeField, findsNothing);
      expect(find.text(haveACode), findsOneWidget);
      await openCode(tester);
      expect(codeField, findsOneWidget);
      expect(find.text('Invite or referral code'), findsOneWidget);
      expect(find.text(haveACode), findsNothing);
      // Opening it, and leaving it empty, asks nothing.
      await leaveCode(tester);
      await settle(tester);
      expect(server.checked, isEmpty);

      await typeCode(tester, 'founders');
      await leaveCode(tester);
      await pumpUntil(tester, under(givesPremium));
      // Asked once: leaving it again asks nothing more.
      await tester.tap(codeField);
      await tester.pump();
      await leaveCode(tester);
      await settle(tester);
      expect(server.checked, ['founders']);
      // Another code: what was said goes until it's checked.
      await typeCode(tester, 'FAMILY');
      expect(under(givesPremium), findsNothing);
      await leaveCode(tester);
      await pumpUntil(tester, under(givesFamilies));

      for (final (typed, words) in [
        (' locked ', locksPrice),
        ('abcd2345', referred),
        // The server's refusals, as it says them.
        ('usedup', usedUp),
        ('switchedoff', turnedOff),
        ('nope', notValid),
        // Too many checks from this address.
        ('toomany', 'Too many tries. Wait a minute, then try again.'),
      ]) {
        await typeCode(tester, typed);
        await leaveCode(tester);
        await pumpUntil(tester, under(words));
      }
      // Each code once, without spaces at either end.
      expect(server.checked, [
        'founders',
        'FAMILY',
        'locked',
        'abcd2345',
        'usedup',
        'switchedoff',
        'nope',
        'toomany',
      ]);
      // Nothing in the server's voice, and nothing about making the account
      // yet.
      expect(find.textContaining('Your server said'), findsNothing);
      expect(server.finished, isNull);
      expect(find.text('Create a PassBundle account'), findsOneWidget);
    },
  );

  testWidgets('an account is made without a code, and none goes with it', (
    tester,
  ) async {
    final server = await CodeServer.start(tester);
    await openForm(tester, server);
    await fillForm(tester);
    await tester.tap(find.text('Create account'));
    await pumpUntilGone(tester, find.byType(SignInScreen), timeout: slow);
    expect(server.finished?['email'], 'ana@example.test');
    expect(server.finished!.containsKey('keykeeperCode'), isFalse);
    expect(server.checked, isEmpty);
    expect(find.textContaining('code couldn\'t be used'), findsNothing);
  });

  testWidgets(
    'a code the server refused stays behind: the account is made without it',
    (tester) async {
      final server = await CodeServer.start(tester);
      await openForm(tester, server);
      await openCode(tester);
      await typeCode(tester, 'usedup');
      await leaveCode(tester);
      await pumpUntil(tester, under(usedUp));
      // Still possible, with the refusal said.
      await fillForm(tester);
      await tester.tap(find.text('Create account'));
      await pumpUntilGone(tester, find.byType(SignInScreen), timeout: slow);
      expect(server.finished!.containsKey('keykeeperCode'), isFalse);
      expect(server.checked, ['usedup']);
      expect(find.textContaining('code couldn\'t be used'), findsNothing);
    },
  );

  testWidgets(
    'a code typed goes with the account, checked or not, and nothing more is said when it was used',
    (tester) async {
      final server = await CodeServer.start(tester);
      server.codeUsed = {'applied': true, 'kind': 'referral'};
      await openForm(tester, server);
      await fillForm(tester);
      await openCode(tester);
      await typeCode(tester, ' abcd2345 ');
      await tester.tap(find.text('Create account'));
      await pumpUntilGone(tester, find.byType(SignInScreen), timeout: slow);
      expect(server.finished!['keykeeperCode'], 'abcd2345');
      expect(find.textContaining('code couldn\'t be used'), findsNothing);
    },
  );

  testWidgets(
    'a code used up while the form was open: the account is ready, and the note says why',
    (tester) async {
      final server = await CodeServer.start(tester);
      server.codeUsed = {'applied': false, 'message': usedUp};
      await openForm(tester, server);
      await openCode(tester);
      await typeCode(tester, 'family');
      await leaveCode(tester);
      await pumpUntil(tester, under(givesFamilies));
      await fillForm(tester);
      await tester.tap(find.text('Create account'));
      await pumpUntil(
        tester,
        find.text('$notUsed$usedUp'),
        timeout: slow,
      );
      expect(server.finished!['keykeeperCode'], 'family');
      expect(server.finished!['email'], 'ana@example.test');
      // The account is made and signed in to: OK goes on to it.
      await tester.pump(const Duration(milliseconds: 300));
      await tester.tap(find.text('OK'));
      await pumpUntilGone(tester, find.byType(SignInScreen), timeout: slow);
      expect(find.text('$notUsed$usedUp'), findsNothing);
    },
  );
}
