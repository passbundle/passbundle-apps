// An account's master password (DESIGN.md in the meta repo, "Master password
// rules (D47.3)"; core/src/password_rules.rs, master_password.dart), against
// the real core: making an account shows the guide word for word, says what
// the rules refuse under the master password, and Suggest one fills both
// fields with six words the rules take. Have I Been Pwned's Pwned Passwords
// is stood in for on this computer: a master password in a list of leaked
// passwords is refused before the account goes to the server; one the
// service couldn't check is taken, and the next unlock asks again, until
// the service answers; one it has seen is said over the vault, once, with
// Change it, which opens the web vault's master password settings.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/master_password.dart';

import 'support.dart';

/// The guide, as the design has it.
const guide =
    'Long beats complicated. Write a sentence or phrase only you would think of, at least 15 characters. Spaces are fine. We can\'t reset it, so make it one you\'ll remember.';

/// What the vault says, as the design has it.
const leakedLater =
    'Your master password is in a list of leaked passwords. Change it.';

/// What's said under the field for one in a list, as the design has it.
const leakedNow =
    'That password is in a list of leaked passwords. Pick another.';

/// The sample vault's master password's SHA-1 (support.dart's
/// samplePassword).
const sampleHash = '0A295FE918A5E3C9C3B287DFD20058D489DC6930';

/// A master password the rules take, and its SHA-1.
const goodPassword = 'seven owls hum softly at dawn';
const goodHash = '618243134248FBDBA113A8BCC53B4FA94F923385';

/// A stand-in for Pwned Passwords' range API on this computer, which the
/// core asks instead of the service: padded answers, as the service gives
/// them, with the hashes in [leaked] and how often each was seen, or
/// [status] for a service that can't answer. [asked] has each request's
/// path and its Add-Padding header.
class PwnedPasswords {
  PwnedPasswords._(this._server);

  final HttpServer _server;
  final asked = <(String, String?)>[];
  Map<String, int> leaked = const {};
  int status = 200;

  String get url => 'http://127.0.0.1:${_server.port}/range/';

  /// Started, answering outside the test's fake clock, and the one the core
  /// asks (after support.dart's open*, which point it nowhere).
  static Future<PwnedPasswords> start(WidgetTester tester) async {
    final made = (await tester.runAsync(() async {
      final service = PwnedPasswords._(
        await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
      );
      service._server.listen(service._answer);
      return service;
    }))!;
    addTearDown(() => tester.runAsync(() => made._server.close(force: true)));
    Core().testPwnedPasswords(made.url);
    addTearDown(() => Core().testPwnedPasswords(noPwnedPasswords));
    return made;
  }

  Future<void> _answer(HttpRequest request) async {
    final path = request.uri.path;
    asked.add((path, request.headers.value('add-padding')));
    final prefix = path.replaceFirst('/range/', '');
    request.response.statusCode = status;
    if (status == 200) {
      final lines = [
        for (var i = 0; i < 400; i++)
          '${i.toRadixString(16).toUpperCase().padLeft(35, '0')}:0',
        for (final MapEntry(:key, :value) in leaked.entries)
          if (key.startsWith(prefix)) '${key.substring(5)}:$value',
      ];
      request.response.write(lines.join('\r\n'));
    }
    await request.response.close();
  }
}

/// A stand-in for a PassBundle server, as far as its configuration goes:
/// anything else is a 404. [asked] has each call.
class ServerStandIn {
  ServerStandIn._(this._server);

  final HttpServer _server;
  final asked = <String>[];

  String get url => 'http://127.0.0.1:${_server.port}';

  static Future<ServerStandIn> start(WidgetTester tester) async {
    final made = (await tester.runAsync(() async {
      final server = ServerStandIn._(
        await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
      );
      server._server.listen(server._answer);
      return server;
    }))!;
    addTearDown(() => tester.runAsync(() => made._server.close(force: true)));
    return made;
  }

  Future<void> _answer(HttpRequest request) async {
    asked.add('${request.method} ${request.uri.path}');
    await utf8.decoder.bind(request).join();
    if (request.uri.path == '/api/config') {
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode({'version': '2026.6.0'}));
    } else {
      request.response.statusCode = 404;
    }
    await request.response.close();
  }
}

void setSize(WidgetTester tester, Size size) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// The error shown under a text field, by the field's label.
Finder under(String label, String error) => find.descendant(
  of: find.widgetWithText(TextField, label),
  matching: find.text(error),
);

/// Real time, with the screen drawn as it goes, until [until] is true.
Future<void> waitUntil(WidgetTester tester, bool Function() until) async {
  final end = DateTime.now().add(const Duration(seconds: 20));
  while (!until() && DateTime.now().isBefore(end)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
  expect(until(), isTrue);
}

/// Real time, with the screen drawn, for what would happen if it were going
/// to.
Future<void> aWhile(WidgetTester tester) async {
  for (var i = 0; i < 30; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
}

String fieldText(WidgetTester tester, String label) =>
    tester.widget<TextField>(find.widgetWithText(TextField, label)).controller!.text;

void main() {
  setUpAll(loadFonts);

  /// The form for making an account, on [server] when given.
  Future<void> openForm(WidgetTester tester, {String? server}) async {
    await tester.pumpWidget(const PassBundleApp());
    await tester.tap(find.text('Create account'));
    await tester.pump();
    if (server != null) {
      await tester.tap(find.text('Self-hosted?'));
      await tester.pump();
      await tester.enterText(find.widgetWithText(TextField, 'Server'), server);
    }
  }

  /// The form filled in with [password] twice, and sent.
  Future<void> create(
    WidgetTester tester,
    String password, {
    String email = 'ana@example.test',
  }) async {
    await tester.enterText(find.widgetWithText(TextField, 'Email'), email);
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password'),
      password,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password again'),
      password,
    );
    await tester.ensureVisible(
      find.widgetWithText(FilledButton, 'Create account'),
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Create account'));
    await tester.pump();
  }

  testWidgets(
    'making an account shows the guide above the fields, says what the rules refuse under the master password, and Suggest one fills both fields',
    (tester) async {
      setSize(tester, const Size(1280, 1000));
      openEmpty();
      await openForm(tester);

      // The guide, word for word, above the fields.
      expect(masterPasswordGuide, guide);
      expect(find.text(guide), findsOneWidget);
      expect(
        tester.getRect(find.text(guide)).bottom,
        lessThanOrEqualTo(
          tester.getRect(find.widgetWithText(TextField, 'Email')).top,
        ),
      );
      expect(find.text('At least 15 characters'), findsOneWidget);

      // Each rule's words, under the master password; only the first
      // problem.
      for (final (typed, said) in [
        ('owls hum softl', 'Use at least 15 characters.'),
        ('my email is ana@example.test ok', 'Leave your email address out of it.'),
        ('PassBundle is where I keep it', 'Leave the word PassBundle out of it.'),
        (
          'password password',
          'That\'s too easy to guess. Try a longer sentence that only you would write.',
        ),
      ]) {
        await create(tester, typed);
        expect(under('Master password', said), findsOneWidget, reason: typed);
      }
      expect(find.text('Use at least 15 characters.'), findsNothing);

      // Suggest one: never in the field before it's asked for, then six
      // words in both, shown so they can be written down, which the rules
      // take for this email.
      await tester.enterText(find.widgetWithText(TextField, 'Master password'), '');
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password again'),
        '',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Email'),
        'able@example.test',
      );
      await tester.pump();
      expect(fieldText(tester, 'Master password'), isEmpty);
      await tester.tap(find.byKey(const ValueKey('master-password-suggest')));
      await tester.pump();
      final suggested = fieldText(tester, 'Master password');
      expect(fieldText(tester, 'Master password again'), suggested);
      expect(suggested.split('-').length, inInclusiveRange(6, 12));
      expect(suggested, matches(RegExp(r'^[a-z-]+$')));
      expect(suggested, isNot(contains('able')));
      expect(
        Core().masterPasswordProblem('able@example.test', '', suggested),
        isNull,
      );
      expect(
        tester
            .widget<TextField>(find.widgetWithText(TextField, 'Master password'))
            .obscureText,
        isFalse,
      );
      expect(under('Master password', 'That\'s too easy to guess. Try a longer sentence that only you would write.'), findsNothing);
    },
  );

  testWidgets(
    'a master password in a list of leaked passwords is refused before the account goes to the server, and one the service can\'t check is taken',
    (tester) async {
      setSize(tester, const Size(1280, 1000));
      openEmpty();
      final service = await PwnedPasswords.start(tester);
      service.leaked = {goodHash: 12};
      final server = await ServerStandIn.start(tester);
      await openForm(tester, server: server.url);

      await create(tester, goodPassword);
      await pumpUntil(tester, under('Master password', leakedNow));
      // Only the first 5 characters of its hash were sent, with padding,
      // and the server was asked only whether it's a PassBundle server.
      expect(service.asked, [('/range/61824', 'true')]);
      expect(server.asked.where((a) => !a.endsWith('/api/config')), isEmpty);
      // The fields don't keep it.
      expect(find.text(goodPassword), findsNothing);

      // The service can't answer: the master password is taken, and the
      // account goes to the server (which says no here).
      service.status = 503;
      await create(tester, goodPassword);
      await chooseStrict(tester);
      await waitUntil(
        tester,
        () => server.asked.any((a) => a.contains('/identity/accounts/register')),
      );
      expect(service.asked.length, 2);
      expect(under('Master password', leakedNow), findsNothing);
    },
  );

  testWidgets(
    'a master password that couldn\'t be checked when it was set is asked about at each unlock until the service answers; one it has seen is said over the vault, once, with Change it',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      final dir = openSample();
      // As making the account here leaves it when the service can't be
      // reached (core/src/store.rs, MasterPasswordCheck), in the account's
      // folder, where opening put the sample.
      final folder = Directory(
        '$dir/accounts',
      ).listSync().whereType<Directory>().single.path;
      final check = File('$folder/master-password-check.json')
        ..writeAsStringSync('{"unchecked": true}');
      final service = await PwnedPasswords.start(tester);
      service.status = 503;
      final opened = <String>[];
      Core.debugOpenWebsite = (url) async {
        opened.add(url);
        return true;
      };
      addTearDown(() => Core.debugOpenWebsite = null);
      await tester.pumpWidget(const PassBundleApp());
      final notice = find.byKey(const ValueKey('master-password-leaked'));

      Future<void> unlock() async {
        await tester.enterText(find.byType(TextField), samplePassword);
        await tester.tap(find.text('Unlock'));
        await pumpUntil(tester, find.text('Backup service'));
      }

      // On a computer, the menu's Lock.
      Future<void> lock() async {
        await tester.tap(find.text('Lock'));
        await tester.pump();
        expect(find.text('Unlock PassBundle'), findsOneWidget);
      }

      // No answer: nothing is said, and it waits for the next unlock.
      await unlock();
      await waitUntil(tester, () => service.asked.isNotEmpty);
      await aWhile(tester);
      expect(service.asked, [('/range/0A295', 'true')]);
      expect(notice, findsNothing);
      expect(jsonDecode(check.readAsStringSync())['unchecked'], isTrue);

      // The next unlock asks again, and the service has seen it.
      await lock();
      service
        ..status = 200
        ..leaked = {sampleHash: 7};
      await unlock();
      await pumpUntil(tester, notice);
      expect(service.asked.length, 2);
      expect(
        find.descendant(of: notice, matching: find.text(leakedLater)),
        findsOneWidget,
      );
      // Its way in, on the test's own clock, before the tap.
      await tester.pump(const Duration(milliseconds: 300));
      await tester.tap(
        find.descendant(of: notice, matching: find.text('Change it')),
      );
      await pumpUntilGone(
        tester,
        notice,
        step: const Duration(milliseconds: 50),
      );
      await waitUntil(tester, () => opened.isNotEmpty);
      expect(opened, ['https://vault.example.test/#/settings/security/password']);
      // Said once, and nothing waits any more.
      await waitUntil(tester, () => !check.existsSync());

      await lock();
      await unlock();
      await aWhile(tester);
      expect(service.asked.length, 2);
      expect(notice, findsNothing);
    },
  );

  testWidgets(
    'Suggest one comes back at once for an email of separators alone, with words the rules take in both fields',
    (tester) async {
      setSize(tester, const Size(1280, 1000));
      openEmpty();
      await openForm(tester);
      for (final typed in ['.', '-', '_', ' ', '._- ', 'ana@example.test']) {
        await tester.enterText(find.widgetWithText(TextField, 'Email'), typed);
        await tester.tap(find.byKey(const ValueKey('master-password-suggest')));
        await tester.pump();
        final suggested = fieldText(tester, 'Master password');
        expect(suggested, isNotEmpty, reason: typed);
        expect(fieldText(tester, 'Master password again'), suggested);
        expect(
          Core().masterPasswordProblem(typed.trim(), '', suggested),
          isNull,
          reason: typed,
        );
      }
    },
  );

  testWidgets(
    'a master password with U+0000 in it is refused as broken text wherever it is, and nothing is sent',
    (tester) async {
      setSize(tester, const Size(1280, 1000));
      openEmpty();
      final service = await PwnedPasswords.start(tester);
      final server = await ServerStandIn.start(tester);
      const broken =
          'This password has a character that can\'t be used. Type it again.';
      for (final typed in [
        '\u0000$goodPassword',
        'seven owls\u0000hum softly at dawn',
        '$goodPassword\u0000',
      ]) {
        expect(
          Core().masterPasswordProblem('ana@example.test', '', typed),
          broken,
          reason: typed,
        );
        final answer = await tester.runAsync(
          () => Core.signUpPrepare(server.url, 'ana@example.test', '', typed),
        );
        expect(answer!.ok, isFalse, reason: typed);
        expect(answer.error, broken, reason: typed);
      }
      // Through the form too.
      await openForm(tester, server: server.url);
      await create(tester, 'seven owls\u0000hum softly at dawn');
      expect(under('Master password', broken), findsOneWidget);
      expect(service.asked, isEmpty);
      expect(server.asked.where((a) => !a.endsWith('/api/config')), isEmpty);
    },
  );

  testWidgets(
    'Suggest one shows only the new master password; back to signing in, the master password is hidden again',
    (tester) async {
      setSize(tester, const Size(1280, 1000));
      openEmpty();
      await openForm(tester);
      bool shown(String label) => !tester
          .widget<TextField>(find.widgetWithText(TextField, label))
          .obscureText;
      expect(shown('Master password'), isFalse);
      await tester.tap(find.byKey(const ValueKey('master-password-suggest')));
      await tester.pump();
      expect(shown('Master password'), isTrue);
      expect(shown('Master password again'), isTrue);
      await tester.ensureVisible(find.text('I have an account: sign in'));
      await tester.tap(find.text('I have an account: sign in'));
      await tester.pumpAndSettle();
      expect(find.text('Sign in to PassBundle'), findsOneWidget);
      expect(fieldText(tester, 'Master password'), isEmpty);
      expect(shown('Master password'), isFalse);
    },
  );

  testWidgets(
    'the apps change a master password in the web vault: Account settings opens it for this account\'s server',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      final opened = <String>[];
      Core.debugOpenWebsite = (url) async {
        opened.add(url);
        return true;
      };
      addTearDown(() => Core.debugOpenWebsite = null);
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      await tester.tap(find.byTooltip('Settings'));
      // The vault's sync spins on (its server isn't there), so it never
      // settles: wait for the row itself.
      await pumpUntil(tester, find.byKey(const ValueKey('web-account-settings')));
      expect(
        find.text(
          'Your master password, two-step login, and more, in the web vault',
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('web-account-settings')));
      await tester.pump();
      expect(opened, ['https://vault.example.test/#/settings/account']);
      // And the notice about a leaked one goes straight to the change page.
      expect(webVaultPasswordPath, '/#/settings/security/password');
    },
  );

}
