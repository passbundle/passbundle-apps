// The two lines about two-step login that take the nudge's place over the
// vault (two_step_nudge.dart, vault.dart; DESIGN.md in the meta repo,
// "Two-step login at sign-up (D47.2)": "The check-up, a week later" and "A
// week after skipping"; "Settled in the web build"), through the real core
// (PB_CORE_LIB), with a stand-in for PassBundle's server on this computer that
// answers the check-up's routes as the API has them (keykeeper-tools
// briefs/recovery-web-api.md, its 12), the nudge's, and `/api/config`'s flags:
// the check-up's line while it's due, Check it with a code that doesn't work
// (its words, and the way to the web vault's two-step settings) and one that
// does, and Not now until the next day; and the line a week after skipping
// the second step at sign-up, in each of its server's three forms, with Set
// it up and Not now, only in the second week after the skip.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/two_step_nudge.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _step = Duration(milliseconds: 400);
const _checkup = '/api/keykeeper/two-step-checkup';

/// A stand-in for the account's server: the sample vault's account, its
/// nudge, its check-up, and its flags.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  /// The nudge the server gives: "setUp", "stronger", or null.
  String? nudge = 'setUp';

  /// The check-up is due, for an authenticator app.
  bool due = false;
  bool sendsEmail = true;
  bool newDeviceCheck = true;

  /// The check-up's checks, as sent, and how many times it was asked
  /// whether one is due (each sync asks).
  final checks = <Map<String, dynamic>>[];
  var asked = 0;

  (int, Object?) reply(String method, String path, Map<String, dynamic> body) {
    switch ((method, path)) {
      case ('GET', '/api/config'):
        return (
          200,
          {
            'version': '2026.6.0',
            'keykeeper': {
              'sendsEmail': sendsEmail,
              'newDeviceCheck': newDeviceCheck,
            },
          },
        );
      case ('POST', '/identity/accounts/prelogin'):
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case ('POST', '/identity/connect/token'):
        return (
          200,
          {
            'access_token': 'a.b.c',
            'expires_in': 3600,
            'refresh_token': 'refresh',
            'token_type': 'Bearer',
            'Key': (sync['profile'] as Map)['key'],
          },
        );
      case ('GET', '/api/sync'):
        return (200, sync);
      case ('GET', '/api/keykeeper/two-step-nudge'):
        return (200, {'show': nudge == 'setUp', 'nudge': nudge});
      case ('GET', _checkup):
        asked++;
        return (
          200,
          {
            'due': due,
            'providers': [0],
            'object': 'keykeeperTwoStepCheckup',
          },
        );
      case ('POST', _checkup):
        checks.add(body);
        final works = body['twoFactorToken'] == '123456';
        if (works) due = false;
        return (200, {'works': works, 'object': 'keykeeperTwoStepCheckup'});
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final body = text.startsWith('{')
        ? jsonDecode(text) as Map<String, dynamic>
        : <String, dynamic>{};
    final (status, value) = reply(request.method, request.uri.path, body);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(value));
    await request.response.close();
  }
}

/// Signed in to a stand-in (made as [setup] says first), with [before] done
/// in the account's folder before the app is on screen; the websites the app
/// opened go in [opened].
Future<(_Server, String)> _signedIn(
  WidgetTester t, {
  void Function(_Server)? setup,
  void Function(String folder)? before,
  List<String>? opened,
}) async {
  final s = (await t.runAsync(() async {
    final server = _Server(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    server.http.listen(server.answer);
    return server;
  }))!;
  addTearDown(() => t.runAsync(() => s.http.close(force: true)));
  setup?.call(s);
  Core.debugOpenWebsite = (url) async {
    opened?.add(url);
    return true;
  };
  addTearDown(() => Core.debugOpenWebsite = null);
  final dir = openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = const Size(1280, 1000);
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  final folder = '$dir/accounts/${Core.account}';
  before?.call(folder);
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  await pumpUntil(t, find.byTooltip('Sync'));
  return (s, folder);
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

/// Synced again, and its lines in.
Future<void> _sync(WidgetTester t) async {
  await _tap(t, find.byTooltip('Sync'));
  await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
  await t.pump(_step);
}

/// The day Skip was pressed at sign-up, [days] days ago, as the core keeps
/// it.
void _skipped(String folder, int days) =>
    File('$folder/two-step-skipped').writeAsStringSync(isoInDays(-days));

final _checkupLine = find.byKey(const ValueKey('two-step-checkup'));

final _dialog = find.byKey(const ValueKey('two-step-checkup-dialog'));

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'the check-up\'s line, in the nudge\'s place: Check it with a code that doesn\'t work, then one that does',
    (t) async {
      final opened = <String>[];
      final (s, _) = await _signedIn(
        t,
        setup: (s) {
          s.due = true;
          s.nudge = 'stronger';
        },
        opened: opened,
      );
      await pumpUntil(t, _checkupLine);
      expect(find.text(checkupLine), findsOneWidget);
      expect(
        find.byKey(const ValueKey('two-step-nudge-stronger')),
        findsNothing,
      );
      await _tap(t, find.text('Check it'));
      await pumpUntil(t, _dialog);
      expect(find.text(checkupTitle), findsOneWidget);
      expect(
        find.text('Enter the 6-digit code your authenticator app shows.'),
        findsOneWidget,
      );
      await t.enterText(
        find.byKey(const ValueKey('two-step-checkup-code')),
        '000000',
      );
      await _tap(t, find.byKey(const ValueKey('two-step-checkup-check')));
      await pumpUntil(t, find.byKey(const ValueKey('two-step-checkup-failed')));
      expect(find.text(checkupFailed), findsOneWidget);
      await _tap(t, find.byKey(const ValueKey('two-step-checkup-settings')));
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      expect(opened, ['${s.url}/#/settings/security/two-factor']);
      // A YubiKey's or an authenticator app's code: sent as a sign-in sends
      // it, trimmed.
      await t.enterText(
        find.byKey(const ValueKey('two-step-checkup-code')),
        ' 123456 ',
      );
      await _tap(t, find.byKey(const ValueKey('two-step-checkup-check')));
      await pumpUntil(t, find.byKey(const ValueKey('two-step-checkup-works')));
      expect(find.text(checkupWorks), findsOneWidget);
      expect(s.checks, [
        {'twoFactorProvider': 0, 'twoFactorToken': '000000'},
        {'twoFactorProvider': 0, 'twoFactorToken': '123456'},
      ]);
      await _tap(t, find.byKey(const ValueKey('two-step-checkup-close')));
      await pumpUntil(t, find.byKey(const ValueKey('two-step-nudge-stronger')));
      expect(_checkupLine, findsNothing);
    },
  );

  testWidgets('the check-up\'s Not now asks again the next day', (t) async {
    final (s, folder) = await _signedIn(
      t,
      setup: (s) {
        s.due = true;
        s.nudge = null;
      },
    );
    await pumpUntil(t, _checkupLine);
    await _tap(t, find.text('Not now'));
    expect(_checkupLine, findsNothing);
    await t.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 300)),
    );
    expect(
      File('$folder/checkup-date').readAsStringSync().trim(),
      isoInDays(0),
    );
    // The next unlock today: still due on the server, not shown here.
    Core().lock();
    await t.pump(const Duration(seconds: 3));
    await pumpUntil(t, find.text('Unlock PassBundle'));
    await t.enterText(find.byType(TextField).first, samplePassword);
    await t.tap(find.text('Unlock'));
    await pumpUntil(t, find.text('Example Mail'));
    await pumpUntil(t, find.byTooltip('Sync'));
    // Asked again with this unlock's sync, and its answer in.
    final end = DateTime.now().add(const Duration(seconds: 20));
    while (s.asked < 2 && DateTime.now().isBefore(end)) {
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 100)),
      );
      await t.pump();
    }
    expect(s.asked, 2);
    await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
    await t.pump(_step);
    expect(s.due, isTrue);
    expect(_checkupLine, findsNothing);
    expect(s.checks, isEmpty);
  });

  testWidgets(
    'a week after skipping: the line in the server\'s three forms, Set it up, and Not now',
    (t) async {
      final opened = <String>[];
      final (s, folder) = await _signedIn(
        t,
        before: (folder) => _skipped(folder, 8),
        opened: opened,
      );
      final withEmail = find.byKey(
        const ValueKey('two-step-skipped-withEmail'),
      );
      await pumpUntil(t, withEmail);
      expect(
        find.text(
          'Without a second step, your master password and a check by email are enough to sign in on a new device.',
        ),
        findsOneWidget,
      );
      expect(find.byKey(const ValueKey('two-step-nudge-setUp')), findsNothing);
      await _tap(
        t,
        find.descendant(of: withEmail, matching: find.text('Set it up')),
      );
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      expect(opened, ['${s.url}/#/settings/security/two-factor']);
      // On a server without email, the check on.
      s.sendsEmail = false;
      await _sync(t);
      expect(
        find.text(
          'Without a second step, your master password alone can be enough to sign in on a new device.',
        ),
        findsOneWidget,
      );
      // With the new-device check off.
      s.newDeviceCheck = false;
      await _sync(t);
      expect(
        find.text(
          'Without a second step, your master password alone is enough to sign in on a new device.',
        ),
        findsOneWidget,
      );
      // Not now: the skip goes here, and the usual nudge comes back.
      await _tap(
        t,
        find.descendant(
          of: find.byKey(const ValueKey('two-step-skipped-checkOff')),
          matching: find.text('Not now'),
        ),
      );
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 300)),
      );
      expect(File('$folder/two-step-skipped').existsSync(), isFalse);
      await _sync(t);
      expect(
        find.byKey(const ValueKey('two-step-nudge-setUp')),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'the skip\'s line only in its second week: the usual nudge before and after',
    (t) async {
      final (_, folder) = await _signedIn(
        t,
        before: (folder) => _skipped(folder, 3),
      );
      final nudge = find.byKey(const ValueKey('two-step-nudge-setUp'));
      await pumpUntil(t, nudge);
      expect(
        find.byKey(const ValueKey('two-step-skipped-withEmail')),
        findsNothing,
      );
      _skipped(folder, 15);
      await _sync(t);
      expect(nudge, findsOneWidget);
      expect(
        find.byKey(const ValueKey('two-step-skipped-withEmail')),
        findsNothing,
      );
      // Past it, the skip is let go.
      expect(File('$folder/two-step-skipped').existsSync(), isFalse);
    },
  );
}
