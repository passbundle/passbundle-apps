// "Do you still remember it" on an account's lock screen (sign_in.dart;
// core/src/remember_check.rs; DESIGN.md in the meta repo, "A device that
// still unlocks (D47.5)" and "Choices made here": 3 days, a month, then every
// three months), through the real core (PB_CORE_LIB), with a stand-in for
// PassBundle's server on this computer for the sign-in: where a PIN is on and
// a check is due by the dates the core keeps in the account's folder, the lock
// screen asks for the master password this time, in the local vaults' words,
// with "Not now" (not again that day) and "I don't remember it" (the reset
// from this device); a right master password passes it and the next waits a
// month; and an account with neither a PIN nor biometrics is never asked.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart' show rememberedWords;
import 'package:passbundle/main.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _pin = '2580';
const _step = Duration(milliseconds: 400);

/// A stand-in for the account's server: the sample vault's account.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  (int, Object?) reply(String method, String path) {
    switch ((method, path)) {
      case ('GET', '/api/config'):
        return (200, {'version': '2026.6.0'});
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
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    await utf8.decoder.bind(request).join();
    final (status, value) = reply(request.method, request.uri.path);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(value));
    await request.response.close();
  }
}

/// Signed in to a stand-in, with a PIN set unless [pin] is false: the app
/// on screen, its vault open, and the folder the core keeps it in.
Future<String> _signedIn(WidgetTester t, {bool pin = true}) async {
  final s = (await t.runAsync(() async {
    final server = _Server(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    server.http.listen(server.answer);
    return server;
  }))!;
  addTearDown(() => t.runAsync(() => s.http.close(force: true)));
  Core().useDeviceSeal(true);
  addTearDown(() => Core().useDeviceSeal(false));
  final dir = openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = const Size(1280, 1000);
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  if (pin) {
    final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
    expect(set?.ok, isTrue, reason: set?.error);
  }
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  return '$dir/accounts/${Core.account}';
}

/// The account's remember checks, as the core keeps them.
File _file(String folder) => File('$folder/remember-check.json');

Map<String, dynamic> _kept(String folder) =>
    jsonDecode(_file(folder).readAsStringSync()) as Map<String, dynamic>;

/// A check due now: the master password was last typed here three days
/// and a minute ago.
void _due(String folder) {
  final from = DateTime.now()
      .subtract(const Duration(days: 3, minutes: 1))
      .millisecondsSinceEpoch;
  _file(folder).writeAsStringSync(jsonEncode({'from': from, 'passed': 0}));
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

Future<void> _lock(WidgetTester t) async {
  Core().lock();
  await t.pump(const Duration(seconds: 3));
  await pumpUntil(t, find.text('Unlock PassBundle'));
  // The PIN's status is asked on an isolate.
  await t.runAsync(
    () => Future<void>.delayed(const Duration(milliseconds: 500)),
  );
  await t.pump(_step);
}

final _asks = find.byKey(const ValueKey('remember-check'));
final _pinField = find.byKey(const ValueKey('unlock-pin'));

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'due three days after the first unlock here: the master password this time, Not now, and I don\'t remember it',
    (t) async {
      final folder = await _signedIn(t);
      // The sign-in with the master password started the clock.
      expect(_kept(folder)['passed'], 0);
      await _lock(t);
      expect(_asks, findsNothing);
      expect(_pinField, findsOneWidget);
      // Three days on.
      await t.enterText(_pinField, _pin);
      await t.tap(find.text('Unlock'));
      await pumpUntil(t, find.text('Example Mail'));
      _due(folder);
      await _lock(t);
      expect(_asks, findsOneWidget);
      expect(find.text(rememberedWords), findsOneWidget);
      expect(_pinField, findsNothing);
      expect(find.byKey(const ValueKey('pin-or-password')), findsNothing);
      expect(
        find.byKey(const ValueKey('forgot-master-password')),
        findsOneWidget,
      );
      // Not now: the PIN, and not again today.
      await _tap(t, find.byKey(const ValueKey('remember-check-not-now')));
      expect(_asks, findsNothing);
      expect(_pinField, findsOneWidget);
      expect(_kept(folder)['notNow'], isA<int>());
      await t.enterText(_pinField, _pin);
      await t.tap(find.text('Unlock'));
      await pumpUntil(t, find.text('Example Mail'));
      await _lock(t);
      expect(_asks, findsNothing);
      // Due again: I don't remember it goes to the reset from this device,
      // with the unlock made for it.
      await t.enterText(_pinField, _pin);
      await t.tap(find.text('Unlock'));
      await pumpUntil(t, find.text('Example Mail'));
      _due(folder);
      await _lock(t);
      await _tap(t, find.byKey(const ValueKey('remember-check-forgot')));
      await pumpUntil(t, find.byKey(const ValueKey('reset-unlock')));
      expect(find.text('First, unlock with your PIN.'), findsOneWidget);
    },
  );

  testWidgets('a right master password passes it, and the next waits a month', (
    t,
  ) async {
    final folder = await _signedIn(t);
    _due(folder);
    await _lock(t);
    expect(_asks, findsOneWidget);
    await t.enterText(find.byType(TextField).first, samplePassword);
    await t.tap(find.text('Unlock'));
    await pumpUntil(t, find.text('Example Mail'));
    final kept = _kept(folder);
    expect(kept['passed'], 1);
    final since = DateTime.now().millisecondsSinceEpoch - (kept['from'] as int);
    expect(since, lessThan(const Duration(minutes: 1).inMilliseconds));
    await _lock(t);
    expect(_asks, findsNothing);
    expect(_pinField, findsOneWidget);
  });

  testWidgets('without a PIN or biometrics, it never asks', (t) async {
    final folder = await _signedIn(t, pin: false);
    _due(folder);
    await _lock(t);
    expect(_asks, findsNothing);
    expect(find.byKey(const ValueKey('remember-check-not-now')), findsNothing);
  });
}
