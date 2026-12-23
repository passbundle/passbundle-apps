// A new master password before the vault opens, after "This wasn't me"
// (must_change_password.dart, main.dart, vault.dart), through the real core
// (PB_CORE_LIB), with a stand-in for PassBundle's server on this computer
// whose sync says `keykeeperMustChangePassword` (keykeeper-tools
// briefs/recovery-web-api.md, its 14) and whose password change clears it,
// as the server's does: signing in with the mark asks first, then the
// change, and the vault; every unlock asks, whatever unlocked it (the
// master password, a PIN, the Mac's Touch ID as its stand-in gives it, and
// an unlock outside the app's screens, as Android's autofill makes in the
// app's process); an account without a master password is sent to the web
// vault, and its vault opens once a sync says the mark is gone; a vault
// already open isn't interrupted, and asks at its next unlock; and a mark
// the kept sync doesn't have yet, but the unlock's sync does, still asks.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/account_password.dart' show passwordChanged;
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/must_change_password.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _new = 'Seven mallards fly west past 25 yellow boats!';
const _pin = '2580';
const _step = Duration(milliseconds: 400);

/// A stand-in for the account's server: the sample vault's account, with
/// "This wasn't me"'s mark in its sync as [marked] says.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  Map<String, dynamic> get profile => sync['profile'] as Map<String, dynamic>;

  bool get marked => profile['keykeeperMustChangePassword'] == true;
  set marked(bool on) => profile['keykeeperMustChangePassword'] = on;

  /// The password changes it took.
  var changes = 0;

  (int, Object?) reply(String method, String path, Map<String, dynamic> body) {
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
            'Key': profile['key'],
          },
        );
      case ('GET', '/api/sync'):
        return (200, sync);
      // Any new master password clears the mark.
      case ('POST', '/api/accounts/password'):
        profile['key'] = body['key'];
        marked = false;
        changes++;
        return (200, null);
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
      ..headers.contentType = ContentType.json;
    if (value != null) request.response.write(jsonEncode(value));
    await request.response.close();
  }
}

/// Signed in to a stand-in (made as [setup] says first), the app on screen.
Future<_Server> _signedIn(
  WidgetTester t, {
  void Function(_Server)? setup,
  bool seals = false,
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
  if (seals) {
    Core().useDeviceSeal(true);
    addTearDown(() => Core().useDeviceSeal(false));
  }
  openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = const Size(1280, 1000);
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  await t.pumpWidget(const PassBundleApp());
  return s;
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

final _screen = find.byType(MustChangePasswordScreen);
final _change = find.byKey(const ValueKey('account-password'));

/// The screen, with the change it opens by itself once its sync is in,
/// and the change ready (it reads what's waiting first).
Future<void> _asked(WidgetTester t) async {
  await pumpUntil(t, _screen);
  expect(find.text(mustChangeLine), findsOneWidget);
  expect(find.text('Example Mail'), findsNothing);
  await pumpUntil(t, _change);
  await pumpUntilGone(
    t,
    find.descendant(
      of: _change,
      matching: find.byType(LinearProgressIndicator),
    ),
    step: _step,
  );
}

/// Leaves the change, then locks from the screen.
Future<void> _lockFromScreen(WidgetTester t) async {
  await _tap(t, find.descendant(of: _change, matching: find.text('Cancel')));
  await pumpUntilGone(t, _change, step: _step);
  await _tap(t, find.byKey(const ValueKey('must-change-lock')));
  await pumpUntil(t, find.text('Unlock PassBundle'));
}

Future<void> _unlockWithPassword(WidgetTester t) async {
  await t.enterText(find.byType(TextField).first, samplePassword);
  await t.tap(find.text('Unlock'));
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'signed in with the mark: before the vault, why, then Change master password, and the vault once the server has it',
    (t) async {
      final s = await _signedIn(t, setup: (s) => s.marked = true);
      await _asked(t);
      await t.enterText(
        find.byKey(const ValueKey('account-current-password')),
        samplePassword,
      );
      await t.enterText(
        find.byKey(const ValueKey('new-master-password')),
        _new,
      );
      await t.enterText(
        find.byKey(const ValueKey('new-master-password-again')),
        _new,
      );
      await t.pump();
      await _tap(t, find.byKey(const ValueKey('account-password-change')));
      await pumpUntil(
        t,
        find.text('Example Mail'),
        timeout: const Duration(seconds: 40),
      );
      await pumpUntil(t, find.text(passwordChanged));
      expect(s.changes, 1);
      expect(_screen, findsNothing);
      expect(
        Core().recoveryFlagsNow(Core.account)['mustChangePassword'],
        false,
      );
    },
  );

  testWidgets(
    'every unlock asks before the vault: the master password, and a PIN',
    (t) async {
      await _signedIn(t, setup: (s) => s.marked = true, seals: true);
      await _asked(t);
      // A PIN, set while the vault is open behind the screen.
      final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
      expect(set?.ok, isTrue, reason: set?.error);
      await _lockFromScreen(t);

      await pumpUntil(t, find.byKey(const ValueKey('unlock-pin')));
      await t.enterText(find.byKey(const ValueKey('unlock-pin')), _pin);
      await t.tap(find.text('Unlock'));
      await _asked(t);
      await _lockFromScreen(t);

      await pumpUntil(t, find.byKey(const ValueKey('pin-or-password')));
      await _tap(t, find.byKey(const ValueKey('pin-or-password')));
      await _unlockWithPassword(t);
      await _asked(t);
    },
  );

  testWidgets('every unlock asks before the vault: the Mac\'s Touch ID', (
    t,
  ) async {
    final mac = PhoneStandIn(t, mac: true, status: 'setUp')
      ..unlocks = () async {
        // Touch ID gives it, and the Mac's own code opens the vault.
        final unlocked = await Core.unlock(samplePassword);
        return {'ok': unlocked.ok, 'unlocked': unlocked.ok};
      };
    await _signedIn(t, setup: (s) => s.marked = true);
    await _asked(t);
    await _lockFromScreen(t);
    await pumpUntil(t, find.text('Unlock with Touch ID'));
    await _tap(t, find.text('Unlock with Touch ID'));
    await _asked(t);
    expect(mac.unlockPrompts, greaterThan(0));
  });

  testWidgets(
    'every unlock asks before the vault: one outside the app\'s screens, as Android\'s autofill makes in its process',
    (t) async {
      await _signedIn(t, setup: (s) => s.marked = true);
      await _asked(t);
      await _lockFromScreen(t);
      final unlocked = await t.runAsync(() => Core.unlock(samplePassword));
      expect(unlocked?.ok, isTrue);
      // Back to the app, which looks again.
      final binding = t.binding;
      binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await _asked(t);
    },
  );

  testWidgets(
    'an account without a master password is sent to the web vault, and its vault opens once a sync says the mark is gone',
    (t) async {
      final opened = <String>[];
      Core.debugOpenWebsite = (url) async {
        opened.add(url);
        return true;
      };
      addTearDown(() => Core.debugOpenWebsite = null);
      final s = await _signedIn(
        t,
        setup: (s) {
          s.marked = true;
          s.sync['userDecryption'] = {'masterPasswordUnlock': null};
        },
      );
      await pumpUntil(t, _screen);
      expect(find.text(mustChangeWithoutPassword), findsOneWidget);
      await pumpUntil(t, find.text('Check again'));
      expect(_change, findsNothing);
      await _tap(t, find.text('Open the web vault'));
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      expect(opened, [s.url]);
      // Still marked: it says so, and stays.
      await _tap(t, find.byKey(const ValueKey('must-change-check-again')));
      await pumpUntil(
        t,
        find.text(
          'It still needs a new master password. Set one in the web vault first.',
        ),
      );
      expect(find.text('Example Mail'), findsNothing);
      // Set in the web vault: the next sync opens the vault.
      s.marked = false;
      await _tap(t, find.byKey(const ValueKey('must-change-check-again')));
      await pumpUntil(t, find.text('Example Mail'));
      expect(_screen, findsNothing);
    },
  );

  testWidgets(
    'a vault already open isn\'t interrupted by a sync that brings the mark; its next unlock asks',
    (t) async {
      final s = await _signedIn(t);
      await pumpUntil(t, find.text('Example Mail'));
      await pumpUntil(t, find.byTooltip('Sync'));
      s.marked = true;
      await _tap(t, find.byTooltip('Sync'));
      await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 2)));
      await t.pump(_step);
      expect(Core().recoveryFlagsNow(Core.account)['mustChangePassword'], true);
      expect(find.text('Example Mail'), findsOneWidget);
      expect(_screen, findsNothing);
      Core().lock();
      await t.pump(const Duration(seconds: 3));
      await pumpUntil(t, find.text('Unlock PassBundle'));
      await _unlockWithPassword(t);
      await _asked(t);
    },
  );

  testWidgets(
    'a mark the kept sync doesn\'t have yet, but the unlock\'s sync does, still asks before going on',
    (t) async {
      final s = await _signedIn(t);
      await pumpUntil(t, find.text('Example Mail'));
      await pumpUntil(t, find.byTooltip('Sync'));
      Core().lock();
      await t.pump(const Duration(seconds: 3));
      await pumpUntil(t, find.text('Unlock PassBundle'));
      s.marked = true;
      expect(
        Core().recoveryFlagsNow(Core.account)['mustChangePassword'],
        false,
      );
      await _unlockWithPassword(t);
      await _asked(t);
    },
  );
}
