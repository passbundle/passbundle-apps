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
// And an organization's master password policy enforced at sign-in, which
// holds the vault the same way: it names the organization and what's missing,
// a new one that doesn't meet it isn't sent, and turning the policy off opens
// the vault.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/account_password.dart' show passwordChanged;
import 'package:passbundle/core.dart';
import 'package:passbundle/getting_back.dart' show recoveryDate;
import 'package:passbundle/main.dart';
import 'package:passbundle/must_change_password.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _new = 'Seven mallards fly west past 25 yellow boats!';
const _pin = '2580';
const _step = Duration(milliseconds: 400);

// The vault's line once a PIN went, by why, and where a PIN may be set again.
const _pinOffChanged =
    'Unlocking with a PIN is off on this device now, because your master '
    'password changed.';
const _pinOffNeutral =
    'Unlocking with a PIN is off on this device now, because your '
    "account's sign-in changed.";
const _pinAgain = ' You can set a new PIN in Settings.';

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

  /// Contoso's master password policy, or none.
  set policy(Map<String, dynamic>? data) => sync['policies'] = [
    if (data != null)
      {
        'id': 'policy-1',
        'organizationId': (profile['organizations'] as List).first['id'],
        'type': 1,
        'enabled': true,
        'data': data,
      },
  ];

  /// The password changes it took.
  var changes = 0;

  /// What's waiting to get into the account, when the list is answered (a
  /// server without it answers 404).
  List<Map<String, dynamic>>? waiting;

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
      case ('GET', '/api/keykeeper/recovery/waiting') when waiting != null:
        return (
          200,
          {
            'data': waiting,
            'recent': [],
            'waits': {
              'code': {'hours': 72, 'lowered': null},
              'secondStep': {'hours': 168, 'lowered': null},
            },
            'notice': null,
            'locationSource': null,
            'serverDate': DateTime.now().toUtc().toIso8601String(),
            'object': 'list',
          },
        );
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

/// What the policy below asks that the sample master password doesn't have.
const _policy = {'minLength': 40, 'enforceOnLogin': true};
const _policyLine =
    'Contoso asks more of your master password: it needs at least 40 '
    'characters. Set a new one before you go on.';

/// [_asked], for the policy: said on the screen, and over the change.
Future<void> _askedByPolicy(WidgetTester t, [String line = _policyLine]) async {
  await pumpUntil(t, _screen);
  await pumpUntil(t, _change);
  expect(
    find.descendant(of: _screen, matching: find.text(line)),
    findsOneWidget,
  );
  expect(
    find.descendant(of: _change, matching: find.text(line)),
    findsOneWidget,
  );
  expect(find.text(mustChangeLine), findsNothing);
  expect(find.text('Example Mail'), findsNothing);
  await pumpUntilGone(
    t,
    find.descendant(
      of: _change,
      matching: find.byType(LinearProgressIndicator),
    ),
    step: _step,
  );
}

Future<void> _typeChange(WidgetTester t, String typed) async {
  for (final (key, text) in [
    ('account-current-password', samplePassword),
    ('new-master-password', typed),
    ('new-master-password-again', typed),
  ]) {
    await t.enterText(find.byKey(ValueKey(key)), text);
  }
  await t.pump();
  await _tap(t, find.byKey(const ValueKey('account-password-change')));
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
      await pumpUntil(t, find.text('Unlock PassBundle'), step: askedIfLocked);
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
      await pumpUntil(t, find.text('Unlock PassBundle'), step: askedIfLocked);
      s.marked = true;
      expect(
        Core().recoveryFlagsNow(Core.account)['mustChangePassword'],
        false,
      );
      await _unlockWithPassword(t);
      await _asked(t);
    },
  );

  testWidgets(
    'while a new master password set on this device waits, the screen says when it takes effect, with Lock and no change to make',
    (t) async {
      final ends = DateTime.now().add(const Duration(days: 3));
      await _signedIn(
        t,
        setup: (s) {
          s.marked = true;
          s.waiting = [
            {
              'id': 'reset-1',
              'kind': 'pin-reset',
              'stage': 'waiting',
              'startedAt': DateTime.now().toUtc().toIso8601String(),
              'endsAt': ends.toUtc().toIso8601String(),
              'thisDevice': true,
              'approved': false,
              'endsTwoStep': false,
              'mayCancel': true,
              'device': 'PassBundle on macOS',
              'deviceType': 7,
              'ipAddress': null,
              'location': null,
              'organization': null,
            },
          ];
        },
      );
      await pumpUntil(t, _screen);
      final waiting = find.byKey(const ValueKey('must-change-waiting'));
      await pumpUntil(t, waiting);
      expect(
        t.widget<Text>(waiting).data,
        startsWith(
          'A new master password set on this device takes effect on ${recoveryDate(ends)} at ',
        ),
      );
      // Nothing to change until then: the change doesn't open by itself,
      // and isn't offered.
      await t.pump(const Duration(seconds: 2));
      expect(_change, findsNothing);
      expect(find.byKey(const ValueKey('must-change-change')), findsNothing);
      expect(find.text('Example Mail'), findsNothing);
      await _tap(t, find.byKey(const ValueKey('must-change-lock-waiting')));
      await pumpUntil(t, find.text('Unlock PassBundle'));
    },
  );

  testWidgets(
    'after Switch account, All accounts leaves out the marked account\'s items',
    (t) async {
      t.view.devicePixelRatio = 1;
      t.view.physicalSize = const Size(1280, 1000);
      addTearDown(t.view.reset);
      final [w, p] = openAccounts(
        personalProfile: {'keykeeperMustChangePassword': true},
      );
      expect(Core().setAccountLabel('Work', null, w).ok, isTrue);
      expect(Core().setAccountLabel('Personal', null, p).ok, isTrue);
      await t.pumpWidget(const PassBundleApp());
      await _unlockWithPassword(t);
      await pumpUntil(t, find.text('Example Mail'));
      // No server behind these: past the unlock's sync.
      await pumpUntil(t, find.textContaining('Sign in again to get changes'));
      // The marked one, unlocked: its screen, not its vault.
      await _tap(t, find.byTooltip('Accounts'));
      await pumpUntil(t, find.byKey(ValueKey('account-$p')));
      await _tap(t, find.byKey(ValueKey('account-$p')));
      await pumpUntil(t, find.text('Unlock PassBundle'));
      await _unlockWithPassword(t);
      await _asked(t);
      await _tap(
        t,
        find.descendant(of: _change, matching: find.text('Cancel')),
      );
      await pumpUntilGone(t, _change, step: _step);
      // Switched away, both unlocked: All accounts has only the work
      // account's items.
      await _tap(t, find.text('Switch account'));
      await pumpUntil(t, find.byKey(ValueKey('account-$w')));
      await _tap(t, find.byKey(ValueKey('account-$w')).last);
      await pumpUntil(t, find.text('Example Mail'));
      expect(
        {
          for (final a in (Core().accounts()['accounts'] as List).cast<Map>())
            a['id']: a['state'],
        },
        {w: 'unlocked', p: 'unlocked'},
      );
      await _tap(t, find.text('All accounts'));
      await t.pump(_step);
      expect(find.text('Example Mail'), findsOneWidget);
      expect(find.text('Gate code'), findsNothing);
    },
  );

  testWidgets(
    'a new master password that turns this device\'s PIN off says so over the vault, until it\'s closed',
    (t) async {
      await _signedIn(t, setup: (s) => s.marked = true, seals: true);
      await _asked(t);
      final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
      expect(set?.ok, isTrue, reason: set?.error);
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
      final line = find.byKey(const ValueKey('pin-turned-off'));
      await pumpUntil(t, line);
      expect(
        find.descendant(
          of: line,
          matching: find.text('$_pinOffChanged$_pinAgain'),
        ),
        findsOneWidget,
      );
      final status = await t.runAsync(() => Core.pinStatus());
      expect(status?['status'], 'off');
      await _tap(t, find.descendant(of: line, matching: find.text('Close')));
      await pumpUntilGone(t, line, step: _step);
      final after = await t.runAsync(() => Core.pinStatus());
      expect(after?['turnedOff'], false);
    },
  );

  /// Marked, with a PIN set behind the screen, then the change made there:
  /// the vault, once the sign-in with the new one is in.
  Future<Finder> changedWithAPin(
    WidgetTester t, {
    void Function(_Server)? then,
  }) async {
    final s = await _signedIn(t, setup: (s) => s.marked = true, seals: true);
    await _asked(t);
    final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
    expect(set?.ok, isTrue, reason: set?.error);
    then?.call(s);
    await t.enterText(
      find.byKey(const ValueKey('account-current-password')),
      samplePassword,
    );
    await t.enterText(find.byKey(const ValueKey('new-master-password')), _new);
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
    final line = find.byKey(const ValueKey('pin-turned-off'));
    await pumpUntil(t, line);
    return line;
  }

  testWidgets(
    'a PIN set again from Settings takes the line away at once (the recheck\'s RA2-5)',
    (t) async {
      final line = await changedWithAPin(t);
      final set = await t.runAsync(() => Core.setPin(_new, _pin));
      expect(set?.ok, isTrue, reason: set?.error);
      await pumpUntilGone(t, line, step: _step);
    },
  );

  testWidgets(
    'where an organization forbids a PIN now, the line doesn\'t offer one (the recheck\'s RA2-5)',
    (t) async {
      final line = await changedWithAPin(
        t,
        then: (s) => s.sync['policies'] = [
          {
            'id': 'no-pin',
            'organizationId': 'org-without-pins',
            'type': 14,
            'enabled': true,
            'data': null,
            'object': 'policy',
          },
        ],
      );
      expect(
        find.descendant(of: line, matching: find.text(_pinOffChanged)),
        findsOneWidget,
      );
      expect(
        find.descendant(of: line, matching: find.text('Settings')),
        findsNothing,
      );
    },
  );

  testWidgets(
    'a PIN found out of date at a sync, whatever changed elsewhere, is said without guessing why (the recheck\'s RA2-5)',
    (t) async {
      final s = await _signedIn(t, seals: true);
      await pumpUntil(t, find.text('Example Mail'));
      await pumpUntil(t, find.byTooltip('Sync'));
      final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
      expect(set?.ok, isTrue, reason: set?.error);
      // The account's protected key isn't the one the PIN was made for any
      // more (another device changed something that wraps it again).
      s.profile['key'] =
          ((s.sync['ciphers'] as List).first as Map)['name'] as String;
      await _tap(t, find.byTooltip('Sync'));
      final line = find.byKey(const ValueKey('pin-turned-off'));
      await pumpUntil(t, line);
      expect(
        find.descendant(
          of: line,
          matching: find.text('$_pinOffNeutral$_pinAgain'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'a master password an organization\'s policy asks more of: signed in, then why and the change, and the vault once it\'s met',
    (t) async {
      final s = await _signedIn(t, setup: (s) => s.policy = _policy);
      await _askedByPolicy(t);
      // One that doesn't meet it either isn't sent.
      await _typeChange(t, 'Six purple marsupials share');
      await pumpUntil(
        t,
        find.text('Your organization requires at least 40 characters.'),
      );
      expect(s.changes, 0);
      await _typeChange(t, _new);
      await pumpUntil(
        t,
        find.text('Example Mail'),
        timeout: const Duration(seconds: 40),
      );
      await pumpUntil(t, find.text(passwordChanged));
      expect(s.changes, 1);
      expect(_screen, findsNothing);
    },
  );

  testWidgets(
    'every unlock asks for a master password that meets the policy, a PIN\'s too, until the policy is off',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) => s.policy = _policy,
        seals: true,
      );
      await _askedByPolicy(t);
      final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
      expect(set?.ok, isTrue, reason: set?.error);
      await _lockFromScreen(t);
      await pumpUntil(t, find.byKey(const ValueKey('unlock-pin')));
      await t.enterText(find.byKey(const ValueKey('unlock-pin')), _pin);
      await t.tap(find.text('Unlock'));
      // No master password was typed, so it says all the policy asks.
      await _askedByPolicy(
        t,
        'Contoso asks more of your master password. A new one needs at least '
        '40 characters. Set a new one before you go on.',
      );
      await _lockFromScreen(t);
      // Off again: the screen's own sync says so, and the vault opens.
      s.policy = null;
      await pumpUntil(t, find.byKey(const ValueKey('pin-or-password')));
      await _tap(t, find.byKey(const ValueKey('pin-or-password')));
      await _unlockWithPassword(t);
      await pumpUntil(t, find.text('Example Mail'));
      expect(_screen, findsNothing);
    },
  );

  testWidgets(
    'a policy turned on while the vault is open waits for the next unlock, and its sync',
    (t) async {
      final s = await _signedIn(t);
      await pumpUntil(t, find.text('Example Mail'));
      s.policy = _policy;
      expect((await t.runAsync(Core.sync))?.ok, isTrue);
      await t.pump(_step);
      expect(_screen, findsNothing);
      // Off when the vault locked, on when its next unlock syncs.
      s.policy = null;
      expect((await t.runAsync(Core.sync))?.ok, isTrue);
      s.policy = _policy;
      Core().lock();
      await pumpUntil(t, find.text('Unlock PassBundle'), step: askedIfLocked);
      await _unlockWithPassword(t);
      await _askedByPolicy(t);
    },
  );
}
