// What tells the person someone is getting back into their account
// (recovery_notices.dart, vault.dart, main.dart, sign_in.dart), through the
// real core (PB_CORE_LIB), with stand-ins for PassBundle's server on this
// computer answering `GET /api/keykeeper/recovery/waiting`, Cancel, "This
// wasn't me", and the rest as the API has them (keykeeper-tools
// briefs/recovery-web-api.md, its 4, 7, 8, and 14), each writing down what
// it's sent: the prompt over the vault after the unlock's sync for each
// kind, with its words, dates, place, and the location database's credit,
// then Cancel it and each kind's fix (a delete's, and a Cancel after the
// release, included); none for this device's own request; It's me never
// asking again on this device, after locking and after the app opens
// again; a request an organization's policy started; two accounts each
// asked, each named, each canceled on its own server; what ended lately,
// one line each, once; the server's line about email, once, from the
// waiting list and from the sync; the lock screen's line while locked with
// the refresh token kept beside the vault (the test core's store keeps
// one), nothing on an answer that's signed out or can't be had, and nothing
// asked on the Mac or the iPhone; and "Your account was recovered on
// <device> at <time>.": shown once, It was me, This wasn't me with
// `mayAnswer` true and false, `newPasswordSet`, and none for this device's
// own recovery. The sample vault's account signs in to it first.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/getting_back_in.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/must_change_password.dart';
import 'package:passbundle/recovery_notices.dart';
import 'package:passbundle/sign_in_history.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _base = '/api/keykeeper/recovery';
const _computer = Size(1280, 1100);
const _step = Duration(milliseconds: 400);
const _id = '6f1c2a9e-1b2c-4d5e-8f90-1234567890ab';
const _own = '7a2d3b0f-2c3d-4e6f-9a01-2345678901bc';
const _android = 'An app on Android';
const _firefox = 'Web vault in Firefox';

const _months = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

/// At 10:41 on a day of this year, where this computer is.
DateTime _on(int month, int day) =>
    DateTime(DateTime.now().year, month, day, 10, 41);

String _iso(DateTime at) => at.toUtc().toIso8601String();

/// "December 18", with the year when it isn't this one, worked out here on
/// its own.
String _day(DateTime at) {
  final l = at.toLocal();
  final year = l.year == DateTime.now().year ? '' : ', ${l.year}';
  return '${_months[l.month - 1]} ${l.day}$year';
}

String _clock(DateTime at) {
  final l = at.toLocal();
  final minute = l.minute.toString().padLeft(2, '0');
  final hour = l.hour % 12 == 0 ? 12 : l.hour % 12;
  return '$hour:$minute ${l.hour < 12 ? 'AM' : 'PM'}';
}

/// "December 18 at 10:41 AM", as a 12-hour device says it.
String _when(DateTime at) => '${_day(at)} at ${_clock(at)}';

/// "10:41 AM on December 18", as a line over the vault says a moment.
String _at(DateTime at) => '${_clock(at)} on ${_day(at)}';

/// A request waiting, as `GET /api/keykeeper/recovery/waiting` lists one.
Map<String, dynamic> _request(
  String id,
  String kind, {
  String stage = 'waiting',
  String? device = _android,
  bool here = false,
  bool mayCancel = true,
  bool endsTwoStep = false,
}) => {
  'id': id,
  'kind': kind,
  'stage': stage,
  'device': device,
  'deviceType': device == null ? null : 0,
  'thisDevice': here,
  'ipAddress': '203.0.113.7',
  'location': 'Berlin, Germany',
  'startedAt': _iso(_on(12, 15)),
  'endsAt': _iso(_on(12, 18)),
  'approved': false,
  'endsTwoStep': endsTwoStep,
  'organization': mayCancel ? null : 'Contoso',
  'mayCancel': mayCancel,
  'object': 'keykeeperRecoveryRequest',
};

/// What ended lately, as the waiting list's `recent` has it.
Map<String, dynamic> _ended(
  String id,
  String what,
  DateTime at, {
  String kind = 'code',
  String? device = _android,
  Map<String, dynamic>? canceledBy,
}) => {
  'id': id,
  'kind': kind,
  'what': what,
  'at': _iso(at),
  'device': device,
  'ipAddress': '203.0.113.9',
  'location': null,
  'canceledBy': canceledBy,
  'afterRelease': false,
  'mayAnswer': what == 'finished',
  'object': 'keykeeperRecoveryEnded',
};

/// A stand-in for the account's server.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  /// Its address as the prompt names it beside an email two accounts
  /// share.
  String get authority => Uri.parse(url).authority;

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  Map<String, dynamic> get profile => sync['profile'] as Map<String, dynamic>;

  /// What's waiting, and what ended lately.
  final data = <Map<String, dynamic>>[];
  final recent = <Map<String, dynamic>>[];

  /// The server's line when it stopped sending email.
  String? notice;

  /// The sign-in answer's latest finished recovery; with [ownRecovery], it
  /// was this device's.
  Map<String, dynamic>? recovered;
  bool ownRecovery = false;

  /// This device's identifier, as it signed in.
  String device = '';

  /// The refresh grant refused (the session is over), or the waiting list
  /// unanswerable.
  bool refuseRefresh = false;
  bool waitingDown = false;

  /// What "This wasn't me" answers.
  Map<String, dynamic> notMe = {
    'signedOut': _firefox,
    'mustChangePassword': true,
    'newPasswordSet': false,
  };

  /// What the notices' answers sent (Cancel, "This wasn't me", the
  /// sign-in history), by method and path; and how many times the waiting
  /// list was asked.
  final sent = <String>[];
  int polls = 0;

  Map<String, dynamic> get settings => {
    'code': {'createdAt': _iso(_on(12, 15))},
    'waits': {
      'code': {'hours': 72, 'lowered': null},
      'secondStep': {'hours': 168, 'lowered': null},
    },
    'strict': {
      'on': false,
      'passkeyOnly': false,
      'policy': 'members',
      'organization': null,
      'turningOff': null,
      'passkeyOnlyTurningOff': null,
    },
    'sendsEmail': true,
    'object': 'keykeeperRecovery',
  };

  (int, Object?) token(Map<String, String> form) {
    if (form['grant_type'] == 'refresh_token' && refuseRefresh) {
      return (400, {'error': 'invalid_grant'});
    }
    if (form['grant_type'] == 'password') {
      device = form['deviceIdentifier'] ?? device;
    }
    final recovered = this.recovered;
    return (
      200,
      {
        'access_token': 'a.b.c',
        'expires_in': 3600,
        'refresh_token': 'refresh',
        'token_type': 'Bearer',
        'Key': profile['key'],
        if (recovered != null)
          'KeykeeperRecovered': {
            ...recovered,
            if (ownRecovery) 'DeviceIdentifier': device,
          },
      },
    );
  }

  (int, Object?) reply(String method, String path, Map<String, dynamic> body) {
    final canceling = RegExp(
      r'^/api/keykeeper/recovery/requests/([^/]+)/cancel$',
    ).firstMatch(path);
    if (canceling != null && method == 'POST') {
      final index = data.indexWhere((r) => r['id'] == canceling[1]);
      if (index < 0) return (404, {'message': 'This request has ended.'});
      final r = data.removeAt(index);
      return (
        200,
        {
          'canceled': true,
          'id': r['id'],
          'kind': r['kind'],
          'device': r['device'],
          'afterRelease': r['stage'] == 'released',
          'object': 'keykeeperRecoveryCanceled',
        },
      );
    }
    if (RegExp(r'^/api/keykeeper/recovered/[^/]+/not-me$').hasMatch(path)) {
      profile['keykeeperMustChangePassword'] = notMe['mustChangePassword'];
      return (200, {...notMe, 'object': 'keykeeperNotMe'});
    }
    switch ((method, path)) {
      case ('GET', '/api/config'):
        return (200, {'version': '2026.6.0'});
      case ('POST', '/identity/accounts/prelogin'):
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case ('GET', '/api/sync'):
        return (200, sync);
      case ('GET', '$_base/waiting'):
        polls++;
        if (waitingDown) return (503, {'message': 'Service Unavailable'});
        return (
          200,
          {
            'data': data,
            'recent': recent,
            'waits': settings['waits'],
            'notice': notice,
            'locationSource': {
              'name': 'IP Geolocation by DB-IP',
              'url': 'https://db-ip.com',
            },
            'serverDate': _iso(DateTime.now()),
            'object': 'list',
          },
        );
      case ('GET', _base):
        return (200, settings);
      case ('GET', '/api/keykeeper/sign-ins'):
        return (
          200,
          {
            'signedIn': [],
            'data': [],
            'keptDays': 90,
            'locationSource': null,
            'object': 'list',
          },
        );
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final path = request.uri.path;
    final (int, Object?) result;
    if (path == '/identity/connect/token') {
      result = token(Uri.splitQueryString(text));
    } else {
      if (path.startsWith('$_base/requests/') ||
          path.startsWith('/api/keykeeper/recovered/') ||
          path.startsWith('/api/keykeeper/sign-ins')) {
        sent.add('${request.method} $path');
      }
      final body = text.startsWith('{')
          ? jsonDecode(text) as Map<String, dynamic>
          : <String, dynamic>{};
      result = reply(request.method, path, body);
    }
    final (status, value) = result;
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json;
    if (value != null) request.response.write(jsonEncode(value));
    await request.response.close();
  }
}

Future<_Server> _serve(WidgetTester t) async {
  final s = (await t.runAsync(() async {
    final server = _Server(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    server.http.listen(server.answer);
    return server;
  }))!;
  addTearDown(() => t.runAsync(() => s.http.close(force: true)));
  return s;
}

/// The browser, stood in for: the addresses it was asked to open.
List<String> _browser() {
  final opened = <String>[];
  Core.debugOpenWebsite = (url) async {
    opened.add(url);
    return true;
  };
  addTearDown(() => Core.debugOpenWebsite = null);
  return opened;
}

/// Signed in to a stand-in (made as [setup] says first), the app on screen
/// with the vault's first sync in. The core's folder.
Future<(_Server, String)> _signedIn(
  WidgetTester t, {
  void Function(_Server)? setup,
  bool seals = false,
}) async {
  final s = await _serve(t);
  setup?.call(s);
  if (seals) {
    Core().useDeviceSeal(true);
    addTearDown(() => Core().useDeviceSeal(false));
  }
  final dir = openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = _computer;
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  await pumpUntil(t, find.byTooltip('Sync'));
  return (s, dir);
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

/// Real time for the core's calls, with the screens drawn after.
Future<void> _wait(WidgetTester t, [int ms = 1500]) async {
  await t.runAsync(() => Future<void>.delayed(Duration(milliseconds: ms)));
  await t.pump(_step);
}

/// Locks the account shown, as its time running out would: the app hears
/// it at its next tick.
Future<void> _lock(WidgetTester t) async {
  Core().lock();
  await pumpUntil(t, find.text('Unlock PassBundle'), step: askedIfLocked);
}

/// Unlocks with the master password, the vault's sync in.
Future<void> _unlock(WidgetTester t) async {
  await t.enterText(find.byType(TextField).first, samplePassword);
  await t.tap(find.text('Unlock'));
  await pumpUntil(t, find.text('Example Mail'));
  await pumpUntil(t, find.byTooltip('Sync'));
}

Finder _prompt(String id) => find.byKey(ValueKey('recovery-prompt-$id'));
Finder _inPrompt(String id, String words) =>
    find.descendant(of: _prompt(id), matching: find.text(words));
final _itsMe = find.byKey(const ValueKey('recovery-its-me'));
final _cancelIt = find.byKey(const ValueKey('recovery-cancel-it'));
final _line = find.byType(RecoveryLineBanner);
final _lockedLine = find.byKey(const ValueKey('locked-recovery-line'));

/// No prompt over the vault, after the unlock's asking and a poll more.
Future<void> _noPrompt(WidgetTester t) async {
  await _wait(t);
  await t.pump(const Duration(seconds: 11));
  await _wait(t);
  expect(find.byType(RecoveryPromptDialog), findsNothing);
}

/// The core's file of what this device answered, in the account's folder.
Map<String, dynamic> _noticed(String dir) {
  final file = Directory(dir)
      .listSync(recursive: true)
      .whereType<File>()
      .firstWhere((f) => f.path.endsWith('recovery-notices.json'));
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

void main() {
  setUpAll(loadFonts);

  for (final (kind, title, lead, fix, action) in [
    (
      'code',
      'Someone is getting back into your account',
      'Someone is getting back into your account with your recovery code.',
      'Someone has your recovery code. Make a new one.',
      'Make a new recovery code',
    ),
    (
      'second-step',
      'Someone is getting back into your account',
      'Someone is getting back into your account after losing their second step.',
      'Someone knows your master password. Change it.',
      'Change master password',
    ),
    (
      'pin-reset',
      'Someone is getting back into your account',
      'Someone is getting back into your account from an unlocked app on $_android.',
      'Someone has $_android unlocked. Sign it out.',
      // It opens the sign-in history, where that device is signed out:
      // the button says where it goes (the review, RA-R5).
      'Sign-in history',
    ),
    (
      'delete',
      'Account deletion requested',
      'Your account will be deleted on ${_when(_on(12, 18))}, after a request by email link.',
      'Someone may have your email. Change its password and turn on its own two-step login.',
      null,
    ),
    (
      'strict-off',
      'Strict is turning off',
      "Strict turns off on ${_when(_on(12, 18))}. If that wasn't you, cancel it.",
      null,
      null,
    ),
    (
      'passkey-only-off',
      'Only a passkey or security key is turning off',
      "Only a passkey or security key turns off on ${_when(_on(12, 18))}. If that wasn't you, cancel it.",
      null,
      null,
    ),
    (
      'released',
      'Someone is getting back into your account',
      'Someone is getting back into your account with your recovery code.',
      "It was canceled after that device received your vault's key. Change your encryption key to lock it out.",
      'Change encryption key',
    ),
  ]) {
    testWidgets(
      'after the unlock\'s sync, $kind prompts over the vault with its words, device, place and credit, and when; then Cancel and its fix',
      (t) async {
        final opened = _browser();
        final (s, _) = await _signedIn(
          t,
          setup: (s) => s.data.addAll([
            // This device's own never prompts.
            _request(_own, 'code', here: true),
            kind == 'released'
                ? _request(_id, 'code', stage: 'released')
                : _request(
                    _id,
                    kind,
                    device: kind == 'delete' ? null : _android,
                    endsTwoStep: kind == 'second-step',
                  ),
          ]),
        );
        await pumpUntil(t, _prompt(_id));
        expect(_prompt(_own), findsNothing);
        expect(_inPrompt(_id, title), findsOneWidget);
        expect(_inPrompt(_id, lead), findsOneWidget);
        // One account here: none named.
        expect(_inPrompt(_id, 'Account'), findsNothing);
        expect(
          _inPrompt(_id, _android),
          kind == 'delete' ? findsNothing : findsOneWidget,
        );
        expect(_inPrompt(_id, 'Berlin, Germany (203.0.113.7)'), findsOneWidget);
        expect(_inPrompt(_id, 'IP Geolocation by DB-IP'), findsOneWidget);
        expect(_inPrompt(_id, _when(_on(12, 15))), findsOneWidget);
        final ends = const {'code', 'second-step', 'pin-reset', 'released'};
        expect(
          _inPrompt(_id, _when(_on(12, 18))),
          ends.contains(kind) ? findsOneWidget : findsNothing,
        );
        expect(
          _inPrompt(_id, 'When it ends, two-step login is turned off.'),
          kind == 'second-step' ? findsOneWidget : findsNothing,
        );
        expect(
          _inPrompt(
            _id,
            "It was opened at that device's request; finishing is still possible until you cancel.",
          ),
          kind == 'released' ? findsOneWidget : findsNothing,
        );
        expect(
          find.descendant(
            of: _cancelIt,
            matching: find.text(
              kind == 'delete' ? 'Keep my account' : 'Cancel it',
            ),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(of: _itsMe, matching: find.text("It's me")),
          findsOneWidget,
        );

        await _tap(t, _cancelIt);
        if (fix == null) {
          await pumpUntil(t, find.text('Canceled.'));
          expect(s.sent, ['POST $_base/requests/$_id/cancel']);
          expect(
            find.byKey(const ValueKey('recovery-after-cancel')),
            findsNothing,
          );
          return;
        }
        await pumpUntil(t, find.byKey(const ValueKey('recovery-after-cancel')));
        expect(s.sent, ['POST $_base/requests/$_id/cancel']);
        expect(find.text('Request canceled'), findsOneWidget);
        expect(find.text(fix), findsOneWidget);
        final buttons = find.descendant(
          of: find.byKey(const ValueKey('recovery-after-cancel')),
          matching: find.byType(FilledButton),
        );
        if (action == null) {
          expect(buttons, findsNothing);
          return;
        }
        expect(
          find.descendant(of: buttons, matching: find.text(action)),
          findsOneWidget,
        );
        await _tap(t, buttons);
        switch (kind) {
          case 'code':
            await pumpUntil(t, find.byType(GettingBackInPage));
          case 'second-step':
            await pumpUntil(t, find.byKey(const ValueKey('account-password')));
          case 'pin-reset':
            await pumpUntil(t, find.byType(SignInHistoryPage));
          case 'released':
            await _wait(t, 300);
            expect(opened, ['${s.url}$keyChangePath']);
        }
        // Gone, and not asked again.
        expect(_prompt(_id), findsNothing);
      },
    );
  }

  testWidgets(
    'It\'s me closes it and asks nothing more for it on this device, after locking and after the app opens again',
    (t) async {
      final (s, dir) = await _signedIn(
        t,
        setup: (s) => s.data.addAll([
          _request(_id, 'code'),
          _request(_own, 'second-step', here: true),
        ]),
      );
      await pumpUntil(t, _prompt(_id));
      await _tap(t, _itsMe);
      await pumpUntilGone(t, _prompt(_id), step: _step);
      // Nothing is sent: the core keeps it, in the account's folder.
      expect(s.sent, isEmpty);
      await _wait(t);
      expect(_noticed(dir)['itsMe'], [_id]);
      await _noPrompt(t);

      await _lock(t);
      // Locked: the lock screen's line counts only what would prompt.
      await _wait(t);
      expect(_lockedLine, findsNothing);
      await _unlock(t);
      await _noPrompt(t);

      // The app opens again: nothing of the screens' own is left.
      await t.pumpWidget(const SizedBox());
      await t.pumpWidget(const PassBundleApp());
      await pumpUntil(t, find.text('Example Mail'));
      await _noPrompt(t);
      expect(s.polls, greaterThan(2));

      // A new request still prompts.
      s.data.add(
        _request(
          '8b3e4c1a-3d4e-4f70-8b12-3456789012cd',
          'delete',
          device: null,
        ),
      );
      await t.pump(const Duration(seconds: 11));
      await pumpUntil(t, _prompt('8b3e4c1a-3d4e-4f70-8b12-3456789012cd'));
    },
  );

  testWidgets(
    'a request an organization\'s policy started says so, with no Cancel',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) => s.data.add(
          _request(_id, 'strict-off', mayCancel: false, device: null),
        ),
      );
      await pumpUntil(t, _prompt(_id));
      expect(
        _inPrompt(_id, 'Strict turns off on ${_when(_on(12, 18))}.'),
        findsOneWidget,
      );
      expect(_inPrompt(_id, policyStarted), findsOneWidget);
      expect(_cancelIt, findsNothing);
      await _tap(t, _itsMe);
      await pumpUntilGone(t, _prompt(_id), step: _step);
      expect(s.sent, isEmpty);
    },
  );

  testWidgets(
    'two accounts signed in: each is asked, its prompt names it, and Cancel goes to its own server',
    (t) async {
      final a = await _serve(t);
      final b = await _serve(t);
      a.data.add(_request(_id, 'code'));
      b.data.add(_request(_own, 'second-step'));
      // Another account, with the same email and keys, on another server.
      b.profile['id'] = '0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';
      openEmpty();
      t.view.devicePixelRatio = 1;
      t.view.physicalSize = _computer;
      addTearDown(t.view.reset);
      for (final s in [a, b]) {
        final answer = await t.runAsync(
          () => Core.signIn(s.url, _email, samplePassword),
        );
        expect(answer?.ok, isTrue, reason: answer?.error);
      }
      final unlocked = [
        for (final x in Core().accounts()['accounts'] as List)
          if ((x as Map)['state'] == 'unlocked') x['id'],
      ];
      expect(unlocked.length, 2);
      await t.pumpWidget(const PassBundleApp());
      await pumpUntil(t, find.text('Example Mail'));
      // The one shown first: the second signed in to.
      await pumpUntil(t, _prompt(_own));
      expect(_inPrompt(_own, 'Account'), findsOneWidget);
      expect(_inPrompt(_own, '$_email · ${b.authority}'), findsOneWidget);
      await _tap(t, _itsMe);
      await pumpUntil(t, _prompt(_id));
      expect(_inPrompt(_id, '$_email · ${a.authority}'), findsOneWidget);
      await _tap(t, _cancelIt);
      await pumpUntil(t, find.byKey(const ValueKey('recovery-after-cancel')));
      expect(a.sent, ['POST $_base/requests/$_id/cancel']);
      expect(b.sent, isEmpty);
      expect(a.polls, greaterThan(0));
      expect(b.polls, greaterThan(0));
    },
  );

  testWidgets(
    'what ended lately shows one line at a time over the vault, each once on this device',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) => s.recent.addAll([
          _ended('e2', 'wrong-second-step', _on(12, 20)),
          _ended(
            'e1',
            'canceled',
            _on(12, 19),
            canceledBy: {'by': 'device', 'device': _firefox},
          ),
          _ended(
            'e3',
            'not-deleted',
            _on(12, 21),
            kind: 'delete',
            device: null,
          ),
          _ended(
            'e4',
            'canceled',
            _on(12, 22),
            kind: 'delete',
            device: null,
            canceledBy: {'by': 'email', 'device': null},
          ),
        ]),
      );
      final lines = [
        'A request to get into your account from $_android was canceled by $_firefox.',
        'Your recovery code was used on $_android at ${_at(_on(12, 20))}, but the second step after it was wrong. If that wasn\'t you, someone has your recovery code: make a new one.',
        "Your account wasn't deleted, because you're an organization's only owner.",
        'A request to delete your account was canceled by an email link.',
      ];
      for (final (i, words) in lines.indexed) {
        await pumpUntil(t, find.text(words));
        expect(_line, findsOneWidget);
        // After a wrong second step: make a new recovery code.
        expect(
          find.text('Make a new recovery code'),
          i == 1 ? findsOneWidget : findsNothing,
        );
        await _tap(t, find.byKey(const ValueKey('recovery-line-close')));
        await pumpUntilGone(t, find.text(words), step: _step);
      }
      await _wait(t);
      expect(_line, findsNothing);
      expect(s.sent, isEmpty);
      await _lock(t);
      await _unlock(t);
      await _wait(t);
      await t.pump(const Duration(seconds: 11));
      await _wait(t);
      expect(_line, findsNothing);
    },
  );

  testWidgets('the server\'s line about email, once on this device', (t) async {
    const notice =
        'This server stopped sending email, so recovering a lost second step is off until it does. Your recovery code still works.';
    await _signedIn(t, setup: (s) => s.notice = notice);
    await pumpUntil(t, find.text(notice));
    await _tap(t, find.byKey(const ValueKey('recovery-line-close')));
    await pumpUntilGone(t, find.text(notice), step: _step);
    await _lock(t);
    await _unlock(t);
    await _wait(t);
    expect(find.text(notice), findsNothing);
  });

  testWidgets(
    'the sync\'s keykeeperEmailStopped says the same line, with no notice in the list',
    (t) async {
      await _signedIn(
        t,
        setup: (s) => s.profile['keykeeperEmailStopped'] = true,
      );
      await pumpUntil(t, find.text(emailStoppedLine));
    },
  );

  testWidgets(
    'locked, the lock screen says someone is getting back in, asked every 60 seconds with the kept refresh token; unanswerable, nothing; never on the Mac or the iPhone',
    (t) async {
      final (s, _) = await _signedIn(t);
      await _lock(t);
      await _wait(t);
      expect(_lockedLine, findsNothing);
      final before = s.polls;
      // This device's own: nothing.
      s.data.add(_request(_own, 'code', here: true));
      await t.pump(const Duration(seconds: 61));
      await _wait(t);
      expect(s.polls, greaterThan(before));
      expect(_lockedLine, findsNothing);

      s.data.add(_request(_id, 'pin-reset'));
      await t.pump(const Duration(seconds: 61));
      await pumpUntil(t, _lockedLine);
      expect(find.text(lockedLine), findsOneWidget);
      // Nothing about the request while locked.
      expect(find.textContaining(_android), findsNothing);
      expect(find.textContaining('Berlin'), findsNothing);

      // A list that can't be had: nothing.
      s.waitingDown = true;
      await t.pump(const Duration(seconds: 61));
      await pumpUntilGone(t, _lockedLine, step: _step);
      expect(Core().state()['state'], 'locked');

      // Unlocked: the prompt has the details.
      s.waitingDown = false;
      await _unlock(t);
      await pumpUntil(t, _prompt(_id));
    },
  );

  testWidgets(
    'locked, once the server says the session is over nothing shows, the account stays, and it isn\'t asked again',
    (t) async {
      final (s, _) = await _signedIn(t);
      await _lock(t);
      s.data.add(_request(_id, 'pin-reset'));
      await t.pump(const Duration(seconds: 61));
      await pumpUntil(t, _lockedLine);
      s.refuseRefresh = true;
      await t.pump(const Duration(seconds: 61));
      await pumpUntilGone(t, _lockedLine, step: _step);
      expect((Core().accounts()['accounts'] as List).length, 1);
      expect(Core().state()['state'], 'locked');
      // That session never comes back, whatever the server says next.
      s.refuseRefresh = false;
      final before = s.polls;
      await t.pump(const Duration(seconds: 61));
      await _wait(t);
      expect(s.polls, before);
      expect(_lockedLine, findsNothing);
    },
  );

  test('the Mac and the iPhone don\'t ask while locked', () {
    expect(asksWhileLocked, isTrue);
    debugMac = true;
    expect(asksWhileLocked, isFalse);
    debugMac = null;
    debugIPhone = true;
    expect(asksWhileLocked, isFalse);
    debugIPhone = null;
  });

  // "Your account was recovered on <device> at <time>."
  final notMe = find.byKey(const ValueKey('recovery-not-me'));
  final wasMe = find.byKey(const ValueKey('recovery-it-was-me'));
  final recoveredWords =
      'Your account was recovered on $_firefox at ${_at(_on(12, 21))}.';
  Map<String, dynamic> recovered({bool mayAnswer = true}) => {
    'Id': _id,
    'Kind': 'code',
    'Device': _firefox,
    'DeviceIdentifier': 'c0ffee00-1111-4222-8333-444455556666',
    'At': _iso(_on(12, 21)),
    'MayAnswer': mayAnswer,
  };

  testWidgets(
    'after a sign-in, a recovery another device finished is one line, shown once: It was me',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) {
          s.recovered = recovered();
          // The waiting list's own line for it isn't shown as well.
          s.recent.add(_ended(_id, 'finished', _on(12, 21), device: _firefox));
        },
      );
      await pumpUntil(t, find.text(recoveredWords));
      expect(_line, findsOneWidget);
      expect(notMe, findsOneWidget);
      await _tap(t, wasMe);
      await pumpUntilGone(t, find.text(recoveredWords), step: _step);
      await _wait(t);
      await t.pump(const Duration(seconds: 11));
      await _wait(t);
      expect(_line, findsNothing);
      expect(s.sent, isEmpty);
      await _lock(t);
      await _unlock(t);
      await _wait(t);
      expect(find.text(recoveredWords), findsNothing);
    },
  );

  testWidgets(
    'This wasn\'t me asks once, signs that device out, and the next unlock asks for a new master password; the vault open isn\'t interrupted',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) => s.recovered = recovered(),
      );
      await pumpUntil(t, find.text(recoveredWords));
      await _tap(t, notMe);
      await pumpUntil(t, find.byKey(const ValueKey('not-me-question')));
      expect(
        find.text('Sign out $_firefox and change your master password?'),
        findsOneWidget,
      );
      // No: nothing sent, and the line stays.
      await _tap(t, find.text('Cancel'));
      await pumpUntilGone(
        t,
        find.byKey(const ValueKey('not-me-question')),
        step: _step,
      );
      expect(s.sent, isEmpty);
      expect(find.text(recoveredWords), findsOneWidget);
      await _tap(t, notMe);
      await pumpUntil(t, find.byKey(const ValueKey('not-me-confirm')));
      await _tap(t, find.byKey(const ValueKey('not-me-confirm')));
      await pumpUntil(t, find.byKey(const ValueKey('not-me-done')));
      expect(s.sent, ['POST /api/keykeeper/recovered/$_id/not-me']);
      expect(
        find.text(
          '$_firefox was signed out. Every device will ask for a new master password at its next unlock.',
        ),
        findsOneWidget,
      );
      await _tap(t, find.text('Close'));
      await pumpUntilGone(t, find.text(recoveredWords), step: _step);
      // Still the vault.
      expect(find.text('Example Mail'), findsOneWidget);
      expect(find.byType(MustChangePasswordScreen), findsNothing);
      await _lock(t);
      await t.enterText(find.byType(TextField).first, samplePassword);
      await t.tap(find.text('Unlock'));
      await pumpUntil(t, find.byType(MustChangePasswordScreen));
      expect(find.text(mustChangeLine), findsOneWidget);
    },
  );

  // The server's answer once a recovery set a new master password: the
  // person never knew it, so nothing asks for a new one (RW2-1), and the
  // answer says to set their own from a device that still unlocks, without
  // the one that device set.
  const newPasswordSet = {
    'signedOut': _firefox,
    'mustChangePassword': false,
    'newPasswordSet': true,
  };
  const setYourOwn =
      "$_firefox was signed out. It set a new master password, which you don't know. Set your own from PassBundle on a phone or computer of yours that still unlocks: it won't ask for the one that device set. Then change your encryption key in the web vault.";

  testWidgets(
    'This wasn\'t me after a recovery that set a new master password says to set your own from a device that still unlocks, and asks for no master password',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) {
          s.recovered = recovered();
          s.notMe = newPasswordSet;
        },
      );
      await pumpUntil(t, find.text(recoveredWords));
      await _tap(t, notMe);
      await _tap(t, find.byKey(const ValueKey('not-me-confirm')));
      await pumpUntil(t, find.byKey(const ValueKey('not-me-done')));
      expect(find.text(setYourOwn), findsOneWidget);
      // No PIN or biometrics here: nothing to set it with on this device.
      expect(find.text('Set a new master password'), findsNothing);
      expect(s.sent, ['POST /api/keykeeper/recovered/$_id/not-me']);
      expect(
        Core().recoveryFlagsNow(Core.account)['mustChangePassword'],
        false,
      );
      await _tap(t, find.text('Close'));
      expect(find.byType(MustChangePasswordScreen), findsNothing);
    },
  );

  testWidgets(
    'where this device unlocks with a PIN, that answer sets a new master password here, without the one that device set',
    (t) async {
      await _signedIn(
        t,
        seals: true,
        setup: (s) {
          s.recovered = recovered();
          s.notMe = newPasswordSet;
        },
      );
      final set = await t.runAsync(() => Core.setPin(samplePassword, '2580'));
      expect(set?.ok, isTrue, reason: set?.error);
      await pumpUntil(t, find.text(recoveredWords));
      await _tap(t, notMe);
      await _tap(t, find.byKey(const ValueKey('not-me-confirm')));
      await pumpUntil(t, find.byKey(const ValueKey('not-me-done')));
      expect(find.text(setYourOwn), findsOneWidget);
      await _tap(t, find.text('Set a new master password'));
      // The reset from this device: its own unlock first, never the master
      // password.
      await pumpUntil(t, find.byKey(const ValueKey('reset-unlock')));
      expect(find.text('First, unlock with your PIN.'), findsOneWidget);
      expect(
        find.byKey(const ValueKey('account-current-password')),
        findsNothing,
      );
    },
  );

  testWidgets(
    'once the sessions ended since, This wasn\'t me says the server\'s sentence and opens the sign-in history, sending nothing',
    (t) async {
      final (s, _) = await _signedIn(
        t,
        setup: (s) => s.recovered = recovered(mayAnswer: false),
      );
      await pumpUntil(t, find.text(recoveredWords));
      await _tap(t, notMe);
      await pumpUntil(t, find.byKey(const ValueKey('not-me-sessions-ended')));
      expect(find.text(sessionsEndedSince), findsOneWidget);
      expect(s.sent, isEmpty);
      await _tap(t, find.text('Sign-in history'));
      await pumpUntil(t, find.byType(SignInHistoryPage));
      expect(s.sent, ['GET /api/keykeeper/sign-ins']);
    },
  );

  testWidgets(
    'a recovery this device finished shows no line, nor its finished item',
    (t) async {
      await _signedIn(
        t,
        setup: (s) {
          s.recovered = recovered();
          s.ownRecovery = true;
          s.recent.add(_ended(_id, 'finished', _on(12, 21), device: _firefox));
        },
      );
      await _wait(t);
      await t.pump(const Duration(seconds: 11));
      await _wait(t);
      expect(_line, findsNothing);
    },
  );
}
