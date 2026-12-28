// Settings' "Sign-in history" (sign_in_history.dart), through the real core
// (PB_CORE_LIB), with a stand-in for PassBundle's server on this computer
// that answers `GET /api/keykeeper/sign-ins` and "Sign out this device" as
// the API has them (keykeeper-tools briefs/recovery-web-api.md, its 8) and
// writes down what it's sent: "Signed in now" first, with this device
// marked and when each signed in and was last used; then each sign-in in
// the design's words, newest first, with every way it went, the location
// database's credit once, and how long they're kept; "Sign out this
// device" asked first, for another device (the list read again without
// it, and a refusal said) and for this one (the sign-in screen after, as
// Sign out); a server without a location database and no sign-ins; and on
// a phone, a page of its own. The sample vault's account signs in to it
// first.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/sign_in.dart';
import 'package:passbundle/sign_in_history.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _path = '/api/keykeeper/sign-ins';
const _other = '5f0e1d2c-3b4a-4958-8675-647382910abc';
const _firefox = 'Web vault in Firefox';
const _here = 'An app on macOS';
const _step = Duration(milliseconds: 400);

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

/// "December 18 at 10:41 AM", as a 12-hour device says it, worked out here
/// on its own.
String _when(DateTime at) {
  final l = at.toLocal();
  final minute = l.minute.toString().padLeft(2, '0');
  final hour = l.hour % 12 == 0 ? 12 : l.hour % 12;
  return '${_months[l.month - 1]} ${l.day} at $hour:$minute ${l.hour < 12 ? 'AM' : 'PM'}';
}

/// The stand-in: the sample vault's account, its sign-ins, and what was
/// sent to them.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  /// This device's identifier, as it signed in.
  String device = '';

  /// The other device is signed in now.
  bool other = true;

  /// The server keeps a location database, and the sign-ins it lists.
  bool located = true;
  bool history = true;

  /// What "Sign out this device" answers for the other device instead.
  String? refuseSignOut;

  final sent = <(String, String, String)>[];

  Map<String, dynamic> signedIn(bool here) => {
    'deviceIdentifier': here ? device : _other,
    'device': here ? _here : _firefox,
    'deviceType': here ? 7 : 10,
    'signedIn': _iso(_on(10, 1)),
    'lastUsed': _iso(_on(12, 22)),
    'thisDevice': here,
    'canSignOut': true,
    'object': 'keykeeperSignedInDevice',
  };

  Map<String, dynamic> row(
    int n,
    String how,
    String name,
    String identifier,
    String address,
    String? location,
  ) => {
    'id': 'sign-in-$n',
    'date': _iso(_on(12, 15 - n)),
    'device': name,
    'deviceType': 10,
    'deviceIdentifier': identifier,
    'thisDevice': identifier == device,
    'canSignOut': identifier == device || (identifier == _other && other),
    'how': how,
    'ipAddress': address,
    'location': location,
    'object': 'keykeeperSignIn',
  };

  Map<String, dynamic> get list => {
    'signedIn': [signedIn(true), if (other) signedIn(false)],
    'data': history
        ? [
            row(
              0,
              'password',
              _firefox,
              _other,
              '203.0.113.7',
              'Berlin, Germany',
            ),
            row(
              1,
              'api-key',
              'CLI on Linux',
              'c0ffee00-1111',
              '127.0.0.1',
              null,
            ),
            row(2, 'device', 'An app on Android', 'a11ce000-2222', '', null),
            row(3, 'sso', _firefox, _other, '198.51.100.4', null),
            row(4, 'recovery', _here, device, '192.0.2.1', null),
          ]
        : [],
    'keptDays': 90,
    'locationSource': located
        ? {'name': 'IP Geolocation by DB-IP', 'url': 'https://db-ip.com'}
        : null,
    'object': 'list',
  };

  (int, Object?) reply(String method, String path, String text) {
    if (path.startsWith(_path)) sent.add((method, path, text));
    switch ((method, path)) {
      case ('GET', '/api/config'):
        return (200, {'version': '2026.6.0'});
      case ('POST', '/identity/accounts/prelogin'):
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case ('POST', '/identity/connect/token'):
        device = Uri.splitQueryString(text)['deviceIdentifier'] ?? device;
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
      case ('GET', _path):
        return (200, list);
      case ('POST', '$_path/$_other/sign-out'):
        if (refuseSignOut case final words?) {
          return (404, {'message': words, 'object': 'error'});
        }
        other = false;
        return (
          200,
          {'signedOut': _firefox, 'object': 'keykeeperDeviceSignedOut'},
        );
      default:
        if (method == 'POST' && path == '$_path/$device/sign-out') {
          return (
            200,
            {'signedOut': _here, 'object': 'keykeeperDeviceSignedOut'},
          );
        }
        return (404, null);
    }
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final (status, value) = reply(request.method, request.uri.path, text);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json;
    if (value != null) request.response.write(jsonEncode(value));
    await request.response.close();
  }
}

/// Signed in to a stand-in at [size], with the vault's first sync in.
Future<_Server> _signedIn(
  WidgetTester t, {
  void Function(_Server)? setup,
  Size size = const Size(1280, 1100),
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
  openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = size;
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  await pumpUntil(t, find.byTooltip('Sync'));
  return s;
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

Future<void> _idle(WidgetTester t) async {
  await t.pump(_step);
  await pumpUntilGone(t, find.byType(LinearProgressIndicator), step: _step);
  await t.pump(_step);
}

/// The history, from Settings on a computer, read.
Future<void> _history(WidgetTester t) async {
  await t.tap(find.byTooltip('Settings'));
  await t.pump();
  await pumpUntil(t, find.text('Lock after'));
  await pumpUntilGone(t, find.byKey(const ValueKey('unlock-loading')));
  await t.pump(_step);
  final row = find.byKey(const ValueKey('settings-sign-in-history'));
  await t.scrollUntilVisible(
    row,
    100,
    scrollable: find
        .descendant(
          of: find.byType(SettingsDialog),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await _tap(t, row);
  await pumpUntil(t, find.byType(SignInHistoryPage));
  await _idle(t);
}

/// [finder] in the history's list, scrolled to from the top.
Future<Finder> _scrolledTo(WidgetTester t, Finder finder) async {
  final list = find
      .descendant(
        of: find.byType(SignInHistoryPage),
        matching: find.byType(Scrollable),
      )
      .first;
  t.state<ScrollableState>(list).position.jumpTo(0);
  await t.pump();
  await t.scrollUntilVisible(finder, 150, scrollable: list);
  await t.pump();
  return finder;
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'Signed in now first, this device marked, then each sign-in newest first in the design\'s words, every way it went, the credit once, and how long they\'re kept',
    (t) async {
      final opened = <String>[];
      Core.debugOpenWebsite = (url) async {
        opened.add(url);
        return true;
      };
      addTearDown(() => Core.debugOpenWebsite = null);
      final s = await _signedIn(t);
      await _history(t);
      expect(s.sent.map((e) => (e.$1, e.$2)), [('GET', _path)]);
      final here = find.byKey(ValueKey('sign-in-history-device-${s.device}'));
      final firefox = find.byKey(
        const ValueKey('sign-in-history-device-$_other'),
      );
      for (final (device, name) in [(here, _here), (firefox, _firefox)]) {
        Finder inIt(String words) =>
            find.descendant(of: device, matching: find.text(words));
        expect(inIt(name), findsOneWidget);
        expect(inIt('Signed in ${_when(_on(10, 1))}'), findsOneWidget);
        expect(inIt('Last used ${_when(_on(12, 22))}'), findsOneWidget);
        expect(inIt('Sign out this device'), findsOneWidget);
      }
      expect(
        find.descendant(of: here, matching: find.text('This device')),
        findsOneWidget,
      );
      expect(
        find.descendant(of: firefox, matching: find.text('This device')),
        findsNothing,
      );
      final rows = [
        '$_firefox, Berlin, Germany (203.0.113.7), ${_when(_on(12, 15))}, with your master password',
        'CLI on Linux (127.0.0.1), ${_when(_on(12, 14))}, with an API key',
        'An app on Android, ${_when(_on(12, 13))}, approved from another device',
        '$_firefox (198.51.100.4), ${_when(_on(12, 12))}, with single sign-on',
        '$_here (192.0.2.1), ${_when(_on(12, 11))}, by getting back in',
      ];
      // One layout, scrolled to its end: each row under the one before,
      // and all of them under Signed in now.
      await _scrolledTo(t, find.byKey(const ValueKey('sign-in-history-kept')));
      final tops = [
        for (final words in rows) t.getTopLeft(find.text(words)).dy,
      ];
      expect(tops, orderedEquals([...tops]..sort()));
      expect(t.getTopLeft(find.text('Signed in now')).dy, lessThan(tops.first));
      // Signed in now: the rows of a device signed in now can sign it out.
      for (final (id, can) in [
        ('sign-in-0', true),
        ('sign-in-1', false),
        ('sign-in-2', false),
        ('sign-in-4', true),
      ]) {
        final row = find.byKey(ValueKey('sign-in-history-row-$id'));
        await _scrolledTo(t, row);
        expect(
          find.descendant(of: row, matching: find.text('Sign out this device')),
          can ? findsOneWidget : findsNothing,
        );
      }
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('sign-in-history-row-sign-in-4')),
          matching: find.text('This device'),
        ),
        findsOneWidget,
      );
      final credit = find.text('IP Geolocation by DB-IP');
      await _scrolledTo(t, find.byKey(const ValueKey('sign-in-history-kept')));
      expect(credit, findsOneWidget);
      expect(find.text('Kept for 90 days.'), findsOneWidget);
      await _tap(t, credit);
      expect(opened, ['https://db-ip.com']);
    },
  );

  testWidgets(
    'signing out another device asks first, sends nothing until it\'s said, says a refusal, and reads the list again without it',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) =>
            s.refuseSignOut = "That device isn't signed in to your account.",
      );
      await _history(t);
      s.sent.clear();
      final button = find.byKey(const ValueKey('sign-out-$_other'));
      await _tap(t, button);
      expect(find.text('Sign out $_firefox?'), findsOneWidget);
      expect(
        find.text(
          'Its session ends now, and anything it started to get back into your account is canceled. Signing in there again takes your master password, and your second step if you have one.',
        ),
        findsOneWidget,
      );
      await _tap(
        t,
        find.descendant(
          of: find.byKey(const ValueKey('sign-out-device')),
          matching: find.text('Cancel'),
        ),
      );
      expect(s.sent, isEmpty);

      await _tap(t, button);
      await _tap(t, find.byKey(const ValueKey('sign-out-device-confirm')));
      await _idle(t);
      expect(
        find.text("That device isn't signed in to your account."),
        findsOneWidget,
      );
      expect(button, findsOneWidget);

      s.refuseSignOut = null;
      s.sent.clear();
      await _tap(t, button);
      await _tap(t, find.byKey(const ValueKey('sign-out-device-confirm')));
      await _idle(t);
      expect(s.sent.map((e) => (e.$1, e.$2)), [
        ('POST', '$_path/$_other/sign-out'),
        ('GET', _path),
      ]);
      expect(s.sent.first.$3, isEmpty);
      expect(button, findsNothing);
      expect(
        find.byKey(const ValueKey('sign-in-history-device-$_other')),
        findsNothing,
      );
      expect(find.byKey(const ValueKey('sign-in-history-error')), findsNothing);
      // Its rows stay, with nothing to sign out.
      final row = find.byKey(const ValueKey('sign-in-history-row-sign-in-0'));
      await _scrolledTo(t, row);
      expect(
        find.descendant(of: row, matching: find.text('Sign out this device')),
        findsNothing,
      );
      expect(Core.account, isNotEmpty);
    },
  );

  testWidgets(
    'signing out this device asks first, sends this device\'s identifier, and then the sign-in screen shows, as Sign out does',
    (t) async {
      final s = await _signedIn(t);
      final id = Core.account;
      await _history(t);
      s.sent.clear();
      await _tap(t, find.byKey(ValueKey('sign-out-${s.device}')));
      expect(find.text('Sign out $_here?'), findsOneWidget);
      expect(
        find.text(
          'Its session ends now, and anything it started to get back into your account is canceled. PassBundle signs out of your account here, and signing in again takes your master password, and your second step if you have one.',
        ),
        findsOneWidget,
      );
      await _tap(t, find.byKey(const ValueKey('sign-out-device-confirm')));
      await pumpUntil(t, find.byType(SignInScreen));
      expect(s.sent.map((e) => (e.$1, e.$2)), [
        ('POST', '$_path/${s.device}/sign-out'),
      ]);
      expect(find.byType(SignInHistoryPage), findsNothing);
      expect(Core.account, isEmpty);
      expect(
        (Core().accounts()['accounts'] as List).map((a) => (a as Map)['id']),
        isNot(contains(id)),
      );
    },
  );

  testWidgets(
    'a server without a location database and no sign-ins: no credit, and the history says so',
    (t) async {
      await _signedIn(
        t,
        setup: (s) {
          s.located = false;
          s.history = false;
          s.other = false;
        },
      );
      await _history(t);
      expect(find.text('No sign-ins to show.'), findsOneWidget);
      expect(find.text('IP Geolocation by DB-IP'), findsNothing);
      expect(find.text('Kept for 90 days.'), findsOneWidget);
      expect(find.text(_here), findsOneWidget);
    },
  );

  testWidgets('on a phone, the history is a page of its own', (t) async {
    await _signedIn(t, size: const Size(390, 844));
    await t.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Settings'),
      ),
    );
    await t.pump(_step);
    final row = find.byKey(const ValueKey('settings-sign-in-history'));
    await t.scrollUntilVisible(
      row,
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await _tap(t, row);
    await pumpUntil(t, find.byType(SignInHistoryPage));
    await _idle(t);
    expect(
      find.descendant(
        of: find.byType(AppBar),
        matching: find.text('Sign-in history'),
      ),
      findsOneWidget,
    );
    expect(find.text('Signed in now'), findsOneWidget);
  });
}
