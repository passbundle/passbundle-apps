// Settings' "Getting back in" and an account's "Change master password"
// (getting_back_in.dart, account_password.dart, main.dart), through the real
// core (PB_CORE_LIB), with a stand-in for PassBundle's server on this
// computer that answers each route as the API has them (keykeeper-tools
// briefs/recovery-web-api.md, its 4's Cancel, 5, 6, and 7) and writes down
// what it's sent: the page from each Settings object (a code and none, a
// lowering on its way, Strict on, off, turning off with Cancel, a policy
// keeping it on or turning it off, the passkey tick, a server without email,
// the two ways in Strict leaves) and a session that didn't prove who it is;
// a new recovery code's sheet, its save, each refusal after it, and leaving
// it; turning the code off; the key change in the web vault, and ticked
// before a new code; the waits, their warnings, and what's sent; Strict on
// and off; what's waiting, Cancel, and each kind's fix; and a new master
// password: a wrong current one, ones the rules and a policy refuse, done,
// and two-step login after it. The sample vault's account signs in to it
// first. The stand-in checks no hash or proof (the core's own tests do,
// core/src/app/personal_tests.rs).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/getting_back.dart'
    show neitherCodeWorks, newSheetNotSaved;
import 'package:passbundle/getting_back_in.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/master_password.dart';
import 'package:passbundle/recovery_pdf.dart' show sheetTitle;
import 'package:passbundle/recovery_sheet.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/sign_in.dart';
import 'package:passbundle/sign_in_history.dart';
import 'package:passbundle/two_step.dart';

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _new = 'Seven mallards fly west past 25 yellow boats!';
const _totp = '123456';
const _base = '/api/keykeeper/recovery';

/// The server's refusal of a new recovery code under Strict
/// (passbundle-server, keykeeper_recovery.rs, `NO_CODE_UNDER_STRICT`).
const _noCodeUnderStrict =
    'This account is set to Strict, so it has no recovery code.';
const _turning = '0b9e6a1c-7d4f-4e2a-9c3b-5a6f7e8d9c0b';
const _passkeyTurning = '1c0f7b2d-8e5a-4f3b-8d4c-6b7a8f9e0d1c';
const _prove =
    'Sign in with your master password or single sign-on to change how you get back in.';
const _computer = Size(1280, 1100);
const _phone = Size(390, 844);
const _step = Duration(milliseconds: 400);
const _contoso = '8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b';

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

/// A date as the server writes one.
String _iso(DateTime at) => at.toUtc().toIso8601String();

/// "December 18", with the year when it isn't this one, worked out here on
/// its own.
String _day(DateTime at) {
  final l = at.toLocal();
  final year = l.year == DateTime.now().year ? '' : ', ${l.year}';
  return '${_months[l.month - 1]} ${l.day}$year';
}

/// "December 18 at 10:41 AM", as a 12-hour device says it.
String _when(DateTime at) {
  final l = at.toLocal();
  final minute = l.minute.toString().padLeft(2, '0');
  final hour = l.hour % 12 == 0 ? 12 : l.hour % 12;
  return '${_day(l)} at $hour:$minute ${l.hour < 12 ? 'AM' : 'PM'}';
}

/// A request waiting, as `GET /api/keykeeper/recovery/waiting` lists one.
Map<String, dynamic> _request(
  String id,
  String kind, {
  String stage = 'waiting',
  String? device = 'An app on Android',
}) => {
  'id': id,
  'kind': kind,
  'stage': stage,
  'device': device,
  'deviceType': device == null ? null : 0,
  'thisDevice': false,
  'ipAddress': '203.0.113.7',
  'location': 'Berlin, Germany',
  'startedAt': _iso(_on(12, 15)),
  'endsAt': _iso(_on(12, 18)),
  'approved': false,
  'endsTwoStep': false,
  'organization': null,
  'mayCancel': true,
  'object': 'keykeeperRecoveryRequest',
};

/// The server's answer about who could get the person back in.
Map<String, dynamic> _wayBack({
  List<String> ways = const [],
  String? waitingFor,
  List<String> onlyOwnerOf = const [],
}) => {
  'known': true,
  'ways': ways,
  'strict': false,
  'waitingFor': waitingFor,
  'onlyOwnerOf': [
    for (final name in onlyOwnerOf) {'id': 'id-of-$name', 'name': name},
  ],
  'none': ways.isEmpty && waitingFor == null,
  'remind': false,
  'object': 'keykeeperWayBack',
};

/// The stand-in: the sample vault's account, its Getting back in, and what
/// was sent.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  // The account's Getting back in, as the server keeps it.
  Map<String, dynamic>? code = {'createdAt': _iso(_on(12, 15))};
  Map<String, dynamic> codeWait = {'hours': 72, 'lowered': null};
  Map<String, dynamic> secondWait = {'hours': 168, 'lowered': null};
  final strict = <String, dynamic>{
    'on': false,
    'passkeyOnly': false,
    'turningOff': null,
    'passkeyOnlyTurningOff': null,
    'policy': 'members',
    'organization': null,
  };
  bool sendsEmail = true;

  /// The session signed in with the master password or single sign-on.
  bool proved = true;

  /// The account's legacy contacts (upstream's `GET
  /// /api/emergency-access/trusted`).
  List<Map<String, dynamic>> contacts = [];

  /// Who could get the person back in, as the server answers it (`GET
  /// /api/keykeeper/way-back`), or null for a server without the address.
  Map<String, dynamic>? wayBack;

  /// What's waiting.
  final requests = <Map<String, dynamic>>[];

  /// What ended in the last 7 days (the list's `recent`).
  final recent = <Map<String, dynamic>>[];

  /// What `POST .../recovery/code` does: saves it, refuses it ("notSaved"),
  /// gives no answer at all ("unknown"), a gateway's bare 504 after the
  /// server may have saved it ("gateway"), or refuses it because Strict went
  /// on elsewhere ("strict").
  String codeSave = 'save';

  /// Two-step login asks for an authenticator app's code at every password
  /// sign-in after the master password changed.
  bool twoStepAfterChange = false;
  bool changed = false;

  /// The server can't answer the sign-in after the change.
  bool busyAfterChange = false;

  /// What was sent to this part's routes (Getting back in's, the legacy
  /// contacts, the password change, the sign-in history), and the
  /// sign-ins' forms. The vault's own calls aren't kept.
  final sent = <(String, String, Map<String, dynamic>)>[];
  final grants = <Map<String, String>>[];

  /// The paths sent with [method], in order.
  List<String> paths([String? method]) => [
    for (final (m, p, _) in sent)
      if (method == null || m == method) p,
  ];

  /// The bodies sent to [path].
  List<Map<String, dynamic>> bodies(String path) => [
    for (final (_, p, b) in sent)
      if (p == path) b,
  ];

  Map<String, dynamic> get settings => {
    'code': code,
    'waits': {'code': codeWait, 'secondStep': secondWait},
    'strict': strict,
    'sendsEmail': sendsEmail,
    'object': 'keykeeperRecovery',
  };

  (int, Object?) refuse(String words) => (
    400,
    {
      'message': words,
      'validationErrors': {
        '': [words],
      },
      'errorModel': {'message': words, 'object': 'error'},
      'error': '',
      'error_description': '',
      'object': 'error',
    },
  );

  /// A wait as the server changes it: raising at once, lowering after the
  /// wait in effect now, the one in effect calling a lowering off.
  void setWait(Map<String, dynamic> wait, Object? hours) {
    if (hours is! int) return;
    final now = wait['hours'] as int;
    if (hours >= now) {
      wait['hours'] = hours;
      wait['lowered'] = null;
    } else {
      wait['lowered'] = {
        'hours': hours,
        'takesEffect': _iso(DateTime.now().add(Duration(hours: now))),
      };
    }
  }

  (int, Object?) cancel(String id) {
    for (final key in ['turningOff', 'passkeyOnlyTurningOff']) {
      final turning = strict[key] as Map?;
      if (turning?['id'] == id) {
        strict[key] = null;
        return (
          200,
          {
            'canceled': true,
            'id': id,
            'kind': key == 'turningOff' ? 'strict-off' : 'passkey-only-off',
            'device': 'Computer',
            'afterRelease': false,
            'object': 'keykeeperRecoveryCanceled',
          },
        );
      }
    }
    final index = requests.indexWhere((r) => r['id'] == id);
    if (index < 0) return (404, {'message': 'This request has ended.'});
    final r = requests.removeAt(index);
    return (
      200,
      {
        'canceled': true,
        'id': id,
        'kind': r['kind'],
        'device': r['device'],
        'afterRelease': r['stage'] == 'released',
        'object': 'keykeeperRecoveryCanceled',
      },
    );
  }

  (int, Object?) reply(String method, String path, Map<String, dynamic> body) {
    final canceling = RegExp(
      r'^/api/keykeeper/recovery/requests/([^/]+)/cancel$',
    ).firstMatch(path);
    if (canceling != null && method == 'POST') return cancel(canceling[1]!);
    // "This wasn't me" for a recovery another device finished.
    if (method == 'POST' &&
        RegExp(r'^/api/keykeeper/recovered/[^/]+/not-me$').hasMatch(path)) {
      return (
        200,
        {
          'signedOut': 'Firefox on Windows',
          'mustChangePassword': false,
          'newPasswordSet': false,
          'object': 'keykeeperNotMe',
        },
      );
    }
    switch ((method, path)) {
      case ('GET', '/api/config'):
        return (200, {'version': '2026.6.0'});
      case ('POST', '/identity/accounts/prelogin'):
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case ('GET', '/api/sync'):
        return (200, sync);
      case ('GET', '/api/emergency-access/trusted'):
        return (
          200,
          {'data': contacts, 'object': 'list', 'continuationToken': null},
        );
      case ('GET', '/api/keykeeper/way-back'):
        return wayBack == null ? (404, null) : (200, wayBack);
      case ('GET', _base):
        return proved ? (200, settings) : refuse(_prove);
      case ('PUT', '$_base/waits'):
        setWait(codeWait, body['code']);
        setWait(secondWait, body['secondStep']);
        return (200, settings);
      case ('POST', '$_base/code'):
        if (codeSave == 'notSaved') {
          return refuse(
            "That isn't a recovery code this server can keep. Update the app, then try again.",
          );
        }
        if (codeSave == 'gateway') return (504, null);
        if (codeSave == 'strict') return refuse(_noCodeUnderStrict);
        code = {'createdAt': _iso(DateTime.now())};
        requests.removeWhere((r) => r['kind'] == 'code');
        return (200, settings);
      case ('DELETE', '$_base/code'):
        code = null;
        requests.removeWhere((r) => r['kind'] == 'code');
        return (200, settings);
      case ('PUT', '$_base/strict'):
        strict['on'] = true;
        strict['turningOff'] = null;
        code = null;
        requests.clear();
        return (200, settings);
      case ('POST', '$_base/strict/off'):
        final only = body['passkeyOnly'] == true;
        strict[only ? 'passkeyOnlyTurningOff' : 'turningOff'] = {
          'id': only ? _passkeyTurning : _turning,
          'endsAt': _iso(DateTime.now().add(const Duration(days: 7))),
          'mayCancel': true,
        };
        return (200, settings);
      case ('GET', '$_base/waiting'):
        return (
          200,
          {
            'data': requests,
            'recent': recent,
            'waits': {'code': codeWait, 'secondStep': secondWait},
            'notice': null,
            'locationSource': {
              'name': 'IP Geolocation by DB-IP',
              'url': 'https://db-ip.com',
            },
            'serverDate': _iso(DateTime.now()),
            'object': 'list',
          },
        );
      case ('POST', '/api/accounts/password'):
        (sync['profile'] as Map)['key'] = body['key'];
        requests.clear();
        changed = true;
        return (200, null);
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
        return (404, null);
    }
  }

  (int, Object?) token(Map<String, String> form) {
    grants.add(form);
    if (busyAfterChange && changed) {
      return (503, {'message': 'Service Unavailable', 'object': 'error'});
    }
    if (twoStepAfterChange &&
        changed &&
        (form['twoFactorProvider'] != '0' || form['twoFactorToken'] != _totp)) {
      return (
        400,
        {
          'error': 'invalid_grant',
          'error_description': 'Two factor required.',
          'TwoFactorProviders': ['0'],
          'TwoFactorProviders2': {'0': null},
        },
      );
    }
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
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final path = request.uri.path;
    (int, Object?) result;
    if (path == '/identity/connect/token') {
      result = token(Uri.splitQueryString(text));
    } else {
      final body = text.startsWith('{')
          ? jsonDecode(text) as Map<String, dynamic>
          : <String, dynamic>{};
      // What's waiting is asked every 10 seconds over the vault too
      // (recovery_notices.dart): the vault's own calls aren't kept.
      final polled = request.method == 'GET' && path == '$_base/waiting';
      if (!polled &&
          (path.startsWith(_base) ||
              path.startsWith('/api/emergency-access') ||
              path == '/api/keykeeper/way-back' ||
              path.startsWith('/api/keykeeper/sign-ins') ||
              path == '/api/accounts/password')) {
        sent.add((request.method, path, body));
      }
      if (path == '$_base/code' &&
          request.method == 'POST' &&
          codeSave == 'unknown') {
        // No answer at all: the connection ends.
        final socket = await request.response.detachSocket(writeHeaders: false);
        socket.destroy();
        return;
      }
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

/// Signed in to a stand-in at [size] (made as [setup] says first), with the
/// vault's first sync in.
Future<_Server> _signedIn(
  WidgetTester t, {
  void Function(_Server)? setup,
  Size size = _computer,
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
  // What's waiting prompts over the vault once the unlock's sync is in
  // (recovery_notices.dart, its own tests): It's me there leaves this page's
  // list as it is.
  if (s.requests.isNotEmpty) {
    await pumpUntil(t, find.byKey(const ValueKey('recovery-its-me')));
    await t.tap(find.byKey(const ValueKey('recovery-its-me')));
    await pumpUntilGone(
      t,
      find.byKey(const ValueKey('recovery-its-me')),
      step: _step,
    );
  }
  s.sent.clear();
  return s;
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

/// Settings, on a computer, with its Security row [key] tapped.
Future<void> _settingsRow(WidgetTester t, String key) async {
  await t.tap(find.byTooltip('Settings'));
  await t.pump();
  // Its Unlock group waits on the desktop agent (a real call).
  await pumpUntil(t, find.text('Lock after'));
  await pumpUntilGone(t, find.byKey(const ValueKey('unlock-loading')));
  await t.pump(_step);
  final row = find.byKey(ValueKey(key));
  await pumpUntil(t, row);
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
  await t.pump();
  await _tap(t, row);
}

/// Getting back in, opened from Settings, read.
Future<void> _page(WidgetTester t) async {
  await _settingsRow(t, 'settings-getting-back-in');
  await pumpUntil(t, find.byType(GettingBackInPage));
  await _idle(t);
}

/// Until nothing on screen is working.
Future<void> _idle(WidgetTester t) async {
  await t.pump(_step);
  await pumpUntilGone(t, find.byType(LinearProgressIndicator), step: _step);
  await t.pump(_step);
}

/// [finder] on Getting back in, scrolled to from the top: its list builds
/// only what's near the screen.
Future<Finder> _scrolledTo(WidgetTester t, Finder finder) async {
  final list = find
      .descendant(
        of: find.byType(GettingBackInPage),
        matching: find.byType(Scrollable),
      )
      .first;
  t.state<ScrollableState>(list).position.jumpTo(0);
  await t.pump();
  await t.scrollUntilVisible(finder, 150, scrollable: list);
  await t.pump();
  return finder;
}

/// Closes Getting back in and opens it again, read anew.
Future<void> _again(WidgetTester t) async {
  await _tap(
    t,
    find.descendant(
      of: find.byType(GettingBackInPage),
      matching: find.byTooltip('Close'),
    ),
  );
  await pumpUntilGone(t, find.byType(GettingBackInPage), step: _step);
  await _tap(t, find.byKey(const ValueKey('settings-getting-back-in')));
  await pumpUntil(t, find.byType(GettingBackInPage));
  await _idle(t);
}

final _dialog = find.byKey(const ValueKey('getting-back-in-dialog'));
final _confirm = find.byKey(const ValueKey('getting-back-in-confirm'));
final _password = find.byKey(const ValueKey('getting-back-in-password'));

bool _mayConfirm(WidgetTester t) =>
    t.widget<FilledButton>(_confirm).onPressed != null;

/// The master password typed in a change's dialog, and its button pressed.
Future<void> _confirmWith(WidgetTester t, String password) async {
  await t.enterText(_password, password);
  await t.pump();
  await _tap(t, _confirm);
  await _idle(t);
}

/// The new sheet's words, then two of them typed back: the save follows.
Future<List<String>> _sheet(WidgetTester t) async {
  await pumpUntil(t, find.text(sheetTitle));
  await t.pump(_step);
  final words = [
    for (var i = 0; i < 12; i++)
      t
          .widget<Text>(find.byKey(ValueKey('sheet-word-$i')))
          .data!
          .split(' ')
          .last,
  ];
  for (final label in ['Save as PDF', 'Print', 'Copy']) {
    expect(find.text(label), findsOneWidget);
  }
  final continues = find.descendant(
    of: find.byType(RecoverySheetPage),
    matching: find.widgetWithText(FilledButton, 'Continue'),
  );
  await _tap(t, find.text('I saved my recovery code'));
  await _tap(t, continues);
  final prompt = t.widget<Text>(find.textContaining('Type word ')).data!;
  for (final m in RegExp(r'\d+').allMatches(prompt)) {
    final n = int.parse(m[0]!);
    await t.enterText(find.widgetWithText(TextField, 'Word $n'), words[n - 1]);
  }
  await _tap(t, continues);
  await pumpUntilGone(t, find.byType(RecoverySheetPage), step: _step);
  return words;
}

/// Whether the core still holds a new code to save: it says so when it
/// doesn't.
Future<String?> _held(WidgetTester t) async {
  final answer = await t.runAsync(() => Core.recoveryNewCodeSave(Core.account));
  return answer?.error;
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'the page shows the server\'s Settings: a code, a lowering on its way, Strict off with the two ways it leaves, and nothing waiting',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) {
          s.codeWait['lowered'] = {
            'hours': 0,
            'takesEffect': _iso(_on(12, 18)),
          };
          s.wayBack = _wayBack(ways: ['code', 'organization']);
          s.contacts = [
            {'type': 1, 'status': 2, 'id': 'c-1'},
          ];
        },
      );
      await _page(t);
      expect(find.text('Made ${_day(_on(12, 15))}'), findsOneWidget);
      expect(find.text('Make a new recovery code'), findsOneWidget);
      expect(find.text('Turn off the recovery code'), findsOneWidget);
      await _scrolledTo(t, find.text('Recovery code wait'));
      expect(
        find.text('3 days, then none from ${_day(_on(12, 18))}'),
        findsOneWidget,
      );
      expect(find.text('Lost second step wait'), findsOneWidget);
      expect(find.text('7 days'), findsOneWidget);
      expect(
        find.text(
          'Raising a wait takes effect at once. Lowering one takes effect only after the old wait has passed.',
        ),
        findsOneWidget,
      );
      await _scrolledTo(
        t,
        find.byKey(const ValueKey('getting-back-in-strict')),
      );
      expect(
        find.text(
          'With Strict, nobody can get you back in: not us, not a recovery code. If you forget your master password, your vault is gone for good.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          'A legacy contact you named can still take over your account after their wait.',
        ),
        findsOneWidget,
      );
      expect(
        find.text('Your organization can still reset your master password.'),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey('getting-back-in-passkey-only')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey('getting-back-in-policy')),
        findsNothing,
      );
      await _scrolledTo(t, find.text('Nothing is waiting right now.'));
      // What's waiting was read too (the line above), as the vault's own
      // asking reads it: not kept.
      expect(s.paths(), [
        _base,
        '/api/keykeeper/way-back',
        '/api/emergency-access/trusted',
      ]);
    },
  );

  for (final (who, wayBack, line) in [
    (
      'a company\'s only owner, enrolled in its account recovery as everyone is, reads that it doesn\'t cover them',
      _wayBack(onlyOwnerOf: ['Harbor Dental', 'Bay Dental']),
      "Harbor Dental's account recovery covers everyone but you, its only owner.",
    ),
    (
      'someone an organization hasn\'t let in yet reads that it can reset their master password once it does',
      _wayBack(waitingFor: 'Harbor Dental'),
      'Once Harbor Dental lets you in, it can reset your master password.',
    ),
    (
      'a server that doesn\'t say who could reset a master password promises nothing',
      null,
      null,
    ),
    (
      'nor does one that doesn\'t know who\'s asking',
      {
        ..._wayBack(ways: ['organization'], waitingFor: 'Harbor Dental'),
        'known': false,
      },
      null,
    ),
  ]) {
    testWidgets(who, (t) async {
      await _signedIn(
        t,
        setup: (s) {
          final organizations =
              (s.sync['profile'] as Map)['organizations'] as List;
          (organizations.first as Map)['resetPasswordEnrolled'] = true;
          s.wayBack = wayBack;
        },
      );
      await _page(t);
      await _scrolledTo(
        t,
        find.byKey(const ValueKey('getting-back-in-strict')),
      );
      expect(
        find.text('Your organization can still reset your master password.'),
        findsNothing,
      );
      expect(
        find.textContaining('Harbor Dental'),
        line == null ? findsNothing : findsOneWidget,
      );
      if (line != null) expect(find.text(line), findsOneWidget);
    });
  }

  testWidgets(
    'no code, a server without email, and a policy keeping Strict off: no lost second step wait, the design\'s sentence in its place, and a switch that can\'t be changed',
    (t) async {
      await _signedIn(
        t,
        setup: (s) {
          s.code = null;
          s.sendsEmail = false;
          s.strict.addAll({'policy': 'off', 'organization': 'Contoso'});
          // Neither can take the account over.
          s.contacts = [
            {'type': 1, 'status': 1},
            {'type': 0, 'status': 2},
          ];
        },
      );
      await _page(t);
      expect(find.text('You have no recovery code.'), findsOneWidget);
      expect(find.text('Make a recovery code'), findsOneWidget);
      expect(find.text('Turn off the recovery code'), findsNothing);
      await _scrolledTo(
        t,
        find.byKey(const ValueKey('getting-back-in-no-email')),
      );
      expect(
        find.text(
          "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.",
        ),
        findsOneWidget,
      );
      expect(find.text('Lost second step wait'), findsNothing);
      await _scrolledTo(
        t,
        find.byKey(const ValueKey('getting-back-in-strict')),
      );
      expect(find.text("Contoso's policy keeps Strict off."), findsOneWidget);
      final strictSwitch = find.byKey(
        const ValueKey('getting-back-in-strict-switch'),
      );
      expect(t.widget<SwitchListTile>(strictSwitch).onChanged, isNull);
      expect(
        find.byKey(const ValueKey('getting-back-in-legacy')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey('getting-back-in-organization')),
        findsNothing,
      );
    },
  );

  testWidgets(
    'Strict on: no recovery code offered, its turning off and the passkey tick\'s each with their end and Cancel, and Cancel turns Strict\'s off',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) {
          s.code = null;
          s.strict.addAll({
            'on': true,
            'passkeyOnly': true,
            'turningOff': {
              'id': _turning,
              'endsAt': _iso(_on(12, 23)),
              'mayCancel': true,
            },
            'passkeyOnlyTurningOff': {
              'id': _passkeyTurning,
              'endsAt': _iso(_on(12, 24)),
              'mayCancel': true,
            },
          });
        },
      );
      await _page(t);
      expect(
        find.text("With Strict, there's no recovery code."),
        findsOneWidget,
      );
      expect(find.text('Make a recovery code'), findsNothing);
      expect(find.text('Make a new recovery code'), findsNothing);
      await _scrolledTo(
        t,
        find.byKey(const ValueKey('getting-back-in-strict')),
      );
      final strictSwitch = find.byKey(
        const ValueKey('getting-back-in-strict-switch'),
      );
      expect(t.widget<SwitchListTile>(strictSwitch).value, isTrue);
      expect(t.widget<SwitchListTile>(strictSwitch).onChanged, isNull);
      expect(
        find.text('Strict turns off on ${_when(_on(12, 23))}.'),
        findsOneWidget,
      );
      final tick = find.byKey(const ValueKey('getting-back-in-passkey-only'));
      expect(t.widget<CheckboxListTile>(tick).value, isTrue);
      expect(t.widget<CheckboxListTile>(tick).onChanged, isNull);
      await _scrolledTo(
        t,
        find.text(
          'Only a passkey or security key turns off on ${_when(_on(12, 24))}.',
        ),
      );
      final strictGroup = find.byKey(const ValueKey('getting-back-in-strict'));
      expect(
        find.descendant(of: strictGroup, matching: find.text('Cancel')),
        findsNWidgets(2),
      );
      await _tap(
        t,
        find.descendant(of: strictGroup, matching: find.text('Cancel')).first,
      );
      await _idle(t);
      expect(s.paths('POST'), ['$_base/requests/$_turning/cancel']);
      expect(s.bodies('$_base/requests/$_turning/cancel').single, isEmpty);
      // Read again, without it; turning Strict off names no fix.
      expect(find.byKey(const ValueKey('after-cancel')), findsNothing);
      await _scrolledTo(t, strictGroup);
      expect(find.textContaining('Strict turns off on'), findsNothing);
      expect(t.widget<SwitchListTile>(strictSwitch).onChanged, isNotNull);
    },
  );

  testWidgets(
    'an organization\'s policy keeping Strict on, and one turning it off that only the policy cancels',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) {
          s.code = null;
          s.strict.addAll({
            'on': true,
            'policy': 'on',
            'organization': 'Contoso',
          });
        },
      );
      await _page(t);
      final strictGroup = find.byKey(const ValueKey('getting-back-in-strict'));
      final strictSwitch = find.byKey(
        const ValueKey('getting-back-in-strict-switch'),
      );
      await _scrolledTo(t, strictGroup);
      expect(find.text("Contoso's policy keeps Strict on."), findsOneWidget);
      expect(t.widget<SwitchListTile>(strictSwitch).onChanged, isNull);

      s.strict.addAll({
        'policy': 'off',
        'turningOff': {
          'id': _turning,
          'endsAt': _iso(_on(12, 23)),
          'mayCancel': false,
        },
      });
      await _again(t);
      await _scrolledTo(t, strictGroup);
      expect(find.text("Contoso's policy turns Strict off."), findsOneWidget);
      expect(
        find.text('Strict turns off on ${_when(_on(12, 23))}.'),
        findsOneWidget,
      );
      expect(
        find.text(
          "Your organization's policy started this, so it can't be canceled.",
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(of: strictGroup, matching: find.text('Cancel')),
        findsNothing,
      );
      expect(t.widget<SwitchListTile>(strictSwitch).onChanged, isNull);
    },
  );

  testWidgets(
    'a session that didn\'t sign in with the master password or single sign-on sees the server\'s sentence and nothing else',
    (t) async {
      final s = await _signedIn(t, setup: (s) => s.proved = false);
      await _page(t);
      expect(find.text(_prove), findsOneWidget);
      expect(find.byKey(const ValueKey('getting-back-in-code')), findsNothing);
      expect(
        find.byKey(const ValueKey('getting-back-in-strict')),
        findsNothing,
      );
      expect(find.text('Try again'), findsNothing);
      expect(s.paths(), [_base]);
    },
  );

  testWidgets(
    'a new recovery code: a wrong master password is said in its dialog and sends nothing, then the sheet, its two words, and the one save, with the code\'s proof and wrap',
    (t) async {
      final s = await _signedIn(t);
      final opened = _browser();
      await _page(t);
      s.sent.clear();
      await _tap(t, find.text('Make a new recovery code'));
      expect(_dialog, findsOneWidget);
      expect(
        find.text('The old one stops working once the new one is saved.'),
        findsOneWidget,
      );
      expect(
        find.text(
          "Your old sheet still opens your vault's current key from any copy of our data made before today. If someone may have seen it, change your encryption key too.",
        ),
        findsOneWidget,
      );
      expect(
        t
            .widget<CheckboxListTile>(
              find.byKey(const ValueKey('getting-back-in-key-change')),
            )
            .value,
        isFalse,
      );
      expect(_mayConfirm(t), isFalse);
      await _confirmWith(t, 'not the master password');
      expect(find.text("That master password isn't right."), findsOneWidget);
      expect(t.widget<TextField>(_password).controller!.text, isEmpty);
      expect(s.sent, isEmpty);
      expect(await _held(t), 'Make a new recovery code first.');

      await _confirmWith(t, samplePassword);
      final words = await _sheet(t);
      await _idle(t);
      final saved = s.bodies('$_base/code').single;
      expect(saved.keys.toSet(), {
        'masterPasswordHash',
        'recoveryCodeProofHash',
        'recoveryCodeWrap',
      });
      expect(saved['masterPasswordHash'], isNotEmpty);
      expect(
        Core().testSignupSheet(
          words.join(' '),
          saved['recoveryCodeProofHash'] as String,
          saved['recoveryCodeWrap'] as String,
        ),
        isTrue,
      );
      expect(s.paths('POST'), ['$_base/code']);
      // The page shows what the server answered.
      await pumpUntil(t, find.text('Made ${_day(DateTime.now())}'));
      expect(find.text(sheetTitle), findsNothing);
      expect(opened, isEmpty);
    },
  );

  const maybeSaved =
      "PassBundle couldn't tell whether your new recovery code was saved. Keep both sheets until you can check here.";
  for (final (refused, what, said) in [
    (
      'notSaved',
      'refused says the old one still works',
      "That isn't a recovery code this server can keep. Update the app, then try again. $newSheetNotSaved",
    ),
    ('unknown', 'never answered says to keep both', maybeSaved),
    // A proxy's 504 may come after the server saved it (the review, RA-R1).
    (
      'gateway',
      'answered with a gateway\'s 504 says to keep both',
      "Your server isn't answering right now (error 504). Try again in a few minutes. $maybeSaved",
    ),
    // Strict on now deleted the old code too (the review, RA-R2).
    (
      'strict',
      'refused for Strict says neither works',
      '$_noCodeUnderStrict $neitherCodeWorks',
    ),
  ]) {
    testWidgets('a new sheet the server $what', (t) async {
      final s = await _signedIn(t, setup: (s) => s.codeSave = refused);
      await _page(t);
      await _tap(t, find.text('Make a new recovery code'));
      await _confirmWith(t, samplePassword);
      await _sheet(t);
      await _idle(t);
      // Once, or again by the connection's own retry: no answer came.
      expect(s.paths('POST').toSet(), {'$_base/code'});
      await pumpUntil(t, find.textContaining(said));
      // The old one, as the server keeps it.
      expect(find.text('Made ${_day(_on(12, 15))}'), findsOneWidget);
      // The core forgot it either way: nothing to save again.
      expect(await _held(t), 'Make a new recovery code first.');
    });
  }

  testWidgets(
    'leaving the sheet, from itself or from its two words, drops it and sends nothing',
    (t) async {
      final s = await _signedIn(t);
      await _page(t);
      for (final leave in ['Back', 'Cancel']) {
        await _tap(t, find.text('Make a new recovery code'));
        await _confirmWith(t, samplePassword);
        await pumpUntil(t, find.text(sheetTitle));
        await t.pump(_step);
        final sheet = find.byType(RecoverySheetPage);
        if (leave == 'Cancel') {
          await _tap(t, find.text('I saved my recovery code'));
          await _tap(
            t,
            find.descendant(
              of: sheet,
              matching: find.widgetWithText(FilledButton, 'Continue'),
            ),
          );
          expect(find.textContaining('Type word '), findsOneWidget);
        }
        await _tap(
          t,
          find.descendant(
            of: sheet,
            matching: find.widgetWithText(TextButton, leave),
          ),
        );
        await pumpUntilGone(t, sheet, step: _step);
        await _idle(t);
        expect(await _held(t), 'Make a new recovery code first.');
      }
      expect(s.paths('POST'), isEmpty);
      expect(find.text('Made ${_day(_on(12, 15))}'), findsOneWidget);
    },
  );

  testWidgets(
    'turning the code off says what it leaves, sends the master password\'s hash, and with the key change ticked opens the web vault\'s key change after',
    (t) async {
      final s = await _signedIn(t);
      final opened = _browser();
      await _page(t);
      await _tap(t, find.text('Turn off the recovery code'));
      expect(find.text('Turn off the recovery code?'), findsOneWidget);
      expect(
        find.text(
          'Without a recovery code, a forgotten master password can only be recovered from a device that still unlocks, or not at all.',
        ),
        findsOneWidget,
      );
      await _tap(t, find.byKey(const ValueKey('getting-back-in-key-change')));
      // The code stays until it's off: the key change comes after.
      expect(_password, findsOneWidget);
      await _confirmWith(t, samplePassword);
      expect(s.paths('DELETE'), ['$_base/code']);
      expect(s.bodies('$_base/code').single.keys, ['masterPasswordHash']);
      await pumpUntil(t, find.text('You have no recovery code.'));
      expect(find.text('Make a recovery code'), findsOneWidget);
      expect(opened, ['${s.url}/#/settings/security/security-keys']);
    },
  );

  testWidgets(
    '"Change my encryption key too" ticked before a new code: no sheet here, one line saying the key change makes it, and the web vault\'s key change',
    (t) async {
      final s = await _signedIn(t);
      final opened = _browser();
      await _page(t);
      s.sent.clear();
      await _tap(t, find.text('Make a new recovery code'));
      await _tap(t, find.byKey(const ValueKey('getting-back-in-key-change')));
      expect(
        find.text(
          "The web vault's key change makes your new recovery code, so none is made here.",
        ),
        findsOneWidget,
      );
      expect(_password, findsNothing);
      expect(find.text('Open the web vault'), findsOneWidget);
      await _tap(t, _confirm);
      await _idle(t);
      expect(find.text(sheetTitle), findsNothing);
      expect(opened, ['${s.url}/#/settings/security/security-keys']);
      expect(s.sent, isEmpty);
      expect(await _held(t), 'Make a new recovery code first.');
    },
  );

  testWidgets(
    'the waits: every choice, None\'s sentence and the lost second step\'s under 7 days before they\'re saved, only the one chosen sent, and what the server answers shown',
    (t) async {
      final s = await _signedIn(t);
      await _page(t);
      Future<void> choose(String wait, String choice) async {
        await _scrolledTo(t, find.text(wait));
        await _tap(t, find.text(wait));
        await _tap(
          t,
          find.descendant(
            of: find.byType(RadioListTile<int>),
            matching: find.text(choice),
          ),
        );
      }

      await _scrolledTo(t, find.text('Recovery code wait'));
      await _tap(t, find.text('Recovery code wait'));
      for (final choice in [
        'None',
        '1 hour',
        '24 hours',
        '3 days',
        '7 days',
        '14 days',
        '30 days',
        '90 days',
      ]) {
        expect(
          find.descendant(
            of: find.byType(RadioListTile<int>),
            matching: find.text(choice),
          ),
          findsOneWidget,
        );
      }
      await _tap(
        t,
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('Cancel'),
        ),
      );
      const noWait =
          'With no wait, someone with your recovery code and your email gets in at once, and so does anyone who can unlock one of your devices with its PIN or Windows Hello, and a fingerprint key added to a device works at once. You hear about it after.';
      const shortWait =
          'With less than 7 days, someone with your master password and your email gets past your second step that soon.';

      await choose('Recovery code wait', 'None');
      expect(find.text(noWait), findsOneWidget);
      expect(find.text('Recovery code wait: None'), findsOneWidget);
      await _confirmWith(t, samplePassword);
      final lowered = _day(DateTime.now().add(const Duration(hours: 72)));
      await _scrolledTo(t, find.text('3 days, then none from $lowered'));

      await choose('Lost second step wait', '24 hours');
      expect(find.text(shortWait), findsOneWidget);
      await _confirmWith(t, samplePassword);
      final second = _day(DateTime.now().add(const Duration(hours: 168)));
      await _scrolledTo(t, find.text('7 days, then 24 hours from $second'));

      await choose('Lost second step wait', '14 days');
      expect(find.text(shortWait), findsNothing);
      await _confirmWith(t, samplePassword);
      await _scrolledTo(t, find.text('14 days'));

      await choose('Recovery code wait', '90 days');
      expect(find.text(noWait), findsNothing);
      await _confirmWith(t, samplePassword);
      await _scrolledTo(t, find.text('90 days'));
      expect(find.textContaining('then none from'), findsNothing);

      final sent = s.bodies('$_base/waits');
      expect(s.paths('PUT'), List.filled(4, '$_base/waits'));
      expect(
        [for (final b in sent) b.keys.toSet()],
        [
          {'masterPasswordHash', 'code'},
          {'masterPasswordHash', 'secondStep'},
          {'masterPasswordHash', 'secondStep'},
          {'masterPasswordHash', 'code'},
        ],
      );
      expect(
        [for (final b in sent) b['code'] ?? b['secondStep']],
        [0, 24, 336, 2160],
      );
    },
  );

  testWidgets(
    'Strict on: the sign-up step\'s warning and its tick before the master password, a wrong one sending nothing, then on at once, and the key change after',
    (t) async {
      final s = await _signedIn(t);
      final opened = _browser();
      await _page(t);
      s.sent.clear();
      final strictSwitch = find.byKey(
        const ValueKey('getting-back-in-strict-switch'),
      );
      await _scrolledTo(t, strictSwitch);
      await _tap(t, strictSwitch);
      expect(
        find.text(
          'With Strict, forgetting your master password means losing everything in your vault.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          "No recovery code is made. Keep your master password somewhere you'll always find it.",
        ),
        findsOneWidget,
      );
      await t.enterText(_password, samplePassword);
      await t.pump();
      // The tick first, unticked each time.
      expect(_mayConfirm(t), isFalse);
      await _tap(t, find.text('I understand nobody can get me back in'));
      await t.enterText(_password, 'not the master password');
      await t.pump();
      expect(_mayConfirm(t), isTrue);
      await _tap(t, _confirm);
      await _idle(t);
      expect(find.text("That master password isn't right."), findsOneWidget);
      expect(s.sent, isEmpty);
      await _tap(t, find.byKey(const ValueKey('getting-back-in-key-change')));
      await _confirmWith(t, samplePassword);
      expect(s.paths('PUT'), ['$_base/strict']);
      expect(s.bodies('$_base/strict').single.keys.toSet(), {
        'masterPasswordHash',
        'passkeyOnly',
      });
      expect(s.bodies('$_base/strict').single['passkeyOnly'], isFalse);
      await pumpUntil(t, find.text("With Strict, there's no recovery code."));
      await _scrolledTo(t, strictSwitch);
      expect(t.widget<SwitchListTile>(strictSwitch).value, isTrue);
      expect(
        find.byKey(const ValueKey('getting-back-in-passkey-only')),
        findsOneWidget,
      );
      expect(opened, ['${s.url}/#/settings/security/security-keys']);
    },
  );

  testWidgets(
    'Strict off takes 7 days: the master password, then when it turns off, and Cancel',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) {
          s.code = null;
          s.strict['on'] = true;
        },
      );
      await _page(t);
      final strictSwitch = find.byKey(
        const ValueKey('getting-back-in-strict-switch'),
      );
      await _scrolledTo(t, strictSwitch);
      await _tap(t, strictSwitch);
      expect(find.text('Turn off Strict?'), findsOneWidget);
      expect(
        find.text(
          'Turning Strict off takes 7 days, and every device and your email are told first.',
        ),
        findsOneWidget,
      );
      await _confirmWith(t, samplePassword);
      expect(s.paths('POST'), ['$_base/strict/off']);
      expect(s.bodies('$_base/strict/off').single['passkeyOnly'], isFalse);
      final ends = DateTime.parse(
        (s.strict['turningOff'] as Map)['endsAt'] as String,
      );
      await _scrolledTo(t, find.text('Strict turns off on ${_when(ends)}.'));
      expect(t.widget<SwitchListTile>(strictSwitch).value, isTrue);
      final strictGroup = find.byKey(const ValueKey('getting-back-in-strict'));
      await _tap(
        t,
        find.descendant(of: strictGroup, matching: find.text('Cancel')),
      );
      await _idle(t);
      expect(s.paths('POST').last, '$_base/requests/$_turning/cancel');
      await _scrolledTo(t, strictGroup);
      expect(find.textContaining('Strict turns off on'), findsNothing);
    },
  );

  testWidgets(
    '"Only a passkey or security key": ticking it opens the web vault\'s Getting back in, and unticking it takes 7 days, with Cancel',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) {
          s.code = null;
          s.strict['on'] = true;
        },
      );
      final opened = _browser();
      await _page(t);
      s.sent.clear();
      final tick = find.byKey(const ValueKey('getting-back-in-passkey-only'));
      await _scrolledTo(t, tick);
      expect(
        find.text(
          'Add a second passkey or security key, in case you lose one. With this on, nothing else gets you past this step.',
        ),
        findsOneWidget,
      );
      await _tap(t, tick);
      await t.pump(_step);
      expect(opened, ['${s.url}/#/settings/security/getting-back-in']);
      expect(_dialog, findsNothing);
      expect(s.sent, isEmpty);
      expect(
        find.text(
          'The web vault opened in your browser. Tick it there, with your passkey or security key.',
        ),
        findsOneWidget,
      );

      s.strict['passkeyOnly'] = true;
      await _again(t);
      await _scrolledTo(t, tick);
      expect(t.widget<CheckboxListTile>(tick).value, isTrue);
      await _tap(t, tick);
      expect(
        find.text(
          'Turning Only a passkey or security key off takes 7 days, and every device and your email are told first.',
        ),
        findsOneWidget,
      );
      await _confirmWith(t, samplePassword);
      expect(s.bodies('$_base/strict/off').single['passkeyOnly'], isTrue);
      final ends = DateTime.parse(
        (s.strict['passkeyOnlyTurningOff'] as Map)['endsAt'] as String,
      );
      await _scrolledTo(
        t,
        find.text(
          'Only a passkey or security key turns off on ${_when(ends)}.',
        ),
      );
      final strictGroup = find.byKey(const ValueKey('getting-back-in-strict'));
      await _tap(
        t,
        find.descendant(of: strictGroup, matching: find.text('Cancel')),
      );
      await _idle(t);
      expect(s.paths('POST').last, '$_base/requests/$_passkeyTurning/cancel');
    },
  );

  // What's waiting, and after a Cancel, the fix for what it shows.
  for (final (kind, lead, fix, action) in [
    (
      'code',
      'Someone is getting back into your account with your recovery code.',
      'Someone has your recovery code. Make a new one.',
      'Make a new recovery code',
    ),
    (
      'second-step',
      'Someone is getting back into your account after losing their second step.',
      'Someone knows your master password. Change it.',
      'Change master password',
    ),
    (
      'pin-reset',
      'Someone is getting back into your account from an unlocked app on An app on Android.',
      'Someone has An app on Android unlocked. Sign it out.',
      // Where it goes: the device is signed out there (the review, RA-R5).
      'Sign-in history',
    ),
    (
      'delete',
      'Your account will be deleted on ${_when(_on(12, 18))}, after a request by email link.',
      'Someone may have your email. Change its password and turn on its own two-step login.',
      null,
    ),
    (
      'released',
      'Someone is getting back into your account with your recovery code.',
      "It was canceled after that device received your vault's key. Change your encryption key to lock it out.",
      'Change encryption key',
    ),
  ]) {
    testWidgets(
      'what\'s waiting, $kind: its words, device, place with its credit, start and end, then Cancel and its fix',
      (t) async {
        const id = '6f1c2a9e-1b2c-4d5e-8f90-1234567890ab';
        final s = await _signedIn(
          t,
          setup: (s) => s.requests.add(
            kind == 'released'
                ? _request(id, 'code', stage: 'released')
                : _request(
                    id,
                    kind,
                    device: kind == 'delete' ? null : 'An app on Android',
                  ),
          ),
        );
        final opened = _browser();
        await _page(t);
        final row = find.byKey(const ValueKey('getting-back-in-request-$id'));
        await _scrolledTo(t, row);
        Finder inRow(String words) =>
            find.descendant(of: row, matching: find.text(words));
        expect(inRow(lead), findsOneWidget);
        expect(inRow('Berlin, Germany (203.0.113.7)'), findsOneWidget);
        expect(inRow('IP Geolocation by DB-IP'), findsOneWidget);
        expect(inRow('Started ${_when(_on(12, 15))}.'), findsOneWidget);
        expect(
          inRow('An app on Android'),
          kind == 'delete' ? findsNothing : findsOneWidget,
        );
        if (kind == 'released') {
          expect(
            inRow(
              "It was opened at that device's request; finishing is still possible until you cancel.",
            ),
            findsOneWidget,
          );
        } else if (kind != 'delete') {
          expect(inRow('It opens on ${_when(_on(12, 18))}.'), findsOneWidget);
        }
        await _tap(t, inRow('Cancel'));
        await pumpUntil(t, find.byKey(const ValueKey('after-cancel')));
        await t.pump(_step);
        expect(s.paths('POST'), ['$_base/requests/$id/cancel']);
        expect(find.text('Request canceled'), findsOneWidget);
        expect(find.text(fix), findsOneWidget);
        final buttons = find.descendant(
          of: find.byKey(const ValueKey('after-cancel')),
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
        await _idle(t);
        switch (kind) {
          case 'code':
            expect(_dialog, findsOneWidget);
            expect(find.text('Make a new recovery code'), findsWidgets);
          case 'second-step':
            expect(
              find.byKey(const ValueKey('account-password')),
              findsOneWidget,
            );
          case 'pin-reset':
            await pumpUntil(t, find.byType(SignInHistoryPage));
            expect(find.text('Signed in now'), findsOneWidget);
          case 'released':
            expect(opened, ['${s.url}/#/settings/security/security-keys']);
        }
      },
    );
  }

  testWidgets(
    'on a phone, Getting back in is a page of its own, from Settings\' Security',
    (t) async {
      await _signedIn(t, size: _phone);
      await t.tap(
        find.descendant(
          of: find.byType(NavigationBar),
          matching: find.text('Settings'),
        ),
      );
      await t.pump(_step);
      final row = find.byKey(const ValueKey('settings-getting-back-in'));
      await t.scrollUntilVisible(
        row,
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await _tap(t, row);
      await pumpUntil(t, find.byType(GettingBackInPage));
      await _idle(t);
      expect(
        find.descendant(
          of: find.byType(AppBar),
          matching: find.text('Getting back in'),
        ),
        findsOneWidget,
      );
      expect(find.text('Made ${_day(_on(12, 15))}'), findsOneWidget);
    },
  );

  testWidgets(
    'an account without a master password (single sign-on only) has no Change master password, and still Getting back in and Sign-in history',
    (t) async {
      await _signedIn(
        t,
        setup: (s) => s.sync['userDecryption'] = {'masterPasswordUnlock': null},
      );
      await t.tap(find.byTooltip('Settings'));
      await t.pump();
      await pumpUntil(t, find.text('Lock after'));
      await pumpUntil(
        t,
        find.byKey(const ValueKey('settings-getting-back-in')),
      );
      // The flags have been read once the group shows.
      await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
      await t.pump(_step);
      expect(
        find.byKey(const ValueKey('settings-sign-in-history')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey('settings-account-password')),
        findsNothing,
      );
    },
  );

  // An account's "Change master password".
  final current = find.byKey(const ValueKey('account-current-password'));
  final newOne = find.byKey(const ValueKey('new-master-password'));
  final newAgain = find.byKey(const ValueKey('new-master-password-again'));
  final change = find.byKey(const ValueKey('account-password-change'));

  Future<void> typeChange(
    WidgetTester t,
    String now,
    String next, [
    String? again,
  ]) async {
    await t.enterText(current, now);
    await t.enterText(newOne, next);
    await t.enterText(newAgain, again ?? next);
    await t.pump();
    await _tap(t, change);
    await _idle(t);
  }

  String? errorUnder(WidgetTester t, Finder field) =>
      t.widget<TextField>(field).decoration?.errorText;

  testWidgets(
    'Change master password: the guide and Suggest one, the line about what\'s waiting, a wrong current one, ones the rules and the mismatch refuse, all before anything is sent; then done, signed in again with it, and the vault',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) => s.requests.add(
          _request('6f1c2a9e-1b2c-4d5e-8f90-1234567890ab', 'code'),
        ),
      );
      await _settingsRow(t, 'settings-account-password');
      await pumpUntil(t, find.byKey(const ValueKey('account-password')));
      await _idle(t);
      expect(find.text(masterPasswordGuide), findsOneWidget);
      expect(
        find.text(
          "Changing your master password cancels every request to get back into your account that's waiting now.",
        ),
        findsOneWidget,
      );
      // Only what's waiting was read (the line above), which isn't kept.
      expect(s.paths(), isEmpty);
      // Suggest one: six words in both, shown.
      await _tap(t, find.text('Suggest one'));
      final suggested = t.widget<TextField>(newOne);
      expect(suggested.obscureText, isFalse);
      // Six words, by hyphens; four of the list's words have one of their
      // own (master_password_test.dart).
      expect(
        suggested.controller!.text.split('-').length,
        inInclusiveRange(6, 12),
      );
      expect(
        t.widget<TextField>(newAgain).controller!.text,
        suggested.controller!.text,
      );

      await typeChange(t, 'not the master password', _new);
      expect(errorUnder(t, current), "That master password isn't right.");
      expect(t.widget<TextField>(current).controller!.text, isEmpty);
      await typeChange(t, samplePassword, 'too short');
      expect(errorUnder(t, newOne), 'Use at least 15 characters.');
      await typeChange(t, samplePassword, _new, '$_new.');
      expect(errorUnder(t, newAgain), "The two master passwords don't match.");
      expect(s.paths('POST'), isEmpty);
      expect(s.grants, hasLength(1));

      await typeChange(t, samplePassword, _new);
      await pumpUntil(t, find.text('Changed your master password.'));
      expect(find.byKey(const ValueKey('account-password')), findsNothing);
      expect(find.byType(SettingsDialog), findsNothing);
      expect(find.text('Example Mail'), findsOneWidget);
      final sent = s.bodies('/api/accounts/password').single;
      expect(sent.keys.toSet(), {
        'masterPasswordHash',
        'newMasterPasswordHash',
        'key',
      });
      expect(sent['newMasterPasswordHash'], isNot(sent['masterPasswordHash']));
      // Signed in again, with the new one.
      expect(s.grants, hasLength(2));
      expect(s.grants.last['password'], sent['newMasterPasswordHash']);
      expect(s.grants.first['password'], sent['masterPasswordHash']);
    },
  );

  testWidgets(
    'Change master password: an organization\'s policy is said under the new one, and two-step login after the change is the sign-in\'s own screen, then the vault',
    (t) async {
      final s = await _signedIn(
        t,
        setup: (s) => s.sync['policies'] = [
          {
            'id': 'p-1',
            'organizationId': _contoso,
            'type': 1,
            'enabled': true,
            'data': {'minLength': 60},
          },
        ],
      );
      s.twoStepAfterChange = true;
      await _settingsRow(t, 'settings-account-password');
      await pumpUntil(t, find.byKey(const ValueKey('account-password')));
      await _idle(t);
      expect(
        find.byKey(const ValueKey('account-password-cancels')),
        findsNothing,
      );
      await typeChange(t, samplePassword, _new);
      expect(
        errorUnder(t, newOne),
        'Your organization requires at least 60 characters.',
      );
      expect(s.paths('POST'), isEmpty);

      final long = '$_new And then they sail on past the lighthouse at dusk.';
      await typeChange(t, samplePassword, long);
      await pumpUntil(t, find.byType(TwoStepScreen));
      expect(find.byType(SignInScreen), findsOneWidget);
      expect(s.paths('POST'), ['/api/accounts/password']);
      await t.enterText(find.widgetWithText(TextField, 'Code'), _totp);
      await t.pump();
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      await pumpUntil(t, find.text('Changed your master password.'));
      await pumpUntil(t, find.text('Example Mail'));
      expect(s.grants.last['twoFactorToken'], _totp);
      expect(s.grants.last['twoFactorProvider'], '0');
    },
  );

  testWidgets(
    'Change master password: when the server takes it and the sign-in after it doesn\'t go through, the sign-in screen says it changed, and the new one opens the vault',
    (t) async {
      final s = await _signedIn(t);
      s.busyAfterChange = true;
      await _settingsRow(t, 'settings-account-password');
      await pumpUntil(t, find.byKey(const ValueKey('account-password')));
      await _idle(t);
      await typeChange(t, samplePassword, _new);
      await pumpUntil(t, find.byType(SignInScreen));
      // What the core said after it, as it says it.
      expect(
        find.textContaining(
          'Changed your master password. Sign in with the new one. ',
        ),
        findsOneWidget,
      );
      expect(s.paths('POST'), ['/api/accounts/password']);
      expect(find.text(_email), findsOneWidget);

      s.busyAfterChange = false;
      await t.enterText(
        find.widgetWithText(TextField, 'Master password'),
        _new,
      );
      await t.pump();
      await _tap(t, find.widgetWithText(FilledButton, 'Sign in'));
      await pumpUntil(t, find.text('Changed your master password.'));
      await pumpUntil(t, find.text('Example Mail'));
      expect(
        s.grants.last['password'],
        s.bodies('/api/accounts/password').single['newMasterPasswordHash'],
      );
    },
  );

  testWidgets(
    'Ended in the last 7 days lists what ended, newest first, with This wasn\'t me for a recovery another device finished and Make a new recovery code after a wrong second step',
    (t) async {
      Map<String, dynamic> ended(
        String id,
        String what, {
        required int day,
        String kind = 'code',
        String? device = 'Firefox on Windows',
        Map<String, dynamic>? by,
      }) => {
        'id': id,
        'kind': kind,
        'what': what,
        'at': _iso(_on(12, day)),
        'afterRelease': false,
        'device': device,
        'ipAddress': null,
        'location': null,
        'canceledBy': by,
        'mayAnswer': true,
      };
      await _signedIn(
        t,
        setup: (s) => s.recent.addAll([
          ended(
            'e1',
            'canceled',
            day: 16,
            by: {'by': 'device', 'device': 'Chrome on Android'},
          ),
          ended('e2', 'finished', day: 18),
          ended('e3', 'wrong-second-step', day: 17),
          // Not recoveries: no This wasn't me (the recheck's RA2-4).
          ended('e4', 'finished', day: 15, kind: 'strict-off'),
          ended('e5', 'finished', day: 14, kind: 'passkey-only-off'),
        ]),
      );
      await _page(t);
      await _scrolledTo(t, find.text('Ended in the last 7 days'));
      final group = find.byKey(const ValueKey('getting-back-in-recent'));
      Finder item(String id, String what) =>
          find.byKey(ValueKey('getting-back-in-recent-$id-$what'));
      await _scrolledTo(t, item('e1', 'canceled'));
      expect(
        find.descendant(
          of: item('e1', 'canceled'),
          matching: find.text(
            'A request to get into your account from Firefox on Windows was canceled by Chrome on Android.',
          ),
        ),
        findsOneWidget,
      );
      // Newest first.
      final order = [
        for (final key in [
          'e2-finished',
          'e3-wrong-second-step',
          'e1-canceled',
        ])
          t.getTopLeft(find.byKey(ValueKey('getting-back-in-recent-$key'))).dy,
      ];
      expect(order, [...order]..sort());
      expect(
        find.descendant(
          of: item('e2', 'finished'),
          matching: find.textContaining(
            'Your account was recovered on Firefox on Windows at',
          ),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: item('e3', 'wrong-second-step'),
          matching: find.textContaining(
            'but the second step after it was wrong',
          ),
        ),
        findsOneWidget,
      );
      // Only a recovery has This wasn't me, and only a wrong second step a
      // new code.
      expect(
        find.descendant(of: group, matching: find.text("This wasn't me")),
        findsOneWidget,
      );
      for (final (id, what) in [
        ('e1', 'canceled'),
        ('e4', 'finished'),
        ('e5', 'finished'),
      ]) {
        await _scrolledTo(t, item(id, what));
        expect(
          find.descendant(
            of: item(id, what),
            matching: find.byType(TextButton),
          ),
          findsNothing,
          reason: id,
        );
      }
      await _tap(
        t,
        find.descendant(
          of: item('e3', 'wrong-second-step'),
          matching: find.text('Make a new recovery code'),
        ),
      );
      await pumpUntil(t, _dialog);
      await _tap(
        t,
        find.descendant(of: _dialog, matching: find.text('Cancel')),
      );
      await pumpUntilGone(t, _dialog, step: _step);
      await _scrolledTo(t, item('e2', 'finished'));
      await _tap(
        t,
        find.descendant(
          of: item('e2', 'finished'),
          matching: find.text("This wasn't me"),
        ),
      );
      await pumpUntil(t, find.byKey(const ValueKey('not-me-question')));
      expect(
        find.text(
          'Sign out Firefox on Windows and change your master password?',
        ),
        findsOneWidget,
      );
      // Answered here: the vault's line for it is marked shown, so it
      // doesn't ask again (the recheck's RA2-4).
      await _tap(t, find.byKey(const ValueKey('not-me-confirm')));
      await pumpUntil(t, find.byKey(const ValueKey('not-me-done')));
      await _tap(
        t,
        find.descendant(
          of: find.byKey(const ValueKey('not-me-done')),
          matching: find.text('Close'),
        ),
      );
      final listed = await t.runAsync(() => Core.recoveryWaiting(Core.account));
      final e2 = (listed!.body['recent'] as List).cast<Map>().firstWhere(
        (r) => r['id'] == 'e2',
      );
      expect(e2['shown'], isTrue);
    },
  );

  testWidgets('with nothing ended lately, it says so', (t) async {
    await _signedIn(t);
    await _page(t);
    await _scrolledTo(t, find.text('Nothing ended in the last 7 days.'));
    expect(find.text('Ended in the last 7 days'), findsOneWidget);
  });
}
