// Getting back into an account through the real core (PB_CORE_LIB), with a
// stand-in for PassBundle's server on this computer that answers each stage
// as the API has them (keykeeper-tools briefs/recovery-web-api.md, its 3, 4,
// 10, and 15) and writes down what it's sent (getting_back.dart,
// lost_second_step.dart, two_step.dart's recovery, sign_in.dart): from
// "Forgot your master password?" on the sign-in screen and the lock screen,
// the words, the second step that counts, the email's code, the wait, coming
// back after PassBundle closed, the finish and each of its refusals, and a
// lost second step. The account the stand-in has is made as sign-up makes
// one, through the core, so the release's wrap and keys are real; the
// stand-in checks no proof or signature (the core's own tests do,
// core/src/getting_back/tests.rs).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/getting_back.dart';
import 'package:passbundle/local_vault.dart' show debugFirstStart;
import 'package:passbundle/main.dart';
import 'package:passbundle/recovery_pdf.dart';
import 'package:passbundle/sign_in.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

const _email = 'ana@example.test';
const _password = 'seven owls hum softly at dawn';
const _id = '6f1c2a9e-1b2c-4d5e-8f90-1234567890ab';
const _code = '12345678';
const _totp = '123456';
const _known = 'known-device-token-known-device-token-known';
const _key = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/// A code the core reads as one (the core's test vectors'), for steps that
/// need no account behind them.
const _someWords =
    'viable ounce bullion feast placate professor snowdrift nimbly magma caliber triangle cathouse';

// The server's sentences (the API's "Shared strings").
const _notRight = "That recovery code isn't right.";
const _canceled = 'This was canceled from one of your devices or your email.';
const _ended = 'This request has ended. Start again.';
const _strict = 'This account is set to Strict, so this way back is off.';
const _noEmail =
    "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.";
const _slow = Duration(seconds: 60);

/// This device's token for the request, as the server makes one.
final _token = 't' * 43;

/// A date as the server writes one: RFC 3339, UTC, with microseconds.
String _iso(DateTime at) {
  final u = at.toUtc();
  String two(int n) => n.toString().padLeft(2, '0');
  final micro = (u.millisecond * 1000 + u.microsecond).toString().padLeft(
    6,
    '0',
  );
  return '${u.year}-${two(u.month)}-${two(u.day)}T${two(u.hour)}:${two(u.minute)}:${two(u.second)}.${micro}Z';
}

/// When a wait ends as the screens should say it, worked out here on its
/// own: "December 18 at 10:41 AM", or with [h24] "December 18 at 10:41",
/// with the year only when it isn't this year's.
String _when(DateTime at, {required bool h24}) {
  const months = [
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
  final l = at.toLocal();
  final year = l.year == DateTime.now().year ? '' : ', ${l.year}';
  final minute = l.minute.toString().padLeft(2, '0');
  final time = h24
      ? '${l.hour.toString().padLeft(2, '0')}:$minute'
      : '${l.hour % 12 == 0 ? 12 : l.hour % 12}:$minute ${l.hour < 12 ? 'AM' : 'PM'}';
  return '${months[l.month - 1]} ${l.day}$year at $time';
}

/// The stand-in: the account sign-up made, its one request, and what was
/// sent.
class _Server {
  _Server(this.http);
  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  // How the server is.
  bool sendsEmail = true;

  /// The account has an authenticator app (and a security key).
  bool twoStep = false;

  /// The second step's stage offers "I lost my second step too".
  bool lostAllowed = true;

  /// The first step's words aren't this account's code.
  bool refuseWords = false;

  /// When the wait ends, and whether it was canceled.
  DateTime ends = DateTime.now().add(const Duration(days: 3));
  bool canceled = false;

  /// The organization's master password policy the release carries.
  Map<String, dynamic>? policy;

  /// What the finish answers: "signIn", "notSaved", "unknown" (no answer
  /// at all), "ended", "sso" (saved, but single sign-on signs in),
  /// "gateway" (a proxy's bare 502, which can come after the save), or
  /// "strict" (refused: Strict went on meanwhile).
  String finishWith = 'signIn';

  // The account, as sign-up sent it, and its user key under the master
  // key it has now.
  Map<String, dynamic>? registration;
  String? userKey;

  // The request.
  String kind = 'code';
  String stage = 'none';
  bool endsTwoStep = false;
  int sessions = 0;
  int emailCodes = 0;
  final startedAt = DateTime.now();

  // What was sent: the token endpoint's forms, every path, the finishes.
  final grants = <Map<String, String>>[];
  final paths = <String>[];
  final finishes = <Map<String, dynamic>>[];

  /// The token endpoint's forms of the recovery code's grant.
  List<Map<String, String>> get codeGrants => [
    for (final g in grants)
      if (g['grant_type'] == 'keykeeper_recovery_code') g,
  ];

  Map<String, dynamic> get reg => registration!;

  (int, Object?) refuse(int status, String words) => (
    status,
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

  (int, Object?) stageAnswer(String message, Map<String, dynamic> recovery) => (
    400,
    {
      'error': 'invalid_grant',
      'error_description': message,
      'ErrorModel': {'Message': message, 'Object': 'error'},
      'KeykeeperRecovery': recovery,
    },
  );

  (int, Object?) emailStage() =>
      stageAnswer('Enter the code we sent to your email.', {
        'id': _id,
        'token': _token,
        'kind': kind,
        'stage': 'email',
        'emailTo': 'an**@example.test',
        'expiresAt': _iso(DateTime.now().add(const Duration(minutes: 10))),
      });

  (int, Object?) waitingStage({bool token = false}) => stageAnswer(
    'Your request is waiting. Come back to this device when its wait ends.',
    {
      'id': _id,
      'kind': kind,
      'stage': 'waiting',
      'startedAt': _iso(startedAt),
      'endsAt': _iso(ends),
      'endsTwoStep': kind == 'second-step' || endsTwoStep,
      if (token) 'token': _token,
    },
  );

  (int, Object?) secondStepStage() => (
    400,
    {
      'message': 'Two factor required.',
      'error': 'invalid_grant',
      'error_description': 'Two factor required.',
      'TwoFactorProviders': ['0', '7'],
      'TwoFactorProviders2': {
        '0': null,
        '7': {
          'challenge': base64.encode(List.filled(32, 7)),
          'rpId': '127.0.0.1',
          'allowCredentials': [
            {'id': 'AQID', 'type': 'public-key'},
          ],
        },
      },
      'MasterPasswordPolicy': null,
      'KeykeeperRecovery': {
        'stage': 'second-step',
        'lostSecondStep': lostAllowed,
      },
    },
  );

  Map<String, dynamic> signedIn() => {
    'access_token': 'a.b.c',
    'expires_in': 3600,
    'token_type': 'Bearer',
    'refresh_token': 'next',
    'Key': userKey,
    'TwoFactorToken': _known,
  };

  /// The request's steps after its first, on either grant.
  (int, Object?)? requestStep(
    Map<String, String> form, {
    required bool password,
  }) {
    final id = form['keykeeperRecoveryId'];
    if (id == null) return null;
    if (id != _id || form['keykeeperRecoveryToken'] != _token) {
      return refuse(400, _ended);
    }
    if (canceled) return refuse(400, _canceled);
    switch (stage) {
      case 'email':
        final code = form['keykeeperRecoveryEmailCode'];
        if (code == null || code.isEmpty) {
          emailCodes++;
          return emailStage();
        }
        if (code != _code) {
          return refuse(
            400,
            "That code didn't work. Check the email and try again.",
          );
        }
        stage = 'waiting';
        return waitingStage();
      case 'waiting' || 'released':
        if (DateTime.now().isBefore(ends)) return waitingStage();
        if (password) {
          stage = 'done';
          twoStep = false;
          return (200, signedIn());
        }
        final session = '${'s' * 42}${++sessions}';
        final challenge = base64.encode(List.filled(32, sessions));
        if (stage == 'released') {
          return (
            200,
            {
              'KeykeeperRecoverySession': session,
              'expires_in': 900,
              'MasterPasswordPolicy': policy,
              'KeykeeperRecovery': {'kind': 'session', 'challenge': challenge},
            },
          );
        }
        stage = 'released';
        return (
          200,
          {
            'KeykeeperRecoverySession': session,
            'expires_in': 900,
            'UserId': 'new-user',
            'PrivateKey': reg['userAsymmetricKeys']['encryptedPrivateKey'],
            'KeykeeperKemPrivateKey': reg['keykeeperKemPrivateKey'],
            'Kdf': reg['kdf'],
            'KdfIterations': reg['kdfIterations'],
            'KdfMemory': reg['kdfMemory'],
            'KdfParallelism': reg['kdfParallelism'],
            'MasterPasswordPolicy': policy,
            'KeykeeperRecovery': {
              'kind': 'code',
              'wrap': reg['keykeeperRecoveryCodeWrap'],
              'challenge': challenge,
            },
          },
        );
      default:
        return refuse(400, _ended);
    }
  }

  (int, Object?) codeGrant(Map<String, String> form) {
    if (requestStep(form, password: false) case final step?) return step;
    if (refuseWords) return refuse(400, _notRight);
    final lost = form['keykeeperLostSecondStep'] == 'start';
    if (twoStep && !lost) {
      final provider = form['twoFactorProvider'];
      final token = form['twoFactorToken'];
      if (provider == '0' && token != null && token != _totp) {
        return refuse(
          400,
          'Invalid TOTP code! Server time: 2026-12-23 10:41:00 UTC IP: 127.0.0.1',
        );
      }
      if (provider != '0' || token != _totp) return secondStepStage();
    }
    if (lost && !sendsEmail) return refuse(400, _noEmail);
    kind = 'code';
    endsTwoStep = lost;
    if (sendsEmail) {
      stage = 'email';
      return emailStage();
    }
    stage = 'waiting';
    return waitingStage(token: true);
  }

  (int, Object?) passwordGrant(Map<String, String> form) {
    if (requestStep(form, password: true) case final step?) return step;
    if (form['keykeeperLostSecondStep'] == 'start' && twoStep) {
      if (!sendsEmail) return refuse(400, _noEmail);
      kind = 'second-step';
      stage = 'email';
      return emailStage();
    }
    // Only an authenticator app's code passes the second step here: this
    // device's token (provider 5) isn't one that was remembered for it.
    if (twoStep &&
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
    return (200, signedIn());
  }

  (int, Object?) finish(Map<String, dynamic> body) {
    finishes.add(body);
    switch (finishWith) {
      case 'notSaved':
        return refuse(
          400,
          "That isn't a recovery code this server can keep. Update the app, then try again.",
        );
      case 'ended':
        canceled = true;
        return refuse(400, _canceled);
      case 'gateway':
        return (502, null);
      case 'strict':
        canceled = true;
        return refuse(400, _strict);
      case 'sso':
        stage = 'done';
        const said =
            'Your organization requires you to sign in with single sign-on.';
        return (
          400,
          {
            'error': 'invalid_grant',
            'error_description': said,
            'SsoOrganizationIdentifier': 'acme',
            'ErrorModel': {'Message': said, 'Object': 'error'},
          },
        );
    }
    userKey = body['key'] as String;
    stage = 'done';
    return (200, signedIn());
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final path = request.uri.path;
    paths.add(path);
    if (path == '/api/keykeeper/recovery/finish' && finishWith == 'unknown') {
      // No answer at all: the connection ends.
      finishes.add(jsonDecode(text) as Map<String, dynamic>);
      final socket = await request.response.detachSocket(writeHeaders: false);
      socket.destroy();
      return;
    }
    final (status, reply) = switch (path) {
      '/api/config' => (
        200,
        {
          'version': '2026.6.0',
          'keykeeper': {'sendsEmail': sendsEmail, 'newDeviceCheck': true},
        },
      ),
      '/identity/accounts/register/send-verification-email' => (200, 'a.b.c'),
      '/identity/accounts/register/finish' => () {
        registration = jsonDecode(text) as Map<String, dynamic>;
        userKey = reg['userSymmetricKey'] as String;
        return (200, {'object': 'registerFinish'});
      }(),
      '/identity/accounts/prelogin' => (
        200,
        {
          'kdf': reg['kdf'],
          'kdfIterations': reg['kdfIterations'],
          'kdfMemory': reg['kdfMemory'],
          'kdfParallelism': reg['kdfParallelism'],
        },
      ),
      '/identity/connect/token' => () {
        final form = Uri.splitQueryString(text);
        grants.add(form);
        return form['grant_type'] == 'keykeeper_recovery_code'
            ? codeGrant(form)
            : passwordGrant(form);
      }(),
      '/api/sync' => (
        200,
        {
          'profile': {
            'id': 'new-user',
            'email': _email,
            'name': 'Ana',
            'key': userKey,
            'privateKey': reg['userAsymmetricKeys']['encryptedPrivateKey'],
            'keykeeperKemPublicKey': reg['keykeeperKemPublicKey'],
            'keykeeperKemPrivateKey': reg['keykeeperKemPrivateKey'],
            'organizations': [],
          },
          'ciphers': [],
          'folders': [],
          'collections': [],
          'policies': [],
          'sends': [],
        },
      ),
      '/api/keykeeper/user-key-signing-key/challenge' => (
        200,
        {'challenge': base64.encode(List.filled(32, 9))},
      ),
      '/api/keykeeper/user-key-signing-key' => (200, {'registered': true}),
      '/api/keykeeper/recovery/finish' => finish(
        jsonDecode(text) as Map<String, dynamic>,
      ),
      '/api/keykeeper/recovery/requests/$_id/status' => () {
        if ((jsonDecode(text) as Map)['token'] != _token) {
          return (404, {'message': _ended});
        }
        return (
          200,
          {
            'id': _id,
            'kind': kind,
            'stage': canceled ? 'canceled' : stage,
            'startedAt': _iso(startedAt),
            'endsAt': _iso(ends),
            'message': canceled
                ? _canceled
                : stage == 'done'
                ? _ended
                : null,
            'serverDate': _iso(DateTime.now()),
            'object': 'keykeeperRecoveryStatus',
          },
        );
      }(),
      '/api/two-factor/get-authenticator' => (
        200,
        {
          'authenticator': {'enabled': false, 'key': _key},
          'userVerificationToken': 'verified',
        },
      ),
      _ => (404, null),
    };
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(reply));
    await request.response.close();
  }
}

/// Getting back in's calls as the core makes them, counting each leave, and
/// with [notKept], the waiting stage as on a device that can't keep it.
class _Watching extends GettingBackCalls {
  var leaves = 0;
  var notKept = false;

  @override
  Future<Answer> leave() {
    leaves++;
    return super.leave();
  }

  @override
  Future<Answer> emailCode(String code) async {
    final answer = await super.emailCode(code);
    if (notKept && answer.body['stage'] == 'waiting') {
      answer.body['keptHere'] = false;
    }
    return answer;
  }
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
}

Future<void> _tapText(WidgetTester t, String text) => _tap(t, find.text(text));

/// What the screen says, for a failure's message.
String _onScreen(WidgetTester t) => [
  for (final text in t.widgetList<Text>(find.byType(Text)))
    if (text.data case final words? when words.trim().isNotEmpty) words,
].join(' | ');

/// [pumpUntil], saying what the screen says when it never shows up.
Future<void> _shows(
  WidgetTester t,
  Finder finder, {
  Duration timeout = const Duration(seconds: 20),
}) async {
  try {
    await pumpUntil(t, finder, timeout: timeout);
  } on TestFailure catch (e) {
    throw TestFailure('$e\nOn screen: ${_onScreen(t)}');
  }
}

/// Pumps, giving the core and the stand-in real time, until [done].
Future<void> _until(WidgetTester t, bool Function() done) async {
  final end = DateTime.now().add(const Duration(seconds: 60));
  while (!done()) {
    if (DateTime.now().isAfter(end)) throw TestFailure('Never came about.');
    await t.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await t.pump();
  }
}

/// The stand-in, and the core on a folder of its own; nothing on screen.
Future<(_Server, String)> _open(
  WidgetTester t, {
  bool seals = false,
  bool firstStart = false,
}) async {
  if (seals) {
    Core().useDeviceSeal(true);
    addTearDown(() => Core().useDeviceSeal(false));
  }
  final dir = openEmpty(firstStart: firstStart);
  final server = (await t.runAsync(() async {
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final server = _Server(http);
    http.listen(server.answer);
    return server;
  }))!;
  debugServers = {'ours': server.url};
  final watching = _Watching();
  debugGettingBack = watching;
  addTearDown(() {
    debugServers = null;
    debugGettingBack = null;
    return t.runAsync(() => server.http.close(force: true));
  });
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = const Size(1100, 1000);
  addTearDown(t.view.reset);
  return (server, dir);
}

_Watching get _calls => debugGettingBack! as _Watching;

/// The account the stand-in has, made as sign-up makes one through the
/// core: its recovery code's words. The core is left signed out of it, or
/// with [locked], keeps it locked.
Future<List<String>> _account(
  WidgetTester t,
  _Server server, {
  bool locked = false,
}) async {
  final words = await t.runAsync(() async {
    final prepared = await Core.signUpPrepare(
      server.url,
      _email,
      'Ana',
      _password,
    );
    expect(prepared.error, isNull);
    final sheet = await Core.signUpRecoveryCode();
    final made = await Core.signUpFinish(false);
    expect(made.error, isNull);
    await Core.twoStepSetupDone(Core.account);
    return (sheet.body['words'] as List).cast<String>();
  });
  if (locked) {
    Core().lock();
  } else {
    Core().signOut();
  }
  return words!;
}

/// The words, typed into their field, and Continue.
Future<void> _words(WidgetTester t, String words) async {
  await t.enterText(find.byKey(const ValueKey('recovery-words')), words);
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
}

/// From the sign-in screen, "Forgot your master password?" for [_email],
/// and "Use my recovery code".
Future<void> _forgot(WidgetTester t) async {
  await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
  await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
  await _tap(t, find.text(useMyCode));
  await _shows(t, find.byKey(const ValueKey('recovery-words')));
}

/// The email's code, typed, and Continue.
Future<void> _emailCode(WidgetTester t, String code) async {
  await _shows(t, find.text(emailCodeSent));
  await t.enterText(find.byKey(const ValueKey('recovery-email-code')), code);
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
}

/// Up to the new master password: the words, the email's code, the wait
/// (over already), and the words again.
Future<void> _toNewPassword(
  WidgetTester t,
  _Server server,
  List<String> words,
) async {
  server.ends = DateTime.now().subtract(const Duration(minutes: 1));
  await _forgot(t);
  await _words(t, words.join(' '));
  await _emailCode(t, _code);
  await _shows(t, find.text(waitOver));
  await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
  await _shows(t, find.text(wordsAgain));
  await _words(t, words.join(' '));
  await _shows(t, find.text('Set a new master password'), timeout: _slow);
}

/// A new master password, typed twice, and Continue.
Future<void> _newPassword(WidgetTester t, String password) async {
  await t.enterText(
    find.byKey(const ValueKey('new-master-password')),
    password,
  );
  await t.enterText(
    find.byKey(const ValueKey('new-master-password-again')),
    password,
  );
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
}

/// The new sheet's words, then two of them typed back: the finish follows.
Future<List<String>> _newSheet(WidgetTester t) async {
  await _shows(t, find.text(sheetTitle), timeout: _slow);
  final words = [
    for (var i = 0; i < 12; i++)
      t
          .widget<Text>(find.byKey(ValueKey('sheet-word-$i')))
          .data!
          .split(' ')
          .last,
  ];
  await _tapText(t, 'I saved my recovery code');
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
  final prompt = t.widget<Text>(find.textContaining('Type word ')).data!;
  final numbers = RegExp(r'\d+')
      .allMatches(prompt)
      .map((m) => int.parse(m[0]!));
  for (final n in numbers) {
    await t.enterText(find.widgetWithText(TextField, 'Word $n'), words[n - 1]);
  }
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
  return words;
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    '"Forgot your master password?" offers only the recovery code, and the words are read before anything is sent',
    (t) async {
      final (server, _) = await _open(t);
      await t.pumpWidget(const PassBundleApp());
      await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
      expect(find.text(forgotTitle), findsOneWidget);
      // The email as typed, still editable, and the server it's set to.
      final field = t.widget<TextField>(
        find.widgetWithText(TextField, 'Email'),
      );
      expect(field.controller!.text, _email);
      expect(find.text('127.0.0.1'), findsOneWidget);
      // One way back, and no helper.
      expect(find.byType(FilledButton), findsOneWidget);
      expect(find.text(useMyCode), findsOneWidget);
      expect(find.textContaining('helper'), findsNothing);
      await _tapText(t, useMyCode);
      final words = t.widget<TextField>(
        find.byKey(const ValueKey('recovery-words')),
      );
      expect(words.autocorrect, isFalse);
      expect(words.enableSuggestions, isFalse);
      expect(words.enableIMEPersonalizedLearning, isFalse);
      expect(words.textCapitalization, TextCapitalization.none);
      expect(
        words.spellCheckConfiguration,
        const SpellCheckConfiguration.disabled(),
      );
      expect(words.maxLines, greaterThan(1));
      // Nothing said while typing.
      await t.enterText(
        find.byKey(const ValueKey('recovery-words')),
        'viable oun',
      );
      await t.pump();
      expect(
        t
            .widget<TextField>(find.byKey(const ValueKey('recovery-words')))
            .decoration!
            .errorText,
        isNull,
      );
      // Each refusal is the core's sentence, and nothing reaches the server;
      // the field lets go of what was typed.
      for (final (typed, said) in [
        (
          'viable ounce zzzz feast placate professor snowdrift nimbly magma caliber triangle cathouse',
          "Word 3 isn't one of the recovery code's words. Check it.",
        ),
        (
          'viable ounce bullion feast placate professor snowdrift nimbly magma caliber triangle',
          "A recovery code has 12 words. That's 11.",
        ),
        (
          'JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U',
          "That's a two-step recovery code. This field takes your 12-word recovery code.",
        ),
        (
          'viable ounce bullión',
          "That has a character a recovery code doesn't.",
        ),
      ]) {
        await _words(t, typed);
        await _shows(t, find.text(said));
        expect(
          t
              .widget<TextField>(find.byKey(const ValueKey('recovery-words')))
              .controller!
              .text,
          isEmpty,
        );
      }
      expect(server.grants, isEmpty);
      // Words the server says aren't this account's: its sentence.
      server.refuseWords = true;
      await _words(t, _someWords);
      await _shows(t, find.text(_notRight));
      expect(server.codeGrants.length, 1);
      final sent = server.codeGrants.single;
      expect(sent['username'], _email);
      expect(sent['keykeeperRecoveryProof'], isNotEmpty);
      expect(sent.containsKey('twoFactorProvider'), isFalse);
      expect(sent.containsKey('keykeeperLostSecondStep'), isFalse);
      expect(sent.values.any((v) => v.contains('viable')), isFalse);
      // Back to signing in, with the email as it was.
      await _tapText(t, 'Back');
      await _tapText(t, 'Back');
      await _shows(t, find.text('Sign in to PassBundle'));
    },
  );

  testWidgets(
    'on the lock screen, for its account, with nothing signed out, and the finish signs it in again here',
    (t) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server, locked: true);
      final id = Core.account;
      await t.pumpWidget(const PassBundleApp());
      await _shows(t, find.text('Unlock PassBundle'));
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
      expect(find.text(forgotTitle), findsOneWidget);
      // The account's own: its email shown, not a field.
      expect(find.widgetWithText(TextField, 'Email'), findsNothing);
      expect(find.text(_email), findsOneWidget);
      expect(find.text(useMyCode), findsOneWidget);
      // Back: the lock screen, the account still here and locked.
      await _tapText(t, 'Back');
      await _shows(t, find.text('Unlock PassBundle'));
      expect((Core().accounts()['accounts'] as List).length, 1);
      expect(Core().state()['state'], 'locked');
      // Through to the end.
      server.ends = DateTime.now().subtract(const Duration(minutes: 1));
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
      await _tapText(t, useMyCode);
      await _words(t, words.join(' '));
      await _emailCode(t, _code);
      await _shows(t, find.text(waitOver));
      await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
      await _words(t, words.join(' '));
      await _shows(t, find.text('Set a new master password'), timeout: _slow);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      await _newSheet(t);
      await _shows(t, find.byType(VaultScreen), timeout: _slow);
      // The same account, signed in again in its own folder.
      final accounts = Core().accounts();
      expect((accounts['accounts'] as List).length, 1);
      expect(accounts['active'], id);
      expect(Core().state()['state'], 'unlocked');
    },
  );

  testWidgets(
    'the second step offers only an authenticator app and a security key, and "I lost my second step too" only where allowed',
    (t) async {
      final (server, _) = await _open(t);
      server.twoStep = true;
      server.lostAllowed = false;
      await t.pumpWidget(const PassBundleApp());
      await _forgot(t);
      await _words(t, _someWords);
      await _shows(t, find.text('Two-step login'));
      expect(find.text('I lost my second step too'), findsNothing);
      expect(
        find.text('Don\'t ask again on this device for 30 days'),
        findsNothing,
      );
      await _tapText(t, 'Use another way');
      final ways = t
          .widgetList<OutlinedButton>(find.byType(OutlinedButton))
          .map((b) => ((b.child as Text).data!))
          .toList();
      expect(ways.length, 1);
      expect(
        ways.single,
        anyOf(
          'Authenticator app',
          'Security key',
          'Security key (not on this device yet)',
        ),
      );
      for (final other in ['Recovery code', 'Email', 'Duo', 'YubiKey']) {
        expect(find.widgetWithText(OutlinedButton, other), findsNothing);
      }
      if (ways.single == 'Authenticator app') {
        await _tapText(t, 'Authenticator app');
      }
      expect(
        find.text('Enter the code from your authenticator app.'),
        findsOneWidget,
      );
      // A wrong code: the sign-in's words, and the stage stays.
      await t.enterText(find.widgetWithText(TextField, 'Code'), '000000');
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      await _shows(
        t,
        find.text(
          "That code isn't right, or it's expired. Try the newest one.",
        ),
      );
      await t.enterText(find.widgetWithText(TextField, 'Code'), _totp);
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      await _shows(t, find.text(emailCodeSent));
      final second = server.codeGrants.last;
      expect(
        (second['twoFactorProvider'], second['twoFactorToken']),
        ('0', _totp),
      );
      expect(
        server.codeGrants.every((g) => g['twoFactorProvider'] != '5'),
        isTrue,
      );

      // Where the server allows it: "I lost my second step too", which goes
      // on to the email's code without a second step, and ends with two-step
      // login off.
      await _tapText(t, 'Back');
      await _shows(t, find.byKey(const ValueKey('recovery-words')));
      server.lostAllowed = true;
      await _words(t, _someWords);
      await _shows(t, find.text('I lost my second step too'));
      await _tapText(t, 'I lost my second step too');
      await _emailCode(t, _code);
      final lost = server.codeGrants.firstWhere(
        (g) => g['keykeeperLostSecondStep'] == 'start',
      );
      expect(lost.containsKey('twoFactorToken'), isFalse);
      await _shows(t, find.text(endsTwoStepLine));
    },
  );

  testWidgets(
    'the email\'s code and another, the wait\'s sentence in 12 and 24 hours, and a request this device can\'t keep',
    (t) async {
      final (server, _) = await _open(t);
      _calls.notKept = true;
      final at = DateTime.now().add(const Duration(days: 3));
      server.ends = DateTime(at.year, at.month, at.day, 22, 7);
      await t.pumpWidget(const PassBundleApp());
      await _forgot(t);
      await _words(t, _someWords);
      await _shows(t, find.text(emailCodeSent));
      expect(find.text('Check your email'), findsOneWidget);
      expect(find.text('an**@example.test'), findsOneWidget);
      await _tapText(t, 'Send another code');
      await _shows(t, find.text(sentAnotherLine));
      expect(server.emailCodes, 1);
      final another = server.codeGrants.last;
      expect(another['keykeeperRecoveryEmailCode'] ?? '', isEmpty);
      expect(another['keykeeperRecoveryToken'], _token);
      // The core's check, then the server's refusal, in their words.
      await t.enterText(
        find.byKey(const ValueKey('recovery-email-code')),
        '123',
      );
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      await _shows(t, find.text('Enter the 8-digit code from the email.'));
      await _emailCode(t, '87654321');
      await _shows(
        t,
        find.text("That code didn't work. Check the email and try again."),
      );
      await _emailCode(t, _code);
      await _shows(t, find.text('Your request is waiting'));
      expect(
        find.text(vaultOpens(_when(server.ends, h24: false))),
        findsOneWidget,
      );
      expect(find.text(endsTwoStepLine), findsNothing);
      expect(find.text(notKeptLine), findsOneWidget);
      // In 24 hours, on a phone's width: the change shows as the screen's
      // size does.
      t.platformDispatcher.alwaysUse24HourFormatTestValue = true;
      addTearDown(t.platformDispatcher.clearAlwaysUse24HourTestValue);
      t.view.physicalSize = const Size(390, 844);
      await t.pump();
      expect(
        find.text(vaultOpens(_when(server.ends, h24: true))),
        findsOneWidget,
      );
      expect(vaultOpens(_when(server.ends, h24: true)), contains(' at 22:07.'));
      expect(
        vaultOpens(_when(server.ends, h24: false)),
        contains(' at 10:07 PM.'),
      );
    },
  );

  testWidgets(
    'the wait asks how it stands every minute: a cancel says so with Start again; after the end, Continue and the words again',
    (t) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server);
      await t.pumpWidget(const PassBundleApp());
      await _forgot(t);
      await _words(t, words.join(' '));
      await _emailCode(t, _code);
      await _shows(t, find.text('Your request is waiting'));
      int statuses() => server.paths.where((p) => p.endsWith('/status')).length;
      await _until(t, () => statuses() >= 1);
      final asked = statuses();
      // A minute on, it asks again; canceled meanwhile, it says so.
      server.canceled = true;
      await t.pump(const Duration(seconds: 61));
      await _shows(t, find.text(_canceled));
      expect(
        server.paths.where((p) => p.endsWith('/status')).length,
        greaterThan(asked),
      );
      final kept = await t.runAsync(
        () => Core.recoveryKept(server.url, _email),
      );
      expect(kept!.body['kept'], isNull);
      await _tapText(t, 'Start again');
      await _shows(t, find.text(useMyCode));

      // A new request whose wait is over: Continue asks for the words again.
      // The server's clock says it isn't over yet: the wait again.
      server
        ..canceled = false
        ..stage = 'none'
        ..ends = DateTime.now().subtract(const Duration(minutes: 1));
      await _tapText(t, useMyCode);
      await _words(t, words.join(' '));
      await _emailCode(t, _code);
      await _shows(t, find.text(waitOver));
      server.ends = DateTime.now().add(const Duration(days: 1));
      await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
      expect(find.text(wordsAgain), findsOneWidget);
      await _words(t, words.join(' '));
      await _shows(t, find.text(vaultOpens(_when(server.ends, h24: false))));
      final release = server.codeGrants.last;
      expect(release['keykeeperRecoveryId'], _id);
      expect(release['keykeeperRecoveryToken'], _token);
      expect(release['keykeeperRecoveryProof'], isNotEmpty);
    },
  );

  testWidgets(
    'coming back after PassBundle closed: the first screen and the sign-in screen offer the kept request, and Go to it opens its wait',
    (t) async {
      final (server, dir) = await _open(t, seals: true, firstStart: true);
      await t.pumpWidget(const PassBundleApp());
      await _tap(t, find.byKey(const ValueKey('first-sign-in')));
      await _forgot(t);
      await _words(t, _someWords);
      await _emailCode(t, _code);
      await _shows(t, find.text('Your request is waiting'));
      // PassBundle closes, and opens again on the same folder.
      await t.pumpWidget(const SizedBox.shrink());
      Core().openAt(dir);
      machineDoesntLock(false);
      await t.pumpWidget(const PassBundleApp());
      final line = gettingBackIn(_when(server.ends, h24: false));
      await _shows(t, find.text(line));
      expect(find.text('Use PassBundle'), findsOneWidget);
      expect(find.textContaining(_email), findsOneWidget);
      await _tapText(t, 'Go to it');
      await _shows(t, find.text(vaultOpens(_when(server.ends, h24: false))));
      // Back: the sign-in screen, whose email typed brings the same line.
      await _tapText(t, 'Back');
      await _shows(t, find.text('Sign in to PassBundle'));
      await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
      await _shows(t, find.text(line));
      expect(find.text(line), findsOneWidget);

      // Opened again on the sign-in screen, with its wait over: "Your wait
      // is over." with Go to it.
      server.ends = DateTime.now().add(const Duration(seconds: 2));
      await t.runAsync(() => Core.recoveryForget(server.url, _email));
      server.stage = 'none';
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
      await _tapText(t, useMyCode);
      await _words(t, _someWords);
      await _emailCode(t, _code);
      await _shows(t, find.text('Your request is waiting'));
      await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 3)));
      await t.pumpWidget(const SizedBox.shrink());
      Core().openAt(dir);
      machineDoesntLock(false);
      debugFirstStart = false;
      await t.pumpWidget(const PassBundleApp());
      await _shows(t, find.text(waitOver));
      expect(find.textContaining(_email), findsOneWidget);
      await _tapText(t, 'Go to it');
      await _shows(t, find.byKey(const ValueKey('wait-over-continue')));
    },
  );

  testWidgets(
    'finishing: a new master password by the rules and the policy, the new sheet and two of its words, then the vault',
    (t) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server);
      server.policy = {'MinLength': 40};
      await t.pumpWidget(const PassBundleApp());
      await _toNewPassword(t, server, words);
      expect(find.text(masterPasswordGuideForTest), findsOneWidget);
      // Suggest one: six words in both fields, shown.
      await _tapText(t, 'Suggest one');
      final suggested = t
          .widget<TextField>(find.byKey(const ValueKey('new-master-password')))
          .controller!
          .text;
      expect(suggested, matches(RegExp(r'^[a-z-]+$')));
      expect(suggested.split('-').length, inInclusiveRange(6, 12));
      expect(
        t
            .widget<TextField>(
              find.byKey(const ValueKey('new-master-password-again')),
            )
            .controller!
            .text,
        suggested,
      );
      // Our rules, here; the two fields; the policy, in the core's words.
      await _newPassword(t, 'short');
      expect(find.text('Use at least 15 characters.'), findsOneWidget);
      await t.enterText(
        find.byKey(const ValueKey('new-master-password')),
        _password,
      );
      await t.enterText(
        find.byKey(const ValueKey('new-master-password-again')),
        '$_password!',
      );
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      expect(
        find.text('The two master passwords don\'t match.'),
        findsOneWidget,
      );
      await _newPassword(t, _password);
      await _shows(
        t,
        find.text('Your organization requires at least 40 characters.'),
        timeout: _slow,
      );
      expect(server.finishes, isEmpty);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      // The sheet, then two words back; a wrong one shows the sheet again.
      await _shows(t, find.text(sheetTitle), timeout: _slow);
      expect(find.text('Account: $_email'), findsOneWidget);
      expect(find.text('Server: ${server.url}'), findsOneWidget);
      final shown = [
        for (var i = 0; i < 12; i++)
          t
              .widget<Text>(find.byKey(ValueKey('sheet-word-$i')))
              .data!
              .split(' ')
              .last,
      ];
      expect(shown.join(' ') == words.join(' '), isFalse);
      await _tapText(t, 'I saved my recovery code');
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      for (final n in [1, 2]) {
        final fields = find.byWidgetPredicate(
          (w) =>
              w is TextField &&
              (w.decoration?.labelText ?? '').startsWith('Word '),
        );
        await t.enterText(fields.at(n - 1), 'wrongword');
      }
      await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
      await _shows(
        t,
        find.text(
          "One of those words wasn't right. Check your sheet and try again.",
        ),
      );
      // The same sheet again.
      expect(
        t.widget<Text>(find.byKey(const ValueKey('sheet-word-0'))).data,
        '1. ${shown[0]}',
      );
      expect(server.finishes, isEmpty);
      final again = await _newSheet(t);
      expect(again.join(' ') == shown.join(' '), isTrue);
      await _shows(t, find.byType(VaultScreen), timeout: _slow);
      // What the finish sent is the sheet shown, for the vault's own key.
      final body = server.finishes.single;
      expect(
        Core().testSignupSheet(
          shown.join(' '),
          body['recoveryCodeProofHash'] as String,
          body['recoveryCodeWrap'] as String,
        ),
        isTrue,
      );
      // Two-step login was as it was: no "Add a second step".
      expect(find.text('Add a second step'), findsNothing);
      expect(Core().state()['state'], 'unlocked');
    },
  );

  // What each refusal means for the two sheets (the review, RA-R1 and
  // RA-R2): a gateway's answer may come after the save, Strict on now
  // deleted the old code too, and what canceled it may have been a new
  // code made or the code turned off elsewhere.
  for (final (finish, said) in [
    (
      'gateway',
      "Your server isn't answering right now (error 502). Try again in a few minutes. $newSheetMaybeSaved",
    ),
    ('strict', '$_strict $neitherCodeWorks'),
    ('ended', '$_canceled $newSheetNotSavedCanceled'),
  ]) {
    testWidgets('a finish answered "$finish" says so about both sheets', (
      t,
    ) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server);
      await t.pumpWidget(const PassBundleApp());
      await _toNewPassword(t, server, words);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      server.finishWith = finish;
      await _newSheet(t);
      await _shows(t, find.text(said), timeout: _slow);
      expect(server.finishes.length, 1);
    });
  }

  testWidgets(
    'a finish refused says whether the new sheet was saved: not saved, unknown, ended with Start again, and saved without a sign-in',
    (t) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server);
      await t.pumpWidget(const PassBundleApp());
      await _toNewPassword(t, server, words);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      server.finishWith = 'notSaved';
      await _newSheet(t);
      await _shows(t, find.textContaining(newSheetNotSaved), timeout: _slow);
      expect(
        find.text(
          "That isn't a recovery code this server can keep. Update the app, then try again. $newSheetNotSaved",
        ),
        findsOneWidget,
      );
      // Try again: no answer at all.
      String said() =>
          t.widget<Text>(find.byKey(const ValueKey('getting-back-said'))).data!;
      server.finishWith = 'unknown';
      await _tapText(t, 'Try again');
      await _until(t, () => server.finishes.length == 2);
      // Done once Try again is back (it spins meanwhile).
      await _until(
        t,
        () => find
            .widgetWithText(FilledButton, 'Try again')
            .evaluate()
            .isNotEmpty,
      );
      expect(said(), endsWith(newSheetMaybeSaved));
      // Try again: canceled meanwhile, so it's over: Start again. The
      // answer that never came may have saved the new sheet, so it still
      // says to keep both.
      server.finishWith = 'ended';
      await _tapText(t, 'Try again');
      await _shows(
        t,
        find.text('$_canceled $newSheetMaybeSaved'),
        timeout: _slow,
      );
      expect(find.text('Try again'), findsNothing);
      expect(server.finishes.length, 3);
      final kept = await t.runAsync(
        () => Core.recoveryKept(server.url, _email),
      );
      expect(kept!.body['kept'], isNull);
      await _tapText(t, 'Start again');
      await _shows(t, find.text(useMyCode));

      // Saved, but the organization's single sign-on signs in: the
      // server's sentence, and how to sign in next.
      server
        ..canceled = false
        ..stage = 'none'
        ..finishWith = 'sso';
      await _tapText(t, 'Back');
      await _shows(t, find.text('Sign in to PassBundle'));
      await _toNewPassword(t, server, words);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      await _newSheet(t);
      await _shows(
        t,
        find.text(
          'Your organization requires you to sign in with single sign-on.',
        ),
        timeout: _slow,
      );
      expect(find.text(passwordSet), findsOneWidget);
      await _tap(t, find.widgetWithText(FilledButton, 'Sign in'));
      await _shows(t, find.text('Sign in to PassBundle'));
      expect(Core().accounts()['accounts'], isEmpty);
    },
  );

  testWidgets(
    'leaving the finishing screens any way lets go of the opened vault',
    (t) async {
      final (server, _) = await _open(t);
      final words = await _account(t, server);
      await t.pumpWidget(const PassBundleApp());
      Future<bool> stillOpen() async =>
          (await t.runAsync(Core.recoveryNewSheet))!.ok;

      // Cancel, on the new master password's page.
      await _toNewPassword(t, server, words);
      expect(await stillOpen(), isTrue);
      final before = _calls.leaves;
      await _tapText(t, 'Cancel');
      await _shows(t, find.text('Sign in to PassBundle'));
      expect(_calls.leaves, before + 1);
      expect(await stillOpen(), isFalse);

      // Back, from the sheet and then the new master password: the wait.
      server.stage = 'released';
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
      await _tapText(t, useMyCode);
      await _shows(t, find.byKey(const ValueKey('recovery-words')));
      // The request is kept here: its wait, by "Go to it".
      await _tapText(t, 'Back');
      await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
      await _shows(t, find.text('Go to it'));
      await _tapText(t, 'Go to it');
      await _shows(t, find.text(waitOver));
      await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
      await _words(t, words.join(' '));
      await _shows(t, find.text('Set a new master password'), timeout: _slow);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      await _shows(t, find.text(sheetTitle), timeout: _slow);
      await _tapText(t, 'Back');
      await _shows(t, find.text('Set a new master password'));
      final leaves = _calls.leaves;
      await _tapText(t, 'Cancel');
      await _shows(t, find.text('Sign in to PassBundle'));
      expect(_calls.leaves, leaves + 1);
      expect(await stillOpen(), isFalse);

      // The window closing, on the sheet.
      await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
      await _shows(t, find.text('Go to it'));
      await _tapText(t, 'Go to it');
      await _shows(t, find.text(waitOver));
      await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
      await _words(t, words.join(' '));
      await _shows(t, find.text('Set a new master password'), timeout: _slow);
      await _newPassword(t, 'seven owls hum softly at dawn near the old mill');
      await _shows(t, find.text(sheetTitle), timeout: _slow);
      final open = _calls.leaves;
      await t.pumpWidget(const SizedBox.shrink());
      expect(_calls.leaves, open + 1);
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      expect(await stillOpen(), isFalse);
    },
  );

  testWidgets(
    'a lost second step: offered on a server with email, the two-step recovery code first, the email\'s code, the wait, then the master password again and "Add a second step"',
    (t) async {
      final (server, _) = await _open(t);
      await _account(t, server);
      server.twoStep = true;
      // Without email: not offered.
      server.sendsEmail = false;
      await t.pumpWidget(const PassBundleApp());
      Future<void> signIn() async {
        await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
        await t.enterText(
          find.widgetWithText(TextField, 'Master password'),
          _password,
        );
        await _tap(t, find.widgetWithText(FilledButton, 'Sign in'));
        await _shows(t, find.text('Two-step login'), timeout: _slow);
        await t.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 300)),
        );
        await t.pump();
      }

      await signIn();
      expect(find.text('I lost my second step'), findsNothing);
      await _tapText(t, 'Start over');
      server.sendsEmail = true;
      await signIn();
      await _shows(t, find.text('I lost my second step'));
      await _tapText(t, 'I lost my second step');
      expect(
        find.text(
          'If you have your two-step recovery code, use it instead: it works at once.',
        ),
        findsOneWidget,
      );
      // The two-step recovery code: the two-step screen's own.
      await _tapText(t, 'Use my two-step recovery code');
      expect(find.text('Enter the recovery code you saved.'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'Recovery code'), findsOneWidget);
      await _tapText(t, 'I lost my second step');
      final sentBefore = server.grants.length;
      await _tapText(t, 'Send a code to my email');
      await _emailCode(t, _code);
      await _shows(t, find.text('Your request is waiting'));
      expect(find.text(endsTwoStepLine), findsOneWidget);
      final start = server.grants[sentBefore];
      expect(start['grant_type'], 'password');
      expect(start['keykeeperLostSecondStep'], 'start');
      for (final g in server.grants.skip(sentBefore)) {
        expect(g.containsKey('twoFactorToken'), isFalse);
      }
      // Its wait ends: the minute's poll hears it.
      server.ends = DateTime.now().subtract(const Duration(minutes: 1));
      await t.pump(const Duration(seconds: 61));
      await _shows(t, find.text(waitOver));
      await _tap(t, find.byKey(const ValueKey('wait-over-continue')));
      expect(find.text(passwordAgain), findsOneWidget);
      await t.enterText(
        find.byKey(const ValueKey('lost-master-password')),
        _password,
      );
      await _tap(t, find.widgetWithText(FilledButton, 'Sign in'));
      // Two-step login is off now: set it up again, or Skip.
      await _shows(t, find.text('Add a second step'), timeout: _slow);
      final last = server.grants.last;
      expect(last['keykeeperRecoveryId'], _id);
      expect(last['keykeeperRecoveryToken'], _token);
      expect(last.containsKey('keykeeperRecoveryEmailCode'), isFalse);
      await _shows(t, find.text('ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567'));
      await _tapText(t, 'Skip');
      await t.pumpAndSettle();
      await _tapText(t, 'Skip for now');
      await _shows(t, find.byType(VaultScreen));
    },
  );
}

/// The guide, as the sign-up screen shows it (master_password.dart).
const masterPasswordGuideForTest =
    'Long beats complicated. Write a sentence or phrase only you would think '
    'of, at least 15 characters. Spaces are fine. We can\'t reset it, so make '
    'it one you\'ll remember.';
