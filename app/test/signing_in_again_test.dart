// Signing in to an account whose vault is kept here, while it locks
// (main.dart; docs/core.md in the meta repo, "Signing in while it locks" and
// "A new master password's answer"), through the real core (PB_CORE_LIB),
// with a stand-in for PassBundle's server on this computer: the core locks
// the vault to sign in, and two-step login, the new-device check, or another
// device's approval still waits for the person, also while they leave the app
// for their code and the vault's time to lock comes; nothing of the vault is
// under it; Lock and the computer sleeping end it, and the lock screen says
// so. And the answer to a new master password (Settings' "Change master
// password", and one set from a device that still unlocks) that comes when
// the account has locked meanwhile: the code it asks for, or whether the
// master password changed, on the lock screen; and nothing where the person
// went on to something else. And a master password that doesn't open the
// vault kept here, which one changed on another device doesn't: the lock
// screen says it may have been changed, and offers to sign in with the new
// one, which leaves that vault as it is until the sign-in is done.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show RenderParagraph;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/device_sign_in.dart';
import 'package:passbundle/getting_back.dart'
    show
        GettingBackCalls,
        GettingBackScreen,
        debugGettingBack,
        useMyCode,
        waitEnds;
import 'package:passbundle/main.dart';
import 'package:passbundle/new_device.dart' show NewDeviceScreen;
import 'package:passbundle/settings.dart' show SettingsDialog;
import 'package:passbundle/sign_in.dart'
    show SignInScreen, UnlockScreen, refusedAtUnlock;
import 'package:passbundle/two_step.dart' show TwoStepScreen;
import 'package:passbundle/unlock_offer.dart' show declineOffer;
import 'package:passbundle/unlocked_reset.dart' show whyItWaits;
import 'package:passbundle/vault.dart' show VaultScreen;
import 'package:passbundle/waiting.dart' show switchingAccounts;
import 'package:passbundle/widgets.dart' show whileBusy;

import 'support.dart';

const _email = 'ana.lopez@example.test';
const _other = 'ana@home.example.test';
const _otherId = '00000000000000000000000000000001';
const _new = 'Seven mallards fly west past 25 yellow boats!';
const _pin = '2580';
const _code = '123456';
const _recoveryCode = 'abcdefghijkl';
const _emailCode = '12345678';
const _mail = '3d4e5f60-7182-4930-abc1-d2e3f4051627';
const _computer = Size(1280, 1100);
// As wide as a phone, and tall enough for the whole list.
const _phone = Size(390, 1600);
const _step = Duration(milliseconds: 400);
const _token = '/identity/connect/token';
const _change = '/api/accounts/password';
const _challenge = '/api/keykeeper/password/without-current/challenge';
const _reset = '/api/keykeeper/password/without-current';

// What the person reads (main.dart, account_password.dart, and
// unlocked_reset.dart have them).
const _changed = 'Changed your master password.';
const _wasChanged = 'Your master password was changed.';
const _withTheNew = 'Unlock with the new one.';
const _didnt = "Your master password didn't change.";
const _cantTell =
    "PassBundle lost the connection while changing your master password, so it can't tell whether it changed. Unlock with your old one. If you're then asked to sign in, try the new one first.";
const _cantTellSet =
    "PassBundle lost the connection while setting your new master password, so it can't tell whether it was set. Unlock the way you did before. If you're then asked to sign in, try the new one.";
const _ended =
    'PassBundle locked before you finished signing in. Unlock, then sign in again.';
const _endedAfter =
    'PassBundle locked before you finished signing in. Unlock with the new one, then sign in again.';

// The lock screen, to a master password that doesn't open the vault here: the
// app knows that the server ended the session, or it doesn't.
const _signedOutHere =
    "You've been signed out on this device. If your master password was changed, sign in with the new one.";
const _notRightHere =
    "That master password isn't right. If you changed it on another device, sign in with the new one.";
const _pinIsOff =
    'Unlocking with a PIN is off on this device. Use your master password.';

/// A request the stand-in keeps until the test says: that it was asked for
/// ([asked]), that it may answer ([answers]), and that it has ([answered]).
class _Held {
  final asked = Completer<void>();
  final answers = Completer<void>();
  final answered = Completer<void>();

  /// Answered so that this isolate can't hear what the core makes of it yet
  /// ([_answeredUnheard]), and whether it could have since.
  bool unheard = false;
  bool turned = false;
}

/// What a request is answered instead: a status and a body, or no answer at
/// all once the server has done what was asked (null).
typedef _Instead = ({(int, Object?)? answer});

/// A stand-in for the account's server.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  Map<String, dynamic> get profile => sync['profile'] as Map<String, dynamic>;

  /// It ended the session: only signing in brings a new one.
  bool over = false;

  /// Signing in asks for an authenticator app's code, or is held until
  /// another device approves it ([approved]).
  bool asksForCode = false;
  bool newDevice = false;
  bool approved = false;

  /// The code signs in; each time it did.
  int signedIn = 0;

  /// A reset from this device waits for three days, or is done at once; and
  /// whether it takes a second step.
  bool waits = false;
  bool resetAsksForCode = false;
  final resetEnds = DateTime.now().add(const Duration(days: 3));

  /// The master password changed here.
  bool changed = false;

  /// The new master password [changedElsewhere] sets: what the server is
  /// sent for it at a sign-in, and the account's key under it.
  ({String hash, Object? key})? elsewhere;

  /// The only master password taken, as it's sent at a sign-in; any, if null.
  String? takesOnly;

  /// Sign-ins with a master password, taken or not.
  int triedToSignIn = 0;

  /// The master password was changed on another device: this server takes only
  /// [_new] now, and every session is over.
  void changedElsewhere() {
    takesOnly = elsewhere!.hash;
    profile['key'] = elsewhere!.key;
    over = true;
  }

  /// What the next request for a path is answered instead, and the one that
  /// waits for the test: for [_token], a sign-in's with the master password.
  final instead = <String, _Instead>{};
  final held = <String, _Held>{};

  /// What was asked, in order.
  final asked = <String>[];
  int times(String path) => asked.where((p) => p == path).length;

  Map<String, dynamic> get check => {
    'id': '5f0c6f1e-6f3b-4a43-9a52-0d3f1c2b7e11',
    'token': 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde',
    'number': '47',
    'status': approved ? 'approved' : 'waiting',
    'deniedWhy': null,
    'expiresAt': DateTime.now()
        .add(const Duration(minutes: 10))
        .toUtc()
        .toIso8601String(),
    'approvers': true,
    'email': 'later',
    'emailAfter': null,
    'codeSent': false,
    'object': 'keykeeperNewDeviceCheck',
  };

  (int, Object?) reply(String path, String text) {
    final signsIn = path == _token && text.contains('grant_type=password');
    if (signsIn) triedToSignIn++;
    if (signsIn && takesOnly != null) {
      final sent = Uri.splitQueryString(text)['password'];
      if (sent != takesOnly) {
        return (
          400,
          {
            'error': 'invalid_grant',
            'error_description': 'Username or password is incorrect. Try again',
            'ErrorModel': {
              'Message': 'Username or password is incorrect. Try again',
            },
          },
        );
      }
    }
    if (over &&
        !signsIn &&
        path != '/api/config' &&
        path != '/identity/accounts/prelogin' &&
        !path.startsWith('/api/keykeeper/new-device-check')) {
      return path == _token ? (400, {'error': 'invalid_grant'}) : (401, null);
    }
    final body = text.startsWith('{')
        ? jsonDecode(text) as Map<String, dynamic>
        : const <String, dynamic>{};
    switch (path) {
      case '/api/config':
        return (200, {'version': '2026.6.0'});
      case '/identity/accounts/prelogin':
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case _token
          when signsIn &&
              asksForCode &&
              !text.contains('twoFactorToken=$_code') &&
              !text.contains('twoFactorToken=$_recoveryCode'):
        return (
          400,
          {
            'error': 'invalid_grant',
            'error_description': 'Two factor required.',
            'TwoFactorProviders': ['0'],
            'TwoFactorProviders2': {'0': null},
          },
        );
      case _token when signsIn && newDevice && !text.contains('newDeviceOtp'):
        return (
          400,
          {
            'error': 'invalid_grant',
            'error_description': 'new device verification required',
            'ErrorModel': {'Message': 'new device verification required'},
            'KeykeeperNewDeviceCheck': check,
          },
        );
      case _token:
        if (signsIn) {
          over = false;
          signedIn++;
        }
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
      case '/api/keykeeper/new-device-check/status':
        return (200, check);
      case '/api/sync':
        return (200, sync);
      case _change:
        elsewhere = (
          hash: body['newMasterPasswordHash'] as String,
          key: body['key'],
        );
        profile['key'] = body['key'];
        changed = true;
        return (200, null);
      case _challenge:
        final soon = DateTime.now()
            .add(const Duration(minutes: 5))
            .toUtc()
            .toIso8601String();
        return (
          200,
          {
            'TwoFactorProviders': [if (resetAsksForCode) '0'],
            'TwoFactorProviders2': {if (resetAsksForCode) '0': null},
            'challenge': base64.encode(List.filled(32, 1)),
            'expiresAt': soon,
            'emailTo': 'an**@example.test',
            'emailSent': true,
            'emailExpiresAt': soon,
            'waitHours': waits ? 72 : 0,
            'object': 'keykeeperResetChallenge',
          },
        );
      case _reset:
        if (!waits) {
          profile['key'] = body['key'];
          changed = true;
        }
        final now = DateTime.now().toUtc().toIso8601String();
        return (
          200,
          {
            'id': '5e1c2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f',
            'kind': 'pin-reset',
            'stage': waits ? 'waiting' : 'done',
            'startedAt': now,
            'endsAt': waits ? resetEnds.toUtc().toIso8601String() : now,
            'object': 'keykeeperReset',
          },
        );
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decodeStream(request);
    final path = request.uri.path;
    asked.add(path);
    final apart = path == _token && !text.contains('grant_type=password');
    final held = apart ? null : this.held.remove(path);
    if (held != null) {
      held.asked.complete();
      await held.answers.future;
    }
    final instead = apart ? null : this.instead.remove(path);
    // A refusal takes nothing; an answer that's lost was made.
    final (status, value) = instead?.answer ?? reply(path, text);
    if (instead != null && instead.answer == null) {
      (await request.response.detachSocket(writeHeaders: false)).destroy();
    } else if (held != null && held.unheard) {
      final body = utf8.encode(value == null ? '' : jsonEncode(value));
      final socket = await request.response.detachSocket(writeHeaders: false);
      // From here on, no turn of the event loop. Closing a response takes some,
      // and on Windows so does flush(): there, add() itself hands the answer
      // to the system.
      Timer.run(() => held.turned = true);
      // The core hanging up afterwards is no failure of the test.
      socket.done.ignore();
      socket.add([
        ...ascii.encode(
          'HTTP/1.1 $status Answered\r\n'
          'content-type: application/json\r\n'
          'content-length: ${body.length}\r\n'
          'connection: close\r\n\r\n',
        ),
        ...body,
      ]);
    } else {
      request.response
        ..statusCode = status
        ..headers.contentType = ContentType.json;
      if (value != null) request.response.write(jsonEncode(value));
      await request.response.close();
    }
    held?.answered.complete();
  }
}

/// An account of the same person's at another server, kept here and locked.
void _keepAnother(String dir) {
  final folder = Directory('$dir/accounts/$_otherId')
    ..createSync(recursive: true);
  Map<String, dynamic> read(String name) =>
      jsonDecode(File('test/sample/$name').readAsStringSync())
          as Map<String, dynamic>;
  final sync = read('sync.json');
  File('${folder.path}/settings.json').writeAsStringSync(
    jsonEncode({
      ...read('settings.json'),
      'email': _other,
      'server': 'https://vault.home.example.test',
    }),
  );
  File('${folder.path}/sync.json').writeAsStringSync(
    jsonEncode({
      ...sync,
      'profile': {
        ...sync['profile'] as Map<String, dynamic>,
        'id': '7b2a1d3f-9c4e-4d6f-a071-8b9c0d1e2f30',
        'email': _other,
      },
    }),
  );
  File('$dir/accounts.json').writeAsStringSync(
    jsonEncode({
      'accounts': [
        {'id': _otherId},
      ],
      'active': _otherId,
    }),
  );
}

/// Signed in to a stand-in, the vault open, which locks after [minutes] (0:
/// as the app leaves the screen, by the organization's rule, which a computer
/// takes too), and with [onSleep] as the computer sleeps. With [beside],
/// another account is kept here too. With [elsewhere], another device's new
/// master password is ready ([_Server.changedElsewhere]); [mac] is a Mac,
/// where Touch ID opens the vault.
Future<_Server> _open(
  WidgetTester t, {
  Size size = _computer,
  int minutes = 1,
  bool onSleep = false,
  bool beside = false,
  bool pin = false,
  bool elsewhere = false,
  bool mac = false,
}) async {
  final s = (await t.runAsync(() async {
    final server = _Server(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    server.http.listen(server.answer);
    _asked = server.asked;
    return server;
  }))!;
  addTearDown(() => t.runAsync(() => s.http.close(force: true)));
  if (minutes == 0) {
    s.sync['policies'] = [
      {
        'id': 'p-lock',
        'organizationId': 'o',
        'type': 9,
        'enabled': true,
        'data': {'type': 'immediately', 'action': 'lock'},
        'object': 'policy',
      },
    ];
  }
  if (size == _phone) PhoneStandIn(t);
  if (mac) {
    PhoneStandIn(t, mac: true, status: 'setUp').unlocks = () async {
      // Touch ID gives it, and the Mac's own code opens the vault with the
      // key it kept.
      final unlocked = await Core.unlock(samplePassword);
      return {'ok': unlocked.ok, 'unlocked': unlocked.ok};
    };
  }
  if (elsewhere) {
    // The other device sets it now, in a folder of its own, and the server
    // goes back to the old one until it's said to have changed.
    final old = s.profile['key'];
    openEmpty();
    final answer = await t.runAsync(() async {
      await Core.signIn(s.url, _email, samplePassword);
      final id = Core().accounts()['active'] as String;
      return Core.changeMasterPassword(id, samplePassword, _new);
    });
    expect(answer?.ok, isTrue, reason: answer?.error);
    s.profile['key'] = old;
    s.changed = false;
  }
  Core().useDeviceSeal(true);
  addTearDown(() => Core().useDeviceSeal(false));
  final dir = openEmpty();
  if (beside) {
    _keepAnother(dir);
    Core().openAt(dir);
    machineDoesntLock(false);
  }
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = size;
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(s.url, _email, samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  if (pin) {
    final set = await t.runAsync(() => Core.setPin(samplePassword, _pin));
    expect(set?.ok, isTrue, reason: set?.error);
  }
  // As on a computer with someone at it, whatever this one says.
  Core().testOsQuiet(true);
  addTearDown(() => Core().testOsQuiet(false));
  final chosen = Core().setPreferences({
    'lockAfterMinutes': minutes == 0 ? 15 : minutes,
    'lockOnSleep': onSleep,
  });
  expect(chosen.ok, isTrue, reason: chosen.error);
  // A phone offers fingerprints after an unlock, over the vault.
  declineOffer();
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  // The unlock's sync, and what follows it.
  await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
  await t.pumpAndSettle();
  return s;
}

/// The account on the stand-in, as the core lists it.
Map _account() => (Core().accounts()['accounts'] as List)
    .cast<Map>()
    .firstWhere((a) => a['email'] == _email, orElse: () => const {});

/// The server ended the session, a call found out, and "Sign in" is tapped
/// over the open vault.
Future<void> _signInAgain(WidgetTester t, _Server s) async {
  s.over = true;
  await t.runAsync(() => whileBusy(() => Core.setFavorite(_mail, false)));
  await pumpUntil(t, find.widgetWithText(TextButton, 'Sign in'));
  await t.pumpAndSettle();
  await t.tap(find.widgetWithText(TextButton, 'Sign in'));
  await t.pumpAndSettle();
  expect(find.byType(SignInScreen), findsOneWidget);
}

/// The master password, given to the sign-in screen.
Future<void> _givePassword(
  WidgetTester t, [
  String typed = samplePassword,
]) async {
  await t.enterText(find.widgetWithText(TextField, 'Master password'), typed);
  await t.pump();
  await t.tap(find.widgetWithText(FilledButton, 'Sign in'));
  await t.pump();
}

/// The code, right, and the vault it opens.
Future<void> _giveCode(WidgetTester t, _Server s) async {
  final before = s.signedIn;
  await t.enterText(find.widgetWithText(TextField, 'Code'), _code);
  await t.pump();
  await t.tap(find.widgetWithText(FilledButton, 'Continue'));
  await pumpUntil(t, find.byType(VaultScreen));
  await pumpUntil(t, find.text('Example Mail'));
  expect(_account()['state'], 'unlocked');
  expect(find.widgetWithText(TextButton, 'Sign in'), findsNothing);
  expect(s.signedIn, before + 1);
}

/// The app leaves the screen, and is back after [away] has passed for the
/// vault, with a check or two of the app's own on each side.
Future<void> _away(
  WidgetTester t, {
  bool phone = false,
  int away = 0,
  void Function()? meanwhile,
}) async {
  [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    if (phone) AppLifecycleState.paused,
  ].forEach(t.binding.handleAppLifecycleStateChanged);
  await t.pump(const Duration(seconds: 5));
  if (away > 0) Core().testUsedAgo(away);
  meanwhile?.call();
  [
    if (phone) AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ].forEach(t.binding.handleAppLifecycleStateChanged);
  await t.pump();
  await t.pump(const Duration(seconds: 5));
}

/// The runner says the computer is about to sleep.
Future<void> _sleeps(WidgetTester t) async {
  // The app has seen the account lock for the sign-in by then.
  await t.pump(askedIfLocked);
  await t.binding.defaultBinaryMessenger.handlePlatformMessage(
    'passbundle/computer',
    const StandardMethodCodec().encodeMethodCall(const MethodCall('sleeping')),
    (_) {},
  );
  await t.pump();
}

/// Nothing of the vault, on screen or under it, or for a screen reader.
void _expectNoVault(WidgetTester t) {
  expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
  for (final name in ['Example Mail', 'Office Wi-Fi']) {
    expect(find.textContaining(name, skipOffstage: false), findsNothing);
    expect(find.bySemanticsLabel(RegExp(name)), findsNothing);
  }
}

/// The lock screen of the account on the stand-in, saying [said], and
/// nothing else about signing in or the master password.
void _expectLocked(WidgetTester t, String? said) {
  expect(find.byType(UnlockScreen), findsOneWidget);
  expect(find.text(_email), findsWidgets);
  _expectNoVault(t);
  final notice = find.byKey(const ValueKey('lock-screen-notice'));
  if (said == null) {
    expect(notice, findsNothing);
  } else {
    expect(t.widget<Text>(notice).data, said);
    // Read out as it shows.
    expect(
      t.getSemantics(notice),
      isSemantics(label: said, isLiveRegion: true),
    );
  }
}

/// What the lock screen says under the master password's field.
String? _underPassword(WidgetTester t) => t
    .widget<TextField>(find.widgetWithText(TextField, 'Master password'))
    .decoration!
    .errorText;

final _signInWithTheNewOne = find.byKey(
  const ValueKey('sign-in-with-the-new-one'),
);

/// A master password the lock screen refuses, saying [said], with "Sign in"
/// beside it. Nothing was asked of the server for it.
Future<void> _refuse(
  WidgetTester t,
  _Server s,
  String typed,
  String said,
) async {
  final tried = s.triedToSignIn;
  await t.enterText(find.widgetWithText(TextField, 'Master password'), typed);
  await t.pump();
  await t.tap(find.widgetWithText(FilledButton, 'Unlock'));
  await pumpUntil(t, _signInWithTheNewOne);
  expect(_underPassword(t), said);
  expect(find.text(said), findsOneWidget);
  expect(find.widgetWithText(TextButton, 'Sign in'), findsOneWidget);
  expect(_account()['state'], 'locked');
  _expectNoVault(t);
  expect(s.triedToSignIn, tried);
}

/// "Sign in" there: the sign-in screen for this account, with nothing typed
/// on it, and nothing sent yet.
Future<void> _toSignIn(WidgetTester t, _Server s) async {
  final tried = s.triedToSignIn;
  await _tap(t, _signInWithTheNewOne);
  await pumpUntil(t, find.byType(SignInScreen));
  expect(find.byType(UnlockScreen), findsNothing);
  _expectNoVault(t);
  expect(find.widgetWithText(TextField, _email), findsOneWidget);
  final field = find.widgetWithText(TextField, 'Master password');
  expect(t.widget<TextField>(field).controller!.text, isEmpty);
  expect(s.triedToSignIn, tried);
}

/// The lock screen, as the app shows it within its 2 seconds.
Future<void> _lock(WidgetTester t) async {
  Core().lock();
  await pumpUntil(t, find.byType(UnlockScreen), step: askedIfLocked);
}

/// Unlocks the lock screen shown with a master password.
Future<void> _unlock(WidgetTester t, String typed) async {
  await t.enterText(find.widgetWithText(TextField, 'Master password'), typed);
  await t.pump();
  await t.tap(find.widgetWithText(FilledButton, 'Unlock'));
  await pumpUntil(t, find.byType(VaultScreen));
  await pumpUntil(t, find.text('Example Mail'));
}

Future<void> _tap(WidgetTester t, Finder target) async {
  await t.ensureVisible(target.first);
  await t.pump();
  await t.tap(target.first);
  await t.pump();
  await t.pump(_step);
}

/// Real time for what's been asked for, at most as long as anything here
/// takes: a test that waits for what never comes says so.
Future<void> _soon(WidgetTester t, Future<void> Function() what) async {
  final done = await t.runAsync(() async {
    try {
      await what().timeout(const Duration(seconds: 25));
      return true;
    } on TimeoutException {
      return false;
    }
  });
  expect(done, isTrue, reason: 'The server was asked: $_asked');
}

/// Until the server has the request it keeps ([_hold]): what's before it may
/// take the screens and the core turns.
Future<void> _sent(WidgetTester t, _Held held) async {
  final end = DateTime.now().add(const Duration(seconds: 25));
  while (!held.asked.isCompleted) {
    if (DateTime.now().isAfter(end)) {
      throw TestFailure('It was never sent. Asked: $_asked');
    }
    await t.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
    await t.pump();
  }
}

/// What the test's server was asked, in order ([_Server.asked]).
var _asked = <String>[];

/// Has the server answer [held], and waits until the core is done with the
/// call it's for, and no longer: this isolate, which stands still for it from
/// the answer on, hasn't heard that call's answer yet. What runs on a timer
/// (main.dart, `tick`), and what the person taps, can fall between the two.
Future<void> _answeredUnheard(WidgetTester t, _Held held) async {
  held.unheard = true;
  await _soon(t, () {
    held.answers.complete();
    return held.answered.future;
  });
  final end = DateTime.now().add(const Duration(seconds: 25));
  while (Core().accountsNow() == null) {
    if (DateTime.now().isAfter(end)) {
      throw TestFailure('The core was never done. Asked: $_asked');
    }
    sleep(const Duration(milliseconds: 5));
  }
  expect(held.turned, isFalse, reason: 'It may have been heard already.');
}

/// A request for [path] the server keeps from now on.
Future<_Held> _hold(WidgetTester t, _Server s, String path) async {
  // Made in real time, where the server completes them.
  final held = (await t.runAsync(() async => _Held()))!;
  s.held[path] = held;
  return held;
}

/// Settings' "Change master password", filled in and sent.
Future<void> _sendChange(WidgetTester t) async {
  await t.tap(find.byTooltip('Settings'));
  await t.pump();
  // Its Unlock group waits on the desktop agent (a real call).
  await pumpUntil(t, find.text('Lock after'));
  await pumpUntilGone(t, find.byKey(const ValueKey('unlock-loading')));
  await t.pump(_step);
  final row = find.byKey(const ValueKey('settings-account-password'));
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
  await pumpUntil(t, find.byKey(const ValueKey('account-password')));
  await pumpUntilGone(t, find.byType(LinearProgressIndicator), step: _step);
  await t.pump(_step);
  await t.enterText(
    find.byKey(const ValueKey('account-current-password')),
    samplePassword,
  );
  for (final field in ['new-master-password', 'new-master-password-again']) {
    await t.enterText(find.byKey(ValueKey(field)), _new);
  }
  await t.pump();
  await _tap(t, find.byKey(const ValueKey('account-password-change')));
}

/// "Set a new master password on this device" from the lock screen, with the
/// PIN, up to the save, which is sent.
Future<void> _sendReset(WidgetTester t) async {
  Core().lock();
  await pumpUntil(
    t,
    find.byKey(const ValueKey('unlock-pin')),
    step: askedIfLocked,
  );
  await _tap(t, find.byKey(const ValueKey('pin-or-password')));
  await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
  await pumpUntil(t, find.byKey(const ValueKey('forgot-choice')));
  await _tap(t, find.byKey(const ValueKey('reset-here')));
  await pumpUntil(t, find.byKey(const ValueKey('reset-unlock')));
  await t.enterText(find.byKey(const ValueKey('reset-pin')), _pin);
  await _tap(t, find.byKey(const ValueKey('reset-pin-continue')));
  await pumpUntil(t, find.byKey(const ValueKey('reset-email-code')));
  await t.enterText(find.byKey(const ValueKey('reset-email-code')), _emailCode);
  await _tap(t, find.text('Continue'));
  await pumpUntil(t, find.byKey(const ValueKey('new-master-password')));
  for (final field in ['new-master-password', 'new-master-password-again']) {
    await t.enterText(find.byKey(ValueKey(field)), _new);
  }
  await t.pump();
  await _tap(t, find.text('Continue'));
}

/// Getting back in whose email code ends in a sign-in to [server] that waits
/// for a code, as one after a lost second step can.
class _EndsInCode extends GettingBackCalls {
  const _EndsInCode(this.server);

  final String server;

  @override
  Future<Answer> start(String server, String email, String words) async =>
      Answer({'ok': true, 'stage': 'email', 'kind': 'code'});

  @override
  Future<Answer> emailCode(String code) =>
      Core.signIn(server, _email, samplePassword);
}

/// "Forgot your master password?" on the lock screen, up to the code screen
/// it ends on ([_EndsInCode]).
Future<void> _getBackInToCode(WidgetTester t, _Server s) async {
  debugGettingBack = _EndsInCode(s.url);
  addTearDown(() => debugGettingBack = null);
  await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
  await _tap(t, find.text(useMyCode));
  final words = find.byKey(const ValueKey('recovery-words'));
  await pumpUntil(t, words);
  // The core's test vectors' code.
  await t.enterText(
    words,
    'viable ounce bullion feast placate professor snowdrift nimbly magma caliber triangle cathouse',
  );
  await t.pump();
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
  final code = find.byKey(const ValueKey('recovery-email-code'));
  await pumpUntil(t, code);
  await t.enterText(code, _emailCode);
  await t.pump();
  await _tap(t, find.widgetWithText(FilledButton, 'Continue'));
  await pumpUntil(t, find.byType(TwoStepScreen));
}

void main() {
  setUpAll(loadFonts);

  for (final (size, where) in [
    (_computer, 'a computer'),
    (_phone, 'a phone'),
  ]) {
    final phone = size == _phone;

    testWidgets(
      'on $where, signing in again over an open vault: two-step login waits for the code, also while the person leaves the app to get it, then the vault',
      (t) async {
        final s = await _open(t, size: size);
        s.asksForCode = true;
        await _signInAgain(t, s);
        _expectNoVault(t);
        await _givePassword(t);
        await pumpUntil(t, find.byType(TwoStepScreen));
        // Locked until the code is in, as the app hears every 2 seconds.
        expect(_account()['state'], 'locked');
        await t.pump(const Duration(seconds: 5));
        expect(find.byType(TwoStepScreen), findsOneWidget);
        await _away(t, phone: phone);
        expect(find.byType(TwoStepScreen), findsOneWidget);
        _expectNoVault(t);
        await _giveCode(t, s);
      },
    );

    testWidgets(
      'on $where, two minutes in the authenticator app, with the vault to lock after one: the code screen is still there, and the code works',
      (t) async {
        final s = await _open(t, size: size);
        s.asksForCode = true;
        await _signInAgain(t, s);
        await _givePassword(t);
        await pumpUntil(t, find.byType(TwoStepScreen));
        // Half of it typed.
        await t.enterText(find.widgetWithText(TextField, 'Code'), '12');
        await _away(t, phone: phone, away: 120);
        expect(find.byType(TwoStepScreen), findsOneWidget);
        expect(find.widgetWithText(TextField, '12'), findsOneWidget);
        await _giveCode(t, s);
        // Its time to lock starts again with it.
        await t.pump(const Duration(seconds: 5));
        expect(_account()['state'], 'unlocked');
      },
    );

    testWidgets(
      'on $where, the app left while the server still has the master password, with the vault to lock then: the code it comes back with works',
      (t) async {
        final s = await _open(t, size: size, minutes: 0);
        s.asksForCode = true;
        await _signInAgain(t, s);
        final held = await _hold(t, s, _token);
        await _givePassword(t);
        await _sent(t, held);
        await _away(t, phone: phone);
        expect(find.byType(SignInScreen), findsOneWidget);
        _expectNoVault(t);
        await _soon(t, () {
          held.answers.complete();
          return held.answered.future;
        });
        await pumpUntil(t, find.byType(TwoStepScreen));
        await t.pump(const Duration(seconds: 5));
        expect(find.byType(TwoStepScreen), findsOneWidget);
        await _giveCode(t, s);
      },
    );

    testWidgets(
      'on $where, the time to lock comes before the master password is typed: signing in goes on, and Back shows the lock screen',
      (t) async {
        final s = await _open(t, size: size);
        s.asksForCode = true;
        await _signInAgain(t, s);
        _expectNoVault(t);
        await t.enterText(
          find.widgetWithText(TextField, 'Master password'),
          'half',
        );
        Core().testUsedAgo(61);
        await t.pump(const Duration(seconds: 5));
        expect(_account()['state'], 'locked');
        expect(find.byType(SignInScreen), findsOneWidget);
        expect(find.widgetWithText(TextField, 'half'), findsOneWidget);
        _expectNoVault(t);
        await t.tap(find.text('Back to my vault'));
        await t.pump();
        _expectLocked(t, null);
      },
    );

    testWidgets(
      'on $where, leaving two-step login goes to the lock screen, with nothing of the vault at any time, for a screen reader and the app switcher either',
      (t) async {
        final semantics = t.ensureSemantics();
        final s = await _open(t, size: size);
        s.asksForCode = true;
        await _signInAgain(t, s);
        await _givePassword(t);
        await pumpUntil(t, find.byType(TwoStepScreen));
        _expectNoVault(t);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        await t.pump();
        _expectNoVault(t);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await t.pump();
        await _tap(t, find.text('Start over'));
        _expectNoVault(t);
        await t.tap(find.text('Back to my vault'));
        // The very next frame, and through whatever moves after it.
        for (var frame = 0; frame < 30; frame++) {
          await t.pump(const Duration(milliseconds: 16));
          _expectNoVault(t);
        }
        _expectLocked(t, null);
        expect(_account()['signingIn'], isNull);
        semantics.dispose();
      },
    );

    testWidgets(
      'on $where, the ${phone ? 'phone' : 'computer'} locking for sleep while the code is asked for ends the sign-in: the lock screen says so, and unlocking and signing in again works',
      (t) async {
        final semantics = t.ensureSemantics();
        final s = await _open(t, size: size, onSleep: true);
        s.asksForCode = true;
        await _signInAgain(t, s);
        await _givePassword(t);
        await pumpUntil(t, find.byType(TwoStepScreen));
        final tried = s.times(_token);
        if (phone) {
          // Its own code tells the core, and the app sees it as it's back.
          await _away(t, phone: true, meanwhile: () => Core().sleeping());
        } else {
          await _sleeps(t);
        }
        _expectLocked(t, _ended);
        expect(_account()['signingIn'], isNull);
        // The code finishes nothing now, and never goes to the server.
        final late = await t.runAsync(() => Core.finishSignIn(0, _code, false));
        expect(late?.ok, isFalse);
        expect(s.times(_token), tried);
        await _unlock(t, samplePassword);
        await _signInAgain(t, s);
        await _givePassword(t);
        await pumpUntil(t, find.byType(TwoStepScreen));
        await _giveCode(t, s);
        // Said once.
        Core().lock();
        await pumpUntil(t, find.byType(UnlockScreen), step: askedIfLocked);
        _expectLocked(t, null);
        semantics.dispose();
      },
    );
  }

  testWidgets(
    'the computer sleeping where the vault doesn\'t lock for it leaves two-step login up, and the code works',
    (t) async {
      final s = await _open(t);
      s.asksForCode = true;
      await _signInAgain(t, s);
      await _givePassword(t);
      await pumpUntil(t, find.byType(TwoStepScreen));
      await _sleeps(t);
      await t.pump(const Duration(seconds: 5));
      expect(find.byType(TwoStepScreen), findsOneWidget);
      await _giveCode(t, s);
    },
  );

  testWidgets(
    'a lock only the core heard of, from its own check of the computer or from outside the window, shows by itself: the lock screen, saying so',
    (t) async {
      final semantics = t.ensureSemantics();
      final s = await _open(t, onSleep: true);
      s.asksForCode = true;
      final ways = {
        'sleep': () => Core().sleeping(),
        'Lock': () => Core().lock(),
      };
      for (final MapEntry(key: what, value: lock) in ways.entries) {
        // With the vault's time to lock still to come, and after it.
        for (final after in [false, true]) {
          await _signInAgain(t, s);
          await _givePassword(t);
          await pumpUntil(t, find.byType(TwoStepScreen));
          if (after) {
            Core().testUsedAgo(61);
            await t.pump(const Duration(seconds: 5));
            expect(_account()['state'], 'locked');
            expect(find.byType(TwoStepScreen), findsOneWidget);
          }
          lock();
          await t.pump(askedIfLocked);
          await t.pump();
          expect(
            find.byType(UnlockScreen),
            findsOneWidget,
            reason: '$what, $after',
          );
          _expectLocked(t, _ended);
          await _unlock(t, samplePassword);
        }
      }
      semantics.dispose();
    },
  );

  testWidgets(
    'the new-device check waits for another device\'s approval in the same way, and then the vault opens',
    (t) async {
      final s = await _open(t);
      s.newDevice = true;
      await _signInAgain(t, s);
      await _givePassword(t);
      await pumpUntil(t, find.byType(NewDeviceScreen));
      await _away(t, away: 120);
      expect(find.byType(NewDeviceScreen), findsOneWidget);
      _expectNoVault(t);
      s.approved = true;
      await pumpUntil(t, find.byType(VaultScreen), step: _step);
      await pumpUntil(t, find.text('Example Mail'));
      expect(_account()['state'], 'unlocked');
      expect(s.signedIn, 2);
    },
  );

  for (final (what, waitsOn) in [
    ('two-step login', TwoStepScreen),
    ('the new-device check', NewDeviceScreen),
  ]) {
    testWidgets(
      'Start over on $what lets go of the sign-in at once, and signing in again works',
      (t) async {
        final s = await _open(t);
        s.asksForCode = waitsOn == TwoStepScreen;
        s.newDevice = waitsOn == NewDeviceScreen;
        await _signInAgain(t, s);
        for (var time = 0; time < 2; time++) {
          await _givePassword(t);
          await pumpUntil(t, find.byType(waitsOn));
          expect(_account()['signingIn'], isNotNull);
          await _tap(t, find.text('Start over'));
          expect(_account()['signingIn'], isNull);
        }
        s.approved = true;
        await _givePassword(t);
        if (waitsOn == TwoStepScreen) {
          await pumpUntil(t, find.byType(TwoStepScreen));
          return _giveCode(t, s);
        }
        await pumpUntil(t, find.byType(VaultScreen), step: _step);
        expect(_account()['state'], 'unlocked');
      },
    );
  }

  for (final (how, from) in [
    ('the lost second step\'s page, then its two-step recovery code', 'code'),
    ('the lost second step\'s page, and back', 'code'),
    ('another method, and back to the first', 'code'),
    ('the new-device check the server asks for next', 'code'),
    ('two-step login the server asks for next', 'device'),
  ]) {
    testWidgets(
      'going on from the ${from == 'code' ? 'code' : 'new-device'} screen keeps its sign-in: $how',
      (t) async {
        final s = await _open(t);
        s.asksForCode = from == 'code';
        s.newDevice = from == 'device';
        await _signInAgain(t, s);
        await _givePassword(t);
        await pumpUntil(
          t,
          find.byType(from == 'code' ? TwoStepScreen : NewDeviceScreen),
        );
        final waits = _account()['signingIn'];
        expect(waits, isNotNull);
        Future<void> tap(String words) async {
          await pumpUntil(t, find.text(words));
          await _tap(t, find.text(words));
          // The same sign-in, still there.
          expect(_account()['signingIn'], waits);
        }

        Future<void> continueWith(String field, String typed) async {
          await t.enterText(find.widgetWithText(TextField, field), typed);
          await t.pump();
          await t.tap(find.widgetWithText(FilledButton, 'Continue'));
          await t.pump();
        }

        if (how.contains('lost')) {
          await tap('I lost my second step');
          if (how.contains('back')) {
            await tap('Back');
            await continueWith('Code', _code);
          } else {
            await tap('Use my two-step recovery code');
            await continueWith('Recovery code', 'abcd efgh ijkl');
            await pumpUntil(t, find.text('Two-step login is off'));
            await _tap(t, find.text('OK'));
          }
        } else if (how.contains('another')) {
          await tap('Use another way');
          await tap('Recovery code');
          await tap('Use another way');
          await tap('Authenticator app');
          await continueWith('Code', _code);
        } else if (from == 'code') {
          // Turned off as the code was typed.
          s.asksForCode = false;
          s.newDevice = true;
          await continueWith('Code', _code);
          await pumpUntil(t, find.byType(NewDeviceScreen));
          expect(_account()['signingIn'], waits);
          s.approved = true;
        } else {
          // Turned on as the other device approved it.
          s.newDevice = false;
          s.asksForCode = true;
          s.approved = true;
          await pumpUntil(t, find.byType(TwoStepScreen), step: _step);
          expect(_account()['signingIn'], waits);
          await continueWith('Code', _code);
        }
        await pumpUntil(t, find.byType(VaultScreen), step: _step);
        await pumpUntil(t, find.text('Example Mail'));
        expect(_account()['state'], 'unlocked');
        expect(s.signedIn, 2);
      },
    );
  }

  testWidgets(
    'getting back in from the lock screen: "Back to my vault" lets go of the sign-in it came to, and the lock screen never says one ended',
    (t) async {
      final semantics = t.ensureSemantics();
      final s = await _open(t);
      s.asksForCode = true;
      await t.tap(find.text('Lock'));
      await pumpUntil(t, find.byType(UnlockScreen));
      await _getBackInToCode(t, s);
      expect(_account()['signingIn'], isNotNull);
      await _tap(t, find.text('Start over'));
      expect(_account()['signingIn'], isNull);
      // Whatever waits as it's left.
      await t.runAsync(() => Core.signIn(s.url, _email, samplePassword));
      expect(_account()['signingIn'], isNotNull);
      await _tap(t, find.text('Back to my vault'));
      expect(_account()['signingIn'], isNull);
      _expectLocked(t, null);
      await _unlock(t, samplePassword);
      await t.tap(find.text('Lock'));
      await pumpUntil(t, find.byType(UnlockScreen));
      _expectLocked(t, null);
      semantics.dispose();
    },
  );

  testWidgets(
    'signing in with a device keeps its phrase on screen in the same way',
    (t) async {
      debugDeviceSignIn = _WaitsForDevice();
      addTearDown(() => debugDeviceSignIn = null);
      final s = await _open(t);
      await _signInAgain(t, s);
      await _tap(t, find.byKey(const ValueKey('sign-in-with-device')));
      await pumpUntil(t, find.byType(DeviceSignInScreen));
      await _away(t, away: 120);
      expect(_account()['state'], 'locked');
      expect(find.byType(DeviceSignInScreen), findsOneWidget);
      _expectNoVault(t);
    },
  );

  // A new master password whose answer the app hears once the account has
  // locked, and the screen that asked is gone.

  /// The change and the sign-in after it are done in the core, which asks for
  /// a code; the app hasn't heard, and shows the lock screen by its own check.
  Future<_Server> unheard(WidgetTester t, {bool onSleep = false}) async {
    final s = await _open(t, beside: true, minutes: 15, onSleep: onSleep);
    s.asksForCode = true;
    final held = await _hold(t, s, _token);
    await _sendChange(t);
    await _sent(t, held);
    expect(s.changed, isTrue);
    await _answeredUnheard(t, held);
    expect(_account()['state'], 'locked');
    await t.pump(askedIfLocked);
    await t.pump();
    expect(find.byKey(const ValueKey('account-password')), findsNothing);
    expect(find.byType(UnlockScreen), findsOneWidget);
    return s;
  }

  /// Real time for the answer to come in, and for what it brings to show.
  Future<void> heard(WidgetTester t) async {
    for (var i = 0; i < 10; i++) {
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await t.pump(_step);
    }
  }

  testWidgets(
    'Change master password: the check for locking before the answer is heard doesn\'t lose it: two-step login asks for the code, then the vault says it changed',
    (t) async {
      final s = await unheard(t);
      await pumpUntil(t, find.byType(TwoStepScreen));
      _expectNoVault(t);
      await _giveCode(t, s);
      await pumpUntil(t, find.text(_changed));
    },
  );

  testWidgets(
    'leaving two-step login after the change, and the computer sleeping there, the lock screen still says it changed, and the new one unlocks it',
    (t) async {
      final semantics = t.ensureSemantics();
      await unheard(t, onSleep: true);
      await pumpUntil(t, find.byType(TwoStepScreen));
      await _sleeps(t);
      _expectLocked(t, '$_changed $_endedAfter');
      await _unlock(t, _new);
      Core().lock();
      await pumpUntil(t, find.byType(UnlockScreen), step: askedIfLocked);
      _expectLocked(t, null);
      semantics.dispose();
    },
  );

  testWidgets(
    'Back from two-step login after the change: the lock screen says it changed',
    (t) async {
      final semantics = t.ensureSemantics();
      await unheard(t);
      await pumpUntil(t, find.byType(TwoStepScreen));
      await _tap(t, find.text('Start over'));
      await _tap(t, find.text('Back to my vault'));
      _expectLocked(t, '$_changed $_withTheNew');
      await _unlock(t, _new);
      semantics.dispose();
    },
  );

  // What the person does before the answer is heard, after which it brings
  // up no code screen; then what shows.
  final newer = <String, Future<void> Function(WidgetTester)>{
    'another account picked': (t) async {
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('account-$_otherId')));
    },
    'another one picked, and this one again': (t) async {
      final id = _account()['id'];
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('account-$_otherId')));
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(ValueKey('account-$id')));
    },
    'another one being added': (t) async {
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('add-account')));
    },
    'another one being added, and that canceled': (t) async {
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('add-account')));
      await _tap(t, find.text('Cancel'));
    },
    'that sign-in canceled from outside the window': (t) async =>
        Core().cancelSignIn(),
    'a newer way back in started': (t) async {
      await _tap(t, find.byKey(const ValueKey('forgot-master-password')));
    },
    'signed out': (t) async {
      await _tap(t, find.widgetWithText(TextButton, 'Sign out'));
      await _tap(t, find.widgetWithText(FilledButton, 'Sign out'));
    },
    'removed by something else': (t) async =>
        Core().signOut(_account()['id'] as String),
    'locked by the person': (t) async =>
        Core().lock(_account()['id'] as String),
  };
  for (final MapEntry(key: what, value: act) in newer.entries) {
    testWidgets(
      'Change master password: $what before its answer is heard: no code screen comes up',
      (t) async {
        final semantics = t.ensureSemantics();
        await unheard(t);
        await act(t);
        await heard(t);
        expect(find.byType(TwoStepScreen), findsNothing);
        _expectNoVault(t);
        final gone = what == 'signed out' || what.startsWith('removed');
        expect(_account().isEmpty, gone);
        // Nothing of the sign-in nobody will finish is left in the core.
        if (!gone) {
          expect(_account()['signingIn'], isNull);
          expect(_account()['state'], 'locked');
        }
        final notice = find.byKey(const ValueKey('lock-screen-notice'));
        switch (what) {
          case 'another account picked' || 'signed out':
          case 'removed by something else':
            expect(find.byType(UnlockScreen), findsOneWidget);
            expect(find.text(_other), findsWidgets);
            expect(notice, findsNothing);
          case 'another one being added':
            expect(find.byType(SignInScreen), findsOneWidget);
          case 'a newer way back in started':
            expect(find.byType(GettingBackScreen), findsOneWidget);
          case 'another one picked, and this one again' ||
              'another one being added, and that canceled' ||
              'that sign-in canceled from outside the window':
            _expectLocked(t, '$_changed $_withTheNew');
          default:
            _expectLocked(t, '$_changed $_endedAfter');
        }
        semantics.dispose();
      },
    );
  }

  /// The change without two-step login, done in the core when the app hasn't
  /// heard it, with the lock screen up: the app left the screen while the core
  /// signed in with the new one, which locks the vault as soon as it's open.
  Future<void> doneUnheard(WidgetTester t) async {
    final s = await _open(t, beside: true, minutes: 0);
    // The last thing it asks, once the new one is taken.
    final held = await _hold(t, s, '/api/sync');
    await _sendChange(t);
    await _sent(t, held);
    await _away(t);
    expect(find.byType(UnlockScreen), findsOneWidget);
    await _answeredUnheard(t, held);
    expect(_account()['state'], 'locked');
  }

  testWidgets(
    'Change master password, and the new one opens the vault from outside the window before the answer is heard: the vault, saying it changed',
    (t) async {
      await doneUnheard(t);
      final opened = Core.unlock(_new);
      await t.pump();
      final end = DateTime.now().add(const Duration(seconds: 25));
      while (_account()['state'] != 'unlocked') {
        expect(DateTime.now().isBefore(end), isTrue);
        sleep(const Duration(milliseconds: 5));
      }
      await pumpUntil(t, find.text(_changed));
      expect(find.byType(VaultScreen), findsOneWidget);
      expect(find.text('Example Mail'), findsWidgets);
      expect((await t.runAsync(() => opened))?.ok, isTrue);
    },
  );

  testWidgets(
    'Change master password, signed in with it at once, another account picked before that is heard: the one picked still shows',
    (t) async {
      final semantics = t.ensureSemantics();
      await doneUnheard(t);
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('account-$_otherId')));
      // Also while the core is busy with a slower call, and can't say which
      // one it shows: what's tapped now is for the one picked.
      await holdCore(t);
      await heard(t);
      expectNoWait();
      expect(Core.account, _otherId);
      await letCoreGo(t);
      await heard(t);
      expect(Core.account, _otherId);
      expect(find.byType(UnlockScreen), findsOneWidget);
      expect(find.text(_other), findsWidgets);
      _expectNoVault(t);
      // Its own lock screen says so.
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(ValueKey('account-${_account()['id']}')));
      _expectLocked(t, '$_changed $_withTheNew');
      semantics.dispose();
    },
  );

  testWidgets(
    'Change master password, and another account picked while the server still has it: what it waits for, then that account, and no code screen',
    (t) async {
      final semantics = t.ensureSemantics();
      final s = await _open(t, beside: true, minutes: 0);
      s.asksForCode = true;
      final held = await _hold(t, s, _token);
      await _sendChange(t);
      await _sent(t, held);
      await _away(t);
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(const ValueKey('account-$_otherId')));
      expect(find.text(switchingAccounts), findsOneWidget);
      _expectNoVault(t);
      held.answers.complete();
      await pumpUntil(t, find.byType(UnlockScreen), step: _step);
      await heard(t);
      expect(Core.account, _otherId);
      expect(find.byType(UnlockScreen), findsOneWidget);
      expect(find.text(_other), findsWidgets);
      _expectNoVault(t);
      expect(_account()['signingIn'], isNull);
      // Its own lock screen says so.
      await _tap(t, find.text('Switch account'));
      await _tap(t, find.byKey(ValueKey('account-${_account()['id']}')));
      _expectLocked(t, '$_changed $_withTheNew');
      semantics.dispose();
    },
  );

  // Each answer to the change, with the lock screen already up: the app left
  // the screen, which locks the vault, while the server had it.
  final answers =
      <
        String,
        ({_Instead? change, _Instead? token, String said, String opens})
      >{
        'taken, and signed in with it': (
          change: null,
          token: null,
          said: '$_changed $_withTheNew',
          opens: _new,
        ),
        'refused': (
          change: (answer: (400, {'message': 'Not this one.'})),
          token: null,
          said: '$_didnt Not this one.',
          opens: samplePassword,
        ),
        'the server in trouble': (
          change: (answer: (503, {'message': 'Try again later.'})),
          token: null,
          said: _cantTell,
          opens: samplePassword,
        ),
        'no answer': (
          change: (answer: null),
          token: null,
          said: _cantTell,
          opens: samplePassword,
        ),
      };
  for (final MapEntry(key: what, value: outcome) in answers.entries) {
    testWidgets(
      'Change master password, $what, with the lock screen up: it says so, and what it names unlocks the vault',
      (t) async {
        final semantics = t.ensureSemantics();
        final s = await _open(t, minutes: 0);
        final held = await _hold(t, s, _change);
        if (outcome.change case final change?) s.instead[_change] = change;
        await _sendChange(t);
        await _sent(t, held);
        await _away(t);
        expect(find.byType(UnlockScreen), findsOneWidget);
        held.answers.complete();
        await pumpUntil(
          t,
          find.byKey(const ValueKey('lock-screen-notice')),
          step: _step,
        );
        _expectLocked(t, outcome.said);
        expect(s.times(_change), 1);
        // Another lock changes nothing about that.
        await t.pump(const Duration(seconds: 5));
        _expectLocked(t, outcome.said);
        await _unlock(t, outcome.opens);
        Core().lock();
        await pumpUntil(t, find.byType(UnlockScreen), step: askedIfLocked);
        _expectLocked(t, null);
        semantics.dispose();
      },
    );
  }

  testWidgets(
    'Change master password, taken, but the sign-in after it fails, with the lock screen up: the sign-in screen says both, and the lock screen after it that it changed',
    (t) async {
      final semantics = t.ensureSemantics();
      final s = await _open(t, minutes: 0);
      final held = await _hold(t, s, _token);
      s.instead[_token] = (answer: (503, {'message': 'Try again later.'}));
      await _sendChange(t);
      await _sent(t, held);
      await _away(t);
      held.answers.complete();
      await pumpUntil(
        t,
        find.textContaining('$_changed Sign in with the new one.'),
        step: _step,
      );
      expect(find.byType(SignInScreen), findsOneWidget);
      _expectNoVault(t);
      await _tap(t, find.text('Back to my vault'));
      _expectLocked(t, '$_changed $_withTheNew');
      await _unlock(t, _new);
      semantics.dispose();
    },
  );

  testWidgets(
    'Change master password, and nobody can tell whether it did, with its form still open: it says so there',
    (t) async {
      final s = await _open(t, minutes: 15);
      s.instead[_change] = (answer: null);
      await _sendChange(t);
      await pumpUntil(t, find.text(_cantTell), step: _step);
      expect(find.byKey(const ValueKey('account-password')), findsOneWidget);
      expect(s.changed, isTrue);
      expect(s.times(_change), 1);
    },
  );

  testWidgets(
    'a new master password set on this device: the check for locking before the answer is heard doesn\'t lose it: two-step login asks for the code, then the vault',
    (t) async {
      final s = await _open(t, minutes: 15, pin: true);
      s.asksForCode = true;
      final held = await _hold(t, s, _token);
      await _sendReset(t);
      await _sent(t, held);
      await _answeredUnheard(t, held);
      expect(_account()['state'], 'locked');
      await t.pump(askedIfLocked);
      await t.pump();
      await pumpUntil(t, find.byType(TwoStepScreen));
      _expectNoVault(t);
      await _giveCode(t, s);
      await pumpUntil(t, find.text(_wasChanged));
    },
  );

  // The same for a reset's save, whose answer may also be that it waits.
  final saves =
      <
        String,
        ({
          bool waits,
          _Instead? save,
          String Function(BuildContext, _Server) said,
        })
      >{
        'saved at once': (
          waits: false,
          save: null,
          said: (_, _) => '$_wasChanged $_withTheNew',
        ),
        'saved, to wait': (
          waits: true,
          save: null,
          said: (context, s) =>
              whyItWaits('pin', waitEnds(context, s.resetEnds)),
        ),
        'refused': (
          waits: false,
          save: (answer: (400, {'message': 'Not this one.'})),
          said: (_, _) => '$_didnt Not this one.',
        ),
        'no answer': (
          waits: false,
          save: (answer: null),
          said: (_, _) => _cantTellSet,
        ),
      };
  for (final MapEntry(key: what, value: outcome) in saves.entries) {
    testWidgets(
      'a new master password set on this device, $what, with the lock screen up: it says so',
      (t) async {
        final semantics = t.ensureSemantics();
        final s = await _open(t, minutes: 0, pin: true);
        s.waits = outcome.waits;
        final held = await _hold(t, s, _reset);
        if (outcome.save case final save?) s.instead[_reset] = save;
        await _sendReset(t);
        await _sent(t, held);
        await _away(t);
        expect(find.byType(UnlockScreen), findsOneWidget);
        held.answers.complete();
        final notice = find.byKey(const ValueKey('lock-screen-notice'));
        await pumpUntil(t, notice, step: _step);
        _expectLocked(t, outcome.said(t.element(notice), s));
        expect(s.times(_reset), 1);
        if (what == 'saved at once') {
          // The PIN went with the old one.
          await _unlock(t, _new);
          return semantics.dispose();
        }
        // What unlocked it before still does.
        await pumpUntil(t, find.byKey(const ValueKey('unlock-pin')));
        await t.enterText(find.byKey(const ValueKey('unlock-pin')), _pin);
        await t.pump();
        await t.tap(find.widgetWithText(FilledButton, 'Unlock'));
        await pumpUntil(t, find.byType(VaultScreen));
        semantics.dispose();
      },
    );
  }

  for (final (size, where) in [
    (_computer, 'a computer'),
    (_phone, 'a phone'),
  ]) {
    testWidgets(
      'on $where, a master password changed on another device, and the session known to be over: the lock screen says so, and "Sign in" with the new one leads through two-step login to the vault',
      (t) async {
        final s = await _open(t, size: size, elsewhere: true);
        s.asksForCode = true;
        s.changedElsewhere();
        await t.runAsync(() => whileBusy(() => Core.setFavorite(_mail, false)));
        await _lock(t);
        await _refuse(t, s, _new, _signedOutHere);
        // At the largest text it's all there to read, and so is "Sign in".
        t.platformDispatcher.textScaleFactorTestValue = 2;
        addTearDown(t.platformDispatcher.clearTextScaleFactorTestValue);
        await t.pumpAndSettle();
        final words = find.text(_signedOutHere);
        expect(t.renderObject<RenderParagraph>(words).didExceedMaxLines, false);
        t.platformDispatcher.clearTextScaleFactorTestValue();
        await t.pumpAndSettle();
        await _toSignIn(t, s);
        await _givePassword(t, _new);
        await pumpUntil(t, find.byType(TwoStepScreen));
        _expectNoVault(t);
        await _giveCode(t, s);
        // The vault here is the new one's now, and the session goes on.
        await _lock(t);
        expect(_underPassword(t), isNull);
        await _refuse(t, s, samplePassword, _notRightHere);
        await _unlock(t, _new);
      },
    );
  }

  testWidgets(
    'a locked phone hears that the session is over, and its PIN goes: the new master password is told to sign in, and the old one still opens the vault here',
    (t) async {
      final s = await _open(t, size: _phone, pin: true, elsewhere: true);
      await _lock(t);
      await pumpUntil(t, find.byKey(const ValueKey('unlock-pin')));
      s.changedElsewhere();
      // As the app asks once a minute while it's locked.
      final id = _account()['id'] as String;
      await t.runAsync(() => whileBusy(() => Core.recoveryWaiting(id)));
      await t.enterText(find.byKey(const ValueKey('unlock-pin')), _pin);
      await t.pump();
      await t.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await pumpUntil(t, find.text(_pinIsOff));
      expect(_signInWithTheNewOne, findsNothing);
      await _refuse(t, s, _new, _signedOutHere);
      // Asking for anything else on the screen lets it go.
      await _unlock(t, samplePassword);
      await pumpUntil(t, find.widgetWithText(TextButton, 'Sign in'));
      await _lock(t);
      await _refuse(t, s, _new, _signedOutHere);
      await _toSignIn(t, s);
      await _givePassword(t, _new);
      await pumpUntil(t, find.byType(VaultScreen));
      await _lock(t);
      await _unlock(t, _new);
    },
  );

  testWidgets(
    'on a Mac, which doesn\'t ask its server while locked, a master password changed on another device: it says it may have been changed, and "Sign in" with the new one opens the vault',
    (t) async {
      final s = await _open(t, mac: true, elsewhere: true);
      await _lock(t);
      s.changedElsewhere();
      await _refuse(t, s, _new, _notRightHere);
      await _toSignIn(t, s);
      // The old one doesn't sign in any more, and the new one does.
      await _givePassword(t);
      await pumpUntil(
        t,
        find.text("That email or master password isn't right."),
      );
      await _givePassword(t, _new);
      await pumpUntil(t, find.byType(VaultScreen));
      await _lock(t);
      await _unlock(t, _new);
    },
  );

  testWidgets(
    'a master password changed on another device, and Touch ID on: it still opens the vault here, which says to sign in again, and the new one does',
    (t) async {
      final s = await _open(t, mac: true, elsewhere: true);
      await _lock(t);
      s.changedElsewhere();
      await pumpUntil(t, find.text('Unlock with Touch ID'));
      await _tap(t, find.text('Unlock with Touch ID'));
      await pumpUntil(t, find.byType(VaultScreen));
      await pumpUntil(
        t,
        find.textContaining("You've been signed out on the server"),
      );
      expect(find.text('Example Mail'), findsWidgets);
      await _tap(t, find.widgetWithText(TextButton, 'Sign in'));
      await pumpUntil(t, find.byType(SignInScreen));
      await _givePassword(t, _new);
      await pumpUntil(t, find.byType(VaultScreen));
      expect(
        find.textContaining("You've been signed out on the server"),
        findsNothing,
      );
      await _lock(t);
      await _unlock(t, _new);
    },
  );

  for (final offline in [false, true]) {
    testWidgets(
      'a master password typed wrong${offline ? ', offline' : ''}, then "Sign in", then back: the right one still opens the vault, and nobody was signed out',
      (t) async {
        final semantics = t.ensureSemantics();
        final s = await _open(t);
        if (offline) await t.runAsync(() => s.http.close(force: true));
        await _lock(t);
        await _refuse(t, s, 'not the master password', _notRightHere);
        await _toSignIn(t, s);
        if (offline) {
          // It can't be sent, and the vault here stays as it is.
          await _givePassword(t);
          await pumpUntil(t, find.widgetWithText(FilledButton, 'Sign in'));
          expect(find.byType(SignInScreen), findsOneWidget);
        }
        await pumpUntil(t, find.text('Back to my vault'));
        await _tap(t, find.text('Back to my vault'));
        await pumpUntil(t, find.byType(UnlockScreen), step: _step);
        _expectLocked(t, null);
        expect(_underPassword(t), isNull);
        expect(_signInWithTheNewOne, findsNothing);
        await _unlock(t, samplePassword);
        if (!offline) {
          final synced = await t.runAsync(() => whileBusy(Core.sync));
          expect(synced?.ok, isTrue, reason: synced?.error);
          expect(find.widgetWithText(TextButton, 'Sign in'), findsNothing);
        }
        expect(s.triedToSignIn, 1);
        semantics.dispose();
      },
    );
  }

  test('what the lock screen says to a master password it refuses', () {
    expect(refusedAtUnlock(signedOut: true), _signedOutHere);
    expect(refusedAtUnlock(signedOut: false), _notRightHere);
  });

  for (final code in [false, true]) {
    testWidgets(
      'a new master password set on this device, and nobody can tell whether it was, with its ${code ? 'second step' : 'form'} still open: it says so there',
      (t) async {
        final s = await _open(t, minutes: 15, pin: true);
        s.resetAsksForCode = code;
        s.instead[_reset] = (answer: null);
        await _sendReset(t);
        if (code) {
          await pumpUntil(t, find.byType(TwoStepScreen));
          await t.enterText(find.byType(TextField).first, _code);
          await _tap(t, find.text('Continue'));
        }
        await pumpUntil(t, find.text(_cantTellSet), step: _step);
        expect(find.byType(UnlockScreen), findsNothing);
        expect(s.times(_reset), 1);
      },
    );
  }
}

/// Another device that never answers.
class _WaitsForDevice extends DeviceSignInCalls {
  Answer get waiting => Answer({
    'ok': true,
    'step': 'deviceSignIn',
    'request': {
      'email': _email,
      'fingerprint': 'one-two-three-four-five',
      'status': 'waiting',
      'secondsLeft': 900,
    },
  });

  @override
  Future<Answer> start(String server, String email) async => waiting;

  @override
  Future<Answer> status() async => waiting;

  @override
  Future<void> giveUp() async {}
}
