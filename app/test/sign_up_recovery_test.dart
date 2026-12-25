import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/local_vault.dart' show debugSheetPath;
import 'package:passbundle/main.dart';
import 'package:passbundle/recovery_pdf.dart';
import 'package:passbundle/secret_copy.dart';
import 'package:passbundle/sign_in.dart';
import 'package:passbundle/sign_up_second_step.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

const _email = 'ana@example.test';
const _key = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const _title = 'If you forget your master password';
const _keep = 'Keep a way back';
const _strict = 'Strict: no way back';
const _ack = 'I understand nobody can get me back in';
const _saved = 'I saved my recovery code';
const _next = 'Continue to my recovery code';
const _timeout = Duration(seconds: 60);

class _Server {
  _Server(this.http, this.email, this.check);
  final HttpServer http;
  final bool email, check;
  String get url => 'http://127.0.0.1:${http.port}';
  Map<String, dynamic>? registration, start, activation;

  Future<void> answer(HttpRequest request) async {
    final text = await utf8.decoder.bind(request).join();
    final made = registration;
    Object? reply;
    switch (request.uri.path) {
      case '/api/config':
        reply = {
          'version': '2026.6.0',
          'keykeeper': {'sendsEmail': email, 'newDeviceCheck': check},
        };
      case '/identity/accounts/register/send-verification-email':
        reply = 'a.b.c';
      case '/identity/accounts/register/finish':
        registration = jsonDecode(text) as Map<String, dynamic>;
        reply = {'object': 'registerFinish'};
      case '/identity/connect/token':
        reply = {
          'access_token': 'a.b.c',
          'expires_in': 3600,
          'refresh_token': 'next',
          'Key': made!['userSymmetricKey'],
        };
      case '/api/sync':
        reply = {
          'profile': {
            'id': 'new-user',
            'email': _email,
            'name': 'Ana',
            'key': made!['userSymmetricKey'],
            'privateKey': made['userAsymmetricKeys']['encryptedPrivateKey'],
            'keykeeperKemPublicKey': made['keykeeperKemPublicKey'],
            'keykeeperKemPrivateKey': made['keykeeperKemPrivateKey'],
            'organizations': [],
          },
          'ciphers': [],
          'folders': [],
          'collections': [],
          'policies': [],
          'sends': [],
        };
      case '/api/keykeeper/user-key-signing-key/challenge':
        reply = {'challenge': base64.encode(List.filled(32, 9))};
      case '/api/keykeeper/user-key-signing-key':
        reply = {'registered': true};
      case '/api/two-factor/get-authenticator':
        start = jsonDecode(text) as Map<String, dynamic>;
        reply = {
          'authenticator': {'enabled': false, 'key': _key},
          'userVerificationToken': 'verified',
        };
      case '/api/two-factor/authenticator':
        activation = jsonDecode(text) as Map<String, dynamic>;
        if (activation!['token'] == '012345') {
          reply = {
            'authenticator': {'enabled': true},
            'keykeeperRecoveryCode': 'once',
          };
        } else {
          request.response.statusCode = 400;
          reply = {'message': "That code isn't right."};
        }
      default:
        request.response.statusCode = 404;
    }
    request.response.headers.contentType = ContentType.json;
    request.response.write(jsonEncode(reply));
    await request.response.close();
  }
}

Future<void> _tap(WidgetTester t, String text) async {
  final target = find.text(text);
  await t.ensureVisible(target);
  await t.pump();
  await t.tap(target);
  await t.pump();
}

Future<_Server> _open(
  WidgetTester t, {
  bool email = true,
  bool check = true,
}) async {
  openEmpty();
  final server = (await t.runAsync(() async {
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final server = _Server(http, email, check);
    http.listen(server.answer);
    return server;
  }))!;
  debugServers = {'ours': server.url};
  addTearDown(() {
    debugServers = null;
    Core.debugOpenWebsite = null;
    debugPhone = null;
    debugSheetPath = null;
    return t.runAsync(() => server.http.close(force: true));
  });
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = const Size(1220, 1000);
  addTearDown(t.view.reset);
  await t.pumpWidget(const PassBundleApp());
  await _tap(t, 'Create account');
  await _prepare(t);
  return server;
}

Future<void> _prepare(WidgetTester t) async {
  await t.enterText(find.widgetWithText(TextField, 'Email'), _email);
  for (final label in ['Master password', 'Master password again']) {
    await t.enterText(
      find.widgetWithText(TextField, label),
      'seven owls hum softly at dawn',
    );
  }
  await _tap(t, 'Create account');
  await pumpUntil(t, find.text(_title), timeout: _timeout);
}

Future<List<String>> _sheet(WidgetTester t) async {
  await _tap(t, _keep);
  await _tap(t, _next);
  await pumpUntil(t, find.text(sheetTitle));
  final words = <String>[];
  Finder at(int i) => find.byKey(ValueKey('sheet-word-$i'));
  for (var i = 0; i < 12; i++) {
    final line = t.widget<Text>(at(i)).data!;
    expect(line.startsWith('${i + 1}. '), isTrue);
    words.add(line.split(' ').last);
    if (i < 6) {
      expect(t.getTopLeft(at(i)).dy, t.getTopLeft(at(i + 6)).dy);
      expect(t.getTopLeft(at(i)).dx, lessThan(t.getTopLeft(at(i + 6)).dx));
    }
  }
  return words;
}

bool _enabled(WidgetTester t, String label) =>
    t
        .widget<FilledButton>(find.widgetWithText(FilledButton, label))
        .onPressed !=
    null;

Future<(int, int)> _challenge(
  WidgetTester t,
  List<String> words, {
  bool wrong = false,
}) async {
  expect(_enabled(t, 'Continue'), isFalse);
  await _tap(t, _saved);
  await _tap(t, 'Continue');
  final prompt = t.widget<Text>(find.textContaining('Type word ')).data!;
  final numbers = RegExp(r'\d+')
      .allMatches(prompt)
      .map((m) => int.parse(m[0]!))
      .toList();
  expect(numbers.first, lessThan(numbers.last));
  expect(find.byKey(const ValueKey('sheet-word-0')), findsNothing);
  for (final n in numbers) {
    final field = find.widgetWithText(TextField, 'Word $n');
    final input = t.widget<TextField>(field);
    expect(
      input.autocorrect == true ||
          input.enableSuggestions ||
          input.enableIMEPersonalizedLearning,
      isFalse,
    );
    expect(input.textCapitalization, TextCapitalization.none);
    expect(
      input.spellCheckConfiguration,
      const SpellCheckConfiguration.disabled(),
    );
    await t.enterText(
      field,
      wrong ? 'wrongword' : ' ${words[n - 1].toUpperCase()} ',
    );
  }
  await _tap(t, 'Continue');
  return (numbers.first, numbers.last);
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'equal radio cards, keyboard, fading, hints and fresh Strict acknowledgment',
    (t) async {
      await _open(t);
      expect(_enabled(t, 'Continue'), isFalse);
      for (final line in [
        'Pick one. This decides whether you can ever get back into your vault.',
        'Most people pick this',
        'For people who never forget',
        '3-day wait',
        "You're back in",
        'Your vault is gone',
        'Pick one to continue.',
        'Next you get 12 words to write down or print, and keep somewhere safe.',
        "We still can't read your vault. The code opens it on your device, never on ours.",
        "The wait gives you time to cancel if it wasn't you.",
        'Only your master password and your second step open your account.',
        'Nobody can get you back in: not us, not a code, not anyone.',
        'You can turn it off later in Settings. That takes 7 days, and every device is told first.',
        'You can change this later in Settings, under Getting back in.',
      ]) {
        expect(find.text(line), findsOneWidget);
      }
      for (final text in [
        'Forgot your master password?',
        'Emailed code',
        'Recovery code',
      ]) {
        expect(find.text(text), findsNWidgets(2));
      }
      final keepCard = find.byKey(const ValueKey('keep-card'));
      final strictCard = find.byKey(const ValueKey('strict-card'));
      Semantics radio(Finder card) => t.widget<Semantics>(
        find.descendant(
          of: card,
          matching: find.byWidgetPredicate(
            (w) =>
                w is Semantics && w.properties.inMutuallyExclusiveGroup == true,
          ),
        ),
      );
      expect(radio(keepCard).properties.checked, isFalse);
      expect(radio(strictCard).properties.checked, isFalse);
      expect(t.getSize(keepCard), t.getSize(strictCard));
      expect(t.getTopLeft(keepCard).dy, t.getTopLeft(strictCard).dy);
      expect(
        t.widget<Text>(find.text('Recovery code').last).style!.decoration,
        TextDecoration.lineThrough,
      );
      Future<void> pick(String title, LogicalKeyboardKey key) async {
        Focus.of(t.element(find.text(title))).requestFocus();
        await t.pump();
        await t.sendKeyEvent(key);
        await t.pump();
      }

      await pick(_keep, LogicalKeyboardKey.space);
      expect(t.widget<Opacity>(strictCard).opacity, .55);
      expect(radio(keepCard).properties.checked, isTrue);
      expect(_enabled(t, _next), isTrue);
      expect(find.text('Next: your 12-word recovery code.'), findsOneWidget);
      await pick(_strict, LogicalKeyboardKey.enter);
      expect(t.widget<Opacity>(keepCard).opacity, .55);
      expect(
        find.text('Tick the box to continue with Strict.'),
        findsOneWidget,
      );
      expect(_enabled(t, 'Turn on Strict'), isFalse);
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
      await _tap(t, _ack);
      expect(_enabled(t, 'Turn on Strict'), isTrue);
      expect(
        find.text('Next: your second step. No recovery code is made.'),
        findsOneWidget,
      );
      await _tap(t, _strict);
      expect(_enabled(t, 'Turn on Strict'), isFalse);
      t.view.physicalSize = const Size(375, 667);
      await t.pumpAndSettle();
      expect(t.getTopLeft(keepCard).dy, lessThan(t.getTopLeft(strictCard).dy));
      expect(t.getSize(keepCard), t.getSize(strictCard));
      await _tap(t, 'Back');
      await pumpUntil(t, find.text('Create a PassBundle account'));
      expect((await t.runAsync(Core.signUpRecoveryCode))!.ok, isFalse);
      await _prepare(t);
      await _tap(t, 'Cancel');
      await pumpUntil(t, find.text('Sign in to PassBundle'));
      expect((await t.runAsync(Core.signUpRecoveryCode))!.ok, isFalse);
    },
  );

  testWidgets('closing the sheet drops the prepared account', (t) async {
    await _open(t);
    await _sheet(t);
    await t.pumpWidget(const SizedBox.shrink());
    final dropped = await t.runAsync(() async {
      for (var i = 0; i < 50; i++) {
        if (!(await Core.signUpRecoveryCode()).ok) return true;
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      return false;
    });
    expect(dropped, isTrue);
  });

  testWidgets(
    'Keep checks the displayed sheet before registration and sets up an authenticator',
    (t) async {
      final server = await _open(t);
      final words = await _sheet(t);
      expect(
        find.textContaining('With your email, this sheet can open your vault.'),
        findsOneWidget,
      );
      expect(find.text('Account: $_email'), findsOneWidget);
      expect(find.text('Server: ${server.url}'), findsOneWidget);
      final missed = await _challenge(t, words, wrong: true);
      await pumpUntil(
        t,
        find.text(
          "One of those words wasn't right. Check your sheet and try again.",
        ),
      );
      expect(server.registration == null, isTrue);
      expect(await _challenge(t, words), isNot(missed));
      await pumpUntil(t, find.text('Verification code'), timeout: _timeout);
      final body = server.registration!;
      expect(body.containsKey('keykeeperStrict'), isFalse);
      expect(
        Core().testSignupSheet(
          words.join(' '),
          body['keykeeperRecoveryCodeProofHash'] as String,
          body['keykeeperRecoveryCodeWrap'] as String,
        ),
        isTrue,
      );
      expect(
        server.start!['masterPasswordHash'] == body['masterPasswordHash'],
        isTrue,
      );
      expect(
        find.text('ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567'),
        findsOneWidget,
      );
      expect(
        find.text("Then a stolen master password isn't enough to sign in."),
        findsOneWidget,
      );
      expect(
        find.text(
          'Use an authenticator app that keeps its codes on your phone. One that copies them to your email account, or lets you get them back by text message, hands them to anyone who gets into your email or takes over your phone number.',
        ),
        findsOneWidget,
      );
      final qr = t
          .widgetList<CustomPaint>(find.byType(CustomPaint))
          .map((p) => p.painter)
          .whereType<AuthenticatorQr>()
          .single;
      const link =
          'otpauth://totp/PassBundle:ana%40example.test?secret=$_key&issuer=PassBundle';
      final expected = await t.runAsync(() => Core.qr(link));
      expect(
        jsonEncode(qr.modules) == jsonEncode(expected!.body['modules']),
        isTrue,
      );
      bool attempted = false;
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(Core.platform, (
        call,
      ) async {
        attempted =
            call.method == 'openAuthenticator' && call.arguments['url'] == link;
        return false;
      });
      await _tap(t, 'Open in an authenticator app');
      expect(attempted, isTrue);
      expect(
        find.textContaining("Couldn't open an authenticator app."),
        findsOneWidget,
      );
      String? url;
      Core.debugOpenWebsite = (value) async {
        url = value;
        return true;
      };
      await _tap(t, 'Use a passkey or security key instead');
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await t.pump();
      expect(find.text('Add a second step'), findsOneWidget);
      expect(url, '${server.url}/#/settings/security/two-factor');
      for (final code in ['111111', '012345']) {
        await t.enterText(
          find.widgetWithText(TextField, 'Verification code'),
          code,
        );
        await _tap(t, 'Turn on');
        await pumpUntil(
          t,
          find.text(code == '111111' ? "That code isn't right." : 'once'),
        );
      }
      expect(
        server.activation!['token'] == '012345' &&
            server.activation!['userVerificationToken'] == 'verified' &&
            server.activation!['key'] == _key,
        isTrue,
      );
      expect(find.byType(CopySecretButton), findsOneWidget);
      await _tap(t, 'I saved it');
      await pumpUntil(t, find.byType(VaultScreen));
      expect(find.text('once'), findsNothing);
      expect(
        (await t.runAsync(() => Core.authenticatorStart(Core.account)))!.ok,
        isFalse,
      );
    },
  );

  testWidgets('sheet save, in-memory print and numbered secret copy', (
    t,
  ) async {
    await _open(t);
    final folder = Directory.systemTemp.createTempSync('pb-sheet-');
    addTearDown(() => folder.deleteSync(recursive: true));
    final path = File('${folder.path}/chosen.pdf');
    debugSheetPath = path.path;
    bool printed = false, copied = false;
    t.binding.defaultBinaryMessenger.setMockMethodCallHandler(Core.platform, (
      call,
    ) async {
      switch (call.method) {
        case 'sheetDate':
          return 'December 23, 2026';
        case 'printSheet':
          final args = call.arguments as Map;
          final pdf = args['pdf'] as Uint8List?;
          printed = pdf != null
              ? ascii.decode(pdf.sublist(0, 5)) == '%PDF-'
              : (args['pixels'] as Uint8List).length ==
                    args['width'] * args['height'] * 4;
          return true;
        case 'copy':
          copied =
              call.arguments['what'] == 'typed' && call.arguments['id'] == '';
          return true;
      }
      return null;
    });
    final words = await _sheet(t);
    expect(find.text('Date: December 23, 2026'), findsOneWidget);
    expect(
      t.widget<CopySecretButton>(find.byType(CopySecretButton)).value ==
          List.generate(12, (i) => '${i + 1}. ${words[i]}').join('\n'),
      isTrue,
    );
    await _tap(t, 'Save as PDF');
    await pumpUntil(t, find.textContaining('Saved the sheet'));
    expect(ascii.decode(path.readAsBytesSync().sublist(0, 5)), '%PDF-');
    await _tap(t, 'Print');
    await pumpUntilGone(t, find.byType(LinearProgressIndicator));
    expect(printed, isTrue);
    debugPhone = true;
    await _tap(t, 'Copy');
    expect(copied, isTrue);
    await t.pump(const Duration(milliseconds: 500));
    expect(find.text('Copied. It clears in 30 seconds.'), findsOneWidget);
    await _tap(t, 'Cancel');
    await pumpUntil(t, find.text('Sign in to PassBundle'));
  });

  for (final email in [true, false]) {
    for (final check in [true, false]) {
      testWidgets('Keep, Skip with email=$email and new device check=$check', (
        t,
      ) async {
        final server = await _open(t, email: email, check: check);
        expect(find.text('Emailed code'), findsNWidgets(email ? 2 : 1));
        final words = await _sheet(t);
        expect(
          find.textContaining(
            email
                ? 'With your email, this sheet can open your vault.'
                : 'This sheet can open your vault.',
          ),
          findsOneWidget,
        );
        expect(
          find.textContaining(
            "Your devices are told when it's used, and can cancel it until your recovery code wait ends (3 days unless you change it). Keep it somewhere safe, like with your passport, not on this device. A new sheet replaces this one.",
          ),
          findsOneWidget,
        );
        await _challenge(t, words);
        await pumpUntil(t, find.text('Verification code'), timeout: _timeout);
        await _tap(t, 'Skip');
        await t.pumpAndSettle();
        final end = !check
            ? ' with it alone.'
            : email
            ? ' once they get past a check by email.'
            : ": at once if none of your devices can approve it, or after 24 hours if you don't answer.";
        final second = email
            ? 'If they also get into your email, your recovery code'
            : 'Your recovery code alone';
        expect(
          find.text(
            'Without a second step, someone who gets your master password (from a fake sign-in page, say, or a password you reused somewhere) can sign in on a new device$end $second would get them into your vault after 3 days, unless you cancel it from one of your devices. You can add a second step any time in Settings.',
          ),
          findsOneWidget,
        );
        await _tap(t, 'Set it up');
        await t.pumpAndSettle();
        expect(find.text('Add a second step'), findsOneWidget);
        await _tap(t, 'Skip');
        await t.pumpAndSettle();
        await _tap(t, 'Skip for now');
        await pumpUntil(t, find.byType(VaultScreen));
        expect(server.activation, isNull);
      });
    }
  }

  for (final revisit in [false, true]) {
    testWidgets('Strict omits proof and wrap, revisited sheet=$revisit', (
      t,
    ) async {
      final server = await _open(t);
      if (revisit) {
        final words = await _sheet(t);
        await _tap(t, 'Back');
        final same = await _sheet(t);
        expect(words.join(' ') == same.join(' '), isTrue);
        await _tap(t, 'Back');
      }
      await chooseStrict(t);
      await pumpUntil(t, find.text('Verification code'), timeout: _timeout);
      final sent = server.registration!;
      expect(sent['keykeeperStrict'], isTrue);
      expect(sent.containsKey('keykeeperRecoveryCodeProofHash'), isFalse);
      expect(sent.containsKey('keykeeperRecoveryCodeWrap'), isFalse);
      await _tap(t, 'Skip');
      await t.pumpAndSettle();
      expect(
        find.textContaining(
          'past a check by email. You can add a second step any time in Settings.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('your recovery code'), findsNothing);
      await _tap(t, 'Skip for now');
      await pumpUntil(t, find.byType(VaultScreen));
    });
  }
}
