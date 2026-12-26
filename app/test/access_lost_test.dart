// What an organization shared leaves the app when the person can't reach it
// anymore (access_lost.dart, vault.dart), through the real core (PB_CORE_LIB),
// with a stand-in for PassBundle's server on this computer: the server ends
// the session, or takes the person out of the organization. The lines over
// the vault, whichever call found out; the item's page, its history, and its
// editor closing, with what was typed said to be lost; a server in trouble
// changing none of it; and someone an organization can't let in without
// two-step login told so.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/access_lost.dart';
import 'package:passbundle/accounts.dart' show accountsChanged;
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/two_step_nudge.dart' show webVaultTwoStepPath;
import 'package:passbundle/vault.dart';
import 'package:passbundle/waiting.dart';
import 'package:passbundle/widgets.dart' show whileBusy;

import 'support.dart';

/// The sample's organization item, and one of the person's own.
const _wifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';
const _mail = '3d4e5f60-7182-4930-abc1-d2e3f4051627';
const _computer = Size(1280, 1100);
// As wide as a phone, and tall enough for the whole list.
const _phone = Size(390, 1600);
const _removedLine =
    'You no longer have access to Contoso, so its items are gone from this '
    'device.';

/// A stand-in for the account's server.
class _Server {
  _Server(this.http);

  final HttpServer http;
  String get url => 'http://127.0.0.1:${http.port}';

  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  Map<String, dynamic> get profile => sync['profile'] as Map<String, dynamic>;

  /// It ended the session: no access token works, and there's no new one.
  bool over = false;

  /// It, or its database, is in trouble.
  bool trouble = false;

  /// The organizations that wait for two-step login, by name.
  List<String> waiting = const [];

  /// A sync it was asked for ([asked]) and answers once told to ([answers]).
  ({Completer<void> asked, Completer<void> answers})? held;

  /// The person is out of Contoso.
  void removed({bool twoStep = true}) {
    profile['organizations'] = <dynamic>[];
    profile['twoFactorEnabled'] = twoStep;
    sync['collections'] = <dynamic>[];
    sync['ciphers'] = [
      for (final c in sync['ciphers'] as List)
        if ((c as Map)['organizationId'] == null) c,
    ];
  }

  (int, Object?) reply(String method, String path, String body) {
    if (trouble) {
      return (503, {'message': 'The server can\'t do this just now'});
    }
    if (over) {
      return path == '/identity/connect/token'
          ? (400, {'error': 'invalid_grant'})
          : (401, null);
    }
    switch (path) {
      // The Wi-Fi's login, saved.
      case '/api/ciphers/$_wifi' when method == 'PUT':
        final ciphers = sync['ciphers'] as List;
        final at = ciphers.indexWhere((c) => (c as Map)['id'] == _wifi);
        ciphers[at] = {
          ...ciphers[at] as Map<String, dynamic>,
          ...jsonDecode(body) as Map<String, dynamic>,
          'revisionDate': '2026-12-25T10:00:00.000Z',
        };
        return (200, ciphers[at]);
      case '/api/config':
        return (200, {'version': '2026.6.0'});
      case '/identity/accounts/prelogin':
        return (200, {'kdf': 0, 'kdfIterations': 600000});
      case '/identity/connect/token':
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
      case '/api/sync':
        return (200, sync);
      case '/api/keykeeper/organizations/two-step-needed':
        return (
          200,
          {
            'data': [
              for (final name in waiting)
                {'organizationId': name, 'name': name},
            ],
          },
        );
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    final body = await utf8.decodeStream(request);
    if (held case final held? when request.uri.path == '/api/sync') {
      held.asked.complete();
      await held.answers.future;
    }
    final (status, value) = reply(request.method, request.uri.path, body);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json;
    if (value != null) request.response.write(jsonEncode(value));
    await request.response.close();
  }
}

/// Signed in to a stand-in (made as [setup] says first), the vault open.
Future<_Server> _open(
  WidgetTester t, {
  Size size = _computer,
  void Function(_Server)? setup,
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
    () => Core.signIn(s.url, 'ana.lopez@example.test', samplePassword),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  // The unlock's sync, and what follows it.
  await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
  await t.pumpAndSettle();
  return s;
}

/// A call that isn't a sync, and finds out what the server says now.
Future<Answer> _aCall(WidgetTester t) async =>
    (await t.runAsync(() => whileBusy(() => Core.setFavorite(_mail, false))))!;

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'signed out by the server, any call says so over the vault, and what was shared is gone',
    (t) async {
      final s = await _open(t);
      await t.tap(find.text('Office Wi-Fi'));
      await t.pumpAndSettle();
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsOneWidget);
      s.over = true;
      expect((await _aCall(t)).signedOut, isTrue);
      await pumpUntil(t, find.text(signedOutSharedGoneWords));
      await t.pumpAndSettle();
      expect(find.text('Office Wi-Fi'), findsNothing);
      expect(find.text('Example Mail'), findsOneWidget);
      expect(Core().item(_wifi), isNull);
      expect(find.widgetWithText(TextButton, 'Sign in'), findsOneWidget);
      // Said once, as the session's end: not as access they lost.
      expect(find.byType(AccessLostBanner), findsNothing);
    },
  );

  testWidgets(
    'the editor of an item that\'s gone closes, and says what was typed wasn\'t saved',
    (t) async {
      final s = await _open(t);
      await t.tap(find.text('Office Wi-Fi'));
      await t.pumpAndSettle();
      await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await t.pumpAndSettle();
      expect(find.text('Edit login'), findsOneWidget);
      await t.enterText(find.widgetWithText(TextField, 'Office Wi-Fi'), 'Hall');
      // With the generator open over it.
      await t.tap(find.byTooltip('Generate a password'));
      await t.pumpAndSettle();
      s.over = true;
      await _aCall(t);
      await pumpUntil(t, find.text(notSavedWords('Office Wi-Fi')));
      await t.pumpAndSettle();
      expect(find.text('Edit login'), findsNothing);
      expect(find.byKey(const Key('generated')), findsNothing);
      expect(find.text(signedOutSharedGoneWords), findsOneWidget);
      expect(find.text('Example Mail'), findsOneWidget);
    },
  );

  testWidgets('saving is one way to find out: the editor closes the same way', (
    t,
  ) async {
    final s = await _open(t);
    await t.tap(find.text('Office Wi-Fi'));
    await t.pumpAndSettle();
    await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
    await t.pumpAndSettle();
    await t.enterText(find.widgetWithText(TextField, 'Office Wi-Fi'), 'Hall');
    await t.pump();
    s.over = true;
    await t.tap(find.widgetWithText(FilledButton, 'Save'));
    await pumpUntil(t, find.text(notSavedWords('Office Wi-Fi')));
    await t.pumpAndSettle();
    expect(find.text('Edit login'), findsNothing);
    expect(find.text(signedOutSharedGoneWords), findsOneWidget);
  });

  testWidgets(
    'the editor of the person\'s own item stays, with what was typed',
    (t) async {
      final s = await _open(t);
      await t.tap(find.text('Example Mail'));
      await t.pumpAndSettle();
      await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await t.pumpAndSettle();
      await t.enterText(find.widgetWithText(TextField, 'Example Mail'), 'Mine');
      s.over = true;
      await _aCall(t);
      await pumpUntil(t, find.text(signedOutSharedGoneWords));
      await t.pumpAndSettle();
      expect(find.text('Edit login'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'Mine'), findsOneWidget);
    },
  );

  testWidgets('a server in trouble signs nobody out and takes nothing', (
    t,
  ) async {
    final s = await _open(t);
    s.trouble = true;
    expect((await _aCall(t)).signedOut, isFalse);
    expect((await t.runAsync(Core.sync))?.signedOut, isFalse);
    await t.pumpAndSettle();
    expect(find.text('Office Wi-Fi'), findsOneWidget);
    expect(find.textContaining('signed out on the server'), findsNothing);
  });

  testWidgets(
    'removed from an organization with one of its items on a phone\'s screen: the page closes, and it\'s said until it\'s closed',
    (t) async {
      final s = await _open(t, size: _phone);
      await t.tap(find.text('Office Wi-Fi'));
      await t.pumpAndSettle();
      expect(find.byType(ItemPane), findsOneWidget);
      s.removed();
      await _vaultSyncs(t);
      await pumpUntilGone(
        t,
        find.byType(ItemPane),
        step: const Duration(milliseconds: 400),
      );
      expect(find.text(_removedLine), findsOneWidget);
      expect(find.text('Office Wi-Fi'), findsNothing);
      expect(find.text('Example Mail'), findsWidgets);
      expect(find.widgetWithText(TextButton, 'Set it up'), findsNothing);
      await t.tap(find.widgetWithText(TextButton, 'Close'));
      await t.pumpAndSettle();
      expect(find.text(_removedLine), findsNothing);
      await _vaultSyncs(t);
      expect(find.text(_removedLine), findsNothing);
    },
  );

  testWidgets(
    'removed with no two-step login, it says that may be why, and where to set it up',
    (t) async {
      final opened = <String>[];
      Core.debugOpenWebsite = (url) async {
        opened.add(url);
        return true;
      };
      addTearDown(() => Core.debugOpenWebsite = null);
      final s = await _open(t);
      s.removed(twoStep: false);
      await _vaultSyncs(t);
      expect(
        find.textContaining(
          'If Contoso requires it now, set it up, then ask an owner or admin '
          'there to let you back in.',
        ),
        findsOneWidget,
      );
      await t.tap(find.widgetWithText(TextButton, 'Set it up'));
      await t.pumpAndSettle();
      expect(opened, ['${s.url}$webVaultTwoStepPath']);
      expect(find.byType(AccessLostBanner), findsNothing);
    },
  );

  testWidgets(
    'someone an organization can\'t let in without two-step login is told in the web vault\'s words',
    (t) async {
      final s = await _open(
        t,
        setup: (s) {
          s.profile['organizationsNew'] = [
            {'id': 'o9', 'name': 'Fabrikam', 'key': null, 'status': 1},
          ];
          s.waiting = ['Fabrikam'];
        },
      );
      expect(find.text(twoStepNeededTitle), findsOneWidget);
      expect(
        find.text('Fabrikam requires two-step login before you can get in.'),
        findsOneWidget,
      );
      expect(
        find.widgetWithText(TextButton, 'Turn on two-step login'),
        findsOneWidget,
      );
      s.waiting = const [];
      await _vaultSyncs(t);
      expect(find.text(twoStepNeededTitle), findsNothing);
    },
  );

  testWidgets(
    'switching while a sync waits for the server: once it says the session is over, the other vault shows, and a phone\'s copied secret is gone',
    (t) async {
      final phone = PhoneStandIn(t);
      final s = await _open(t, size: _phone);
      final account = Core.account;
      const password = 'correct horse battery staple, kept here';
      final made = await t.runAsync(() => Core.localMake('Mine', password));
      expect(made!.ok, isTrue, reason: made.error);
      final mine = Core.account;
      expect(Core().switchTo(account).ok, isTrue);
      // The account menu has the new vault.
      accountsChanged.value++;
      await t.pumpAndSettle();

      final held = (await t.runAsync(
        () async => (asked: Completer<void>(), answers: Completer<void>()),
      ))!;
      s.held = held;
      final vault = t.state<VaultScreenState>(find.byType(VaultScreen));
      unawaited(vault.sync());
      await t.runAsync(() => held.asked.future);
      await t.tap(find.byTooltip('Accounts'));
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      await t.tap(find.byKey(ValueKey('account-$mine')));
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(find.byKey(const Key('waiting-page')), findsOneWidget);
      expect(find.text(waitingForServer), findsOneWidget);
      expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
      expect(Core.account, account);
      expect(phone.forgotCopied, 0);

      s
        ..held = null
        ..over = true;
      await t.runAsync(() async => held.answers.complete());
      await pumpUntil(t, find.byType(VaultScreen));
      expect(find.byKey(const Key('waiting-page')), findsNothing);
      expect(Core.account, mine);
      expect(find.text('Example Mail'), findsNothing);
      await pumpUntil(t, find.text('Nothing saved yet'));
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 500)),
      );
      await t.pump();
      expect(phone.forgotCopied, 1);
    },
  );

  testWidgets(
    'on a phone, a secret copied from PassBundle leaves the clipboard with what was shared',
    (t) async {
      final phone = PhoneStandIn(t);
      final s = await _open(t, size: _phone);
      expect(phone.forgotCopied, 0);
      s.over = true;
      await _aCall(t);
      await pumpUntil(t, find.text(signedOutSharedGoneWords));
      expect(phone.forgotCopied, 1);
    },
  );

  test('what the editor closed over a gone item says names it', () {
    expect(
      notSavedWords('Payroll'),
      '"Payroll" isn\'t on this device anymore, so changes to it weren\'t '
      'saved.',
    );
  });

  for (final (size, where) in [(_computer, 'a computer'), (_phone, 'a phone')]) {
    testWidgets(
      'on $where, what\'s typed in the editor stays through a slow sync and leaving the app twice meanwhile, and saves',
      (t) async {
        if (size == _phone) PhoneStandIn(t);
        final s = await _open(t, size: size);
        // As on a computer with someone at it, whatever this one says.
        Core().testOsQuiet(true);
        addTearDown(() => Core().testOsQuiet(false));
        final chosen = Core().setPreferences({
          'lockAfterMinutes': 15,
          'lockOnSleep': false,
        });
        expect(chosen.ok, isTrue, reason: chosen.error);
        await t.tap(find.text('Office Wi-Fi'));
        await t.pumpAndSettle();
        await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
        await t.pumpAndSettle();
        await t.enterText(find.widgetWithText(TextField, 'Office Wi-Fi'), 'Ha');
        await t.pump();

        // Its server takes its time: the core is busy until it answers.
        final held = (await t.runAsync(
          () async => (asked: Completer<void>(), answers: Completer<void>()),
        ))!;
        s.held = held;
        final vault = t.state<VaultScreenState>(
          find.byType(VaultScreen, skipOffstage: false),
        );
        late final Future<void> synced;
        await t.runAsync(() {
          synced = vault.sync();
          return held.asked.future;
        });

        void through(List<AppLifecycleState> states) =>
            states.forEach(t.binding.handleAppLifecycleStateChanged);
        Future<void> leaveAndComeBack() async {
          through([
            AppLifecycleState.inactive,
            AppLifecycleState.hidden,
            if (size == _phone) AppLifecycleState.paused,
          ]);
          await t.pump(const Duration(seconds: 5));
          through([
            if (size == _phone) AppLifecycleState.hidden,
            AppLifecycleState.inactive,
            AppLifecycleState.resumed,
          ]);
          // The server hasn't answered: the same sync still has the core.
          expect(
            Core().accountsNow(),
            isNull,
            reason: 'coming back waited until the sync gave up',
          );
          await t.pump();
          // Longer than the app waits before it looks at the core again.
          await t.pump(const Duration(seconds: 3));
        }

        await leaveAndComeBack();
        expect(find.text('Edit login'), findsOneWidget);
        await t.enterText(find.widgetWithText(TextField, 'Ha'), 'Hall');
        await leaveAndComeBack();
        expect(find.text('Edit login'), findsOneWidget);
        expect(find.widgetWithText(TextField, 'Hall'), findsOneWidget);
        // Nor did anything after coming back wait for it.
        expect(Core().accountsNow(), isNull);

        s.held = null;
        await t.runAsync(() {
          held.answers.complete();
          return synced;
        });
        expect(vault.signedOut, isFalse);
        // The core is free again. Not at that very moment: the app asks it a
        // few short things as a sync ends.
        final free = await t.runAsync(() async {
          final end = DateTime.now().add(const Duration(seconds: 25));
          while (Core().accountsNow() == null) {
            if (DateTime.now().isAfter(end)) return false;
            await Future<void>.delayed(const Duration(milliseconds: 5));
          }
          return true;
        });
        expect(free, isTrue);
        await t.pump(const Duration(seconds: 3));
        expect(find.text('Edit login'), findsOneWidget);
        expect(find.widgetWithText(TextField, 'Hall'), findsOneWidget);

        await t.tap(find.widgetWithText(FilledButton, 'Save'));
        await pumpUntilGone(
          t,
          find.text('Edit login'),
          step: const Duration(milliseconds: 300),
        );
        expect(Core().item(_wifi)?['name'], 'Hall');
      },
    );
  }
}

/// The vault's own sync, as pulling the list down or its button starts it.
Future<void> _vaultSyncs(WidgetTester t) async {
  final vault = t.state<VaultScreenState>(
    find.byType(VaultScreen, skipOffstage: false),
  );
  await t.runAsync(vault.sync);
  await t.pumpAndSettle();
}
