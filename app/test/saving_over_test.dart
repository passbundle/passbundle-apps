// An item that changes somewhere else while its editor is open here, through
// the real core (PB_CORE_LIB), with a stand-in for PassBundle's server on
// this computer that keeps the item's date as the server does and refuses a
// save made from an older one. An editor waits for a sync that's on its way,
// and opens on what it brought; nobody can press Sync under an open editor;
// and a sync that comes under one anyway (a passkey made in another app, a
// file that's done uploading) doesn't let Save undo the change: it's refused,
// and what was typed stays.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/widgets.dart' show whileBusy;

import 'support.dart';

const _mail = '3d4e5f60-7182-4930-abc1-d2e3f4051627';
const _computer = Size(1280, 1100);
// As wide as a phone, and tall enough for the whole list.
const _phone = Size(390, 1600);

/// A stand-in for the account's server.
class _Server {
  _Server(this.http);

  final HttpServer http;
  final Map<String, dynamic> sync = jsonDecode(
    File('test/sample/sync.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  /// A sync it was asked for ([asked]) and answers once told to ([answers]).
  ({Completer<void> asked, Completer<void> answers})? held;

  /// Each save of the mail's login it was sent, and what it answered.
  final saves = <int>[];

  Map<String, dynamic> get mail =>
      (sync['ciphers'] as List).cast<Map<String, dynamic>>()
          .firstWhere((c) => c['id'] == _mail);

  /// The mail's login changes on another device: its username is now what
  /// its name is.
  void changesElsewhere() {
    mail['login'] = {
      ...mail['login'] as Map<String, dynamic>,
      'username': mail['name'],
    };
    mail['revisionDate'] = '2026-12-27T21:00:00.000Z';
  }

  (int, Object?) reply(String method, String path, String body) {
    switch (path) {
      case '/api/ciphers/$_mail' when method == 'PUT':
        final sent = jsonDecode(body) as Map<String, dynamic>;
        final known = DateTime.parse(sent['lastKnownRevisionDate'] as String);
        final now = DateTime.parse(mail['revisionDate'] as String);
        if (now.difference(known) > const Duration(seconds: 1)) {
          saves.add(400);
          return (400, {'message': 'The server says it changed.'});
        }
        saves.add(200);
        mail
          ..addAll(sent)
          ..['revisionDate'] = '2026-12-27T21:05:00.000Z';
        return (200, mail);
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
            'Key': (sync['profile'] as Map)['key'],
          },
        );
      case '/api/sync':
        return (200, sync);
      default:
        return (404, {'message': 'Not found'});
    }
  }

  Future<void> answer(HttpRequest request) async {
    final body = await utf8.decodeStream(request);
    if (held case final held? when request.uri.path == '/api/sync') {
      if (!held.asked.isCompleted) held.asked.complete();
      await held.answers.future;
    }
    final (status, value) = reply(request.method, request.uri.path, body);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json;
    if (value != null) request.response.write(jsonEncode(value));
    await request.response.close();
  }

  /// The next sync waits until [lets] is called.
  Future<void> holds(WidgetTester t) async => held = (await t.runAsync(
    () async => (asked: Completer<void>(), answers: Completer<void>()),
  ))!;
  Future<void> wasAsked(WidgetTester t) =>
      t.runAsync(() => held!.asked.future);
  Future<void> lets(WidgetTester t) => t.runAsync(() async {
    final waiting = held!;
    held = null;
    waiting.answers.complete();
  });
}

/// Signed in to a stand-in, the vault open; its first sync [waits], or is in.
Future<_Server> _open(
  WidgetTester t, {
  Size size = _computer,
  bool waits = false,
}) async {
  final s = (await t.runAsync(() async {
    final server = _Server(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    server.http.listen(server.answer);
    return server;
  }))!;
  addTearDown(() => t.runAsync(() async {
    if (s.held case final held? when !held.answers.isCompleted) {
      held.answers.complete();
    }
    await s.http.close(force: true);
  }));
  openEmpty();
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = size;
  addTearDown(t.view.reset);
  final answer = await t.runAsync(
    () => Core.signIn(
      'http://127.0.0.1:${s.http.port}',
      'ana.lopez@example.test',
      samplePassword,
    ),
  );
  expect(answer?.ok, isTrue, reason: answer?.error);
  if (waits) await s.holds(t);
  await t.pumpWidget(const PassBundleApp());
  await pumpUntil(t, find.text('Example Mail'));
  if (waits) {
    await s.wasAsked(t);
  } else {
    await t.runAsync(() => Future<void>.delayed(const Duration(seconds: 1)));
    await t.pumpAndSettle();
  }
  return s;
}

/// Pumps for a moment, without waiting for the app to be done: a sync's
/// spinner never is.
Future<void> _moment(WidgetTester t) async {
  for (var i = 0; i < 10; i++) {
    await t.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await t.pump(const Duration(milliseconds: 100));
  }
}

final _editor = find.text('Edit login');
Finder _field(String text) => find.widgetWithText(TextField, text);

void main() {
  setUpAll(loadFonts);

  for (final (size, on) in [(_computer, 'a computer'), (_phone, 'a phone')]) {
    testWidgets(
      'on $on, an item tapped while the vault\'s first sync is on its way opens as the sync brought it',
      (t) async {
        final s = await _open(t, size: size, waits: true);
        // A phone lists it twice: among the recent ones too.
        await t.tap(find.text('Example Mail').first);
        await _moment(t);
        final edit = find.byWidgetPredicate(
          (w) => w is OutlinedButton || w is IconButton && w.tooltip == 'Edit',
        );
        if (edit.evaluate().isNotEmpty) {
          await t.tap(edit.first, warnIfMissed: false);
          await _moment(t);
        }
        expect(_editor, findsNothing);
        s.changesElsewhere();
        await s.lets(t);
        await _moment(t);
        await t.pumpAndSettle();
        if (_editor.evaluate().isEmpty) {
          await t.tap(find.text('Edit').first);
          await t.pumpAndSettle();
        }
        expect(_editor, findsOneWidget);
        // Its name and its username, which is the name now.
        expect(_field('Example Mail'), findsNWidgets(2));
      },
    );
  }

  testWidgets(
    'an editor asked for after Sync was pressed waits, and opens on what the sync brought',
    (t) async {
      final s = await _open(t);
      await t.tap(find.text('Example Mail'));
      await t.pumpAndSettle();
      await s.holds(t);
      await t.tap(find.byTooltip('Sync'));
      await t.pump();
      await s.wasAsked(t);
      await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await _moment(t);
      expect(_editor, findsNothing);
      s.changesElsewhere();
      await s.lets(t);
      await pumpUntil(t, _editor);
      await t.pumpAndSettle();
      expect(_field('Example Mail'), findsNWidgets(2));
    },
  );

  testWidgets('nobody can press Sync under an open editor', (t) async {
    await _open(t);
    await t.tap(find.text('Example Mail'));
    await t.pumpAndSettle();
    expect(find.byTooltip('Sync').hitTestable(), findsOneWidget);
    await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
    await t.pumpAndSettle();
    expect(_editor, findsOneWidget);
    expect(find.byTooltip('Sync').hitTestable(), findsNothing);
  });

  for (final synced in [false, true]) {
    testWidgets(
      'an item changed elsewhere while its editor was open${synced ? ', and a sync that brought it' : ''}: Save doesn\'t undo the change, and what was typed stays',
      (t) async {
        final s = await _open(t);
        await t.tap(find.text('Example Mail'));
        await t.pumpAndSettle();
        await t.tap(find.widgetWithText(OutlinedButton, 'Edit'));
        await t.pumpAndSettle();
        await t.enterText(_field('Example Mail'), 'Mail, mine');
        s.changesElsewhere();
        final theirs = (s.mail['login'] as Map)['username'];
        if (synced) {
          final answer = await t.runAsync(() => whileBusy(Core.sync));
          expect(answer!.ok, isTrue, reason: answer.error);
          await t.pumpAndSettle();
          expect(Core().item(_mail)!['username'], 'Example Mail');
        }
        await t.tap(find.widgetWithText(FilledButton, 'Save'));
        await _moment(t);
        expect(
          (s.mail['login'] as Map)['username'],
          theirs,
          reason: 'Save put the old username back: answers ${s.saves}',
        );
        expect(_editor, findsOneWidget);
        expect(_field('Mail, mine'), findsOneWidget);
        expect(s.saves, synced ? isEmpty : [400]);
      },
    );
  }
}
