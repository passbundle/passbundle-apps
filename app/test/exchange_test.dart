// Passwords another app on the phone hands over (exchange.dart,
// transfer.dart; DESIGN.md in the meta repo, "Straight from another app on
// the phone"), against the real core, with a stand-in for the iPhone's own
// code (Exchange.swift) that gives the core the document its tests read
// (core/tests/vectors/credential-exchange-v1.json), and one for the server:
// what to tap is first in Import, only on an iPhone that can; what came in
// is shown before anything is saved; it waits while PassBundle is locked or
// nobody is signed in, and says so, with Not now; the import that's open
// takes it; and it's offered once after making an account.
import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/exchange.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/settings.dart';
import 'package:passbundle/transfer.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';
import 'transfer_test.dart' show StandIn;

typedef _ReadC = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Uint8>, Size);
typedef _Read = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Uint8>, int);

/// The iPhone's half: whether it can, what waits, and reading it, once, into
/// the core the app has open.
class ExchangeStandIn extends PhoneStandIn {
  ExchangeStandIn(super.tester, {this.here = true, this.document})
    : super(status: 'setUp', iphone: IPhoneStandIn(autofillOn: true)) {
    exchange.reset();
    addTearDown(exchange.reset);
  }

  final bool here;

  /// What the other app handed over, until it's read or forgotten.
  Object? document;
  var reads = 0;
  var forgets = 0;

  @override
  Future<Object?> other(MethodCall call) async {
    switch (call.method) {
      case 'exchangeStatus':
        return {'here': here, 'waiting': document != null};
      case 'exchangeForget':
        forgets++;
        document = null;
        return null;
      case 'exchangeRead':
        reads++;
        final text = utf8.encode(jsonEncode(document));
        document = null;
        return _into((call.arguments as Map)['account'] as String, text);
    }
    return null;
  }

  /// As Swift calls it (Runner-Bridging-Header.h).
  static Map<String, dynamic> _into(String account, List<int> document) {
    final core = DynamicLibrary.open(Platform.environment['PB_CORE_LIB']!);
    final read = core.lookupFunction<_ReadC, _Read>('pb_import_exchange');
    final free = core
        .lookupFunction<
          Void Function(Pointer<Utf8>),
          void Function(Pointer<Utf8>)
        >('pb_free');
    return using((arena) {
      final bytes = arena<Uint8>(document.length)
        ..asTypedList(document.length).setAll(0, document);
      final answer = read(
        account.toNativeUtf8(allocator: arena),
        bytes,
        document.length,
      );
      final said = jsonDecode(answer.toDartString()) as Map<String, dynamic>;
      free(answer);
      return said;
    });
  }

  /// The other app hands [given] over while PassBundle runs.
  Future<void> arrive(WidgetTester tester, Object given) async {
    document = given;
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      'passbundle/computer',
      const StandardMethodCodec().encodeMethodCall(
        const MethodCall('exchange'),
      ),
      (_) {},
    );
  }
}

/// The vectors' document with an item of every type, as Apple's encoder
/// writes it: 17 items.
Object vectors([String spelling = 'apple']) {
  final all = jsonDecode(
    File('../core/tests/vectors/credential-exchange-v1.json')
        .readAsStringSync(),
  ) as Map<String, dynamic>;
  return ((all['documents'] as Map)[spelling] as Map)['document'] as Object;
}

const go = ValueKey('import-go');
const notice = ValueKey('exchange-notice');
const steps = ValueKey('import-exchange');

void phoneSize(WidgetTester tester) {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

void main() {
  setUpAll(loadFonts);

  Future<void> unlock(WidgetTester tester) async {
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
  }

  /// Signs in to a stand-in for the server, on the phone.
  Future<StandIn> signIn(WidgetTester tester) async {
    final standIn = await StandIn.start(tester);
    await tester.tap(find.text('Self-hosted?'));
    await tester.pump();
    await tester.enterText(
      find.widgetWithText(TextField, 'Server'),
      standIn.url,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Email'),
      'ana.lopez@example.test',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Master password'),
      samplePassword,
    );
    await tester.ensureVisible(find.text('Sign in').last);
    await tester.tap(find.text('Sign in').last);
    return standIn;
  }

  testWidgets(
    'nobody signed in: it waits and says so, then shows what came in, and saves it only once told to',
    (tester) async {
      phoneSize(tester);
      openEmpty();
      final phone = ExchangeStandIn(tester, document: vectors());
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsOneWidget);
      expect(
        find.text(
          'Another app\'s passwords are waiting. Sign in or create an account to bring them in.',
        ),
        findsOneWidget,
      );
      expect(phone.reads, 0);

      final standIn = await signIn(tester);
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsNothing);
      expect(phone.reads, 1);
      expect(
        find.text('From Passwords, into ana.lopez@example.test'),
        findsOneWidget,
      );
      expect(
        find.text(
          '17 items come in: 6 logins, 3 notes, 1 card, 6 identities, 1 SSH key.',
        ),
        findsOneWidget,
      );
      expect(
        find.text('4 passkeys come too, to sign in with from PassBundle.'),
        findsOneWidget,
      );
      expect(
        find.text(
          '1 passkey is of a kind PassBundle can\'t sign in with, so it\'s left out. Keep it in Passwords.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          '1 one-time code is of a kind PassBundle can\'t make, so it\'s left out. Keep it in Passwords.',
        ),
        findsOneWidget,
      );
      expect(
        find.text('1 link from one item to another is left out.'),
        findsOneWidget,
      );
      expect(
        find.text('1 item has nothing in it, so it\'s left out.'),
        findsOneWidget,
      );
      expect(standIn.asked, isNot(contains('POST /api/ciphers/import')));

      await tester.tap(find.byKey(go));
      await pumpUntil(tester, find.byKey(const ValueKey('import-done')));
      expect(find.text('17 items came in.'), findsOneWidget);
      // No file to delete: what's true is that the other app has them still.
      expect(find.textContaining('plain text'), findsNothing);
      expect(
        find.text(
          'Passwords still has them too. Check that everything is here before you delete anything there.',
        ),
        findsOneWidget,
      );
      final body = jsonEncode(standIn.sent['/api/ciphers/import']!.single);
      for (final secret in ['Harbor', 'JBSWY3DPEHPK3PXP', '4111111111111111']) {
        expect(body, isNot(contains(secret)));
      }
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();
      expect(phone.document, isNull);
    },
  );

  testWidgets(
    'locked: it waits and says so; Not now forgets it, and unlocking shows one that waits',
    (tester) async {
      phoneSize(tester);
      openSample();
      final phone = ExchangeStandIn(tester, document: vectors());
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Another app\'s passwords are waiting. Unlock PassBundle to bring them in.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('exchange-not-now')));
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsNothing);
      expect(phone.forgets, 1);
      expect(phone.reads, 0);

      // Another, while it's still locked.
      await phone.arrive(tester, vectors());
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsOneWidget);
      await unlock(tester);
      await pumpUntil(tester, find.byKey(go));
      expect(phone.reads, 1);
      await pumpUntil(tester, find.text('Cancel'));
      await tester.tap(find.text('Cancel'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(go), findsNothing);
      expect(find.byKey(notice), findsNothing);
    },
  );

  testWidgets(
    'the steps are first in Import, and the import that\'s open takes what arrives',
    (tester) async {
      phoneSize(tester);
      openSample();
      final phone = ExchangeStandIn(tester);
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      await unlock(tester);
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Settings'));
      await tester.pumpAndSettle();
      final entry = find.byKey(const ValueKey('import'));
      await tester.scrollUntilVisible(
        entry,
        200,
        scrollable: find
            .descendant(
              of: find.byType(SettingsPage),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.pumpAndSettle();
      await tester.tap(entry);
      await tester.pumpAndSettle();
      expect(find.byKey(steps), findsOneWidget);
      expect(
        tester.getTopLeft(find.byKey(steps)).dy,
        lessThan(tester.getTopLeft(find.textContaining('Or choose a file')).dy),
      );
      for (final step in exchangeSteps) {
        expect(find.text(step), findsOneWidget);
      }

      // What can't be read says so, in the same import.
      await phone.arrive(tester, {'not': 'one'});
      await pumpUntil(tester, find.byKey(const ValueKey('import-error')));
      expect(
        find.textContaining(
          'PassBundle couldn\'t read what the other app sent',
        ),
        findsOneWidget,
      );
      // And the next one comes in.
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      expect(phone.reads, 2);
      expect(find.byKey(go), findsOneWidget);

      // One that arrives while this is asked about waits its turn.
      await phone.arrive(tester, vectors());
      await tester.pumpAndSettle();
      expect(phone.reads, 2);
      await tester.tap(find.text('Cancel'));
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      expect(phone.reads, 3);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.byKey(go), findsNothing);
    },
  );

  testWidgets(
    'locked on the way to the other app, with Import open: what arrives comes in once it\'s unlocked',
    (tester) async {
      phoneSize(tester);
      openSample();
      final phone = ExchangeStandIn(tester);
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      await unlock(tester);
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      unawaited(showImport(tester.element(find.byType(VaultScreen))));
      await tester.pumpAndSettle();
      expect(find.byKey(steps), findsOneWidget);
      // Locked as it leaves the screen: the import goes with the vault, and
      // never answers.
      Core().lock();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.byKey(steps), findsNothing);
      await phone.arrive(tester, vectors());
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsOneWidget);
      expect(phone.reads, 0);
      await unlock(tester);
      await pumpUntil(tester, find.byKey(go));
      expect(phone.reads, 1);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'an iPhone that can\'t says nothing of it, and neither does a computer',
    (tester) async {
      phoneSize(tester);
      openSample();
      ExchangeStandIn(tester, here: false);
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      exchange.accountJustMade = true;
      await unlock(tester);
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      expect(find.text('Bring your passwords in'), findsNothing);
      expect(exchange.accountJustMade, isFalse);
      final context = tester.element(find.byType(VaultScreen));
      expect(context.mounted, isTrue);
      expect(exchange.here, isFalse);
    },
  );

  testWidgets(
    'after making an account it\'s offered once, with Not now and the way to everything else',
    (tester) async {
      phoneSize(tester);
      openSample();
      ExchangeStandIn(tester);
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      // As sign_in.dart leaves it once the account is made.
      exchange.accountJustMade = true;
      await unlock(tester);
      await pumpUntil(tester, find.text('Bring your passwords in'));
      await tester.pumpAndSettle();
      for (final step in exchangeSteps) {
        expect(find.text(step), findsOneWidget);
      }
      final other = find.byKey(const ValueKey('exchange-offer-import'));
      await tester.ensureVisible(other);
      await tester.tap(other);
      await pumpUntil(tester, find.byKey(const ValueKey('import-choose-file')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      // Locked and unlocked again: not again.
      await tester.tap(find.byTooltip('Lock'));
      await tester.pumpAndSettle();
      await unlock(tester);
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.pumpAndSettle();
      expect(find.text('Bring your passwords in'), findsNothing);

      // Not now ends it.
      exchange.accountJustMade = true;
      await tester.tap(find.byTooltip('Lock'));
      await tester.pumpAndSettle();
      await unlock(tester);
      await pumpUntil(tester, find.text('Bring your passwords in'));
      await tester.pumpAndSettle();
      final notNow = find.byKey(const ValueKey('exchange-offer-not-now'));
      await tester.ensureVisible(notNow);
      await tester.tap(notNow);
      await tester.pumpAndSettle();
      expect(find.text('Bring your passwords in'), findsNothing);
      expect(exchange.accountJustMade, isFalse);
    },
  );
}
