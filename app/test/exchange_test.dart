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
import 'dart:ffi' hide Size;
import 'dart:ffi' as ffi show Size;
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/exchange.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/transfer.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';
import 'transfer_test.dart' show StandIn;

typedef _ReadC = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Uint8>,
  ffi.Size,
);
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
  var tries = 0;

  /// The times it was used: iOS gives the items once.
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
        tries++;
        final account = (call.arguments as Map)['account'] as String;
        // Whether the account can take it, before it's used.
        final ready = await _into(account, const []);
        if (ready['ok'] != true) return ready;
        reads++;
        final text = utf8.encode(jsonEncode(document));
        document = null;
        return _into(account, text);
    }
    return null;
  }

  /// As Swift calls it (Runner-Bridging-Header.h).
  /// Off this isolate, as Swift is off the main thread: it waits for the
  /// server, whose stand-in answers here.
  static Future<Map<String, dynamic>> _into(
    String account,
    List<int> document,
  ) => Isolate.run(() => _call(account, document));

  static Map<String, dynamic> _call(String account, List<int> document) {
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

  /// Until the vault is open and its sync is done.
  Future<void> open(WidgetTester tester) async {
    await pumpUntil(tester, find.text('Logins'));
    await pumpUntil(tester, find.byTooltip('Sync'));
    await tester.pumpAndSettle();
  }

  /// PassBundle signed in to a stand-in for the server.
  Future<StandIn> signedIn(WidgetTester tester) async {
    openEmpty();
    await tester.pumpWidget(const PassBundleApp());
    await tester.pumpAndSettle();
    final standIn = await signIn(tester);
    await open(tester);
    return standIn;
  }

  Future<void> lock(WidgetTester tester) async {
    await tester.tap(find.byTooltip('Lock'));
    await tester.pumpAndSettle();
    expect(find.text('Unlock PassBundle'), findsOneWidget);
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
          '18 items come in: 7 logins, 3 notes, 1 card, 6 identities, 1 SSH key.',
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
      expect(find.text('18 items came in.'), findsOneWidget);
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
      final phone = ExchangeStandIn(tester);
      await signedIn(tester);
      await lock(tester);
      await phone.arrive(tester, vectors());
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
      await open(tester);
      expect(find.byKey(go), findsNothing);
      expect(find.byKey(notice), findsNothing);
    },
  );

  testWidgets(
    'the steps are first in Import, and the import that\'s open takes what arrives',
    (tester) async {
      phoneSize(tester);
      final phone = ExchangeStandIn(tester);
      await signedIn(tester);
      await tester.tap(
        find.descendant(
          of: find.byType(NavigationBar),
          matching: find.text('Settings'),
        ),
      );
      final entry = find.byKey(const ValueKey('import'));
      await pumpUntil(tester, entry);
      await tester.ensureVisible(entry);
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
      // And the next one comes in, naming the account it goes in.
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      expect(phone.reads, 2);
      expect(find.byKey(go), findsOneWidget);
      expect(
        find.text('From Passwords, into ana.lopez@example.test'),
        findsOneWidget,
      );

      // One that arrives while this is asked about waits its turn.
      await phone.arrive(tester, vectors());
      await tester.pumpAndSettle();
      expect(phone.reads, 2);
      await tester.tap(find.text('Cancel'));
      // This one closes, and then the next one's opens.
      await pumpUntilGone(
        tester,
        find.byKey(go),
        step: const Duration(milliseconds: 50),
      );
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
      final phone = ExchangeStandIn(tester);
      await signedIn(tester);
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

  testWidgets(
    'signed out on the server: nothing is used up; it says so once, waits, and comes in after signing in again',
    (tester) async {
      phoneSize(tester);
      final phone = ExchangeStandIn(tester);
      final standIn = await signedIn(tester);
      standIn.ended = true;
      await phone.arrive(tester, vectors());
      const signInFirst =
          'Another app\'s passwords are waiting. You\'ve been signed out, so sign in again to bring them in.';
      await pumpUntil(tester, find.text(signInFirst));
      await tester.pumpAndSettle();
      // Asked once, and not again by itself: the token is still there.
      expect(phone.tries, 1);
      expect(phone.reads, 0);
      expect(phone.document, isNotNull);
      expect(find.byKey(go), findsNothing);
      expect(find.byType(Dialog), findsNothing);

      // In an import of the person's own, it says so there.
      unawaited(showImport(tester.element(find.byType(VaultScreen))));
      await tester.pumpAndSettle();
      expect(find.byKey(steps), findsOneWidget);
      expect(phone.tries, 1);
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.byKey(const ValueKey('import-error')));
      expect(find.textContaining('Sign in again'), findsWidgets);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(phone.tries, 2);
      expect(phone.reads, 0);

      standIn.ended = false;
      // The vault's own banner, which the server's word brought.
      await tester.tap(find.widgetWithText(TextButton, 'Sign in'));
      await tester.pumpAndSettle();
      expect(find.text(signInFirst), findsOneWidget);
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        samplePassword,
      );
      await tester.ensureVisible(find.text('Sign in').last);
      await tester.tap(find.text('Sign in').last);
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      expect(find.byKey(notice), findsNothing);
      expect(phone.reads, 1);
      expect(find.textContaining('18 items come in'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'what came in is in iOS\'s suggestions at once, and a dialog that goes leaves nothing in the core',
    (tester) async {
      phoneSize(tester);
      final phone = ExchangeStandIn(tester);
      await signedIn(tester);
      final before = phone.iphone!.suggested;
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.byKey(go));
      await tester.tap(find.byKey(go));
      await pumpUntil(tester, find.byKey(const ValueKey('import-done')));
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();
      expect(phone.iphone!.suggested, greaterThan(before));

      // Read, then the dialog goes without Cancel (another account shown,
      // say): nothing stays to be saved.
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.byKey(go));
      await tester.pumpAndSettle();
      Navigator.of(tester.element(find.byKey(go))).pop();
      await tester.pumpAndSettle();
      final saved = (await tester.runAsync(() => Core.importSave('personal')))!;
      expect(saved.ok, isFalse);
      expect(saved.error, startsWith('Choose a file to import first'));
    },
  );

  testWidgets(
    'with two accounts it asks which, before anything is taken: the one chosen takes it, and Not now forgets it',
    (tester) async {
      phoneSize(tester);
      final [work, home] = openAccounts();
      final phone = ExchangeStandIn(tester, document: vectors());
      await tester.pumpWidget(const PassBundleApp());
      await tester.pumpAndSettle();
      expect(Core.account, work);
      await unlock(tester);
      await pumpUntil(tester, find.text('Bring them into which account?'));
      await tester.pumpAndSettle();
      // Both, the locked one too; nothing asked of the phone yet.
      expect(find.byKey(ValueKey('exchange-account-$work')), findsOneWidget);
      expect(find.textContaining('home.example.test, locked'), findsOneWidget);
      expect(phone.tries, 0);
      await tester.tap(find.byKey(ValueKey('exchange-account-$home')));
      await tester.pumpAndSettle();
      // The other account, to unlock first; then its vault takes it.
      expect(Core.account, home);
      expect(find.byKey(notice), findsOneWidget);
      expect(phone.tries, 0);
      await unlock(tester);
      // Asked of the core for that account only: it's signed out on the
      // sample's server, so it waits for a sign-in, and says so.
      await pumpUntil(
        tester,
        find.text(
          'Another app\'s passwords are waiting. You\'ve been signed out, so sign in again to bring them in.',
        ),
      );
      await tester.pumpAndSettle();
      expect(Core.account, home);
      expect(find.text('Bring them into which account?'), findsNothing);
      expect(phone.tries, 1);
      expect(phone.reads, 0);

      // Another, and Not now.
      await phone.arrive(tester, vectors());
      await pumpUntil(tester, find.text('Bring them into which account?'));
      await tester.tap(find.byKey(const ValueKey('exchange-account-not-now')));
      await tester.pumpAndSettle();
      expect(phone.forgets, 1);
      expect(phone.document, isNull);
      expect(phone.tries, 1);
      expect(find.byKey(notice), findsNothing);
    },
  );
}
