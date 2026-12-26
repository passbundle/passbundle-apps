// The account menu while the core is busy with a slower call (a sync whose
// server doesn't answer, say): nothing the person taps there stands still.
// Switching accounts, an item from All accounts, and the way back from "Add
// account" show a page that says what they wait for, with nothing of the
// account left on it, on screen or to a screen reader; the last thing asked
// is what happens; and whatever became of the accounts meanwhile, it ends on
// a screen that works. "Add account" and "Sign out?" don't wait at all. The
// core is kept busy on purpose here, until the test lets go of it
// (support.dart, `holdCore`).
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/account_password.dart';
import 'package:passbundle/accounts.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/editor.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/unlock_offer.dart';
import 'package:passbundle/vault.dart';
import 'package:passbundle/waiting.dart';
import 'package:passbundle/widgets.dart' show whileBusy;

import 'accounts_test.dart'
    show openMenu, opened, phoneWindow, states, unlock, unlockBoth, wideWindow;
import 'coming_back_test.dart' show comeBack, leave;
import 'rough_edges_test.dart' show answering;
import 'support.dart';

const _work = 'ana.lopez@example.test';

/// Both accounts open, work's vault shown, with a search typed.
Future<List<String>> _atWork(WidgetTester tester) async {
  wideWindow(tester);
  final [w, p] = await unlockBoth(tester);
  await openMenu(tester);
  await tester.tap(find.byKey(ValueKey('account-$w')));
  await opened(tester, 'Example Mail');
  expect(Core.account, w);
  return [w, p];
}

/// Picks an account in the account menu, on whatever page it is, and draws
/// the frame after it.
Future<void> _pick(WidgetTester tester, String key) async {
  await tester.tap(find.byTooltip('Accounts'));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 500));
  await tester.tap(find.byKey(ValueKey(key)));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 500));
}

/// Work's time to lock is up as another account is asked for: a tap in the
/// menu would count as use, and start its wait again.
Future<void> _pickAsTimeIsUp(WidgetTester tester, String id) async {
  Core().testOsQuiet(true);
  addTearDown(() => Core().testOsQuiet(false));
  expect(
    Core().setPreferences({'lockAfterMinutes': 1, 'lockOnSleep': false}).ok,
    isTrue,
  );
  Core().testUsedAgo(61);
  await holdCore(tester);
  tester
      .widget<AccountMenuButton>(find.byType(AccountMenuButton))
      .menu
      .onSwitch(id);
  await tester.pump();
  expect(_waiting, findsOneWidget);
}

/// Everything a screen reader can read now.
String _readable(WidgetTester tester) {
  var node = tester.getSemantics(find.byType(MaterialApp));
  while (node.parent != null) {
    node = node.parent!;
  }
  final said = <String>[];
  bool visit(SemanticsNode node) {
    final data = node.getSemanticsData();
    said.addAll([data.label, data.value, data.hint, data.tooltip]);
    node.visitChildren(visit);
    return true;
  }

  visit(node);
  return said.where((s) => s.isNotEmpty).join('\n');
}

final _waiting = find.byKey(const Key('waiting-page'));

void _expectNothingOfWork(WidgetTester tester) {
  expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
  final reads = _readable(tester);
  for (final word in ['Example Mail', 'Office Wi-Fi', 'mail', 'Work', _work]) {
    expect(
      find.textContaining(word, findRichText: true, skipOffstage: false),
      findsNothing,
      reason: word,
    );
    expect(reads, isNot(contains(word)));
  }
}

/// The core is free: what waited for it happens.
Future<void> _letGo(WidgetTester tester) async {
  await letCoreGo(tester);
  await _drawn(tester);
}

Future<void> _drawn(WidgetTester tester) async {
  await tester.pump(const Duration(milliseconds: 300));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 300));
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'switching says what it waits for, with nothing of the account left on screen or to a screen reader, then shows the other',
    (tester) async {
      final semantics = tester.ensureSemantics();
      final [_, p] = await _atWork(tester);
      await tester.enterText(
        find.widgetWithText(TextField, 'Search items'),
        'mail',
      );
      await tester.pump();
      expect(_readable(tester), contains('Example Mail'));
      await holdCore(tester);
      await _pick(tester, 'account-$p');
      expectNoWait();
      expect(_waiting, findsOneWidget);
      expect(find.text(switchingAccounts), findsOneWidget);
      expect(find.text(waitingForServer), findsOneWidget);
      _expectNothingOfWork(tester);
      expect(
        tester.getSemantics(find.text(switchingAccounts)),
        isSemantics(
          label: '$switchingAccounts\n$waitingForServer',
          isLiveRegion: true,
        ),
      );
      // It lasts: it says why, and still answers.
      await tester.pump(slowAfter);
      expect(find.text(waitingForServer), findsNothing);
      expect(find.text(serverIsSlow), findsOneWidget);
      expect(
        tester.getSemantics(find.text(switchingAccounts)),
        isSemantics(
          label: '$switchingAccounts\n$serverIsSlow',
          isLiveRegion: true,
        ),
      );
      _expectNothingOfWork(tester);
      expectNoWait();

      await _letGo(tester);
      await opened(tester, 'Gate code');
      expect(_waiting, findsNothing);
      expect(Core.account, p);
      expect(find.text('Example Mail'), findsNothing);
      semantics.dispose();
    },
  );

  testWidgets('of two quick switches, the last one happens', (tester) async {
    final [w, p] = await _atWork(tester);
    // Back to where it started.
    await holdCore(tester);
    await _pick(tester, 'account-$p');
    await _pick(tester, 'account-$w');
    expectNoWait();
    expect(_waiting, findsOneWidget);
    await _letGo(tester);
    await opened(tester, 'Example Mail');
    expect(Core.account, w);
    expect(find.text('Gate code'), findsNothing);
    // Away, back, and away again.
    await holdCore(tester);
    await _pick(tester, 'account-$p');
    await _pick(tester, 'account-$w');
    await _pick(tester, 'account-$p');
    expectNoWait();
    await _letGo(tester);
    await opened(tester, 'Gate code');
    expect(Core.account, p);
    expect(states(), {w: 'unlocked', p: 'unlocked'});
  });

  testWidgets(
    'a switch, then Lock: the lock screen at once, no switch, and both accounts locked',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'account-$p');
      await tester.tap(find.text('Lock'));
      await tester.pump();
      expectNoWait();
      expect(_waiting, findsNothing);
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.text(_work), findsOneWidget);
      expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
      await _letGo(tester);
      await tester.pump(const Duration(seconds: 3));
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.text(_work), findsOneWidget);
      expect(Core.account, w);
      expect(Core().accounts()['active'], w);
      expect(states(), {w: 'locked', p: 'locked'});
    },
  );

  testWidgets(
    'its time to lock came while it waited, then Lock: never the vault',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await _pickAsTimeIsUp(tester, p);
      // The app's next look: work's time is up.
      await tester.pump(const Duration(seconds: 2));
      expect(_waiting, findsOneWidget);
      await tester.tap(find.text('Lock'));
      await tester.pump();
      expectNoWait();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
      await _letGo(tester);
      expect(states(), {w: 'locked', p: 'locked'});
    },
  );

  testWidgets(
    'the account left locks by itself while it waits, and the other shows',
    (tester) async {
      final [w, p] = await _atWork(tester);
      // The core hears of use at most once a second.
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 1100)),
      );
      await _pickAsTimeIsUp(tester, p);
      // A tap on the page that waits is no use of it.
      await tester.tapAt(const Offset(300, 300));
      await tester.pump(const Duration(seconds: 2));
      await _letGo(tester);
      await opened(tester, 'Gate code');
      expect(states(), {w: 'locked', p: 'unlocked'});
    },
  );

  testWidgets(
    'the app left and came back while it waits, with the time to lock up: never the vault left, and the other shows',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await _pickAsTimeIsUp(tester, p);
      leave(tester);
      comeBack(tester);
      await tester.pump();
      expectNoWait();
      expect(_waiting, findsOneWidget);
      _expectNothingOfWork(tester);
      await _letGo(tester);
      await opened(tester, 'Gate code');
      expect(states(), {w: 'locked', p: 'unlocked'});
    },
  );

  testWidgets('the account asked for locked meanwhile: its lock screen', (
    tester,
  ) async {
    final [_, p] = await _atWork(tester);
    await holdCore(tester);
    await _pick(tester, 'account-$p');
    await letCoreGo(tester);
    Core().lock(p);
    await _drawn(tester);
    expect(_waiting, findsNothing);
    expect(find.text('Unlock PassBundle'), findsOneWidget);
    expect(find.text('ana@home.example.test'), findsOneWidget);
    expect(Core.account, p);
  });

  testWidgets(
    'the account asked for was removed meanwhile: back to the one shown before, which says so',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'account-$p');
      await letCoreGo(tester);
      Core().signOut(p);
      await _drawn(tester);
      expect(_waiting, findsNothing);
      await pumpUntil(tester, find.text('Example Mail'));
      expect(
        find.text('That account isn\'t on this device anymore.'),
        findsOneWidget,
      );
      expect(Core.account, w);
      expect(states(), {w: 'unlocked'});
    },
  );

  testWidgets(
    'the account left was removed meanwhile: the other shows; both removed: the sign-in screen',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'account-$p');
      await letCoreGo(tester);
      Core().signOut(w);
      await _drawn(tester);
      await opened(tester, 'Gate code');
      expect(states(), {p: 'unlocked'});

      await tester.pumpWidget(const SizedBox());
      final [_, second] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'account-$second');
      await letCoreGo(tester);
      for (final id in states().keys) {
        Core().signOut(id);
      }
      await _drawn(tester);
      expect(_waiting, findsNothing);
      expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
      expect(find.widgetWithText(TextField, 'Email'), findsOneWidget);
    },
  );

  testWidgets(
    'an item from All accounts waits the same way, then opens in its own account',
    (tester) async {
      final [_, p] = await _atWork(tester);
      await tester.tap(find.text('All accounts'));
      await tester.pumpAndSettle();
      await holdCore(tester);
      await tester.tap(find.text('Gate code'));
      await tester.pump();
      expectNoWait();
      expect(_waiting, findsOneWidget);
      expect(find.text('Gate code', skipOffstage: false), findsNothing);
      _expectNothingOfWork(tester);
      await _letGo(tester);
      await opened(tester, 'Example Mail');
      expect(Core.account, p);
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsOneWidget);
    },
  );

  testWidgets(
    'the core is free but the slower call\'s answer isn\'t here yet: the other shows at once, with its items',
    (tester) async {
      final [w, p] = await _atWork(tester);
      final ends = Completer<Answer>();
      unawaited(whileBusy(() => ends.future));
      await tester.pump();
      await _pick(tester, 'account-$p');
      expect(_waiting, findsNothing);
      expect(find.text('Gate code'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
      expect(Core.account, p);
      ends.complete(Answer({'ok': true}));
      await _drawn(tester);
      expect(find.text('Gate code'), findsOneWidget);
      expect(states(), {w: 'unlocked', p: 'unlocked'});
    },
  );

  testWidgets(
    'a new master password on another account waits the same way, and says so over its vault',
    (tester) async {
      final [_, p] = await _atWork(tester);
      final over = tester.element(find.byType(VaultScreen));
      // Something of this account open over its vault goes with it.
      await tester.tap(find.text('Example Mail'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditor), findsOneWidget);
      await holdCore(tester);
      AccountPasswordChanged(
        p,
        Answer({'ok': true, 'step': 'done'}),
      ).dispatch(over);
      await tester.pump();
      expectNoWait();
      expect(_waiting, findsOneWidget);
      expect(find.byType(ItemEditor, skipOffstage: false), findsNothing);
      _expectNothingOfWork(tester);
      await _letGo(tester);
      await pumpUntil(tester, find.text('Gate code'));
      expect(find.text(passwordChanged), findsOneWidget);
      expect(Core.account, p);
    },
  );

  for (final another in [false, true]) {
    testWidgets(
      'a new master password${another ? ' on another account' : ''}, then Lock while its vault waits to open: its lock screen says it changed',
      (tester) async {
        final [w, p] = await _atWork(tester);
        final over = tester.element(find.byType(VaultScreen));
        final id = another ? p : w;
        const said = '$passwordChanged Unlock with the new one.';
        await holdCore(tester);
        AccountPasswordChanged(
          id,
          Answer({'ok': true, 'step': 'done'}),
        ).dispatch(over);
        await tester.pump();
        expect(_waiting, findsOneWidget);
        await tester.tap(find.text('Lock'));
        await tester.pump();
        expectNoWait();
        expect(find.text('Unlock PassBundle'), findsOneWidget);
        await _letGo(tester);
        // The account shown and the one asked for: one and the same, or both.
        expect(states(), {w: 'locked', p: another ? 'locked' : 'unlocked'});
        if (another) {
          expect(find.text(said), findsNothing);
          await tester.tap(find.text('Switch account'));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(ValueKey('account-$p')));
          await tester.pumpAndSettle();
        }
        expect(Core.account, id);
        expect(find.text(said), findsOneWidget);
        // Said until it unlocks.
        await unlock(tester, another ? 'Gate code' : 'Example Mail');
        await tester.tap(find.text('Lock'));
        await tester.pump();
        expect(find.text('Unlock PassBundle'), findsOneWidget);
        expect(find.text(said), findsNothing);
      },
    );
  }

  testWidgets(
    'Add account opens at once; Cancel waits with a page of its own, and then the vault is back',
    (tester) async {
      final [w, _] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'add-account');
      expectNoWait();
      expect(find.text('Add an account'), findsOneWidget);
      expect(find.byType(VaultScreen, skipOffstage: false), findsNothing);
      await tester.tap(find.text('Cancel'));
      await tester.pump();
      expectNoWait();
      expect(_waiting, findsOneWidget);
      expect(find.text(goingBack), findsOneWidget);
      _expectNothingOfWork(tester);
      await _letGo(tester);
      await opened(tester, 'Example Mail');
      expect(Core.account, w);
    },
  );

  for (final (then, shows) in [
    ('another account asked for instead', 'that one shows'),
    ('Lock', 'the lock screen'),
    ('Add account again', 'an empty form'),
  ]) {
    testWidgets(
      'back from Add account, $then: $shows, and the sign-in that waited for its code is given up',
      (tester) async {
        // A server that asks for an authenticator app's code.
        final asked = <String>[];
        final server = await answering(tester, asked: asked, {
          '/identity/accounts/prelogin': (
            200,
            {'kdf': 0, 'kdfIterations': 600000},
          ),
          '/identity/connect/token': (
            400,
            {
              'error': 'invalid_grant',
              'error_description': 'Two factor required.',
              'TwoFactorProviders': ['0'],
              'TwoFactorProviders2': {'0': null},
            },
          ),
        });
        final [w, p] = await _atWork(tester);
        await _pick(tester, 'add-account');
        final step = await tester.runAsync(
          () => Core.signIn(server, 'new@example.test', 'anything at all'),
        );
        expect(step?.body['step'], 'twoFactor', reason: step?.error);
        await holdCore(tester);
        await tester.tap(find.text('Cancel'));
        await tester.pump();
        expect(find.text(goingBack), findsOneWidget);
        if (then == 'Lock') {
          await tester.tap(find.text('Lock'));
          await tester.pump();
          expectNoWait();
          expect(find.text('Unlock PassBundle'), findsOneWidget);
          await _letGo(tester);
          expect(states(), {w: 'locked', p: 'unlocked'});
        } else if (then == 'Add account again') {
          await _pick(tester, 'add-account');
          expectNoWait();
          expect(find.text('Add an account'), findsOneWidget);
          await _letGo(tester);
          expect(states(), {w: 'unlocked', p: 'unlocked'});
        } else {
          await _pick(tester, 'account-$p');
          expectNoWait();
          await _letGo(tester);
          await opened(tester, 'Gate code');
          expect(Core.account, p);
        }
        // A code now has no sign-in to finish: the server isn't even asked.
        asked.clear();
        final late = await tester.runAsync(
          () => Core.finishSignIn(0, '123456', false),
        );
        expect(late?.ok, isFalse);
        expect(asked, isEmpty);
      },
    );
  }

  testWidgets(
    'Sign out asks at once, without naming biometrics it can\'t know of',
    (tester) async {
      final [w, p] = await _atWork(tester);
      await holdCore(tester);
      await _pick(tester, 'sign-out-account');
      expectNoWait();
      expect(find.text('Sign out?'), findsOneWidget);
      expect(find.textContaining('the vault of $_work'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.text('Sign out?'), findsNothing);
      expect(find.text('Example Mail'), findsOneWidget);
      await letCoreGo(tester);
      expect(states(), {w: 'unlocked', p: 'unlocked'});
    },
  );

  testWidgets(
    'on a phone, Sign out says "if" about the fingerprint or face, and signing out says when the server is slow',
    (tester) async {
      phoneWindow(tester);
      PhoneStandIn(tester);
      openAccounts();
      declineOffer();
      await tester.pumpWidget(const PassBundleApp());
      await unlock(tester, 'Logins');
      await holdCore(tester);
      await _pick(tester, 'sign-out-account');
      expectNoWait();
      expect(
        find.textContaining('If you unlock with your fingerprint or face, '),
        findsOneWidget,
      );
      await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.byKey(const Key('signing-out')), findsOneWidget);
      await tester.pump(slowAfter);
      expect(find.text(serverIsSlow), findsOneWidget);
      expectNoWait();
      await _letGo(tester);
      await pumpUntil(tester, find.text('Unlock PassBundle'));
      expect(find.text('ana@home.example.test'), findsOneWidget);
    },
  );
}
