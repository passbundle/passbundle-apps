// The save prompt's nudge to the other account (core/src/save_nudge.rs;
// DESIGN.md in the meta repo, "Work and personal", "Nudges both ways"),
// against the real core (PB_CORE_LIB): with a work account (its
// organization has "Remove individual vault" on) and a personal one signed
// in side by side, a new login Android's autofill offers to save into the
// personal account that looks like work offers "Save it in Work instead?",
// and one into the work account that looks personal offers "Save it in
// Personal instead?". "Save in Work" opens the work account's editor,
// filled in, after its unlock if it's locked. "No" is remembered for the
// site on this device. Nothing for an unsure login, or without both kinds
// of account.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/vault.dart';

import 'support.dart';

/// The sample's organization.
const contoso = '8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b';

/// Contoso's "Remove individual vault", on, in the work account's sync.
const removeIndividualVault = <String, dynamic>{
  'id': 'p-keeps-out',
  'organizationId': contoso,
  'type': 5,
  'enabled': true,
  'data': null,
  'object': 'policy',
};

const workEmail = 'ana.lopez@example.test';
const homeEmail = 'ana@home.example.test';

void wideWindow(WidgetTester tester) {
  tester.view.physicalSize = const Size(1280, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

Future<void> unlockShown(WidgetTester tester, String shows) async {
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text(shows));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  await tester.pumpAndSettle();
}

/// The work account and the personal one, both unlocked, named Work and
/// Personal, the personal one shown; their ids, work's first. With
/// [workAccount] false, neither is a work account.
Future<List<String>> both(
  WidgetTester tester, {
  bool workAccount = true,
}) async {
  final [w, p] = openAccounts(
    workPolicies: workAccount ? [removeIndividualVault] : null,
    workOrganization: const {
      'keykeeperEmailDomains': ['contoso.example'],
    },
  );
  expect(Core().setAccountLabel('Work', null, w).ok, isTrue);
  expect(Core().setAccountLabel('Personal', null, p).ok, isTrue);
  await tester.pumpWidget(const PassBundleApp());
  await unlockShown(tester, 'Example Mail');
  await tester.tap(find.byTooltip('Accounts'));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(ValueKey('account-$p')));
  await tester.pumpAndSettle();
  await unlockShown(tester, 'Gate code');
  return [w, p];
}

/// Android's "Save to PassBundle" handing over a new sign-in, as
/// PassBundleAutofill.kt's takeSave does.
Future<void> offered(
  WidgetTester tester,
  String username,
  String uri,
) async {
  final vault = tester.state<VaultScreenState>(find.byType(VaultScreen));
  unawaited(
    vault.edit(null, {
      'name': Uri.parse(uri).host,
      'username': username,
      'password': 'not-a-real-password',
      'uri': uri,
    }),
  );
  await tester.pumpAndSettle();
  expect(find.text('New login'), findsOneWidget);
}

final nudge = find.byKey(const ValueKey('save-nudge'));

Future<void> cancel(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Cancel'));
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'a work login saved into the personal account offers Work, and Save in Work opens the work account\'s editor, filled in',
    (tester) async {
      wideWindow(tester);
      final [w, _] = await both(tester);
      await offered(
        tester,
        'billing@contoso.example',
        'https://billing.contoso.example/login',
      );
      expect(nudge, findsOneWidget);
      expect(
        find.text('This looks like a work login. Save it in Work instead?'),
        findsOneWidget,
      );
      // The other account's email, under the line.
      expect(
        find.descendant(of: nudge, matching: find.text(workEmail)),
        findsOneWidget,
      );
      await tester.tap(find.text('Save in Work'));
      await pumpUntil(tester, find.text('New login'));
      await tester.pumpAndSettle();
      expect(Core.account, w);
      expect(find.text('billing@contoso.example'), findsOneWidget);
      // It belongs there: nothing more to offer.
      expect(nudge, findsNothing);
    },
  );

  testWidgets(
    'a personal login saved into the work account offers Personal',
    (tester) async {
      wideWindow(tester);
      final [w, _] = await both(tester);
      await tester.tap(find.byTooltip('Accounts'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(ValueKey('account-$w')));
      await tester.pumpAndSettle();
      await offered(tester, 'ana.home@gmail.com', 'https://www.netflix.com/');
      expect(
        find.text(
          'This looks like a personal login. Save it in Personal instead?',
        ),
        findsOneWidget,
      );
      expect(find.text('Save in Personal'), findsOneWidget);
      expect(
        find.descendant(of: nudge, matching: find.text(homeEmail)),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'No is remembered for the site, and the prompt still saves where it was going',
    (tester) async {
      wideWindow(tester);
      await both(tester);
      await offered(
        tester,
        'billing@contoso.example',
        'https://www.billing.contoso.example/',
      );
      await tester.tap(find.descendant(of: nudge, matching: find.text('No')));
      await tester.pumpAndSettle();
      expect(nudge, findsNothing);
      // The editor stays, with Save.
      expect(find.text('New login'), findsOneWidget);
      expect(find.text('Save'), findsOneWidget);
      await cancel(tester);
      // The same site again, without its "www.": nothing.
      await offered(
        tester,
        'billing@contoso.example',
        'https://billing.contoso.example/other',
      );
      expect(nudge, findsNothing);
      await cancel(tester);
      // Another site still asks.
      await offered(
        tester,
        'billing@contoso.example',
        'https://portal.contoso.example/',
      );
      expect(nudge, findsOneWidget);
    },
  );

  testWidgets('an unsure login offers nothing', (tester) async {
    wideWindow(tester);
    await both(tester);
    await offered(tester, 'someone-else-42', 'https://forum.example.org/');
    expect(nudge, findsNothing);
  });

  testWidgets('without a work account beside a personal one, nothing', (
    tester,
  ) async {
    wideWindow(tester);
    await both(tester, workAccount: false);
    await offered(
      tester,
      'billing@contoso.example',
      'https://billing.contoso.example/login',
    );
    expect(nudge, findsNothing);
  });

  testWidgets(
    'with the work account locked, Save in Work asks to unlock it, then opens its editor',
    (tester) async {
      wideWindow(tester);
      final [w, _] = await both(tester);
      Core().lock(w);
      await offered(
        tester,
        'billing@contoso.example',
        'https://billing.contoso.example/login',
      );
      // It knows the locked account is work from its kept sync.
      expect(nudge, findsOneWidget);
      await tester.tap(find.text('Save in Work'));
      await tester.pumpAndSettle();
      expect(Core.account, w);
      expect(find.text('Unlock'), findsOneWidget);
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('New login'));
      await tester.pumpAndSettle();
      expect(find.text('billing@contoso.example'), findsOneWidget);
    },
  );
}
