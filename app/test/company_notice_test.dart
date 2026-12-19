// Saying plainly what's the company's (company_notice.dart,
// core/src/company_notice.rs; DESIGN.md in the meta repo, "Work and
// personal", "Saying plainly what's the company's"), against the real core
// (PB_CORE_LIB): with Contoso's "Remove individual vault" on, the first
// unlock says, with "OK", that Contoso's admins (and its MSP's staff, for an
// MSP's client) can see everything in the work account; it isn't said
// again, after a restart either. The person's own folder has the line at
// its top, on a computer and a phone. Nothing without the policy.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/company_notice.dart';
import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';

import 'launch_fixes_test.dart' show computer, phone, setSize;
import 'support.dart';

/// The sample's organization, and its shared folder IT.
const contoso = '8f9a7c1e-3b2d-4e5f-9a8b-7c6d5e4f3a2b';
const it = '2c3d4e5f-6071-4829-9ab0-c1d2e3f40516';

const own =
    'Admins at Contoso can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which Contoso can never see.';
const msp =
    'Admins at Contoso and staff at Fabrikam IT can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which neither can ever see.';

const removeIndividualVault = <String, dynamic>{
  'id': 'p-keeps-out',
  'organizationId': contoso,
  'type': 5,
  'enabled': true,
  'data': null,
  'object': 'policy',
};

/// The sample's profile with the person a member of Contoso, its MSP's
/// name as the server sends it.
Map<String, dynamic> member({String? mspName}) {
  final sync =
      jsonDecode(File('test/sample/sync.json').readAsStringSync())
          as Map<String, dynamic>;
  final organizations = ((sync['profile'] as Map)['organizations'] as List)
      .cast<Map<String, dynamic>>();
  return {
    'organizations': [
      for (final o in organizations)
        {...o, 'type': 2, 'keykeeperMspName': mspName},
    ],
  };
}

final notice = find.byKey(const ValueKey('company-notice'));
final line = find.byKey(const ValueKey('company-line'));

/// The sample, IT the person's own folder, with Contoso's policy on or
/// off; the notice on, as it is outside the tests. Its folder.
String open({bool policy = true, String? mspName}) {
  final dir = openSample(
    policies: policy ? [removeIndividualVault] : const [],
    profile: member(mspName: mspName),
    changed: {
      it: {'type': 1, 'defaultUserCollectionEmail': null},
    },
  );
  companyNoticeShows = true;
  return dir;
}

Future<void> unlock(WidgetTester tester) async {
  await tester.pumpWidget(const PassBundleApp());
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Example Mail'));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'the first unlock says what Contoso\'s admins can see, once, and not again after a restart',
    (tester) async {
      setSize(tester, computer);
      final dir = open();
      await unlock(tester);
      expect(notice, findsOneWidget);
      expect(find.text(own), findsOneWidget);
      await tester.tap(find.text('OK'));
      await tester.pumpAndSettle();
      expect(notice, findsNothing);

      // Opened again, as after a restart, and unlocked: nothing to say.
      await tester.pumpWidget(const SizedBox());
      Core().openAt(dir);
      machineDoesntLock(false);
      companyNoticeShows = true;
      await unlock(tester);
      expect(notice, findsNothing);
    },
  );

  testWidgets('an MSP\'s client names its MSP', (tester) async {
    setSize(tester, computer);
    open(mspName: 'Fabrikam IT');
    await unlock(tester);
    expect(notice, findsOneWidget);
    expect(find.text(msp), findsOneWidget);
  });

  testWidgets(
    'on a computer, the person\'s own folder has the line at its top',
    (tester) async {
      setSize(tester, computer);
      open(mspName: 'Fabrikam IT');
      await unlock(tester);
      await tester.tap(find.text('OK'));
      await tester.pumpAndSettle();
      expect(line, findsNothing);
      await tester.tap(find.text('IT').first);
      await tester.pumpAndSettle();
      expect(line, findsOneWidget);
      expect(tester.widget<Text>(line).data, msp);
      // Not on the rest of the vault.
      await tester.tap(find.text('Contoso').first);
      await tester.pumpAndSettle();
      expect(line, findsNothing);
    },
  );

  testWidgets('on a phone, the person\'s own folder has the line at its top', (
    tester,
  ) async {
    setSize(tester, phone);
    open();
    await unlock(tester);
    await tester.tap(find.text('OK'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('IT'),
      100,
      scrollable: vaultScroll,
    );
    await tester.tap(find.text('IT'));
    await tester.pumpAndSettle();
    expect(line, findsOneWidget);
    expect(tester.widget<Text>(line).data, own);
  });

  testWidgets(
    'without "Remove individual vault", no notice and no line',
    (tester) async {
      setSize(tester, computer);
      open(policy: false);
      await unlock(tester);
      expect(notice, findsNothing);
      await tester.tap(find.text('IT').first);
      await tester.pumpAndSettle();
      expect(line, findsNothing);
    },
  );
}
