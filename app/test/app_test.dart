// The app against the real core (PB_CORE_LIB): signing in with nothing kept,
// unlocking the sample vault kept on this device, browsing, search, revealing,
// the editor, and locking.
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/editor.dart';
import 'package:passbundle/glyphs.dart';
import 'package:passbundle/icons.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/new_item.dart';
import 'package:passbundle/vault.dart';
import 'package:passbundle/widgets.dart';
import 'package:passbundle/window_chrome.dart';

import 'support.dart';

void setSize(WidgetTester tester, Size size) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'with nothing kept, it asks to sign in, and says under the server field when it can\'t be reached',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openEmpty();
      await tester.pumpWidget(const PassBundleApp());
      expect(find.text('Sign in to PassBundle'), findsOneWidget);
      // PassBundle's own server unless someone hosts their own.
      expect(find.widgetWithText(TextField, 'Server'), findsNothing);
      await tester.tap(find.text('Self-hosted?'));
      await tester.pump();
      await tester.enterText(
        find.widgetWithText(TextField, 'Server'),
        'http://127.0.0.1:9',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Email'),
        'ana@example.test',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        'anything',
      );
      await tester.tap(find.text('Sign in'));
      // Under the server field, which is what's wrong, with what to do: never
      // under the master password, nor the OS's words.
      final unreached = find.descendant(
        of: find.byKey(const ValueKey('server')),
        matching: find.text(
          'PassBundle couldn\'t connect to 127.0.0.1:9. Check that this device is online, then try again.',
        ),
      );
      await pumpUntil(tester, unreached);
      expect(find.textContaining('os error'), findsNothing);
      expect(find.textContaining('Connection refused'), findsNothing);
      // The field doesn't keep the master password.
      expect(find.text('anything'), findsNothing);

      await tester.enterText(
        find.widgetWithText(TextField, 'Server'),
        'http://vault.example.test',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        'anything',
      );
      await tester.tap(find.text('Sign in'));
      await pumpUntil(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('server')),
          matching: find.textContaining('starts with https://'),
        ),
      );
    },
  );

  testWidgets(
    'making an account checks the master password here, then goes to the server it would sign in to',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openEmpty();
      await tester.pumpWidget(const PassBundleApp());
      await tester.tap(find.text('Create account'));
      await tester.pump();
      expect(find.text('Create a PassBundle account'), findsOneWidget);
      await tester.tap(find.text('Self-hosted?'));
      await tester.pump();
      await tester.enterText(
        find.widgetWithText(TextField, 'Server'),
        'http://127.0.0.1:9',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Email'),
        'ana@example.test',
      );
      Future<void> passwords(String one, String two, [String hint = '']) async {
        await tester.enterText(
          find.widgetWithText(TextField, 'Master password'),
          one,
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Master password again'),
          two,
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Hint (optional)'),
          hint,
        );
        // The form, with its guide, is taller than the window: scrolled to.
        await tester.ensureVisible(
          find.widgetWithText(FilledButton, 'Create account'),
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Create account'));
        await tester.pump();
      }

      await passwords('too short', 'too short');
      expect(find.text('Use at least 15 characters.'), findsOneWidget);
      await passwords('correct horse battery', 'correct horse battery!');
      expect(
        find.text('The two master passwords don\'t match.'),
        findsOneWidget,
      );
      await passwords(
        'correct horse battery',
        'correct horse battery',
        'it\'s Correct Horse Battery',
      );
      expect(
        find.text('The hint can\'t give away your master password.'),
        findsOneWidget,
      );
      // Right: the core checks the server first, which can't be reached,
      // and says so under its field.
      await passwords('correct horse battery', 'correct horse battery');
      await pumpUntil(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('server')),
          matching: find.textContaining('couldn\'t connect to 127.0.0.1:9'),
        ),
      );
      // The fields don't keep the master password.
      expect(find.text('correct horse battery'), findsNothing);

      await tester.ensureVisible(find.text('I have an account: sign in'));
      await tester.tap(find.text('I have an account: sign in'));
      await tester.pump();
      expect(find.text('Sign in to PassBundle'), findsOneWidget);
    },
  );

  testWidgets(
    'signing in asks for a server only for someone hosting their own',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openEmpty();
      await tester.pumpWidget(const PassBundleApp());
      expect(find.text('Sign in to PassBundle'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'Server'), findsNothing);
      expect(find.widgetWithText(TextField, 'Email'), findsOneWidget);
      await tester.tap(find.text('Self-hosted?'));
      await tester.pump();
      expect(find.widgetWithText(TextField, 'Server'), findsOneWidget);
      await tester.tap(find.text('Use PassBundle\'s server'));
      await tester.pump();
      expect(find.widgetWithText(TextField, 'Server'), findsNothing);
      // No organization set one by policy on this machine.
      expect(find.textContaining('Your organization\'s server'), findsNothing);
    },
  );

  testWidgets(
    'the kept vault unlocks, browses, searches, reveals, edits, and locks',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.text('ana.lopez@example.test'), findsOneWidget);

      await tester.enterText(find.byType(TextField), 'not the password');
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('That master password isn\'t right.'));

      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      // No refresh token kept here, so syncing asks to sign in again; the vault stays open.
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      for (final name in [
        'Example Mail',
        'Gate code',
        'Office Wi-Fi',
        'Personal',
        'Contoso',
      ]) {
        expect(find.text(name), findsWidgets);
      }

      await tester.enterText(
        find.widgetWithText(TextField, 'Search items'),
        'backup',
      );
      await tester.pump();
      expect(find.text('Example Mail'), findsNothing);
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      expect(find.text('backup@example.test'), findsWidgets);
      // The password stays in the core until revealed.
      expect(find.text('not-a-real-password-3'), findsNothing);
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.text('not-a-real-password-3'), findsOneWidget);
      expect(find.textContaining(RegExp(r'^\d{3} \d{3}$')), findsOneWidget);

      // The editor opens with the item's values; saving without a server says so.
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(find.text('Edit login'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'Backup service'), findsOneWidget);
      // The generator: a password, then a passphrase, which it remembers.
      await tester.tap(find.byTooltip('Generate a password'));
      await tester.pumpAndSettle();
      String generated() => generatedText(tester);
      expect(generated(), hasLength(20));
      await tester.tap(find.text('0-9'));
      await tester.pumpAndSettle();
      expect(generated(), hasLength(20));
      expect(generated(), isNot(matches(RegExp(r'\d'))));
      await tester.tap(find.text('Passphrase'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(TextField, 'Between words'),
        ' ',
      );
      await tester.tap(find.text('Capitalize'));
      await tester.pumpAndSettle();
      final passphrase = generated();
      expect(passphrase.split(' '), hasLength(6));
      expect(passphrase, matches(RegExp(r'^([A-Z][a-z-]+ ){5}[A-Z][a-z-]+$')));
      await tester.tap(find.text('Use this passphrase'));
      await tester.pumpAndSettle();
      expect(find.text('Generator'), findsNothing);
      expect(find.widgetWithText(TextField, passphrase), findsOneWidget);
      await tester.tap(find.byTooltip('Generate a password'));
      await tester.pumpAndSettle();
      expect(find.text('Use this passphrase'), findsOneWidget);
      expect(generated().split(' '), hasLength(6));
      await tester.tap(find.text('Cancel').last);
      await tester.pumpAndSettle();
      expect(find.widgetWithText(TextField, passphrase), findsOneWidget);

      await tester.tap(find.text('Save'));
      await pumpUntil(
        tester,
        find.text('You\'ve been signed out. Sign in again.'),
      );
      // Not saved, so closing asks before it throws the new password away.
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
      expect(find.text('Discard your changes?'), findsOneWidget);
      await tester.tap(find.text('Discard'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Lock'));
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
      expect(find.text('Backup service'), findsNothing);
    },
  );

  testWidgets(
    'the generator holds to an organization\'s Password generator policy',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample(
        policies: [
          {
            'id': 'p-generator',
            'organizationId': 'o',
            'type': 2,
            'enabled': true,
            'data': {
              'overridePasswordType': 'passphrase',
              'minNumberWords': 8,
              'capitalize': true,
            },
            'object': 'policy',
          },
        ],
      );
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      // Syncing finishes (it asks to sign in again) before anything settles.
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Generate a password'));
      await tester.pumpAndSettle();
      expect(
        find.text('Your organization sets some of these.'),
        findsOneWidget,
      );
      // A passphrase only, of at least 8 capitalized words.
      expect(find.text('Use this passphrase'), findsOneWidget);
      await tester.tap(
        find.descendant(
          of: find.byType(SegmentedButton<String>),
          matching: find.text('Password'),
        ),
        warnIfMissed: false,
      );
      await tester.pumpAndSettle();
      expect(find.text('Use this passphrase'), findsOneWidget);
      await tester.enterText(
        find.widgetWithText(TextField, 'Between words'),
        ' ',
      );
      await tester.pumpAndSettle();
      final made = generatedText(tester);
      expect(made.split(' '), hasLength(8));
      expect(made, matches(RegExp(r'^([A-Z][a-z-]+ ){7}[A-Z][a-z-]+$')));
      // The generator's count, not the one-time code's seconds behind it.
      expect(
        tester.widget<Text>(find.byKey(const Key('Words count'))).data,
        '8',
      );
      final capitalize = tester.widget<SwitchListTile>(
        find.widgetWithText(SwitchListTile, 'Capitalize'),
      );
      expect(capitalize.value, isTrue);
      expect(capitalize.onChanged, isNull);
      await tester.tap(find.text('Cancel').last);
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'a card and an identity show their details, with their secrets hidden until revealed, and the editor has them',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Everyday card'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      // Lists show a card by its brand and last 4 digits.
      expect(find.text('Visa, *1111'), findsOneWidget);

      await tester.tap(find.text('Everyday card'));
      await tester.pump();
      expect(find.text('Ana Lopez'), findsOneWidget);
      expect(find.text('Visa'), findsOneWidget);
      expect(find.text('07/2029'), findsOneWidget);
      expect(find.text('4111111111111111'), findsNothing);
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.text('4111111111111111'), findsOneWidget);
      expect(find.text('123'), findsNothing);
      // The editor has its details, the secrets hidden until shown.
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(TextField, 'Ana Lopez'), findsOneWidget);
      expect(find.widgetWithText(TextField, '2029'), findsOneWidget);
      expect(
        find.widgetWithText(TextField, '4111111111111111'),
        findsOneWidget,
      );
      expect(find.text('Visa'), findsWidgets);
      expect(find.text('07'), findsOneWidget);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Ana at home'));
      await tester.pump();
      expect(find.text('Ms Ana María López'), findsWidgets);
      expect(find.text('ana.lopez@example.test'), findsWidgets);
      expect(
        find.text('1 Example Street\nApartment 2\nSpringfield, IL 62701\nUS'),
        findsOneWidget,
      );
      expect(find.text('123-45-6789'), findsNothing);
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.text('123-45-6789'), findsOneWidget);
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(TextField, 'María'), findsOneWidget);
      for (final value in ['Springfield', 'X0000000']) {
        await tester.dragUntilVisible(
          find.widgetWithText(TextField, value),
          find.byType(ListView).last,
          const Offset(0, -200),
        );
        expect(find.widgetWithText(TextField, value), findsOneWidget);
      }
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'an item that asks for the master password again shows nothing secret until it\'s given',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      // "Backup service", as the web vault sets it.
      openSample(asking: {'5f607182-93a4-4b52-cde3-f40516273849'});
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Backup service'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      expect(
        find.text('This item asks for your master password.'),
        findsOneWidget,
      );
      expect(find.byTooltip('Reveal'), findsNothing);
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsNothing);

      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        'not the password',
      );
      await tester.tap(find.text('Continue'));
      await pumpUntil(tester, find.text('That master password isn\'t right.'));
      expect(find.byTooltip('Reveal'), findsNothing);

      await tester.enterText(
        find.widgetWithText(TextField, 'Master password'),
        samplePassword,
      );
      await tester.tap(find.text('Continue'));
      await pumpUntil(tester, find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.text('not-a-real-password-3'), findsOneWidget);

      // Other items don't ask.
      await tester.tap(find.text('Example Mail'));
      await tester.pump();
      expect(find.byTooltip('Reveal'), findsWidgets);
    },
  );

  testWidgets(
    'an SSH key shows its public key and fingerprint, and its private key once revealed',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Build server'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.text('Build server'));
      await tester.pump();
      expect(find.textContaining('ssh-ed25519 '), findsOneWidget);
      expect(find.textContaining('SHA256:'), findsWidgets);
      expect(find.textContaining('PRIVATE KEY'), findsNothing);
      await tester.tap(find.byTooltip('Reveal').first);
      await tester.pump();
      expect(find.textContaining('BEGIN OPENSSH PRIVATE KEY'), findsOneWidget);
      // The web vault edits SSH keys.
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsNothing);
    },
  );

  testWidgets('a login shows its passkey: who it\'s for, never its key', (
    tester,
  ) async {
    setSize(tester, const Size(1280, 800));
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Backup service'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
    await tester.tap(find.text('Backup service'));
    await tester.pump();
    expect(find.text('Passkey'), findsOneWidget);
    // Made at 18:00 UTC: the 20th, or the 21st east of UTC+6.
    expect(
      find.textContaining(
        RegExp(r'^For Backup Service · created October 2[01], 2026$'),
      ),
      findsOneWidget,
    );
    // A login without one shows none.
    await tester.tap(find.text('Example Mail'));
    await tester.pump();
    expect(find.text('Passkey'), findsNothing);
  });

  testWidgets(
    'an item lists its attachments, and saving one needs the server',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.text('Example Mail'));
      await tester.pump();
      expect(find.text('recovery-codes.txt · 36 bytes'), findsOneWidget);
      // The sample has no server: downloading it says so.
      await tester.tap(find.byTooltip('Save recovery-codes.txt'));
      await pumpUntil(
        tester,
        find.text('You\'ve been signed out. Sign in again.'),
      );
    },
  );

  testWidgets(
    'folders are made, renamed, and deleted from the sidebar, which needs the server',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );

      // A new folder needs a name.
      await tester.tap(find.byTooltip('New folder'));
      await tester.pumpAndSettle();
      final save = find.widgetWithText(FilledButton, 'Save');
      expect(tester.widget<FilledButton>(save).onPressed, isNull);
      await tester.enterText(find.widgetWithText(TextField, 'Name'), '  ');
      await tester.pump();
      expect(tester.widget<FilledButton>(save).onPressed, isNull);
      await tester.enterText(find.widgetWithText(TextField, 'Name'), 'Bills');
      await tester.pump();
      // The sample has no server: making it says so.
      await tester.tap(save);
      await pumpUntil(
        tester,
        find.text('You\'ve been signed out. Sign in again.'),
      );
      // The dialog closes; no folder was made.
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.text('Bills'), findsNothing);

      // Renaming starts from its name.
      await tester.tap(find.byTooltip('More for Personal'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Rename'));
      await tester.pumpAndSettle();
      expect(find.text('Rename folder'), findsOneWidget);
      expect(
        tester
            .widget<TextField>(find.widgetWithText(TextField, 'Name'))
            .controller!
            .text,
        'Personal',
      );
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      // Deleting asks first, and says its items stay.
      await tester.tap(find.byTooltip('More for Personal'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();
      expect(find.text('Delete the Personal folder?'), findsOneWidget);
      expect(
        find.text('Its items stay in Personal, in no folder.'),
        findsOneWidget,
      );
      await tester.tap(find.text('Delete folder'));
      await pumpUntil(
        tester,
        find.text('You\'ve been signed out. Sign in again.'),
      );
      expect(find.byTooltip('More for Personal'), findsOneWidget);
    },
  );

  Future<void> unlockOnComputer(
    WidgetTester tester, {
    Map<String, Map<String, dynamic>> changed = const {},
    Size size = const Size(1280, 800),
  }) async {
    setSize(tester, size);
    openSample(changed: changed);
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Example Mail'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
  }

  /// The sample's organization item and its shared folder (the core's vectors).
  const officeWifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';
  const it = '2c3d4e5f-6071-4829-9ab0-c1d2e3f40516';

  testWidgets(
    'the menu\'s folders are Personal\'s, then each organization\'s shared folders, each with its count, and each shows its items',
    (tester) async {
      // Tall enough for the whole menu.
      await unlockOnComputer(tester, size: const Size(1280, 1100));
      final menu = find.byType(Sidebar);
      Finder entry(String label) =>
          find.descendant(of: menu, matching: find.text(label));
      // In order: Personal, its folder (called Personal too), No folder,
      // then Contoso and its IT.
      double top(Finder f) => tester.getTopLeft(f).dy;
      final personal = entry('Personal');
      expect(personal, findsNWidgets(2));
      expect(top(personal.first), lessThan(top(personal.last)));
      expect(top(personal.last), lessThan(top(entry('No folder'))));
      expect(top(entry('No folder')), lessThan(top(entry('Contoso'))));
      expect(top(entry('Contoso')), lessThan(top(entry('IT'))));
      // A folder sits a step in from its owner.
      expect(
        tester.getTopLeft(personal.last).dx,
        greaterThan(tester.getTopLeft(personal.first).dx),
      );

      Future<void> pick(Finder f) async {
        await tester.ensureVisible(f);
        await tester.pumpAndSettle();
        await tester.tap(f);
        await tester.pump();
      }

      await pick(entry('IT'));
      expect(find.text('Office Wi-Fi'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
      await pick(entry('No folder'));
      expect(find.text('Gate code'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
      expect(find.text('Office Wi-Fi'), findsNothing);
      await pick(personal.first);
      expect(find.text('Example Mail'), findsOneWidget);
      expect(find.text('Office Wi-Fi'), findsNothing);
      // Where each item is, beside it in the list.
      await pick(entry('All items'));
      expect(find.widgetWithText(WhereBadge, 'IT'), findsOneWidget);
    },
  );

  /// IT's icon and color as the web vault writes them, encrypted with the
  /// sample's organization key (`{"icon":"bank","tone":"emerald"}`; the
  /// core's vectors.rs opens the same string).
  const bankLook =
      '2.8PHy8/T19vf4+fr7/P3+/w==|7B2Xuy93y0k1VHyOmkaIZFJ1l+9fFGvVYvutgOtS52GmO5NUPQdukvfgtk97QTqs|+kucnDW/LO2A98uZpe97d1zs6+5fwou5+ex2ANjDLmo=';

  /// The menu's tiles in a bank's glyph, and the plain shared folder glyphs.
  Finder bankTiles(Finder within) => find.descendant(
    of: within,
    matching: find.byWidgetPredicate(
      (w) => w is JewelTile && w.jewel.glyph == Glyphs.bank,
    ),
  );
  Finder plainSharedFolders(Finder within) => find.descendant(
    of: within,
    matching: find.byWidgetPredicate(
      (w) => w is Glyph && w.data == Glyphs.sharedFolder,
    ),
  );

  testWidgets(
    'a shared folder with its own icon and color shows them as its tile in the menu',
    (tester) async {
      await unlockOnComputer(
        tester,
        size: const Size(1280, 1100),
        changed: {
          it: {'keykeeperLook': bankLook},
        },
      );
      final menu = find.byType(Sidebar);
      final tile = bankTiles(menu);
      expect(tile, findsOneWidget);
      final jewel = tester.widget<JewelTile>(tile).jewel;
      expect(jewel.light, const Color(0xFF0E7A47));
      expect(jewel.dark, const Color(0xFF6FDBA0));
      expect(plainSharedFolders(menu), findsNothing);
      // On IT's entry, which still shows IT's items.
      final row = find.ancestor(of: tile, matching: find.byType(InkWell)).first;
      expect(find.descendant(of: row, matching: find.text('IT')), findsOneWidget);
      await tester.tap(row);
      await tester.pump();
      expect(find.text('Office Wi-Fi'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
    },
  );

  testWidgets(
    'a shared folder keeps its plain glyph until it has a look that opens',
    (tester) async {
      // One that doesn't open with the organization's key.
      await unlockOnComputer(
        tester,
        size: const Size(1280, 1100),
        changed: {
          it: {
            'keykeeperLook':
                '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          },
        },
      );
      final menu = find.byType(Sidebar);
      expect(bankTiles(menu), findsNothing);
      expect(plainSharedFolders(menu), findsOneWidget);
      final row = find
          .ancestor(of: plainSharedFolders(menu), matching: find.byType(InkWell))
          .first;
      expect(find.descendant(of: row, matching: find.text('IT')), findsOneWidget);
    },
  );

  testWidgets(
    'an item whose shared folder hides passwords shows none of its secrets, and offers no edit or trash',
    (tester) async {
      await unlockOnComputer(
        tester,
        changed: {
          officeWifi: {
            'edit': false,
            'viewPassword': false,
            'permissions': {'delete': false, 'restore': false},
          },
          it: {'readOnly': true, 'hidePasswords': true},
        },
      );
      await tester.tap(find.text('Office Wi-Fi'));
      await tester.pump();
      expect(
        find.text('Your organization hides this item\'s passwords from you.'),
        findsOneWidget,
      );
      expect(find.byTooltip('Reveal'), findsNothing);
      expect(find.byTooltip('Copy password'), findsNothing);
      expect(find.byTooltip('Copy username'), findsOneWidget);
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsNothing);
      expect(find.byTooltip('Move to trash'), findsNothing);
      // The person's own items are as ever.
      await tester.tap(find.text('Example Mail'));
      await tester.pump();
      expect(find.byTooltip('Reveal'), findsWidgets);
      expect(find.widgetWithText(OutlinedButton, 'Edit'), findsOneWidget);
      expect(find.byTooltip('Move to trash'), findsOneWidget);
    },
  );

  testWidgets(
    'New item offers the main kinds, then templates, and a template\'s editor starts with its fields',
    (tester) async {
      await unlockOnComputer(tester);
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      expect(find.text('What are you saving?'), findsOneWidget);
      // A note is a note, as the menu's Notes say.
      for (final kind in ['Login', 'Note', 'Card', 'Identity']) {
        expect(find.text(kind), findsOneWidget);
      }
      expect(find.text('Wi-Fi network'), findsNothing);
      await tester.tap(find.text('More categories'));
      await tester.pumpAndSettle();
      for (final t in ['API key', 'Server', 'Domain', 'Software license']) {
        expect(find.text(t), findsOneWidget);
      }
      await tester.enterText(
        find.widgetWithText(TextField, 'Find a category'),
        'wi-fi',
      );
      await tester.pumpAndSettle();
      expect(find.text('Server'), findsNothing);
      await tester.tap(find.text('Wi-Fi network'));
      await tester.pumpAndSettle();
      expect(find.text('New Wi-Fi network'), findsOneWidget);
      for (final field in ['Network name', 'Password', 'Security type']) {
        expect(find.widgetWithText(TextField, field), findsOneWidget);
      }
      // A note: no username or websites.
      expect(find.widgetWithText(TextField, 'Username'), findsNothing);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();

      // A domain's yes-or-no field is a switch.
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('More categories'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Domain'));
      await tester.pumpAndSettle();
      expect(find.text('New domain'), findsOneWidget);
      expect(find.widgetWithText(SwitchListTile, 'Auto-renew'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'Username'), findsOneWidget);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'the editor\'s Folder picker groups places by owner, and an item stays with its owner',
    (tester) async {
      await unlockOnComputer(tester);
      Future<List<String>> choices() async {
        // Far down a login's editor, past what the list has built yet.
        final picker = find.byKey(const ValueKey('folder-picker'));
        await tester.scrollUntilVisible(
          picker,
          200,
          scrollable: find
              .descendant(
                of: find.byType(ItemEditor),
                matching: find.byType(Scrollable),
              )
              .first,
        );
        await tester.ensureVisible(picker);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('folder-picker')));
        await tester.pumpAndSettle();
        final shown = find
            .descendant(
              of: find.byType(Scrollable).last,
              matching: find.byType(Text),
            )
            .evaluate()
            .map((e) => (e.widget as Text).data!)
            .toList();
        await tester.tapAt(const Offset(5, 5));
        await tester.pumpAndSettle();
        return shown;
      }

      // A new item may go to Personal's folders or the organization's.
      await tester.tap(find.text('New'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Login'));
      await tester.pumpAndSettle();
      expect(await choices(), [
        'Personal',
        'No folder',
        'Personal',
        'Contoso',
        'IT',
      ]);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();

      // The organization's item: its own shared folders only.
      await tester.tap(find.text('Office Wi-Fi'));
      await tester.pump();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(await choices(), ['Contoso', 'IT']);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();

      // A person's own item: Personal's.
      await tester.tap(find.text('Example Mail'));
      await tester.pump();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Edit'));
      await tester.pumpAndSettle();
      expect(await choices(), ['Personal', 'No folder', 'Personal']);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'an item favorites from its page, a login says how strong its password is and when it changed, opens its website, and has its version history',
    (tester) async {
      await unlockOnComputer(tester);
      await tester.tap(find.text('Example Mail'));
      await tester.pump();
      expect(find.textContaining('Password strong'), findsOneWidget);
      expect(
        find.textContaining(RegExp(r'^Changed \w+ \d+, \d{4}')),
        findsOneWidget,
      );
      expect(find.byTooltip('Open website'), findsOneWidget);
      // A favorite: the star takes it off, which needs the server.
      await tester.tap(find.byTooltip('Remove from favorites'));
      await pumpUntil(
        tester,
        find.text('You\'ve been signed out. Sign in again.'),
      );
      await tester.tap(find.text('Backup service'));
      await tester.pump();
      expect(find.byTooltip('Add to favorites'), findsOneWidget);
      // Its history is the server's to send.
      await tester.ensureVisible(find.text('Version history'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Version history'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to see its history'),
      );
      await tester.tap(find.byTooltip('Close'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets('Health lists what to fix, and the menu has the generator', (
    tester,
  ) async {
    await unlockOnComputer(tester, size: const Size(1280, 1100));
    final menu = find.byType(Sidebar);
    await tester.tap(find.descendant(of: menu, matching: find.text('Health')));
    await tester.pump();
    // The sample's passwords are strong, each used once: it says so.
    expect(
      find.text('Nothing to fix: no weak, reused, or unsecured passwords.'),
      findsOneWidget,
    );
    await tester.tap(
      find.descendant(of: menu, matching: find.text('Generator')),
    );
    await tester.pumpAndSettle();
    expect(find.text('Copy password'), findsOneWidget);
    await tester.tap(find.text('Copy password'));
    await tester.pump();
    // Copied through the core, which clears it in 30 seconds; a computer
    // with no clipboard (CI's Linux, with no display) says it couldn't.
    expect(
      find.textContaining(
        Platform.isLinux
            ? RegExp('clears in 30 seconds|clipboard')
            : RegExp('It clears in 30 seconds'),
      ),
      findsWidgets,
    );
    await tester.tap(find.byTooltip('Close'));
    await tester.pumpAndSettle();
  });

  /// A PNG whose header says it's [side] pixels a side, with no picture in
  /// it: enough for a header to be read, and no more.
  Uint8List pngClaiming(int side) {
    int crc(List<int> bytes) {
      var c = 0xFFFFFFFF;
      for (final b in bytes) {
        c ^= b;
        for (var k = 0; k < 8; k++) {
          c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        }
      }
      return c ^ 0xFFFFFFFF;
    }

    List<int> be32(int v) => [
      v >> 24 & 255,
      v >> 16 & 255,
      v >> 8 & 255,
      v & 255,
    ];
    List<int> chunk(String kind, List<int> data) {
      final body = [...kind.codeUnits, ...data];
      return [...be32(data.length), ...body, ...be32(crc(body))];
    }

    return Uint8List.fromList([
      0x89,
      0x50,
      0x4E,
      0x47,
      0x0D,
      0x0A,
      0x1A,
      0x0A,
      ...chunk('IHDR', [...be32(side), ...be32(side), 1, 0, 0, 0, 0]),
      ...chunk('IDAT', ZLibEncoder().convert([0])),
      ...chunk('IEND', const []),
    ]);
  }

  testWidgets(
    'an icon is drawn no larger than a tile needs, and one that says it\'s larger than an icon isn\'t drawn',
    (tester) async {
      final icon = File('linux/icons/com.passbundle.app.png').readAsBytesSync();
      final drawn = await tester.runAsync(() => SiteIcons.draw(icon));
      expect(drawn!.width, SiteIcons.drawn);
      // 12000 by 12000 pixels would take 576 MB drawn.
      expect(
        await tester.runAsync(() => SiteIcons.draw(pngClaiming(12000))),
        isNull,
      );
      expect(
        await tester.runAsync(() => SiteIcons.draw(pngClaiming(257))),
        isNull,
      );
      final svg = Uint8List.fromList(
        '<svg xmlns="http://www.w3.org/2000/svg"/>'.codeUnits,
      );
      expect(await tester.runAsync(() => SiteIcons.draw(svg)), isNull);
    },
  );

  testWidgets(
    'a login shows its website\'s icon, kept in memory only, until Settings turns icons off',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      final dir = openSample();
      // What the server's icon service sends (core/src/icons.rs): Example
      // Mail's icon, and, for Backup service, one far larger than an icon.
      Core().testIcons({
        'mail.example.test': File('linux/icons/com.passbundle.app.png')
            .readAsBytesSync(),
        'backup.example.test': pngClaiming(12000),
      });
      showIcons(true);
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      await pumpUntil(tester, find.byType(RawImage));
      // Example Mail's, drawn in place of its letter; Backup service keeps
      // its letter.
      expect(find.byType(RawImage), findsOneWidget);
      expect(find.text('E'), findsNothing);
      expect(find.text('B'), findsOneWidget);
      await tester.tap(find.byTooltip('Settings'));
      await tester.pump();
      await pumpUntil(tester, find.byKey(const ValueKey('show-icons')));
      // Under the account, which Settings has first.
      await tester.ensureVisible(find.byKey(const ValueKey('show-icons')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('show-icons')));
      await tester.pump();
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      expect(find.byType(RawImage), findsNothing);
      // Nothing of them was written to the device.
      expect(Directory('$dir/icons').existsSync(), isFalse);
    },
  );

  testWidgets(
    'on a Mac or Windows, PassBundle stays out of screenshots until Settings allows them',
    (tester) async {
      setSize(tester, const Size(1280, 800));
      final dir = openSample();
      final told = <Object?>[];
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(WindowFrameKeeper.channel, (
        call,
      ) async {
        if (call.method == 'capture') told.add(call.arguments);
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(WindowFrameKeeper.channel, null),
      );
      expect(Core().screenshotsAllowed(), isFalse);
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Example Mail'));
      await tester.tap(find.byTooltip('Settings'));
      await tester.pump();
      await pumpUntil(tester, find.byKey(const ValueKey('show-icons')));
      final allow = find.byKey(const ValueKey('allow-screenshots'));
      if (!keepsOutOfScreenshots) {
        // Linux can't keep a window out of screenshots: no choice to make.
        expect(allow, findsNothing);
        return;
      }
      expect(tester.widget<SwitchListTile>(allow).value, isFalse);
      await tester.ensureVisible(allow);
      await tester.pumpAndSettle();
      await tester.tap(allow);
      await tester.pumpAndSettle();
      expect(told, [
        {'allowed': true},
      ]);
      expect(tester.widget<SwitchListTile>(allow).value, isTrue);
      // Kept on this device.
      expect(Core().screenshotsAllowed(), isTrue);
      expect(File('$dir/screenshots.json').existsSync(), isTrue);
      await tester.tap(allow);
      await tester.pumpAndSettle();
      expect(told.last, {'allowed': false});
      expect(Core().screenshotsAllowed(), isFalse);
    },
  );

  Future<void> unlockOnPhone(
    WidgetTester tester,
    Size size, {
    Map<String, Map<String, dynamic>> changed = const {},
  }) async {
    setSize(tester, size);
    openSample(changed: changed);
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Logins'));
    // The background sync finishes (offline: no server behind the sample).
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
  }

  testWidgets(
    'on a phone-width window, the vault starts with its kinds, an item opens on its own page, and Settings is a tab',
    (tester) async {
      await unlockOnPhone(tester, const Size(390, 844));
      // Each kind with how many there are; favorites under them.
      expect(find.text('Favorites'), findsOneWidget);
      await tester.tap(find.text('Logins'));
      await tester.pumpAndSettle();
      for (final login in ['Backup service', 'Example Mail', 'Office Wi-Fi']) {
        expect(find.text(login), findsOneWidget);
      }
      expect(find.text('Gate code'), findsNothing);

      await tester.tap(find.text('Office Wi-Fi'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Login in Contoso › IT'), findsOneWidget);
      expect(find.byTooltip('Copy password'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Back to all items'));
      await tester.pumpAndSettle();
      expect(find.text('Favorites'), findsOneWidget);

      await tester.tap(find.byTooltip('Settings'));
      await tester.pump();
      await pumpUntil(tester, find.text('Lock after'));
      expect(find.text('Theme'), findsOneWidget);
      await tester.tap(find.byTooltip('Items'));
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Lock'));
      await tester.pump();
      expect(find.text('Unlock PassBundle'), findsOneWidget);
    },
  );

  testWidgets(
    'on a phone, the folders are Personal\'s, then each organization\'s shared folders, the header names the one shown, and search finds items',
    (tester) async {
      await unlockOnPhone(tester, const Size(390, 844));

      // The sample's folder is called Personal too: the owner comes first,
      // its folder after it.
      Future<void> choose(String place, {bool last = false}) async {
        // Below the kinds, Health, and favorites: the vault's list (not the
        // search's field, nor the kinds' row), scrolled to the place.
        final target = last ? find.text(place).last : find.text(place).first;
        await tester.scrollUntilVisible(target, 100, scrollable: vaultScroll);
        await tester.tap(target);
        await tester.pumpAndSettle();
      }

      Future<void> back() async {
        await tester.tap(find.byTooltip('Back to all items'));
        await tester.pumpAndSettle();
      }

      // Personal: everything of the person's own.
      await choose('Personal');
      expect(find.text('Example Mail'), findsOneWidget);
      expect(find.text('Gate code'), findsOneWidget);
      expect(find.text('Office Wi-Fi'), findsNothing);
      expect(find.byTooltip('More for Personal'), findsNothing);
      await back();

      // Its folder.
      await choose('Personal', last: true);
      expect(find.text('Example Mail'), findsOneWidget);
      expect(find.text('Gate code'), findsNothing);
      // Its Rename and Delete are in the header while it's shown.
      expect(find.byTooltip('More for Personal'), findsOneWidget);
      await back();

      // Personal's items in no folder.
      await choose('No folder');
      expect(find.text('Gate code'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
      await back();

      // The organization, and its shared folder.
      await choose('Contoso');
      expect(find.text('Contoso'), findsOneWidget);
      expect(find.text('Office Wi-Fi'), findsOneWidget);
      expect(find.text('Example Mail'), findsNothing);
      await back();
      await choose('IT');
      expect(find.text('IT'), findsOneWidget);
      expect(find.text('Office Wi-Fi'), findsOneWidget);
      await back();

      await tester.enterText(find.byType(TextField), 'gate');
      await tester.pumpAndSettle();
      expect(find.text('Gate code'), findsOneWidget);
      expect(find.text('Logins'), findsNothing);
      await tester.tap(find.byTooltip('Clear the search'));
      await tester.pumpAndSettle();
      expect(find.text('Logins'), findsOneWidget);

      await tester.tap(find.byTooltip('New folder'));
      await tester.pumpAndSettle();
      expect(find.text('New folder'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'on a phone, a shared folder with its own icon and color shows them in the menu',
    (tester) async {
      await unlockOnPhone(
        tester,
        const Size(390, 844),
        changed: {
          it: {'keykeeperLook': bankLook},
        },
      );
      // Down the vault's list (not the kinds' row) to the shared folder.
      await tester.scrollUntilVisible(
        find.text('IT'),
        100,
        scrollable: vaultScroll,
      );
      final tile = bankTiles(find.byType(MaterialApp));
      expect(tile, findsOneWidget);
      expect(tester.widget<JewelTile>(tile).size, 40);
      final row = find.ancestor(of: tile, matching: find.byType(InkWell)).first;
      expect(find.descendant(of: row, matching: find.text('IT')), findsOneWidget);
      expect(plainSharedFolders(find.byType(MaterialApp)), findsNothing);
    },
  );

  testWidgets(
    'on a phone, the Generator is a tab, and its Copy goes through the phone\'s own code',
    (tester) async {
      final phone = PhoneStandIn(tester, status: 'setUp');
      await unlockOnPhone(tester, const Size(390, 844));
      await tester.tap(find.byTooltip('Generator'));
      await tester.pumpAndSettle();
      final made = generatedText(tester);
      expect(made, hasLength(20));
      await tester.tap(find.text('Copy password'));
      await tester.pump();
      // The value never passes through here: the phone's code takes it from
      // the core, for the account shown.
      expect(phone.copied, [
        {'account': Core.account, 'id': '', 'what': 'generated'},
      ]);
      expect(find.textContaining('It clears in 30 seconds'), findsOneWidget);
      await tester.tap(find.byTooltip('Items'));
      await tester.pumpAndSettle();
      expect(find.text('Logins'), findsOneWidget);
    },
  );

  // Nothing overflows on a narrow phone with large text: a layout that
  // doesn't fit fails the test.
  for (final size in [const Size(360, 780), const Size(320, 640)]) {
    testWidgets(
      'at ${size.width.toInt()} wide with the text 1.3 times its size, every phone screen fits',
      (tester) async {
        tester.platformDispatcher.textScaleFactorTestValue = 1.3;
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        // A phone's words, which are longer in places ("Lock when the phone
        // locks"), with biometrics already on, so nothing is offered.
        PhoneStandIn(tester, status: 'setUp');
        await unlockOnPhone(tester, size);
        // The kinds scroll sideways, in one row: SSH keys may be past the
        // edge.
        await tester.ensureVisible(find.text('SSH keys'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('SSH keys'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Build server'));
        await tester.pumpAndSettle();
        await tester.pageBack();
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Back to all items'));
        await tester.pumpAndSettle();

        await tester.enterText(find.byType(TextField), 'backup');
        await tester.pumpAndSettle();
        await tester.tap(find.text('Backup service'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit'));
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Generate a password'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Passphrase'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Cancel').last);
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Cancel'));
        await tester.pumpAndSettle();
        await tester.pageBack();
        await tester.pumpAndSettle();

        // New item's picker, and the editor for each kind and a template.
        for (final kind in [
          'Card',
          'Identity',
          'Note',
          'Login',
          'Domain',
        ]) {
          await tester.tap(find.byTooltip('New item'));
          await tester.pumpAndSettle();
          if (kind == 'Domain') {
            await tester.tap(find.text('More categories'));
            await tester.pumpAndSettle();
            await tester.scrollUntilVisible(
              find.text(kind),
              100,
              scrollable: find
                  .descendant(
                    of: find.byType(NewItemPicker),
                    matching: find.byType(Scrollable),
                  )
                  .first,
            );
          }
          await tester.ensureVisible(find.text(kind));
          await tester.pumpAndSettle();
          await tester.tap(find.text(kind));
          await tester.pumpAndSettle();
          await tester.drag(
            find
                .descendant(
                  of: find.byType(ItemEditor),
                  matching: find.byType(Scrollable),
                )
                .first,
            const Offset(0, -2000),
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byTooltip('Cancel'));
          await tester.pumpAndSettle();
        }

        await tester.tap(find.byTooltip('Settings'));
        await tester.pump();
        await pumpUntil(tester, find.text('Lock after'));
        await tester.ensureVisible(find.text('Lock after'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Lock after'));
        await tester.pumpAndSettle();
        expect(find.text('Away from PassBundle'), findsOneWidget);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.text('Theme'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Theme'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Dark'));
        await tester.pumpAndSettle();
        expect(find.text('Dark'), findsOneWidget);

        // The Generator tab, both kinds.
        await tester.tap(find.byTooltip('Generator'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Passphrase'));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).last, const Offset(0, -1000));
        await tester.pumpAndSettle();
      },
    );
  }
}
