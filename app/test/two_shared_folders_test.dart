// An organization's item in more than one shared folder, in the editor
// (editor.dart, `shown`, `alsoIn`, `leaves` and `collectionIds`): the folder
// picked takes the place of the one the picker showed, the others stay, and
// the line under the picker says so. Against the real core, with the sample
// vault's organization given two more shared folders.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/editor.dart' show ItemEditor;
import 'package:passbundle/main.dart';

import 'launch_fixes_test.dart' show setSize;
import 'support.dart';

/// The sample's Office Wi-Fi, an organization's item, and its shared folder.
const officeWifi = '4e5f6071-8293-4a41-bcd2-e3f405162738';
const it = '2c3d4e5f-6071-4829-9ab0-c1d2e3f40516';

/// Two more, their names encrypted with the sample organization's key.
const reception = '5d6e7f80-91a2-4b3c-8d4e-5f60718293a4';
const payroll = '6e7f8091-a2b3-4c4d-9e5f-60718293a4b5';
const folders = <Map<String, dynamic>>[
  {
    'id': reception,
    'name':
        '2.canajbCvwhowEc6afbRpkQ==|sPViNaYE4GN1JTBCXqw1bA==|3xlp80gGHn+aj+rURUD1E0CJ462N2ChEoB7X0wGFzcA=',
  },
  {
    'id': payroll,
    'name':
        '2.s141KPZJKiVGCNVz0y9UNA==|M2DVbz/CuZOzNAKKegawUA==|9a/wMVAehoSF4ES6NCW+Ba05KpGHj3/G0xPNVSIc7bA=',
  },
];

void main() {
  setUpAll(loadFonts);

  final picker = find.byKey(const ValueKey('folder-picker'));

  /// Down the editor's list, which builds what's near the screen.
  Future<void> scrollTo(WidgetTester tester, Finder what) async {
    await tester.scrollUntilVisible(
      what,
      200,
      scrollable: find
          .descendant(
            of: find.byType(ItemEditor),
            matching: find.byType(Scrollable),
          )
          .first,
    );
    await tester.ensureVisible(what);
    await tester.pumpAndSettle();
  }

  /// The item's editor, scrolled to the Folder picker, with the item in
  /// these shared folders, in the order the server lists them.
  Future<void> edit(
    WidgetTester tester,
    List<String> held, {
    Map<String, Map<String, dynamic>> changed = const {},
    Size size = const Size(1280, 1100),
  }) async {
    setSize(tester, size);
    openSample(
      folders: folders,
      changed: {
        officeWifi: {'collectionIds': held},
        ...changed,
      },
    );
    await tester.pumpWidget(const PassBundleApp());
    await tester.enterText(find.byType(TextField), samplePassword);
    await tester.tap(find.text('Unlock'));
    await pumpUntil(tester, find.text('Logins'));
    await pumpUntil(
      tester,
      find.textContaining('Sign in again to get changes'),
    );
    await tester.pumpAndSettle();
    // On a phone, a list of its own.
    await tester.tap(find.text('Logins'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Office Wi-Fi'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Edit'));
    await tester.pumpAndSettle();
    await scrollTo(tester, picker);
  }

  Future<void> pick(WidgetTester tester, String folder) async {
    await tester.tap(picker);
    await tester.pumpAndSettle();
    await tester.tap(find.text(folder).last);
    await tester.pumpAndSettle();
  }

  /// The shared folders Save sends.
  List<String> sent(WidgetTester tester) =>
      ((tester.state(find.byType(ItemEditor)) as dynamic).draft
              as Map<String, dynamic>)['collectionIds']
          as List<String>;

  testWidgets(
    'an item in two shared folders leaves the one it was shown in, stays in the other, and the editor says which',
    (tester) async {
      await edit(tester, [it, payroll]);
      expect(find.text('Also in Payroll.'), findsOneWidget);
      expect(sent(tester), unorderedEquals([it, payroll]));

      await pick(tester, 'Reception');
      expect(
        find.text('Save takes it out of IT. Also in Payroll.'),
        findsOneWidget,
      );
      expect(sent(tester), unorderedEquals([reception, payroll]));

      // The one it's in already: it's only there then.
      await pick(tester, 'Payroll');
      expect(find.text('Save takes it out of IT.'), findsOneWidget);
      expect(sent(tester), [payroll]);

      // Back to where it was.
      await pick(tester, 'IT');
      expect(find.text('Also in Payroll.'), findsOneWidget);
      expect(sent(tester), unorderedEquals([it, payroll]));
    },
  );

  const viewOnly = {'readOnly': true};

  testWidgets(
    'the picker shows a shared folder the person may move the item out of, whichever the server lists first',
    (tester) async {
      await edit(tester, [payroll, it], changed: {payroll: viewOnly});
      expect(find.text('Also in Payroll.'), findsOneWidget);
      await pick(tester, 'Reception');
      expect(
        find.text('Save takes it out of IT. Also in Payroll.'),
        findsOneWidget,
      );
      expect(sent(tester), unorderedEquals([reception, payroll]));
    },
  );

  testWidgets(
    'with Android\'s largest text on a narrow phone, the line under the picker is whole',
    (tester) async {
      await edit(tester, [it, payroll], size: const Size(320, 800));
      await pick(tester, 'Reception');
      tester.platformDispatcher.textScaleFactorTestValue = 2;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await tester.pumpAndSettle();
      final said = find.text('Save takes it out of IT. Also in Payroll.');
      await scrollTo(tester, said);
      final box = tester.getRect(said);
      expect(box.left >= 0 && box.right <= 320, isTrue, reason: '$box');
    },
  );
}
