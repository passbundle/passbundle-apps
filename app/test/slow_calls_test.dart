// The app stays usable on a slow connection: while the core is busy (a sync,
// say), what the screens ask on a timer skips a turn instead of waiting on
// the screens' own isolate, the calls that may wait for the server run on an
// isolate of their own, and the busy flag stays up until every slow call is
// done. The core is kept busy on purpose here, until the test lets go of it
// (support.dart, `holdCore`).
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/main.dart';
import 'package:passbundle/recovery_notices.dart';
import 'package:passbundle/sign_in_requests.dart';
import 'package:passbundle/widgets.dart';

import 'support.dart';

/// The longest the screens' isolate may be kept here.
const quick = Duration(milliseconds: 400);

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'the sign-in requests and recovery checks on a timer skip a turn while the core is busy',
    (tester) async {
      openSample();
      await expectQuick(limit: quick, () async {
        await holdCore(tester);
        final requests = Stopwatch()..start();
        final listed = CoreSignInRequests().list();
        requests.stop();
        expectNoWait();
        final answer = await tester.runAsync(() => listed);
        expect(answer!.ok, isFalse);

        final notices = RecoveryNotices();
        final checked = Stopwatch()..start();
        notices.start();
        checked.stop();
        notices.stop();
        expectNoWait();
        await letCoreGo(tester);
        return {
          'the sign-in requests': requests.elapsed,
          'the recovery checks': checked.elapsed,
        };
      });
    },
  );

  test('the busy flag stays up until the last of several slow calls is done', () async {
    final first = Completer<Answer>();
    final second = Completer<Answer>();
    final one = whileBusy(() => first.future);
    final two = whileBusy(() => second.future);
    expect(busy.value, isTrue);
    first.complete(Answer({'ok': true}));
    await one;
    expect(busy.value, isTrue);
    second.complete(Answer({'ok': true}));
    await two;
    expect(busy.value, isFalse);
  });

  testWidgets(
    'the generator\'s choices go to the server with the busy flag up, so the screens don\'t read meanwhile',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await tester.enterText(find.byType(TextField), samplePassword);
      await tester.tap(find.text('Unlock'));
      await pumpUntil(tester, find.text('Logins'));
      await pumpUntil(
        tester,
        find.textContaining('Sign in again to get changes'),
      );
      await tester.tap(find.byTooltip('Generator'));
      await tester.pumpAndSettle();
      // Leaving the generator sends its choices; with the core busy, that
      // call is still under way here.
      await holdCore(tester);
      await tester.tap(find.byTooltip('Items'));
      await tester.pump();
      expectNoWait();
      expect(busy.value, isTrue);
      await letCoreGo(tester);
      for (var i = 0; busy.value && i < 100; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pump();
      }
      expect(busy.value, isFalse);
    },
  );

  test('no screen waits on its own isolate for a call that may wait for the server', () {
    final screens = {
      for (final file in Directory('lib').listSync().whereType<File>())
        if (file.path.endsWith('.dart') && !file.path.endsWith('core.dart'))
          file.path: file.readAsStringSync(),
    };
    expect(screens.length, greaterThan(20));
    expect(waitsOnTheScreens(_ffi(), _core(), screens), isEmpty);
  });

  test('one that does is found, also with the line endings Windows\' git gives the code', () {
    String ending(String code, String end) =>
        code.replaceAll('\r\n', '\n').replaceAll('\n', end);
    final core = _core().replaceFirst(
      RegExp(r'\nclass Core \{'),
      '\nclass Core {\n  Answer madeUp() => _answer(_sync(account));\n',
    );
    for (final end in ['\n', '\r\n']) {
      expect(
        waitsOnTheScreens(ending(_ffi(), end), ending(core, end), {
          'lib/made_up.dart': ending('void tapped() {\n  core.madeUp();\n}\n', end),
        }),
        ['lib/made_up.dart: madeUp'],
      );
    }
  });
}

String _ffi() => File('../core/src/ffi.rs').readAsStringSync();
String _core() => File('lib/core.dart').readAsStringSync();

/// Read from the code: a bridge call that may wait for the server ([ffi],
/// core/src/ffi.rs, the `_waiting` helpers) is never made on the screens' own
/// isolate. [core] (core.dart) may keep such a method for tests; nothing else
/// in lib/ ([screens], by their paths) calls it, and what does is answered.
List<String> waitsOnTheScreens(
  String ffi,
  String core,
  Map<String, String> screens,
) {
  // Windows' git gives the code Windows' line endings.
  ffi = ffi.replaceAll('\r\n', '\n');
  core = core.replaceAll('\r\n', '\n');
  final waiting = <String>{
    for (final m in RegExp(
      r'extern "C" fn (pb_\w+)\(([\s\S]*?)\n\}\n',
    ).allMatches(ffi))
      if (RegExp(r'with_\w+_waiting(_or)?\(').hasMatch(m.group(2)!)) m.group(1)!,
  };
  expect(waiting, contains('pb_sync'));
  final fields = <String, String>{
    for (final m in RegExp(
      r"late final (_\w+) =\s*_lib\s*\.lookupFunction<[\s\S]*?>\(\s*'(pb_\w+)'",
    ).allMatches(core))
      m.group(1)!: m.group(2)!,
  };
  expect(fields.values, contains('pb_sync'));
  final lines = core.split('\n');
  final member = RegExp(r'^  (static )?[A-Za-z_][^=;]*?\b(\w+)\s*\(');
  final onTheScreens = <String>{};
  for (var i = 0; i < lines.length; i++) {
    for (final call in RegExp(r'\b(_\w+)\(').allMatches(lines[i])) {
      if (!waiting.contains(fields[call.group(1)])) continue;
      // The member it's in, and whether it hands the call to an isolate.
      var start = i;
      while (start > 0 && !member.hasMatch(lines[start])) {
        start--;
      }
      final head = member.firstMatch(lines[start])!;
      final body = lines.sublist(start, i + 1).join('\n');
      if (body.contains('_background(') || body.contains('Isolate.run(')) {
        continue;
      }
      onTheScreens.add(head.group(2)!);
    }
  }
  return [
    for (final MapEntry(key: path, value: text) in screens.entries)
      for (final name in onTheScreens)
        if (RegExp('\\.$name\\(').hasMatch(text)) '$path: $name',
  ];
}
