// The app stays usable on a slow connection: while the core is busy (a sync,
// say), what the screens ask on a timer skips a turn instead of waiting on
// the screens' own isolate, the calls that may wait for the server run on an
// isolate of their own, and the busy flag stays up until every slow call is
// done. The core is kept busy on purpose here (`Core.testBusy`, a test hook).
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

/// How long the core is kept busy: far longer than anything here may take.
const busyFor = 1500;

/// The longest the screens' isolate may be kept here.
const quick = Duration(milliseconds: 400);

void main() {
  setUpAll(loadFonts);

  testWidgets(
    'the sign-in requests and recovery checks on a timer skip a turn while the core is busy',
    (tester) async {
      openSample();
      Core().testBusy(busyFor);
      final requests = Stopwatch()..start();
      final listed = CoreSignInRequests().list();
      requests.stop();
      expect(requests.elapsed, lessThan(quick));
      final answer = await tester.runAsync(() => listed);
      expect(answer!.ok, isFalse);

      Core().testBusy(busyFor);
      final notices = RecoveryNotices();
      final checked = Stopwatch()..start();
      notices.start();
      checked.stop();
      notices.stop();
      expect(checked.elapsed, lessThan(quick));
      // Let that call end before the next test opens the core.
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: busyFor)),
      );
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
      Core().testBusy(busyFor);
      await tester.tap(find.byTooltip('Items'));
      await tester.pump();
      expect(busy.value, isTrue);
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: busyFor + 500)),
      );
      await tester.pump();
      expect(busy.value, isFalse);
    },
  );

  // Read from the code: a bridge call that may wait for the server (core/src/
  // ffi.rs, the `_waiting` helpers) is never made on the screens' own
  // isolate. core.dart may keep such a method for tests;
  // nothing else in lib/ calls it.
  test('no screen waits on its own isolate for a call that may wait for the server', () {
    final ffi = File('../core/src/ffi.rs').readAsStringSync();
    final waiting = <String>{
      for (final m in RegExp(
        r'extern "C" fn (pb_\w+)\(([\s\S]*?)\n\}\n',
      ).allMatches(ffi))
        if (RegExp(r'with_\w+_waiting(_or)?\(').hasMatch(m.group(2)!)) m.group(1)!,
    };
    expect(waiting, contains('pb_sync'));
    final core = File('lib/core.dart').readAsStringSync();
    final fields = <String, String>{
      for (final m in RegExp(
        r"late final (_\w+) =\s*_lib\s*\.lookupFunction<[\s\S]*?>\(\s*'(pb_\w+)'",
      ).allMatches(core))
        m.group(1)!: m.group(2)!,
    };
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
    final callers = <String>[];
    for (final file in Directory('lib').listSync().whereType<File>()) {
      if (!file.path.endsWith('.dart') || file.path.endsWith('core.dart')) {
        continue;
      }
      final text = file.readAsStringSync();
      for (final name in onTheScreens) {
        if (RegExp('\\.$name\\(').hasMatch(text)) {
          callers.add('${file.path}: $name');
        }
      }
    }
    expect(callers, isEmpty);
  });
}
