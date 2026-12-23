// The sign-in and unlock pages with a phone's keyboard up (widgets.dart,
// Centered and heading): the logo fades out, nothing is under the clock and
// the camera, and the logo is back when the keyboard goes. A computer, which
// has no such keyboard, keeps its logo.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/theme.dart';
import 'package:passbundle/widgets.dart';

import 'support.dart';

/// An iPhone 17's clock and camera along the top, and the line at the bottom.
const double top = 59, bottom = 34;

Future<void> show(WidgetTester tester, {Size size = const Size(393, 852)}) {
  tester.view
    ..devicePixelRatio = 1
    ..physicalSize = size
    ..padding = const FakeViewPadding(top: top, bottom: bottom)
    ..viewPadding = const FakeViewPadding(top: top, bottom: bottom);
  addTearDown(tester.view.reset);
  return tester.pumpWidget(
    MaterialApp(
      theme: passBundleTheme(Brightness.light),
      home: Builder(
        builder: (context) => Centered(
          children: [
            heading(context, 'Sign in to PassBundle', null),
            const TextField(key: ValueKey('email')),
            const SizedBox(height: 12),
            const TextField(key: ValueKey('password')),
            const SizedBox(height: 300),
          ],
        ),
      ),
    ),
  );
}

Future<void> keyboard(WidgetTester tester, {required bool up}) async {
  tester.view
    ..viewInsets = FakeViewPadding(bottom: up ? 336 : 0)
    ..padding = FakeViewPadding(top: top, bottom: up ? 0 : bottom);
  await tester.pumpAndSettle();
}

/// How much of the logo shows: 1 is all of it.
double logoShown(WidgetTester tester) => tester
    .widget<FadeTransition>(
      find
          .ancestor(
            of: find.byType(Wordmark),
            matching: find.byType(FadeTransition),
          )
          .first,
    )
    .opacity
    .value;

void main() {
  setUpAll(loadFonts);
  tearDown(() => debugPhone = null);

  testWidgets('the logo fades out while the keyboard is up', (tester) async {
    debugPhone = true;
    await show(tester);
    expect(logoShown(tester), 1);
    final title = find.text('Sign in to PassBundle');
    final before = tester.getRect(title);
    expect(tester.getRect(find.byType(Wordmark)).bottom, lessThan(before.top));

    await keyboard(tester, up: true);
    expect(logoShown(tester), 0);
    expect(tester.getRect(title).top, greaterThanOrEqualTo(top));
    expect(
      tester.getRect(find.byKey(const ValueKey('password'))).bottom,
      lessThan(852 - 336),
    );

    await keyboard(tester, up: false);
    expect(logoShown(tester), 1);
    expect(tester.getRect(title), before);
  });

  testWidgets('a page longer than a small phone stays under the clock', (
    tester,
  ) async {
    debugPhone = true;
    await show(tester, size: const Size(320, 568));
    await keyboard(tester, up: true);
    await tester.drag(find.byType(SingleChildScrollView), const Offset(0, -90));
    await tester.pumpAndSettle();
    expect(
      tester.getRect(find.byType(SingleChildScrollView)).top,
      greaterThanOrEqualTo(top),
    );
  });

  testWidgets('with animations off it goes at once', (tester) async {
    debugPhone = true;
    tester.platformDispatcher.accessibilityFeaturesTestValue =
        const FakeAccessibilityFeatures(disableAnimations: true);
    addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
    await show(tester);
    expect(find.byType(Wordmark), findsOneWidget);
    tester.view.viewInsets = const FakeViewPadding(bottom: 336);
    await tester.pump();
    expect(find.byType(Wordmark), findsNothing);
    tester.view.viewInsets = FakeViewPadding.zero;
    await tester.pump();
    expect(find.byType(Wordmark), findsOneWidget);
  });

  testWidgets('a computer keeps its logo', (tester) async {
    debugPhone = false;
    await show(tester, size: const Size(1000, 700));
    await keyboard(tester, up: true);
    expect(logoShown(tester), 1);
  });
}
