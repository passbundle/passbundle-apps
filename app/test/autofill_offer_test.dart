// Turning on autofill on Android (autofill_offer.dart): what the card shows
// from what Android says, and the step as the vault opens, against the real
// core (PB_CORE_LIB) with a stand-in for the phone's own code (support.dart,
// PhoneStandIn and AndroidStandIn). The step offers autofill until it's on or
// the person says "Later"; "Turn on" opens Android's own prompt, and a row
// says On once Android says so, when the app is back in front; Android 14 and
// later have a row for passkeys too; Settings has the same card. Chrome has a
// row while its own switch isn't on, once PassBundle is Android's autofill
// service. On an iPhone, the same step and card turn on AutoFill in Settings.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/autofill_offer.dart';
import 'package:passbundle/main.dart';

import 'support.dart';

const step = 'Turn on autofill';
const autofillRow = ValueKey('setup-autofill');
const chromeRow = ValueKey('setup-chrome');
const passkeysRow = ValueKey('setup-passkeys');
const turnOnAutofill = ValueKey('turn-on-autofill');
const turnOnChrome = ValueKey('turn-on-chrome');
const turnOnPasskeys = ValueKey('turn-on-passkeys');

Future<void> phoneSize(WidgetTester tester) async {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// Unlocks with the master password, and waits out what follows: the sync
/// on opening (there's no server behind the sample) and the phone's answers.
Future<void> unlockWithPassword(WidgetTester tester) async {
  await tester.enterText(find.byType(TextField), samplePassword);
  await tester.tap(find.text('Unlock'));
  await pumpUntil(tester, find.text('Logins'));
  await pumpUntil(tester, find.textContaining('Sign in again to get changes'));
  await tester.pumpAndSettle();
}

Future<void> lock(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Lock'));
  await tester.pumpAndSettle();
  expect(find.text('Unlock PassBundle'), findsOneWidget);
}

/// Back from Android's prompt or settings: the app in front again, which
/// asks Android again.
Future<void> comeBack(WidgetTester tester) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pump();
  await tester.pump(const Duration(seconds: 1));
}

/// A row says On, with a check.
Finder isOn(Key row) => find.descendant(
  of: find.byKey(row),
  matching: find.byIcon(Icons.check_circle_rounded),
);

void main() {
  setUpAll(loadFonts);

  group('what the card shows', () {
    test('Android 10 to 13: autofill alone, even with Credential Manager', () {
      for (var api = 29; api <= 33; api++) {
        expect(
          setupRows(AutofillStatus(apiLevel: api, passkeysAvailable: true)),
          [(SetupRow.autofill, false)],
          reason: 'API $api',
        );
      }
    });

    test('Android 14 and later: passkeys too, where Credential Manager is', () {
      for (final api in [34, 35, 36]) {
        expect(
          setupRows(AutofillStatus(apiLevel: api, passkeysAvailable: true)),
          [(SetupRow.autofill, false), (SetupRow.passkeys, false)],
          reason: 'API $api',
        );
        expect(setupRows(AutofillStatus(apiLevel: api)), [
          (SetupRow.autofill, false),
        ], reason: 'API $api without Credential Manager');
      }
    });

    test('each row says whether it\'s on', () {
      expect(
        setupRows(
          const AutofillStatus(
            apiLevel: 34,
            autofillOn: true,
            passkeysAvailable: true,
          ),
        ),
        [(SetupRow.autofill, true), (SetupRow.passkeys, false)],
      );
      expect(
        setupRows(
          const AutofillStatus(
            apiLevel: 35,
            passkeysAvailable: true,
            passkeysOn: true,
          ),
        ),
        [(SetupRow.autofill, false), (SetupRow.passkeys, true)],
      );
    });

    test('a phone without autofill has only passkeys, or nothing', () {
      expect(
        setupRows(
          const AutofillStatus(
            apiLevel: 33,
            autofillSupported: false,
            passkeysAvailable: true,
          ),
        ),
        isEmpty,
      );
      expect(
        setupRows(
          const AutofillStatus(
            apiLevel: 34,
            autofillSupported: false,
            passkeysAvailable: true,
          ),
        ),
        [(SetupRow.passkeys, false)],
      );
    });

    test('Chrome has a row only once PassBundle is Android\'s service', () {
      const chrome = ChromeAutofill(
        ChromeSwitch.off,
        package: 'com.android.chrome',
      );
      expect(
        setupRows(const AutofillStatus(apiLevel: 33, chrome: chrome)),
        [(SetupRow.autofill, false)],
      );
      expect(
        setupRows(
          const AutofillStatus(
            apiLevel: 34,
            autofillOn: true,
            passkeysAvailable: true,
            chrome: chrome,
          ),
        ),
        [
          (SetupRow.autofill, true),
          (SetupRow.chrome, false),
          (SetupRow.passkeys, false),
        ],
      );
      // No Chrome here, or its switch is on.
      expect(
        setupRows(const AutofillStatus(apiLevel: 33, autofillOn: true)),
        [(SetupRow.autofill, true)],
      );
    });

    test('an answer about Chrome the app doesn\'t know counts as none', () {
      expect(ChromeAutofill.from(null), isNull);
      final chrome = ChromeAutofill.from(const {
        'package': 'com.chrome.beta',
        'name': 'Chrome Beta',
        'state': 'something new',
      })!;
      expect(chrome.state, ChromeSwitch.unknown);
      expect(chrome.package, 'com.chrome.beta');
      expect(chrome.name, 'Chrome Beta');
    });

    test('the step is offered only while autofill is off, until "Later"', () {
      const off = AutofillStatus(apiLevel: 34, passkeysAvailable: true);
      expect(offersAutofill(off, putOff: false), isTrue);
      expect(offersAutofill(off, putOff: true), isFalse);
      // Passkeys off don't bring it back: Settings has them.
      expect(
        offersAutofill(
          const AutofillStatus(
            apiLevel: 34,
            autofillOn: true,
            passkeysAvailable: true,
          ),
          putOff: false,
        ),
        isFalse,
      );
      expect(
        offersAutofill(
          const AutofillStatus(apiLevel: 29, autofillSupported: false),
          putOff: false,
        ),
        isFalse,
      );
      // Not Android.
      expect(offersAutofill(null, putOff: false), isFalse);
    });
  });

  testWidgets(
    'as the vault opens, the step offers autofill; Turn on opens Android\'s prompt, and once Android says it\'s on, the step closes',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 33);
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      expect(find.text(step), findsOneWidget);
      expect(find.text('Use PassBundle for autofill'), findsOneWidget);
      // Android 13: no passkeys row.
      expect(find.byKey(passkeysRow), findsNothing);
      expect(find.text('Later'), findsOneWidget);

      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      expect(android.opened, ['autofill']);
      // Android's prompt is over the app: nothing's known until it's back.
      expect(find.text(step), findsOneWidget);
      expect(isOn(autofillRow), findsNothing);

      await comeBack(tester);
      await pumpUntil(tester, find.text('Autofill is on.'));
      await tester.pumpAndSettle();
      expect(find.text(step), findsNothing);
      expect(autofillPutOff(), isFalse);

      // On now, so it's not offered again.
      await lock(tester);
      await unlockWithPassword(tester);
      expect(find.text(step), findsNothing);
    },
  );

  testWidgets(
    'Android 14: a row for passkeys opens the system\'s passkey settings, and the step closes once both are on',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 34);
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      expect(find.text(step), findsOneWidget);
      expect(find.text('Use PassBundle for passkeys'), findsOneWidget);

      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      await comeBack(tester);
      await tester.pumpAndSettle();
      // Autofill is on; passkeys are left, so the step stays, with Done.
      expect(isOn(autofillRow), findsOneWidget);
      expect(find.byKey(turnOnAutofill), findsNothing);
      expect(isOn(passkeysRow), findsNothing);
      expect(find.text('Done'), findsOneWidget);

      await tester.tap(find.byKey(turnOnPasskeys));
      await tester.pump();
      expect(android.opened, ['autofill', 'passkeys']);
      await comeBack(tester);
      await pumpUntil(tester, find.text('Autofill and passkeys are on.'));
      await tester.pumpAndSettle();
      expect(find.text(step), findsNothing);
    },
  );

  testWidgets(
    'after the biometric offer, then "Later" isn\'t asked again, and Settings has the same card',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 34);
      PhoneStandIn(tester, android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      // Biometric unlock is offered first.
      expect(find.text('Unlock with fingerprint next time?'), findsOneWidget);
      expect(find.text(step), findsNothing);
      await tester.tap(find.text('Not now'));
      await pumpUntil(tester, find.text(step));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Later'));
      await tester.pumpAndSettle();
      expect(find.text(step), findsNothing);
      expect(autofillPutOff(), isTrue);
      // Where it is from now on, a tap away.
      expect(
        find.text('You can turn on autofill in Settings any time.'),
        findsOneWidget,
      );
      expect(find.widgetWithText(SnackBarAction, 'Settings'), findsOneWidget);
      expect(android.opened, isEmpty);
      expect(android.autofillOn, isFalse);

      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.byKey(autofillRow));
      expect(find.text('Autofill'), findsOneWidget);
      expect(find.byKey(passkeysRow), findsOneWidget);
      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      expect(android.opened, ['autofill']);
      await comeBack(tester);
      await tester.pumpAndSettle();
      expect(isOn(autofillRow), findsOneWidget);
      expect(find.byKey(turnOnPasskeys), findsOneWidget);

      await tester.tap(find.byTooltip('Items'));
      await tester.pumpAndSettle();
      await lock(tester);
      await unlockWithPassword(tester);
      expect(find.text(step), findsNothing);
    },
  );

  testWidgets(
    '"No" in Android\'s prompt leaves it off, and the step stays',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 30)
        ..yes = false
        ..chrome = 'off';
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      await comeBack(tester);
      await tester.pumpAndSettle();
      expect(find.text(step), findsOneWidget);
      expect(find.byKey(turnOnAutofill), findsOneWidget);
      expect(find.text('Later'), findsOneWidget);
      // Chrome's own switch comes after that, so it isn't asked.
      expect(find.byKey(chromeRow), findsNothing);
      expect(android.chromeAsked, 0);
    },
  );

  testWidgets(
    'where Android has no prompt and nothing opens, the step says where to look',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 31)..opens = false;
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pumpAndSettle();
      expect(find.textContaining('search for Autofill service'), findsOneWidget);
    },
  );

  testWidgets(
    'Chrome\'s own switch is off: once autofill is on, the step stays with a row that opens Chrome\'s page, and closes when the switch is on',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 33)..chrome = 'off';
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      expect(find.text(step), findsOneWidget);
      // Not before PassBundle is Android's service: Chrome isn't even asked.
      expect(find.byKey(chromeRow), findsNothing);
      expect(android.chromeAsked, 0);

      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      await comeBack(tester);
      await tester.pumpAndSettle();
      expect(find.text(step), findsOneWidget);
      expect(isOn(autofillRow), findsOneWidget);
      expect(find.text('Use PassBundle in Chrome'), findsOneWidget);
      expect(
        find.text(
          'Chrome has its own switch, and it\'s off. Choose "Autofill using another service", then restart Chrome.',
        ),
        findsOneWidget,
      );

      await tester.tap(find.byKey(turnOnChrome));
      await tester.pump();
      expect(android.opened, ['autofill', 'chrome com.android.chrome']);
      await comeBack(tester);
      await pumpUntil(tester, find.text('Autofill is on.'));
      await tester.pumpAndSettle();
      expect(find.text(step), findsNothing);
    },
  );

  testWidgets(
    'Done with Chrome\'s switch still off says so, asks no more, and Settings keeps the row',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 33)..chrome = 'off';
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pump();
      await comeBack(tester);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Done'));
      await tester.pumpAndSettle();
      expect(
        find.text('Autofill is on, but not in Chrome yet.'),
        findsOneWidget,
      );

      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.byKey(chromeRow));
      expect(isOn(autofillRow), findsOneWidget);
      expect(find.byKey(turnOnChrome), findsOneWidget);

      await tester.tap(find.byTooltip('Items'));
      await tester.pumpAndSettle();
      await lock(tester);
      await unlockWithPassword(tester);
      expect(find.text(step), findsNothing);
    },
  );

  testWidgets('Chrome doesn\'t say: the row says what to do, not that it\'s off', (
    tester,
  ) async {
    await phoneSize(tester);
    final android = AndroidStandIn(apiLevel: 33, autofillOn: true)
      ..chrome = 'unknown';
    PhoneStandIn(tester, status: 'unavailable', android: android);
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    // Autofill is on: nothing new is asked as the vault opens.
    expect(find.text(step), findsNothing);
    expect(android.chromeAsked, 0);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.byKey(chromeRow));
    expect(
      find.text(
        'Chrome has its own switch. If "Autofill using another service" isn\'t chosen there, choose it, then restart Chrome.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('it\'s off'), findsNothing);
    expect(
      find.descendant(of: find.byKey(turnOnChrome), matching: find.text('Open')),
      findsOneWidget,
    );
  });

  testWidgets('an old Chrome without the switch: update it, and no button', (
    tester,
  ) async {
    await phoneSize(tester);
    PhoneStandIn(
      tester,
      status: 'unavailable',
      android: AndroidStandIn(apiLevel: 33, autofillOn: true)..chrome = 'old',
    );
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.byKey(chromeRow));
    expect(
      find.textContaining('Update Chrome, then come back here.'),
      findsOneWidget,
    );
    expect(find.byKey(turnOnChrome), findsNothing);
  });

  testWidgets(
    'the row names the Chrome its button opens, where it\'s another than the usual one',
    (tester) async {
      await phoneSize(tester);
      final android = AndroidStandIn(apiLevel: 33, autofillOn: true)
        ..chrome = 'off'
        ..chromeApp = ('com.chrome.beta', 'Chrome Beta');
      PhoneStandIn(tester, status: 'unavailable', android: android);
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      await tester.tap(find.byTooltip('Settings'));
      await pumpUntil(tester, find.byKey(turnOnChrome));
      expect(find.text('Use PassBundle in Chrome Beta'), findsOneWidget);
      expect(
        find.textContaining('Chrome Beta has its own switch, and it\'s off.'),
        findsOneWidget,
      );
      await tester.ensureVisible(find.byKey(turnOnChrome));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(turnOnChrome));
      await tester.pump();
      expect(android.opened, ['chrome com.chrome.beta']);
      await comeBack(tester);
      await tester.pumpAndSettle();
      expect(find.byKey(chromeRow), findsNothing);
    },
  );

  testWidgets('where Chrome\'s page doesn\'t open, the way there is named', (
    tester,
  ) async {
    await phoneSize(tester);
    PhoneStandIn(
      tester,
      status: 'unavailable',
      android: AndroidStandIn(apiLevel: 33, autofillOn: true, opens: false)
        ..chrome = 'off',
    );
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.byKey(turnOnChrome));
    await tester.ensureVisible(find.byKey(turnOnChrome));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(turnOnChrome));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('In Chrome, open Settings, then Autofill'),
      findsOneWidget,
    );
  });

  testWidgets('not when autofill is on already; Settings says On', (
    tester,
  ) async {
    await phoneSize(tester);
    PhoneStandIn(
      tester,
      status: 'unavailable',
      android: AndroidStandIn(apiLevel: 29, autofillOn: true),
    );
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    expect(find.text(step), findsNothing);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.byKey(autofillRow));
    expect(isOn(autofillRow), findsOneWidget);
    expect(find.byKey(turnOnAutofill), findsNothing);
    // No Chrome here, or its switch is on.
    expect(find.byKey(chromeRow), findsNothing);
  });

  testWidgets('not where Android has no autofill, and Settings has no card', (
    tester,
  ) async {
    await phoneSize(tester);
    PhoneStandIn(
      tester,
      status: 'unavailable',
      android: AndroidStandIn(apiLevel: 33, autofillSupported: false),
    );
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    expect(find.text(step), findsNothing);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.text('Lock after'));
    await tester.pumpAndSettle();
    expect(find.byKey(autofillRow), findsNothing);
    expect(find.text('Autofill'), findsNothing);
  });

  group('on an iPhone', () {
    const iosStep = 'Turn on AutoFill';
    test('one row, for AutoFill, never passkeys', () {
      expect(
        setupRows(
          AutofillStatus.from(const {
            'platform': 'ios',
            'autofillSupported': true,
            'autofillOn': false,
          }),
        ),
        [(SetupRow.autofill, false)],
      );
      expect(
        offersAutofill(
          const AutofillStatus(apiLevel: 0, ios: true, autofillOn: true),
          putOff: false,
        ),
        isFalse,
      );
    });

    testWidgets(
      'as the vault opens, the step offers AutoFill; Turn on opens Settings, and once iOS says it\'s on, the step closes and iOS gets the suggestions',
      (tester) async {
        await phoneSize(tester);
        final iphone = IPhoneStandIn();
        PhoneStandIn(tester, status: 'unavailable', iphone: iphone);
        openSample();
        await tester.pumpWidget(const PassBundleApp());
        await unlockWithPassword(tester);
        expect(find.text(iosStep), findsOneWidget);
        expect(find.text('Use PassBundle for AutoFill'), findsOneWidget);
        expect(find.byKey(passkeysRow), findsNothing);
        final before = iphone.suggested;

        await tester.tap(find.byKey(turnOnAutofill));
        await tester.pump();
        expect(iphone.opened, ['settings']);
        expect(isOn(autofillRow), findsNothing);

        await comeBack(tester);
        await pumpUntil(tester, find.text('AutoFill is on.'));
        await tester.pumpAndSettle();
        expect(find.text(iosStep), findsNothing);
        // iOS takes the logins to suggest once it's on, not only at the next sync.
        expect(iphone.suggested, greaterThan(before));

        await lock(tester);
        await unlockWithPassword(tester);
        expect(find.text(iosStep), findsNothing);
      },
    );

    testWidgets(
      '"Later" isn\'t asked again, says Settings has it, and Settings has the card',
      (tester) async {
        await phoneSize(tester);
        final iphone = IPhoneStandIn();
        PhoneStandIn(tester, status: 'unavailable', iphone: iphone);
        openSample();
        await tester.pumpWidget(const PassBundleApp());
        await unlockWithPassword(tester);
        await tester.tap(find.text('Later'));
        await tester.pumpAndSettle();
        expect(find.text(iosStep), findsNothing);
        expect(autofillPutOff(), isTrue);
        expect(
          find.text('You can turn on AutoFill in Settings any time.'),
          findsOneWidget,
        );
        expect(iphone.opened, isEmpty);

        await tester.tap(find.byTooltip('Settings'));
        await pumpUntil(tester, find.byKey(autofillRow));
        expect(find.text('AutoFill'), findsOneWidget);
        await tester.tap(find.byKey(turnOnAutofill));
        await tester.pump();
        expect(iphone.opened, ['settings']);
        await comeBack(tester);
        await tester.pumpAndSettle();
        expect(isOn(autofillRow), findsOneWidget);
      },
    );

    testWidgets('where Settings doesn\'t open, the step says where to look', (
      tester,
    ) async {
      await phoneSize(tester);
      PhoneStandIn(
        tester,
        status: 'unavailable',
        iphone: IPhoneStandIn(opens: false),
      );
      openSample();
      await tester.pumpWidget(const PassBundleApp());
      await unlockWithPassword(tester);
      await tester.tap(find.byKey(turnOnAutofill));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('then AutoFill & Passwords, and turn on PassBundle'),
        findsOneWidget,
      );
    });
  });

  testWidgets('nowhere else: neither the step nor the card', (
    tester,
  ) async {
    await phoneSize(tester);
    PhoneStandIn(tester, status: 'unavailable');
    openSample();
    await tester.pumpWidget(const PassBundleApp());
    await unlockWithPassword(tester);
    expect(find.text(step), findsNothing);
    await tester.tap(find.byTooltip('Settings'));
    await pumpUntil(tester, find.text('Lock after'));
    await tester.pumpAndSettle();
    expect(find.text('Autofill'), findsNothing);
  });
}
