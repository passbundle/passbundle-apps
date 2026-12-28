// PassBundle: sign in to a PassBundle server, unlock the vault kept on this
// device, and use it, with the look every platform shares. It locks by itself
// as chosen in Settings (docs/core.md, "Locking by itself"). Several accounts
// can be signed in side by side (accounts.dart), each locking on its own; the
// screens show one at a time. Vaults that stay on this device sit beside them
// (local_vault.dart), and a first start, with nothing here, opens on a screen
// that sends nothing until someone picks Sign in, Create account, or Use
// PassBundle without an account. Restoring a backup of one is a page of its
// own (local_vault.dart, RestoreScreen), from the first screen, Settings, and
// a damaged vault's lock screen. "Forgot your master password?" on an
// account's lock screen gets back into it by its server and email, on the
// sign-in screen's pages (getting_back.dart), with nothing signed out; the
// first screen offers a request kept here ("Go to it"). Where the account's
// PIN or biometrics are on, "Forgot your master password?" first offers "Set
// a new master password on this device", whose pages show in front of the
// vault it unlocks for that (unlocked_reset.dart). A new master
// password set in Settings (account_password.dart) signs in again, through
// the sign-in screen's two-step login where it asks. Signing in again over a
// vault that's open here stays on screen while the core locks it for that, or
// its time to lock comes, until it's done, left, or a lock ends it; the
// screens under it go when it opens. After "This wasn't me",
// an account's vault waits for a new master password at each unlock,
// whatever unlocked it (must_change_password.dart). While an account is
// locked on Windows, Linux, or Android, its lock screen says when someone is
// getting back into it (recovery_notices.dart). In a build with
// test hooks (core.dart, testHooks; never a release), PB_MEASURE=1 unlocks by
// itself (with PB_MEASURE_PASSWORD) and reports timings (tools/measure.sh).
import 'dart:async';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';

import 'account_password.dart';
import 'accounts.dart';
import 'closed_reminders.dart';
import 'core.dart';
import 'local_vault.dart';
import 'must_change_password.dart';
import 'push.dart';
import 'recovery_notices.dart';
import 'sign_in.dart';
import 'theme.dart';
import 'unlocked_reset.dart';
import 'updates.dart';
import 'vault.dart';
import 'waiting.dart';
import 'widgets.dart' show WhenFree, whileBusy;
import 'window_chrome.dart';

final measuring = testSetting('PB_MEASURE') == '1';
var _readyReported = false;
final _measureFile = testSetting('PB_MEASURE_FILE');

/// A timing line for tools/measure.sh: to PB_MEASURE_FILE when set (a Windows
/// app has no stdout), and to stdout where there is one.
void report(String line) {
  final file = _measureFile;
  if (file != null) {
    File(file).writeAsStringSync('$line\n', mode: FileMode.append, flush: true);
  }
  try {
    stdout.writeln(line);
  } on Exception {
    // No console.
  }
}

Future<void> main(List<String> args) async {
  // Duo's way back on Windows and Linux: the OS opened this second copy of
  // the app with the link, which goes to the copy that's signing in
  // (two_step.dart); this one ends before it shows.
  if ((Platform.isWindows || Platform.isLinux) &&
      args.isNotEmpty &&
      args.first.startsWith('passbundle://')) {
    Core().handOverLink(args.first);
    exit(0);
  }
  WidgetsFlutterBinding.ensureInitialized();
  // The app under see-through status and navigation bars, on every version
  // of Android as Android 15 and later draw it, so the ground runs under
  // them (SystemBars, theme.dart).
  if (Platform.isAndroid) {
    unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge));
  }
  await Core.openOnThisDevice();
  // On a phone, the reminders it says while PassBundle is closed, as each
  // account last had them: an account a policy signed out of while closed
  // is gone, and so are its (closed_reminders.dart).
  unawaited(scheduleClosedReminders());
  // How the window's top is drawn on a computer (window_chrome.dart), known
  // before the first frame, so the app opens as it stays.
  await WindowFrameKeeper.instance.load();
  // Out of screenshots and screen sharing unless the person allowed them
  // (window_chrome.dart): the runner keeps the window out until it hears.
  if (keepsOutOfScreenshots) {
    await allowScreenshots(Core().screenshotsAllowed());
  }
  if (measuring) {
    SchedulerBinding.instance.addPostFrameCallback((_) {
      report('first-frame ${DateTime.now().microsecondsSinceEpoch}');
    });
  }
  // The tray, and Windows Hello with it, come from the desktop agent.
  if (!measuring && (Platform.isWindows || Platform.isMacOS)) {
    Core.startAgent();
  }
  // A newer release, at most once a day; the vault says so quietly. Not
  // while measuring (tools/measure.sh), which stays offline, and not at a
  // first start, whose first screen sends nothing (local_vault.dart).
  if (!measuring) checkOnStart(Core().accounts());
  // On Windows and Linux, an update waiting for this version to start hears
  // it did, once it's drawn (updates.dart).
  SchedulerBinding.instance.addPostFrameCallback((_) => updateStarted());
  runApp(const PassBundleApp());
}

class PassBundleApp extends StatefulWidget {
  const PassBundleApp({super.key, this.themeMode});

  /// Light, dark, or (when null) PB_THEME, else following the system.
  final ThemeMode? themeMode;

  @override
  State<PassBundleApp> createState() => _PassBundleAppState();
}

/// For tests: the next account that unlocks has its recovery flags read as
/// if the core were busy then (`readFlagsLater`).
@visibleForTesting
var debugFlagsBusyOnce = false;

/// For tests: how an account's recovery flags are read on an isolate of
/// their own (`flagsOf`), which a test can make fail.
@visibleForTesting
Future<Answer> Function(String account) debugReadFlags = Core.recoveryFlags;

class _PassBundleAppState extends State<PassBundleApp> {
  late ThemeMode mode =
      widget.themeMode ??
      switch (testSetting('PB_THEME')) {
        'dark' => ThemeMode.dark,
        'light' => ThemeMode.light,
        _ => ThemeMode.system,
      };
  final core = Core();

  /// The accounts signed in here, and the one shown (`Core.accounts`).
  late Map<String, dynamic> accounts;

  /// The shown account's state (or, with none, the sign-in screen's).
  late Map<String, dynamic> state;

  /// Signing in again to this account (by its id) while its vault is kept
  /// here (the server signed this device out): until it's done or left, a
  /// lock ends it ([endedByLock]), or another account shows. Signing in
  /// locks the vault, and its time to lock may come while the person gets
  /// their code: neither takes the screen away.
  String? signingInAgain;

  /// Settings' "Change master password" for the account shown went through
  /// (account_password.dart), and the core locked the account to sign in
  /// again with the new one: where that sign-in waits on a step (two-step
  /// login), or didn't finish, the sign-in screen shows it until it's done
  /// or left, or the account shown changes.
  AccountPasswordChanged? signingInAfterChange;

  /// Whether the sign-in screen shows in place of the vault kept here for
  /// the account shown.
  bool get signingInOver =>
      signingInAgain != null || signingInAfterChange != null;

  /// Whether a sign-in to the account shown is on screen, which a lock can
  /// end: the core is asked about it too ([watch], [fromComputer]).
  bool get signingInHere => signingInOver || gettingBackFor != null;

  /// What an account's lock screen says of a new master password whose
  /// answer came when no screen could show it, by the account's id, until it
  /// unlocks: that the server has it (`changed`, [passwordChanged] or a
  /// reset's words), or anything else (`words`).
  final lockWords =
      <String, ({String? changed, String Function(BuildContext)? words})>{};

  /// Whether its lock screen has something to say ([lockNotice]): then no
  /// biometric prompt comes over it by itself.
  bool get saysSomething =>
      lockWords.containsKey(Core.account) ||
      account(Core.account)?['signInEnded'] == true;

  /// [lockWords] for the account shown, and whether a lock ended a sign-in
  /// to it that wasn't done.
  String? lockNotice(BuildContext context) {
    final ended = account(Core.account)?['signInEnded'] == true;
    final kept = lockWords[Core.account];
    if (kept?.words case final words?) return words(context);
    return switch ((kept?.changed, ended)) {
      (final changed?, true) =>
        '$changed PassBundle locked before you finished signing in. '
            'Unlock with the new one, then sign in again.',
      (final changed?, false) => '$changed Unlock with the new one.',
      (null, true) =>
        'PassBundle locked before you finished signing in. '
            'Unlock, then sign in again.',
      (null, false) => null,
    };
  }

  /// An account as [accounts] has it, by its id.
  Map? account(String id) => (accounts['accounts'] as List? ?? const [])
      .cast<Map>()
      .where((a) => a['id'] == id)
      .firstOrNull;

  /// The new master passwords set here, counted so the vault after one is
  /// a screen of its own ([screenName]), as after an unlock: Settings and
  /// what's over it close, and a phone shows the vault's tab.
  int newPasswords = 0;

  /// A screen's name, for its MaterialApp and its pages: the account shown
  /// (or "adding") and its state, and [newPasswords] once there are any.
  String screenName(String who, Object? state) =>
      newPasswords == 0 ? '$who $state' : '$who $state $newPasswords';

  /// What [AccountPasswordChanged] says: the vault, once the sign-in with
  /// the new master password is done, or the sign-in screen at the step it
  /// got to. Another account's (a fix over the vault for a request on it,
  /// recovery_notices.dart) is shown first. Either way "This wasn't me"
  /// asks that account nothing more.
  bool heardPasswordChanged(AccountPasswordChanged change) {
    final id = change.account;
    final done = change.answer.ok && change.answer.body['step'] == 'done';
    // Should the person lock or go elsewhere before the core is free, its
    // lock screen says so.
    lockWords[id] = (changed: change.said, words: null);
    void show(Map<String, dynamic> read) {
      mustChange.remove(id);
      resettingFor = null;
      signingInAgain = null;
      if (done) {
        showVaultAfterChange(change.said, read);
      } else {
        signingInAfterChange = change;
        refresh(read: read);
      }
    }

    if (id == Core.account) {
      showWhenFree(openingVault, () => Answer(core.accounts()), show: show);
    } else {
      showWhenFree(
        switchingAccounts,
        () => core.switchTo(id),
        to: id,
        show: show,
      );
    }
    return true;
  }

  /// Answers to a new master password that came too late for the screen that
  /// asked ([latePasswordAnswers]), until the core is free to say how things
  /// stand.
  final lateAnswers = <LatePasswordAnswer>[];
  late final whenHeard = WhenFree(hearLate);

  void heardLate() {
    if (latePasswordAnswers.value case final answer?) lateAnswers.add(answer);
    if (!hearLate()) whenHeard.start();
  }

  /// Shows what the late answers say, once the core is free: whether it was.
  bool hearLate() {
    if (!mounted || lateAnswers.isEmpty) return true;
    if (!look(always: true)) return false;
    final heard = [...lateAnswers];
    lateAnswers.clear();
    heard.forEach(settle);
    return true;
  }

  /// Where a late answer leaves the person: at the step the sign-in with the
  /// new master password waits on, or in the vault, if its account still
  /// shows and they've done nothing newer; otherwise the account's lock
  /// screen says what happened. Nothing for an account that's gone.
  void settle(LatePasswordAnswer answer) {
    final id = answer.account;
    final now = account(id);
    if (now == null) return;
    final open = now['state'] == 'unlocked';
    final here = !adding && Core.account == id && answer.asked == movedOn;
    if (answer.change case final change?) {
      final done = change.answer.body['step'] == 'done';
      final asks = change.answer.body['signingIn'];
      final waits = asks != null && asks == now['signingIn'];
      if (here && change.answer.ok && done && open) {
        return showVaultAfterChange(change.said);
      }
      if (here && !done && (change.answer.ok ? waits : !open)) {
        heardPasswordChanged(change);
        return;
      }
      // Nobody will type its code: the core lets go of that sign-in.
      if (waits) core.cancelSignIn();
    } else if (here && open) {
      return say(answer.words!);
    }
    setState(
      () => lockWords[id] = (changed: answer.change?.said, words: answer.words),
    );
  }

  /// Says it once, at the foot of the screen shown next, if that's still for
  /// this account.
  void say(String Function(BuildContext) words) {
    final account = Core.account;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final context = shownContext;
      if (!mounted || Core.account != account || context == null) return;
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(words(context))));
    });
  }

  /// The vault, signed in with the new master password, saying so ([said]:
  /// Settings' words, or a reset's).
  void showVaultAfterChange([
    String said = passwordChanged,
    Map<String, dynamic>? read,
  ]) {
    signingInAfterChange = null;
    newPasswords++;
    enterVault(read);
    final account = Core.account;
    if (state['state'] == 'locked') {
      // Its time to lock came first: the lock screen says it.
      setState(() => lockWords[account] = (changed: said, words: null));
      return;
    }
    say((_) => said);
  }

  /// "Forgot your master password?" on this account's lock screen (by its
  /// id): getting back into it (getting_back.dart), until that's left, or
  /// the account shown changes or unlocks.
  String? gettingBackFor;

  /// "Set a new master password on this device" from this account's lock
  /// screen (by its id), which unlocked it for that (unlocked_reset.dart):
  /// the reset's pages in front of the vault, until they're left, or the
  /// account shown changes or locks.
  String? resettingFor;

  /// The first screen's "Go to it": the sign-in screen opens on that kept
  /// request's wait.
  ({String server, String email})? resuming;

  /// Adding another account: the sign-in screen, and back to the one shown.
  bool adding = false;

  // Opening the authenticator or the browser hides this app. On resume
  // keep setup on screen while its account is still unlocked, including
  // when a different account locks in the meantime.
  String? setupScreen;

  void beginSetup() {
    setupScreen = screen;
    accounts = core.accounts();
    watch();
  }

  void enterVault([Map<String, dynamic>? read]) {
    setupScreen = null;
    adding = false;
    signingInAgain = null;
    lockWords.remove(Core.account);
    refresh(withPassword: true, read: read);
  }

  /// On a first start (local_vault.dart): "Sign in" or "Create account"
  /// picked on the first screen, and which; the sign-in screen opens then.
  bool started = false;
  bool startCreating = false;

  /// Making a vault that stays on this device: from the first screen, or
  /// the account menu's "New vault on this device".
  bool makingVault = false;

  /// Restoring a backup of one: from the first screen, Settings, or the
  /// lock screen of a vault that doesn't open.
  bool restoring = false;

  /// Whether this device allows a vault that's only on it now, and why
  /// not (`Core.localVaultsAllowed`): read with the accounts.
  Map<String, dynamic>? localAllowed;

  /// What the vault opens to show, when the screens switched to its account
  /// to show it (an item picked in "All accounts", say), and for which
  /// screen: dropped once that screen is gone.
  VaultStart? start;
  String? startScreen;

  /// Unlocked just now with the master password (signing in, or the lock
  /// screen's field), not biometrics: a phone may offer biometrics for next
  /// time (unlock_offer.dart).
  bool withPassword = false;

  /// Asks the phone's lock screen to start the biometric prompt by itself
  /// (sign_in.dart, `UnlockScreen.promptBiometric`): as the app opens
  /// locked, and each time it comes back to the front locked, never after
  /// the person pressed Lock or while it's in use. Counted against how many
  /// the lock screen has taken, so one never waits for a later lock.
  int biometricAsks = 1;
  int biometricAsksTaken = 0;
  bool get promptBiometric => biometricAsks > biometricAsksTaken;

  /// The accounts unlocked at the last look, to tell an unlock from a vault
  /// that was open already ([noteUnlocks]).
  Set<String> unlockedBefore = const {};

  /// The accounts whose vault waits for a new master password, and why, as
  /// each unlocked or as the unlock's sync said: "This wasn't me" marked it,
  /// or the one it was unlocked with doesn't meet an organization's policy
  /// (must_change_password.dart). An account that locks or signs out is asked
  /// again at its next unlock; a vault already open isn't interrupted.
  final mustChange = <String, MustChange>{};

  /// The accounts that unlocked while the core was busy: whether they need a
  /// new master password is read on an isolate of its own, and their vault
  /// waits for the answer ([readFlagsLater]).
  final readingFlags = <String>{};

  /// Each account that unlocked since the last look, whatever unlocked it,
  /// is marked as the core says ([markIfMustChange]).
  void noteUnlocks() {
    final now = {
      for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>())
        if (a['state'] == 'unlocked' && a['local'] != true) a['id'] as String,
    };
    for (final id in now.difference(unlockedBefore)) {
      lockWords.remove(id);
      if (markIfMustChange(id) == null) readFlagsLater(id);
    }
    mustChange.removeWhere((id, _) => !now.contains(id));
    readingFlags.removeWhere((id) => !now.contains(id));
    unlockedBefore = now;
  }

  /// Whether the account needs a new master password before its vault opens,
  /// kept in [mustChange] when it does; null while the core is busy, which
  /// this doesn't wait for.
  bool? markIfMustChange(String id) {
    final busy = debugFlagsBusyOnce;
    debugFlagsBusyOnce = false;
    final flags = busy ? null : core.recoveryFlagsIfFree(id);
    if (flags == null) return null;
    return mark(id, flags);
  }

  /// Keeps what the flags say in [mustChange]: whether they ask for a new
  /// master password.
  bool mark(String id, Map<String, dynamic> flags) {
    final why = MustChange.of(flags);
    if (why == null) return false;
    mustChange[id] = why;
    return true;
  }

  /// The flags of an account that unlocked while the core was busy, read on
  /// an isolate of its own; its vault waits until they're in.
  void readFlagsLater(String id) {
    readingFlags.add(id);
    unawaited(
      flagsOf(id, wanted: () => readingFlags.contains(id)).then((answer) {
        if (answer == null || !mounted || !readingFlags.contains(id)) return;
        setState(() {
          readingFlags.remove(id);
          mark(id, answer.body);
        });
      }),
    );
  }

  /// An account's recovery flags, read on an isolate of its own, and asked
  /// again each second while that fails, for as long as they're [wanted]:
  /// its vault never opens without them. Null once they no longer are.
  Future<Answer?> flagsOf(String id, {required bool Function() wanted}) async {
    while (mounted && wanted()) {
      try {
        return await debugReadFlags(id);
      } catch (_) {
        await Future<void>.delayed(const Duration(seconds: 1));
      }
    }
    return null;
  }

  /// After the unlock's sync of the vault shown (vault.dart): the mark as
  /// the server has it now. True when it's set, and the vault gives way.
  Future<bool> afterUnlockSync(String account) async {
    if (!mounted || account != Core.account) return false;
    var marked = markIfMustChange(account);
    // The core busy a moment more (a check on a timer, say): asked again
    // after each frame for a while, then on an isolate of its own.
    for (var i = 0; marked == null && i < 30; i++) {
      await WidgetsBinding.instance.endOfFrame;
      if (!mounted || account != Core.account) return false;
      marked = markIfMustChange(account);
    }
    if (marked == null) {
      final answer = await flagsOf(
        account,
        wanted: () => account == Core.account,
      );
      if (answer == null || !mounted || account != Core.account) return false;
      marked = mark(account, answer.body);
    }
    if (!marked) return false;
    setState(() {});
    return true;
  }

  /// A sync says nothing asks for a new one any more: the vault.
  void mustChangeCleared(String account) {
    if (!mounted) return;
    setState(() => mustChange.remove(account));
  }

  /// The locked accounts, for the lock screen's line about someone getting
  /// back in (recovery_notices.dart): asked while the app runs.
  void watchLocked() => lockedRecoveries.watch([
    for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>())
      if (a['state'] == 'locked' && a['local'] != true) a['id'] as String,
  ]);

  void lockedChanged() {
    if (mounted) setState(() {});
  }

  /// While unlocked, or with a sign-in on screen that a lock can end, asks
  /// the core every two seconds whether to lock by itself.
  Timer? ticker;
  DateTime lastUsed = DateTime(0);

  /// The native runner's word that the computer is about to sleep.
  static const computer = MethodChannel('passbundle/computer');

  /// Leaving the screen and coming back (on phones, the app switcher and home).
  late final AppLifecycleListener lifecycle;

  /// Each state's pages, for the window's buttons (window_chrome.dart): each
  /// state has a MaterialApp, and so a Navigator, of its own.
  final pages = <Object?, WindowPages>{};

  /// The screen shown: its account, and its state.
  String screen = '';

  /// Where asking before signing out opens: over the screen shown, by its
  /// Navigator (each screen's own, so nothing open over one moves to the
  /// next).
  BuildContext? get shownContext => pages[screen]?.navigator?.overlay?.context;

  @override
  void initState() {
    super.initState();
    // The account shown last, as the core opened them.
    accounts = core.accounts();
    Core.account = accounts['active'] as String? ?? '';
    state = core.state();
    if (localVaultsHere) localAllowed = core.localVaultsAllowed();
    // Opened unlocked (Android's autofill unlocked it in this process): no
    // prompt waits for a later lock.
    if (state['state'] != 'locked') biometricAsksTaken = biometricAsks;
    computer.setMethodCallHandler(fromComputer);
    tellPush();
    HardwareKeyboard.instance.addHandler(keyPressed);
    // An account's name or color changed (Settings): the menus show it.
    accountsChanged.addListener(refresh);
    latePasswordAnswers.addListener(heardLate);
    // Opened unlocked (Android's autofill): that was an unlock too.
    noteUnlocks();
    lockedRecoveries.addListener(lockedChanged);
    watchLocked();
    lifecycle = AppLifecycleListener(
      // "Immediately" locks as the app leaves the screen: each account whose
      // choice, or policy, that is.
      onHide: () {
        whenBack.stop();
        if (anyUnlocked) lockIfSaid(core.left());
      },
      onShow: cameBack,
      // The window closed, or Quit.
      onExitRequested: () async {
        core.ending();
        return AppExitResponse.exit;
      },
    );
    watch();
  }

  /// The app is back in front, and the core hasn't answered yet: what waits
  /// until it's free ([cameBack]).
  late final whenBack = WhenFree(lookBack);

  /// Back in front: whether to lock is checked at once, before the vault is
  /// in front of anyone, also while the core is busy with a slower call (a
  /// sync, say), which nothing here waits for ([tick]).
  void cameBack() {
    if (anyUnlocked) tick();
    // Back locked: the phone's lock screen asks for the biometric.
    askBiometric();
    if (!lookBack()) whenBack.start();
  }

  /// The accounts as they are now that the app is back, once the core is
  /// free: whether it was. Android's autofill may have unlocked an account
  /// meanwhile (it runs in this process), and then the vault shows, if its
  /// time isn't up.
  bool lookBack() {
    final locked = state['state'] == 'locked';
    if (!look()) return false;
    if (anyUnlocked) tick();
    if (!locked) askBiometric();
    return true;
  }

  void askBiometric() {
    if (adding || state['state'] != 'locked') return;
    setState(() => biometricAsks = biometricAsksTaken + 1);
  }

  /// Shows the accounts as the core has them now, if anything changed:
  /// false, and nothing is shown, while the core is busy with a slower call,
  /// which this doesn't wait for.
  /// [always]: also where nothing did.
  bool look({bool always = false}) {
    final now = core.accountsNow();
    if (now?['accounts'] is! List) return false;
    final waited = pendingLocks.isNotEmpty;
    pendingLocks.clear();
    if (always || waited || seen(now!) != seen(accounts)) refresh(read: now);
    return true;
  }

  /// What the core said to leaving the screen, or to going to sleep: an
  /// account that locks for it shows locked at once, also when the core is
  /// busy and locks it only as soon as it isn't.
  void lockIfSaid(Map<String, dynamic> said) {
    if (said['locked'] == true || said['busy'] == true) tick();
  }

  /// Whether any account is unlocked: then the core is asked whether to lock.
  bool get anyUnlocked => (accounts['accounts'] as List? ?? const []).any(
    (a) => (a as Map)['state'] == 'unlocked',
  );

  /// The accounts and their states, to tell whether anything changed: a
  /// local vault's being read-only too, which an administrator can change
  /// while the app runs, and a sign-in that a lock ended.
  static String seen(Map<String, dynamic> accounts) => [
    accounts['active'],
    for (final a in (accounts['accounts'] as List? ?? const []))
      '${(a as Map)['id']} ${a['state']} ${a['readOnly']} '
          '${a['locks']} ${a['signInEnded']}',
  ].join(',');

  @override
  void dispose() {
    accountsChanged.removeListener(refresh);
    latePasswordAnswers.removeListener(heardLate);
    whenHeard.stop();
    lockedRecoveries.removeListener(lockedChanged);
    lockedRecoveries.stop();
    lifecycle.dispose();
    whenBack.stop();
    _whenFree?.stop();
    ticker?.cancel();
    HardwareKeyboard.instance.removeHandler(keyPressed);
    computer.setMethodCallHandler(null);
    super.dispose();
  }

  /// Shows the accounts as they are now: as the core says, or as it just did
  /// ([read], from [Core.accountsNow]).
  void refresh({bool withPassword = false, Map<String, dynamic>? read}) {
    final before = signedIn;
    final shownBefore = Core.account;
    final locksBefore = account(shownBefore)?['locks'];
    setState(() {
      accounts = read ?? core.accounts();
      noteUnlocks();
      if (setupScreen != null) {
        final stillOpen = (accounts['accounts'] as List).cast<Map>().any(
          (a) => a['id'] == Core.account && a['state'] == 'unlocked',
        );
        if (stillOpen) return;
        setupScreen = null;
        adding = false;
      }
      final now = account(shownBefore);
      if (now != null && now['locks'] != locksBefore) endedByLock(shownBefore);
      // The one the core shows, unless another is being added.
      if (!adding) Core.account = accounts['active'] as String? ?? '';
      // The accounts' answer has the state of the one it shows.
      if (read == null) {
        state = core.state();
      } else if (!adding) {
        state = read;
      }
      if (localVaultsHere) localAllowed = core.localVaultsAllowed();
      lockWords.removeWhere((id, _) => account(id) == null);
      if (signingInAgain != Core.account) signingInAgain = null;
      if (signingInAfterChange?.account != Core.account) {
        signingInAfterChange = null;
      }
      if (state['state'] != 'locked' || gettingBackFor != Core.account) {
        gettingBackFor = null;
      }
      if (state['state'] != 'unlocked' || resettingFor != Core.account) {
        resettingFor = null;
      }
      this.withPassword = withPassword;
      // Shown unlocked (or signed out): an ask from before is done with.
      if (state['state'] != 'locked') biometricAsksTaken = biometricAsks;
    });
    // An account signed out of: iOS forgets what it suggested from it, and
    // the phone the reminders it had waiting for it (closed_reminders.dart).
    if (signedIn.length < before.length) {
      Core.suggest();
      unawaited(scheduleClosedReminders());
    }
    tellPush();
    watch();
    watchLocked();
  }

  /// The account shown locked, by the person, or by the computer sleeping or
  /// its screen locking, not by its time: that ends a sign-in to it, so its
  /// screen goes, and what was asked for before brings none up. Inside
  /// setState.
  void endedByLock(String id) {
    movedOn++;
    if (signingInAfterChange case final change? when change.account == id) {
      lockWords[id] = (changed: change.said, words: null);
    }
    signingInAgain = null;
    signingInAfterChange = null;
    gettingBackFor = null;
  }

  /// Android's push for sign-in requests while closed (push.dart): which
  /// accounts are signed in and unlocked, when that changes.
  void tellPush() {
    // Accounts only: a local vault is never handed to push.
    final all = [
      for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>())
        if (a['local'] != true) a,
    ];
    unawaited(
      syncPush(
        signedIn: [for (final a in all) a['id'] as String],
        unlocked: [
          for (final a in all)
            if (a['state'] == 'unlocked') a['id'] as String,
        ],
      ),
    );
  }

  /// The accounts signed in here, by id.
  Set<String> get signedIn => {
    for (final a in (accounts['accounts'] as List? ?? const []))
      (a as Map)['id'] as String,
  };

  /// What the person asked for that shows another account, while the core is
  /// busy with a slower call: a page of its own covers everything until it's
  /// done ([showWhenFree]). [doing] is what it says, and [to] the account
  /// asked for, if it's one.
  ({String doing, String? to})? waiting;
  WhenFree? _whenFree;

  /// Shows the accounts as [ask], a call to the core that answers them, has
  /// them: at once if the core is free. While it's busy with a slower call
  /// (a sync, say) nothing waits on the screens' own thread: a page that says
  /// what PassBundle is doing covers everything, with nothing of the account
  /// left on it or behind it, and [ask] is tried again until the core is
  /// free. `Core.account` only changes with the core's answer, so nothing of
  /// one account ever shows as another's. The last thing asked is the one
  /// that happens: it takes the place of any that still waits.
  ///
  /// [show] shows the answer. If the core refuses, the account shown before
  /// is back, and says so.
  void showWhenFree(
    String doing,
    Answer Function() ask, {
    String? to,
    required void Function(Map<String, dynamic> read) show,
  }) {
    stopWaiting();
    bool attempt() {
      Answer? answer;
      try {
        answer = core.ifFree(ask);
      } catch (_) {
        answer = Answer({'ok': false});
      }
      if (answer == null) return false;
      stopWaiting();
      if (answer.ok && answer.body['accounts'] is List) {
        show(answer.body);
      } else {
        backAfterRefusal(doing, to);
      }
      return true;
    }

    if (attempt()) return;
    setState(() => waiting = (doing: doing, to: to));
    _whenFree = WhenFree(attempt)..start();
  }

  void stopWaiting() {
    _whenFree?.stop();
    _whenFree = null;
    waiting = null;
  }

  /// The core refused what [showWhenFree] asked: the accounts as they are,
  /// with why. As the screens last had them, if the core doesn't say that
  /// either.
  void backAfterRefusal(String doing, String? to) {
    String why() {
      final gone =
          to != null &&
          !(accounts['accounts'] as List? ?? const []).any(
            (a) => (a as Map)['id'] == to,
          );
      return gone
          ? 'That account isn\'t on this device anymore.'
          : to != null
          ? 'Couldn\'t switch accounts. Try again.'
          : 'That didn\'t work. Try again.';
    }

    bool attempt() {
      Answer? now;
      try {
        now = core.ifFree(() => Answer(core.accounts()));
      } catch (_) {
        now = Answer({'ok': false});
      }
      if (now == null) return false;
      stopWaiting();
      adding = false;
      now.body['accounts'] is List
          ? refresh(read: now.body)
          : setState(showAsLastKnown);
      say((_) => why());
      return true;
    }

    if (attempt()) return;
    setState(() => waiting = (doing: doing, to: null));
    _whenFree = WhenFree(attempt)..start();
  }

  /// The sign-in screen's, as the core has it with nobody signing in.
  Map<String, dynamic> get signedOutState => {
    'state': 'signedOut',
    ...Map<String, dynamic>.from(accounts['last'] as Map? ?? const {}),
  };

  /// The account the core shows, as the screens last had it, without asking
  /// the core.
  void showAsLastKnown() {
    adding = false;
    Core.account = accounts['active'] as String? ?? '';
    state = signedOutState;
    for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>()) {
      if (a['id'] == Core.account) state = Map<String, dynamic>.from(a);
    }
  }

  /// Lock, on the page that waits: the last thing asked, so what waited
  /// doesn't happen. The page names no account, so the one it left and the
  /// one asked for both lock, now or as soon as the core is free, and the
  /// lock screen of the one it left shows at once.
  void lockWhileWaiting() {
    final both = {
      for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>())
        if (a['id'] == accounts['active'] || a['id'] == waiting?.to)
          a['id'] as String,
    };
    stopWaiting();
    endedByLock(accounts['active'] as String? ?? '');
    for (final id in both) {
      core.lock(id);
    }
    // Nor does a sign-in stay that the person was on their way back from.
    core.leaveSignIn();
    // Locked by the person: the lock screen waits for them.
    biometricAsksTaken = biometricAsks;
    showAsLastKnown();
    showLocked(both);
  }

  /// Switching to an account, in one call that also gives up a sign-in that
  /// was being added.
  Answer askToSwitch(String id) {
    if (adding) core.cancelSignIn();
    return core.switchTo(id);
  }

  /// Shows another account, unlocked or not; the one shown stays as it is.
  void switchTo(String id) {
    movedOn++;
    showWhenFree(
      switchingAccounts,
      () => askToSwitch(id),
      to: id,
      show: (read) {
        adding = false;
        start = null;
        refresh(read: read);
      },
    );
  }

  /// Shows another account's vault, opening what was picked from it there
  /// (an item from "All accounts", a new item in the account chosen for it).
  void openIn(String id, VaultStart where) {
    movedOn++;
    showWhenFree(
      switchingAccounts,
      () => core.switchTo(id),
      to: id,
      show: (read) {
        start = where;
        startScreen = screenName(id, 'unlocked');
        refresh(read: read);
      },
    );
  }

  /// Adding another account: the sign-in screen, with the way back. It needs
  /// nothing of the core, which may be busy with a slower call: then it
  /// opens with the server and email last used, as the core would have it.
  void add() {
    movedOn++;
    stopWaiting();
    core.leaveSignIn();
    setState(() {
      adding = true;
      Core.account = '';
      state = core.ifFree(core.state) ?? signedOutState;
    });
  }

  /// Back from adding an account (or signing in again) to the one shown.
  void cancelSigningIn() {
    movedOn++;
    showWhenFree(
      goingBack,
      () => Answer(core.cancelSignIn()),
      show: (read) {
        adding = false;
        signingInAgain = null;
        refresh(read: read);
      },
    );
  }

  /// The vault's "Sign in", once the server signed this device out: over it,
  /// with nothing of the vault left under it.
  void signInAgain() {
    movedOn++;
    setState(() => signingInAgain = Core.account);
    watch();
  }

  /// "Forgot your master password?" on the lock screen shown: getting back
  /// into its account.
  void getBackIn() {
    movedOn++;
    setState(() => gettingBackFor = Core.account);
    watch();
  }

  /// "Sign in" or "Create account" on the first screen: the sign-in screen,
  /// and the update check the start would have made (local_vault.dart).
  void pickAccounts({required bool creating}) {
    setState(() {
      started = true;
      startCreating = creating;
    });
    if (!measuring) unawaited(checkForUpdatesOnStart());
  }

  /// Back to the first screen from the sign-in screen it opened.
  void backToFirstScreen() => setState(() {
    started = false;
    startCreating = false;
    resuming = null;
  });

  /// The first screen's "Go to it", for a request kept here: the sign-in
  /// screen, on its wait.
  void resume(({String server, String email}) kept) {
    setState(() => resuming = kept);
    pickAccounts(creating: false);
  }

  /// The account menu's "New vault on this device", and the first screen's
  /// "Use PassBundle without an account".
  void newVault() {
    movedOn++;
    setState(() => makingVault = true);
  }

  /// "Restore a backup": its page, over whatever was shown.
  void restore() {
    movedOn++;
    setState(() => restoring = true);
  }

  /// Deletes the local vault shown, once the person says so (with its
  /// master password, or its name and "delete"); the next account or vault
  /// shows, or the first screen.
  Future<void> deleteVault(BuildContext context) async {
    final deleted = await askToDeleteVault(
      context,
      id: Core.account,
      name: vaultName(state['name'] as String?),
      open: state['state'] == 'unlocked',
    );
    if (deleted && mounted) refresh();
  }

  /// Signs out of the account shown, once the person says so; the next one
  /// shows, or the sign-in screen. A local vault shown is deleted instead.
  Future<void> signOut(BuildContext context) async {
    if (Core.isLocal()) return deleteVault(context);
    // The question doesn't wait: while the core is busy with a slower call,
    // or the desktop agent doesn't answer, it says "if" about biometrics.
    final status = core.accountsNow() == null
        ? null
        : await Core.biometricStatus()
              .then<Map<String, dynamic>?>((status) => status)
              .timeout(const Duration(seconds: 1), onTimeout: () => null);
    if (!context.mounted) return;
    final several = (accounts['accounts'] as List? ?? const []).length > 1;
    final sure = await askToSignOut(
      context,
      method: status?['status'] == 'setUp'
          ? status!['method'] as String?
          : null,
      methodKnown: status != null,
      email: state['email'] as String?,
      others: several,
    );
    if (!sure) return;
    coverForSignOut();
    await forgetPushFirst();
    if (!mounted) return;
    await signOutShown();
  }

  /// Its push endpoint goes from its server first, while its session works;
  /// signing out goes on whatever that does.
  Future<void> forgetPushFirst() async {
    try {
      await forgetPush(Core.account);
    } catch (_) {}
  }

  /// The account being signed out: "Signing out..." covers everything from
  /// the tap until it's done, which can take as long as its server does.
  String? signingOut;

  /// Covers the account shown with "Signing out...", over anything opened
  /// from it.
  void coverForSignOut() {
    movedOn++;
    pages[screen]?.navigator?.popUntil((route) => route.isFirst);
    setState(() => signingOut = Core.account);
  }

  /// Signs out of the account shown, on an isolate of its own, then shows
  /// what's next; if it couldn't, the account again, and why.
  Future<void> signOutShown() async {
    final id = Core.account;
    if (signingOut != id) coverForSignOut();
    Answer answer;
    try {
      answer = await whileBusy(() => Core.signOutInBackground(id));
    } catch (_) {
      answer = Answer({'ok': false});
    }
    if (!mounted) return;
    signingOut = null;
    refresh();
    if (answer.ok) return;
    final said = answer.error ?? 'Couldn\'t sign out. Try again.';
    say((_) => said);
  }

  /// Locks the account shown, as its Lock button does.
  void lockShown() {
    movedOn++;
    final locked = core.lock();
    // Locked by the person: the lock screen waits for them.
    biometricAsksTaken = biometricAsks;
    if (locked['pending'] == true) {
      showLocked({Core.account});
    } else {
      refresh();
    }
  }

  /// Accounts locked while the core was busy with a slower call: the core
  /// locks each as soon as that call is done, before anything can read it,
  /// and the screens show them locked from now on, without asking the core
  /// until it isn't busy ([tick]).
  final pendingLocks = <String>{};

  /// Shows these accounts locked, from what the screens know
  /// ([pendingLocks]).
  void showLocked(Set<String> ids) {
    setState(() {
      pendingLocks.addAll(ids);
      accounts = {
        ...accounts,
        'accounts': [
          for (final a
              in (accounts['accounts'] as List? ?? const []).cast<Map>())
            ids.contains(a['id']) ? {...a, 'state': 'locked'} : a,
        ],
      };
      if (ids.contains(Core.account)) state = {...state, 'state': 'locked'};
      // Its next unlock is one, whatever unlocks it ([noteUnlocks]).
      unlockedBefore = unlockedBefore.difference(ids);
      mustChange.removeWhere((id, _) => ids.contains(id));
      readingFlags.removeAll(ids);
    });
    watch();
  }

  void watch() {
    // Until the core isn't busy, it's asked about accounts locked meanwhile.
    if (anyUnlocked || pendingLocks.isNotEmpty || signingInHere) {
      ticker ??= Timer.periodic(const Duration(seconds: 2), (_) => tick());
    } else {
      ticker?.cancel();
      ticker = null;
    }
  }

  /// Asks the core whether to lock: any account that locked just now, or
  /// that locked or unlocked some other way (Android's autofill, say),
  /// shows as it is.
  void tick() {
    final ticked = core.tick();
    final waits = ticked['busy'] == true;
    if (!waits) {
      final same =
          pendingLocks.isEmpty &&
          ticked['locked'] != true &&
          seen(ticked) == seen(accounts);
      if (same || look()) return;
    }
    // The core is busy: an account whose time is up locks as soon as it
    // isn't, and one that isn't open is locked already. Both show locked
    // now: that the core can't say more yet never means "still unlocked".
    final open = {
      if (waits)
        ...(ticked['open'] as List? ?? const []).cast<String>()
      else
        for (final a in (ticked['accounts'] as List? ?? const []).cast<Map>())
          if (a['state'] == 'unlocked') a['id'] as String,
    };
    final now = {
      for (final a in (accounts['accounts'] as List? ?? const []).cast<Map>())
        if (a['state'] == 'unlocked' && !open.contains(a['id']))
          a['id'] as String,
    };
    if (now.isNotEmpty) showLocked(now);
  }

  Future<void> fromComputer(MethodCall call) async {
    if (call.method == 'sleeping' && (anyUnlocked || signingInHere)) {
      final said = core.sleeping();
      // It may have ended a sign-in to an account that's locked for it.
      signingInHere ? tick() : lockIfSaid(said);
    }
    // The Mac's PassBundle menu, Settings… (Command-comma): the vault
    // shown opens them; locked, there's nothing to set yet.
    if (call.method == 'settings' && state['state'] == 'unlocked') {
      settingsAsked.value++;
    }
    // A phone's expiration reminder tapped while PassBundle runs: the vault
    // shows Expiring soon, now or once it's unlocked (closed_reminders.dart).
    if (call.method == 'expiring') expiringAsked.value++;
    // The Mac's Edit menu, Cut and Copy: what Command-X and Command-C do
    // where the keyboard is, so a secret field the person showed copies
    // through the core (secret_copy.dart), and a hidden one copies nothing.
    if (call.method == 'cut' || call.method == 'copy') {
      final focused = primaryFocus?.context;
      if (focused != null) {
        Actions.maybeInvoke(
          focused,
          call.method == 'cut'
              ? const CopySelectionTextIntent.cut(SelectionChangedCause.keyboard)
              : CopySelectionTextIntent.copy,
        );
      }
    }
  }

  /// The person used the app: the core hears it at most once a second.
  void used() {
    final now = DateTime.now();
    // The page that waits shows no account: nothing on it is use of one.
    if (waiting != null ||
        (state['state'] != 'unlocked' && setupScreen == null) ||
        now.difference(lastUsed) < const Duration(seconds: 1)) {
      return;
    }
    lastUsed = now;
    core.used();
  }

  bool keyPressed(KeyEvent event) {
    used();
    return false;
  }

  @override
  Widget build(BuildContext context) {
    final server = state['server'] as String?;
    final email = state['email'] as String?;
    final local = state['local'] == true;
    final allowed = localAllowed;
    final menu = AccountsMenu.from(
      accounts,
      onSwitch: switchTo,
      onAdd: add,
      onSignOut: () {
        final context = shownContext;
        if (context != null) signOut(context);
      },
      onNewVault: localVaultsHere ? newVault : null,
      newVaultWords: allowed == null || allowed['allowed'] == true
          ? null
          : allowed['words'] as String?,
      onRestore: localVaultsHere ? restore : null,
    );
    // Nothing here, and nothing ever signed in to here: the first screen,
    // which sends nothing until someone picks.
    final firstScreen =
        !adding &&
        !local &&
        state['state'] == 'signedOut' &&
        isFirstStart(accounts);
    final Widget home;
    var vault = false;
    if (waiting case final waits?) {
      home = WaitingPage(
        key: const Key('waiting-page'),
        doing: waits.doing,
        // Another account can be asked for instead, the one left too: the
        // menu marks the one asked for.
        menu: AccountsMenu.from(
          {...accounts, 'active': waits.to},
          onSwitch: switchTo,
          onAdd: add,
          onSignOut: () {},
        ),
        onLock: anyUnlocked ? lockWhileWaiting : null,
      );
    } else if (signingOut != null) {
      // Nothing of the vault behind it while the sign-out is on its way.
      home = const WaitingPage(
        key: Key('signing-out'),
        doing: 'Signing out...',
      );
    } else if (makingVault) {
      home = MakeVaultScreen(
        taken: {for (final a in menu.accounts) a.tone},
        onMade: () {
          makingVault = false;
          refresh();
        },
        onCancel: () => setState(() => makingVault = false),
      );
    } else if (restoring) {
      // Leaving it, either way, lets the core let go of the backup.
      home = RestoreScreen(
        onRestored: (_) {
          restoring = false;
          refresh();
        },
        onCancel: () => setState(() => restoring = false),
      );
    } else if (adding) {
      home = SignInScreen(
        adding: true,
        onSetup: beginSetup,
        onSignedIn: enterVault,
        onCancel: cancelSigningIn,
      );
    } else if (signingInAfterChange case final change?) {
      // Signing in with the new master password Settings set: the step it
      // waits on, or why it didn't finish. Leaving it leaves the account
      // locked, for its lock screen.
      home = SignInScreen(
        server: server,
        email: email,
        afterPasswordChange: change.answer,
        onSignedIn: () => showVaultAfterChange(change.said),
        onCancel: () {
          signingInAfterChange = null;
          lockWords[Core.account] = (changed: change.said, words: null);
          cancelSigningIn();
        },
      );
    } else if (firstScreen && !started && signingInAgain == null) {
      home = FirstScreen(
        onSignIn: () => pickAccounts(creating: false),
        onCreate: () => pickAccounts(creating: true),
        onLocal: newVault,
        onRestore: restore,
        onGoToKept: resume,
      );
    } else if (state['state'] == 'signedOut' || signingInAgain != null) {
      final fromFirst = firstScreen && signingInAgain == null;
      home = SignInScreen(
        server: server,
        email: email,
        creating: fromFirst && startCreating,
        resume: fromFirst ? resuming : null,
        backLabel: fromFirst ? 'Back' : null,
        onSetup: beginSetup,
        onSignedIn: enterVault,
        onCancel: signingInAgain != null
            ? cancelSigningIn
            : fromFirst
            ? backToFirstScreen
            : null,
      );
    } else if (local && state['state'] == 'locked') {
      home = LocalUnlockScreen(
        name: vaultName(state['name'] as String?),
        readOnlyWords: state['readOnlyWords'] as String?,
        menu: menu,
        // Its PIN and biometrics (piece 8): the prompt by itself, as an
        // account's lock screen has it.
        promptBiometric: promptBiometric,
        onPrompted: () => setState(() => biometricAsksTaken = biometricAsks),
        onUnlocked: (withPassword) {
          if (measuring) {
            report('unlocked 0 ms, ${core.list('').length} items');
          }
          refresh(withPassword: withPassword);
        },
        onDelete: () {
          final context = shownContext;
          if (context != null) deleteVault(context);
        },
      );
    } else if (state['state'] == 'locked' && gettingBackFor == Core.account) {
      // Getting back into the account shown, on the sign-in screen's pages:
      // its finish signs it in again here.
      home = SignInScreen(
        server: server,
        email: email,
        gettingBack: (server: server!, email: email!),
        onSetup: beginSetup,
        onSignedIn: enterVault,
        onCancel: () {
          core.leaveSignIn();
          setState(() => gettingBackFor = null);
        },
      );
    } else if (state['state'] == 'locked') {
      home = UnlockScreen(
        email: email!,
        server: server!,
        menu: menu,
        notice: lockNotice,
        onForgot: getBackIn,
        // Unlocked for a new master password: the reset's pages, then the
        // vault.
        onReset: () {
          movedOn++;
          resettingFor = Core.account;
          refresh();
        },
        // A master password changed since this vault came down.
        onSignIn: signInAgain,
        promptBiometric: promptBiometric && !saysSomething,
        onPrompted: () => setState(() => biometricAsksTaken = biometricAsks),
        recoveryWaiting: lockedRecoveries.waiting.contains(Core.account),
        onUnlocked: (ms) {
          if (measuring) {
            report('unlocked ${ms ?? 0} ms, ${core.list('').length} items');
          }
          refresh(withPassword: ms != null);
        },
        onSignOut: () async {
          coverForSignOut();
          await forgetPushFirst();
          if (!mounted) return;
          await signOutShown();
        },
      );
    } else if (resettingFor == Core.account && state['state'] == 'unlocked') {
      home = UnlockedResetScreen(
        account: Core.account,
        email: email ?? '',
        server: server ?? '',
        onLeave: () => setState(() => resettingFor = null),
      );
    } else if (readingFlags.contains(Core.account) &&
        state['state'] == 'unlocked') {
      // Unlocked while the core was busy: the vault waits for whether it
      // needs a new master password first. Lock and the account menu work
      // meanwhile.
      home = Scaffold(
        appBar: AppBar(
          automaticallyImplyLeading: false,
          actions: [
            AccountMenuButton(
              menu: menu,
              child: const Padding(
                padding: EdgeInsets.all(12),
                child: Icon(Icons.account_circle_outlined),
              ),
            ),
            TextButton.icon(
              onPressed: lockShown,
              icon: const Icon(Icons.lock_outline_rounded, size: 18),
              label: const Text('Lock'),
            ),
            const SizedBox(width: 8),
          ],
        ),
        body: const Center(
          key: Key('unlock-syncing'),
          child: Text('Syncing...'),
        ),
      );
    } else if (mustChange[Core.account] case final why?
        when state['state'] == 'unlocked') {
      // A new master password first.
      home = MustChangePasswordScreen(
        account: Core.account,
        email: email ?? '',
        server: server ?? '',
        why: why,
        menu: menu,
        onCleared: () => mustChangeCleared(Core.account),
        onLock: lockShown,
      );
    } else {
      vault = true;
      home = VaultScreen(
        key: ValueKey('vault ${Core.account}'),
        core: core,
        email: local ? vaultName(state['name'] as String?) : email!,
        server: server,
        local: local,
        readOnlyWords: state['readOnlyWords'] as String?,
        menu: menu,
        mode: mode,
        onMode: (m) => setState(() => mode = m),
        onLock: lockShown,
        onSignInAgain: signInAgain,
        // What the unlock's sync says asks for a new master password.
        onUnlockSynced: afterUnlockSync,
        // What the gate holds stays out of All accounts too.
        held: {...mustChange.keys, ...readingFlags},
        // Measuring uses a sample vault with no server behind it, and a
        // local vault has none.
        syncOnOpen: !measuring && !local,
        // After the master password, an account's or a local vault's
        // (piece 8); a phone only (unlock_offer.dart).
        offerBiometric: withPassword,
        start: start,
        onOpenIn: openIn,
      );
      if (measuring && !_readyReported) {
        _readyReported = true;
        WidgetsBinding.instance.addPostFrameCallback(
          (_) => Timer(const Duration(seconds: 1), () {
            // How big the app's view is, in points: the window tests
            // (tools/mac-window-test.sh) check it's the whole window, with
            // no title bar over it.
            final view = WidgetsBinding.instance.platformDispatcher.views.first;
            final size = view.physicalSize / view.devicePixelRatio;
            report('view ${size.width.round()}x${size.height.round()}');
            // Copied as a password is, for the window tests that close the
            // app while it's on the clipboard.
            if (testSetting('PB_MEASURE_COPY') case final text?) {
              unawaited(core.copyTyped(text));
            }
            report('ready');
          }),
        );
      }
    }
    // Each account's each state has its own: switching accounts closes
    // whatever was open over the one shown, as locking does.
    // Signing in over a vault kept here has a screen of its own through
    // whatever its account's state does meanwhile: the vault's go at once,
    // and the code it asks for stays asked while the account locks for it.
    // Making a vault keeps its page while the vault it made shows behind
    // it (the core shows a vault as it's made), and restoring one its own.
    // What waits for the core covers everything, on a screen of its own.
    screen =
        (waiting != null ? 'waiting' : setupScreen) ??
        (makingVault
            ? 'making'
            : restoring
            ? 'restoring'
            : !adding && signingInOver
            ? screenName(Core.account, 'signingIn')
            : screenName(
                adding ? 'adding' : Core.account,
                // A screen of its own while the vault waits for a new
                // master password.
                !adding &&
                        state['state'] == 'unlocked' &&
                        mustChange.containsKey(Core.account)
                    ? 'mustChange'
                    : state['state'],
              ));
    final shown = pages.putIfAbsent(screen, WindowPages.new);
    if (screen != startScreen) start = null;
    return Listener(
      onPointerDown: (_) => used(),
      onPointerMove: (_) => used(),
      onPointerHover: (_) => used(),
      onPointerSignal: (_) => used(),
      child: MaterialApp(
        // A new one for each account's each state: locking, or showing
        // another account, closes whatever was open over the vault (an
        // item's editor, a menu) at once, with no fade.
        key: ValueKey(screen),
        title: 'PassBundle',
        navigatorObservers: [shown],
        debugShowCheckedModeBanner: false,
        theme: passBundleTheme(Brightness.light),
        darkTheme: passBundleTheme(Brightness.dark),
        themeMode: mode,
        // The ground behind everything too, so switching between light and
        // dark never shows what's behind the app. On a computer, the app
        // draws the window's top: the wide vault's band, or a strip.
        builder: (context, child) => SystemBars(
          child: Ground(
            child: WindowChrome(
              integrated: vault && isWide(context),
              pages: shown,
              // What's open over the vault says so when the account's
              // master password changed (account_password.dart).
              child: NotificationListener<AccountPasswordChanged>(
                onNotification: heardPasswordChanged,
                child: child!,
              ),
            ),
          ),
        ),
        home: home,
      ),
    );
  }
}
