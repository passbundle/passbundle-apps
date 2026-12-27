// Signing in (with two-step login, and the new-device check on a device the
// account has never used, or with another device's approval instead of the
// master password: device_sign_in.dart), making an account, and unlocking
// the vault kept on this device, with the master password, biometrics, or a
// PIN (pin.dart).
// The master password or PIN goes to the core and the
// field is cleared at once (docs/core.md, "Memory"). People sign in to
// PassBundle's own server without being asked; a server an organization set
// by policy is used and shown; and someone hosting their own types it in,
// behind "Self-hosted?". Their server is checked as they leave its field, and
// before anything is sent to it (docs/core.md, "Checking a server"): what's
// wrong with it is said under that field, not under the master password.
// A server that says it takes no new accounts isn't offered the form for
// making one: the screen says so where "Create account" would be, in the web
// vault's words, and on PassBundle's server links to the website's contact
// page. "Use single sign-on" signs in with the organization's single sign-on
// instead (sso.dart), as does a password sign-in an organization requires it
// for; the master password unlocks after it. "Forgot your master password?",
// under the master password on both screens, gets back into the account by
// its server and email (getting_back.dart), and the sign-in screen offers a
// request this device keeps ("Go to it"); after a password sign-in on a
// server that sends email, the two-step screen offers "I lost my second
// step" (lost_second_step.dart). A recovery that turned two-step login off
// offers "Add a second step" after it, as sign-up does. A new master password
// set in Settings (account_password.dart) signs in again here when that
// sign-in waits on a step or doesn't finish. While an account is locked, its
// lock screen says when someone is getting back into it, and nothing more
// (recovery_notices.dart, "Notices and Cancel" in DESIGN.md in the meta repo).
// Where its PIN or biometrics are on, the lock screen's "Forgot your master
// password?" first offers "Set a new master password on this device"
// (unlocked_reset.dart; "A device that still unlocks (D47.5)"), and at a "do
// you still remember it" check (core/src/remember_check.rs: 3 days after the
// account's first unlock here or a new master password, a month after that,
// then every three months) it asks for the master password this time, with
// the local vaults' words, "Not now", and "I don't remember it".
import 'package:flutter/material.dart';

import 'accounts.dart';
import 'core.dart';
import 'device_sign_in.dart';
import 'getting_back.dart';
import 'local_vault.dart' show rememberedWords;
import 'lost_second_step.dart';
import 'master_password.dart';
import 'new_device.dart';
import 'recovery_notices.dart' show lockedLine;
import 'secret_copy.dart';
import 'sign_up_recovery.dart';
import 'sign_up_second_step.dart';
import 'sso.dart';
import 'theme.dart';
import 'two_step.dart';
import 'unlocked_reset.dart';
import 'widgets.dart';

final _measuring = testSetting('PB_MEASURE') == '1';

// What's said where "Create account" would be on a server that takes no new
// accounts, and under an email the server turned down: the web vault's
// sentences, word for word (passbundle-clients, brand/messages.en.json, the
// keys starting keykeeperNewAccounts).
const _notOpenYet = 'New accounts aren\'t open yet.';
const _askForOne = 'Ask for one';
const _ownServer =
    'This server isn\'t taking new accounts. Ask the person who runs it.';
const _notThatAddress = 'New accounts aren\'t open for that address.';
const _notThatAddressOwnServer =
    'New accounts aren\'t open for that address. Ask the person who runs this server.';

/// Tests only: where to sign in, in place of the core's answer
/// ([Core.servers]), so a stand-in on this computer can be PassBundle's own
/// server. Null is what the core says.
@visibleForTesting
Map<String, dynamic>? debugServers;

/// Under flutter test, the screen asks a server whether it takes new accounts
/// as it opens only where the test names the servers ([debugServers]): no
/// test asks PassBundle's. A product build never takes FLUTTER_TEST from its
/// environment.
final _underTest = testSetting('FLUTTER_TEST') != null;

/// A server's address as it's compared with another: the host in lower case,
/// without a slash at the end.
String _sameServer(String address) {
  final typed = address.trim();
  return (Uri.tryParse(typed)?.toString() ?? typed).replaceAll(
    RegExp(r'/+$'),
    '',
  );
}

/// A server address as someone typed it, with https:// added when they left
/// the scheme off ("vault.example.com"). An address that names http:// stays
/// as typed, so the core can say why it won't use it.
String serverAddress(String typed) {
  final address = typed.trim();
  if (address.isEmpty) return address;
  final scheme = RegExp(r'^([A-Za-z][A-Za-z0-9+.-]*)://').firstMatch(address);
  if (scheme == null) return 'https://$address';
  return scheme.group(1)!.toLowerCase() +
      address.substring(scheme.group(1)!.length);
}

class SignInScreen extends StatefulWidget {
  const SignInScreen({
    super.key,
    this.server,
    this.email,
    required this.onSignedIn,
    this.onSetup,
    this.onCancel,
    this.adding = false,
    this.creating = false,
    this.backLabel,
    this.gettingBack,
    this.resume,
    this.afterPasswordChange,
  });

  final String? server;
  final String? email;
  final VoidCallback onSignedIn;
  final VoidCallback? onSetup;

  /// Back to the vault kept on this device, when there is one, or to the
  /// first screen ([backLabel]).
  final VoidCallback? onCancel;

  /// Adding another account beside the ones signed in (accounts.dart).
  final bool adding;

  /// Opens on the form for making an account: "Create account" was picked
  /// on the first screen (local_vault.dart).
  final bool creating;

  /// What [onCancel] says, where it isn't "Cancel" (adding) or "Back to my
  /// vault": "Back", to the first screen.
  final String? backLabel;

  /// The lock screen's "Forgot your master password?": opens on getting back
  /// into that account (its server and email), and leaving it is [onCancel],
  /// back to the lock screen. Nothing of the account is signed out.
  final ({String server, String email})? gettingBack;

  /// The first screen's "Go to it": opens on the wait of the request this
  /// device keeps for that server and email.
  final ({String server, String email})? resume;

  /// Settings' "Change master password" for this account went through, and
  /// the core signed in again with the new one (account_password.dart): its
  /// answer, for a step it waits on (two-step login, as a password sign-in
  /// has it), or why it didn't finish, under the master password.
  final Answer? afterPasswordChange;

  @override
  State<SignInScreen> createState() => _SignInScreenState();
}

class _SignInScreenState extends State<SignInScreen> {
  final servers = debugServers ?? Core().servers();
  late final ours = servers['ours'] as String;
  late final managed = servers['managed'] as String?;

  /// The website's page for asking for an account. Only an https address is
  /// opened, as in the web vault; without one there's no link.
  late final String? contactPage = switch (servers['contactPage']) {
    final String page when page.startsWith('https://') => page,
    _ => null,
  };

  /// Someone's own server: shown when they ask, or when they signed in to one before.
  late bool selfHosted =
      managed == null && widget.server != null && widget.server != ours;
  late final server = TextEditingController(
    text: selfHosted ? widget.server : '',
  );

  String get signInTo =>
      managed ?? (selfHosted ? serverAddress(server.text) : ours);

  /// What's wrong with the server typed in, under its field: it can't be
  /// reached, or it isn't a PassBundle server.
  String? serverError;

  /// The server field: leaving it checks the server.
  late final FocusNode serverFocus = FocusNode()
    ..addListener(() {
      if (!serverFocus.hasFocus && mounted) checkServer();
    });

  /// Counts the checks, so only the newest one's answer is shown.
  int checks = 0;

  /// Checks the server typed in, as the person leaves its field. Nothing is
  /// said about an empty field until they sign in.
  Future<void> checkServer() async {
    if (!selfHosted || managed != null || server.text.trim().isEmpty) return;
    final asked = ++checks;
    final typed = server.text;
    final answer = await Core.checkServer(serverAddress(typed));
    if (!mounted || asked != checks || typed != server.text) return;
    setState(() {
      serverError = answer.ok ? null : answer.error;
      heard(serverAddress(typed), answer);
    });
  }

  /// The servers that said they take no new accounts, with their answer to
  /// the check (docs/core.md, "Checking a server"). One that doesn't say, or
  /// can't be asked, isn't here: the form is offered, and the server answers
  /// it.
  final closed = <String>{};

  /// The server signed in to takes no new accounts.
  bool get closedHere => closed.contains(_sameServer(signInTo));

  /// PassBundle's own server, not one someone else runs.
  bool get onOurs => _sameServer(signInTo) == _sameServer(ours);

  /// Why the server turned down the email at the form's first step, when it
  /// said: "closed" or "address". Said under the email until it changes.
  String? refused;

  /// The browser didn't open the contact page.
  bool couldntOpen = false;

  /// Takes what a server said about new accounts with its answer to the
  /// check. Inside setState.
  void heard(String server, Answer answer) {
    if (!answer.ok) return;
    if (answer.body['newAccounts'] == 'closed') {
      closed.add(_sameServer(server));
    } else {
      closed.remove(_sameServer(server));
    }
    leaveFormIfClosed();
  }

  /// Asks the server signed in to whether it takes new accounts: as the
  /// screen opens, and when the person turns to the other server. Nothing is
  /// said if it can't be asked.
  Future<void> askAboutNewAccounts() async {
    if (_underTest && debugServers == null) return;
    final server = signInTo;
    if (server.isEmpty) return;
    final answer = await Core.checkServer(server);
    if (mounted) setState(() => heard(server, answer));
  }

  /// The form for making an account goes once its server is known to take
  /// none: back to signing in, which says so. Inside setState.
  void leaveFormIfClosed() {
    if (!creating || working || !closedHere) return;
    leaveCreating();
    refused = null;
  }

  /// PassBundle's server or the person's own: the other one.
  void switchServer() {
    setState(() {
      selfHosted = !selfHosted;
      serverError = null;
      refused = null;
      leaveFormIfClosed();
    });
    askAboutNewAccounts();
    askKept();
  }

  /// Opens the website's contact page in the browser.
  Future<void> askForOne(String page) async {
    final opened = await Core.openWebsite(page);
    if (mounted) setState(() => couldntOpen = !opened);
  }

  @override
  void initState() {
    super.initState();
    if (widget.afterPasswordChange case final answer?) {
      // Its setState only marks this new element dirty, as it already is.
      signedIn(answer);
      if (twoStep case final offer? when widget.server != null) {
        offerLostSecondStep(widget.server!, offer);
      }
      return;
    }
    askAboutNewAccounts();
    if (widget.gettingBack case final back?) {
      gettingBack = (
        server: back.server,
        email: back.email,
        fixed: true,
        resume: false,
        stage: null,
      );
    } else if (widget.resume case final kept?) {
      gettingBack = (
        server: kept.server,
        email: kept.email,
        fixed: false,
        resume: true,
        stage: null,
      );
    }
    askKept();
    askKeptAll();
  }

  /// Getting back in (getting_back.dart), while it shows: for which server
  /// and email, whether it's the lock screen's account ([fixed]), and where
  /// it opens (a kept request's wait, or a lost second step's stage).
  ({
    String server,
    String email,
    bool fixed,
    bool resume,
    Map<String, dynamic>? stage,
  })?
  gettingBack;
  final gettingBackKey = GlobalKey<GettingBackScreenState>();

  /// The app opened on this screen: it offers every request kept here.
  bool get opening => widget.onCancel == null && !widget.adding;

  /// The request kept here for the server and email typed, for its line
  /// under the email.
  Map<String, dynamic>? keptHere;
  int keptAsks = 0;

  /// The requests kept here for other accounts, when the app opens here.
  List<Map<String, dynamic>> keptElsewhere = const [];

  /// Asks the core for a request kept for the server and email typed, as
  /// they're typed: only the newest answer shows.
  Future<void> askKept() async {
    final asked = ++keptAsks;
    final to = signInTo;
    final address = email.text.trim();
    if (to.isEmpty || !address.contains('@')) {
      if (keptHere != null) setState(() => keptHere = null);
      return;
    }
    final answer = await gettingBackCalls.kept(to, address);
    if (!mounted || asked != keptAsks) return;
    setState(
      () => keptHere = answer.ok
          ? answer.body['kept'] as Map<String, dynamic>?
          : null,
    );
  }

  /// Every request kept here, as the app opens on this screen.
  Future<void> askKeptAll() async {
    if (!opening) return;
    final answer = await gettingBackCalls.keptAll();
    if (!mounted || !answer.ok) return;
    setState(
      () => keptElsewhere = [
        for (final kept in answer.body['kept'] as List? ?? const [])
          if (KeptRequestLine.offered(kept as Map<String, dynamic>)) kept,
      ],
    );
  }

  /// "Forgot your master password?": for the server and email typed.
  void forgot() {
    password.clear();
    setState(() {
      error = null;
      emailError = null;
      serverError = null;
      gettingBack = (
        server: signInTo,
        email: email.text.trim(),
        fixed: false,
        resume: false,
        stage: null,
      );
    });
  }

  /// "Go to it": the wait of a request kept here.
  void goToKept(String server, String address) {
    password.clear();
    setState(() {
      error = null;
      gettingBack = (
        server: server,
        email: address,
        fixed: false,
        resume: true,
        stage: null,
      );
    });
  }

  /// Back from getting back in, with the email as it was typed there; to
  /// the lock screen where it came from there.
  void leftGettingBack(String address) {
    final fixed = gettingBack?.fixed ?? false;
    setState(() {
      gettingBack = null;
      error = null;
      if (!fixed && address.isNotEmpty) email.text = address;
    });
    if (fixed) {
      widget.onCancel?.call();
      return;
    }
    askKept();
    askKeptAll();
  }

  /// A recovery finished, or a lost second step's wait: signed in as a
  /// sign-in is. Where two-step login is off now, "Add a second step" comes
  /// before the vault, as after sign-up.
  void recovered(
    Answer answer, {
    required bool endsTwoStep,
    Map<String, dynamic>? config,
  }) {
    setState(() {
      gettingBack = null;
      losing = false;
      secondStepAfter = endsTwoStep && config != null ? config : null;
    });
    signedIn(answer);
  }

  /// A password sign-in's second step can be gotten past with an email's
  /// code here ("I lost my second step"): this server sends email. Null
  /// until it's known, and for every other sign-in's second step.
  bool? lostOffered;

  /// "I lost my second step"'s page shows (lost_second_step.dart).
  bool losing = false;

  /// The method the two-step screen shows first, from the lost second
  /// step's page: its two-step recovery code.
  Method? twoStepStart;

  /// After a recovery that turned two-step login off: "Add a second step",
  /// with what the server says about getting back in, for its Skip.
  Map<String, dynamic>? secondStepAfter;

  /// Asks whether this server sends email, for "I lost my second step" on
  /// the second step [step] of a password sign-in.
  Future<void> offerLostSecondStep(String server, Object step) async {
    final config = await gettingBackCalls.config(server);
    if (!mounted || !identical(twoStep, step)) return;
    setState(() => lostOffered = config.ok && config.body['sendsEmail'] == true);
  }

  /// An answer about the server rather than the email or master password,
  /// when the person typed the server: said under its field. True if it was.
  bool aboutTheServer(Answer answer) {
    if (answer.ok || !answer.aboutTheServer || !selfHosted) return false;
    setState(() {
      working = false;
      error = null;
      serverError = answer.error;
    });
    return true;
  }

  @override
  void dispose() {
    if (creating) Core.signUpDrop();
    serverFocus.dispose();
    super.dispose();
  }

  late final email = TextEditingController(text: widget.email ?? '');
  final password = TextEditingController();
  String? error;
  final recovery = GlobalKey<SignUpRecoveryState>();
  final setup = GlobalKey<SignUpSecondStepState>();
  Map<String, dynamic>? recoveryConfig;
  bool? registeredStrict;
  String? settingUp;

  void openAfterSignIn() {
    if (registeredStrict == null && secondStepAfter == null) {
      widget.onSignedIn();
      return;
    }
    setState(() {
      working = false;
      twoStep = null;
      newDevice = null;
      settingUp = Core.account;
    });
    widget.onSetup?.call();
  }

  bool working = false;
  bool hidden = true;

  /// What's wrong with the email, under it: single sign-on or signing in
  /// with a device asked for without one.
  String? emailError;

  /// How strong the new master password is, as it's typed (making an
  /// account): the core's `score` and `word`, or null with nothing typed.
  Map<String, dynamic>? strength;

  void judge() {
    final typed = password.text;
    setState(() {
      strength = typed.isEmpty
          ? null
          : Core().passwordStrength(typed, [email.text.trim(), name.text.trim()]);
    });
  }

  /// Making an account instead (docs/core.md, "Making an account").
  late bool creating = widget.creating;
  final name = TextEditingController();
  final confirm = TextEditingController();

  /// What's wrong in the form for making an account, each said under its
  /// own field: `email` (with what the server said about the account),
  /// `password`, and `confirm` (the master password again).
  Map<String, String> formErrors = const {};

  /// The second step, once the server asks for one: what it offers (two_step.dart).
  Map<String, dynamic>? twoStep;

  /// This device is new to the account: the check holding the sign-in
  /// (new_device.dart).
  Map<String, dynamic>? newDevice;

  /// Single sign-on, chosen (sso.dart): its screen, with the SSO identifier
  /// when a password sign-in's answer gave it (`mustUse`: an organization
  /// requires single sign-on of this account).
  ({String? identifier, bool mustUse})? sso;

  /// Single sign-on signed in: the master password unlocks, for this email.
  String? ssoUnlock;

  /// "Use single sign-on": for the email typed, whose domain may find the
  /// organization.
  void useSso() {
    if (email.text.trim().isEmpty) {
      setState(
        () => emailError =
            'Enter your email first, then choose Use single sign-on.',
      );
      return;
    }
    password.clear();
    setState(() {
      error = null;
      emailError = null;
      serverError = null;
      sso = (identifier: null, mustUse: false);
    });
  }

  /// Signing in with a device: the core's answer with the request
  /// (device_sign_in.dart), and the server it went to.
  Map<String, dynamic>? deviceRequest;
  String deviceServer = '';

  /// Asking to sign in with a device: its button spins meanwhile.
  bool startingDevice = false;

  /// "Sign in with a device": the request, with the email and server typed
  /// above. The master password field doesn't keep anything typed in it.
  Future<void> signInWithDevice() async {
    final address = email.text.trim();
    if (address.isEmpty) {
      setState(
        () => emailError = 'Type your email first, then sign in with a device.',
      );
      return;
    }
    password.clear();
    final server = signInTo;
    setState(() {
      working = true;
      startingDevice = true;
      error = null;
      emailError = null;
      serverError = null;
    });
    final answer = await whileBusy(
      () => deviceSignInCalls.start(server, address),
    );
    if (!mounted) return;
    setState(() => startingDevice = false);
    if (aboutTheServer(answer)) return;
    if (answer.ok && answer.body['step'] == 'deviceSignIn') {
      setState(() {
        working = false;
        deviceRequest = answer.body;
        deviceServer = server;
      });
    } else {
      signedIn(answer);
    }
  }

  /// Back from signing in with a device to the master password, with what
  /// to say under it.
  void backToPassword(String? said) {
    setState(() {
      deviceRequest = null;
      working = false;
      error = said;
    });
  }

  Future<void> signIn() async {
    final typed = password.text;
    // The core has it now; the field doesn't keep it.
    password.clear();
    setState(() {
      working = true;
      error = null;
      serverError = null;
    });
    final server = signInTo;
    final answer = await whileBusy(
      () => Core.signIn(server, email.text.trim(), typed),
    );
    if (!mounted || aboutTheServer(answer)) return;
    signedIn(answer);
    if (answer.ok && answer.body['step'] == 'twoFactor' && twoStep != null) {
      offerLostSecondStep(server, twoStep!);
    }
  }

  /// Where signing in got to: the vault, two-step login, the new-device
  /// check, single sign-on's master password, or why not.
  void signedIn(Answer answer) {
    if (answer.ok && answer.body['step'] == 'twoFactor') {
      setState(() {
        working = false;
        twoStep = answer.body;
        twoStepStart = null;
        lostOffered = null;
        newDevice = null;
        sso = null;
        error = null;
      });
    } else if (answer.ok && answer.body['step'] == 'newDevice') {
      setState(() {
        working = false;
        newDevice = answer.body;
        twoStep = null;
        error = null;
      });
    } else if (answer.ok && answer.body['step'] == 'masterPassword') {
      setState(() {
        working = false;
        ssoUnlock = answer.body['email'] as String? ?? email.text.trim();
        sso = null;
        twoStep = null;
        newDevice = null;
        error = null;
      });
    } else if (answer.ok) {
      openAfterSignIn();
    } else if (answer.body['sso'] case final String identifier) {
      // The password checked out, and an organization requires its single
      // sign-on: that sign-in, with its identifier filled in.
      setState(() {
        working = false;
        error = null;
        sso = (identifier: identifier, mustUse: true);
      });
    } else {
      setState(() {
        working = false;
        error = answer.error;
      });
    }
  }

  /// "Suggest one" (master_password.dart): six random words the rules take
  /// for this email and name, in both fields, shown so they can be written
  /// down. Never in the field before it's asked for.
  /// When the core can't find one the rules take for this email (an email
  /// that rules out nearly every word), it says so under the master
  /// password, and nothing changes.
  void suggestPassword() {
    final suggested = Core().masterPasswordSuggestion(
      email.text.trim(),
      name.text.trim(),
    );
    if (suggested.password case final words?) {
      password.text = words;
      confirm.text = words;
      setState(() {
        hidden = false;
        formErrors = const {};
      });
      judge();
    } else {
      setState(() => formErrors = {'password': suggested.error ?? ''});
    }
  }

  /// Back to signing in from making an account: the new master password's
  /// fields emptied, and the sign-in's master password hidden again, as a
  /// suggestion shown here left it. Inside setState.
  void leaveCreating({bool drop = true}) {
    if (drop) Core.signUpDrop();
    recoveryConfig = null;
    creating = false;
    error = null;
    formErrors = const {};
    password.clear();
    confirm.clear();
    strength = null;
    hidden = true;
  }

  /// Makes the account, then signs in to it, as signing in does. The
  /// passwords are checked here first, by the master password rules in the
  /// core (core/src/password_rules.rs), then go to the core, which also asks
  /// whether the master password is in a list of leaked passwords, and the
  /// fields don't keep them.
  Future<void> createAccount() async {
    if (working) return;
    final typed = password.text;
    final again = confirm.text;
    final problem = Core().masterPasswordProblem(
      email.text.trim(),
      name.text.trim(),
      typed,
    );
    final wrong = {
      if (email.text.trim().isEmpty) 'email': 'Enter your email address.',
      if (problem != null)
        'password': problem
      else if (typed != again)
        'confirm': 'The two master passwords don\'t match.',
    };
    if (wrong.isNotEmpty) {
      setState(() {
        error = null;
        formErrors = wrong;
      });
      return;
    }
    password.clear();
    confirm.clear();
    setState(() {
      working = true;
      error = null;
      formErrors = const {};
      serverError = null;
      refused = null;
    });
    final prepared = await whileBusy(
      () => Core.signUpPrepare(
        signInTo,
        email.text.trim(),
        name.text.trim(),
        typed,
      ),
    );
    if (!mounted || !creating) {
      await Core.signUpDrop();
      return;
    }
    if (!prepared.ok) {
      registrationAnswer(prepared);
      return;
    }
    final config = await Core.serverRecoveryConfig(signInTo);
    if (!mounted || !creating || !config.ok) {
      await Core.signUpDrop();
      if (mounted && creating) registrationAnswer(config);
      return;
    }
    setState(() {
      working = false;
      strength = null;
      hidden = true;
      recoveryConfig = config.body;
    });
  }

  Future<void> leaveRecovery(bool cancel) async {
    await Core.signUpDrop();
    if (!mounted) return;
    setState(() {
      recoveryConfig = null;
      if (cancel) leaveCreating(drop: false);
    });
  }

  Future<void> finishAccount(bool strict) async {
    setState(() => working = true);
    final answer = await whileBusy(() => Core.signUpFinish(strict));
    if (!answer.ok) await Core.signUpDrop();
    if (!mounted) {
      if (answer.body['account'] case final String account) {
        await Core.twoStepSetupDone(account);
      }
      return;
    }
    setState(() {
      working = false;
      if (answer.ok) {
        registeredStrict = strict;
        creating = false;
      } else {
        recoveryConfig = null;
      }
    });
    registrationAnswer(answer);
    // A sheet was shown, and the server never took it (DESIGN.md in the meta
    // repo, "Settled in the web build": a sheet shown and not saved says so).
    if (mounted && !answer.ok && !strict && answer.body['accountMade'] != true) {
      setState(() => error = [
        if (error case final said? when said.isNotEmpty) said,
        "Your account wasn't made, so the recovery code you wrote down won't work. You'll get a new one when you try again.",
      ].join(' '));
    }
  }

  void registrationAnswer(Answer answer) {
    if (!mounted || aboutTheServer(answer)) return;
    final why = answer.body['newAccounts'];
    if (!answer.ok && (why == 'closed' || why == 'address')) {
      // The server turned the email down, and said why: the web vault's
      // sentence for it, under the email.
      setState(() {
        working = false;
        error = null;
        refused = why as String;
      });
      return;
    }
    if (!answer.ok && answer.body['field'] == 'password') {
      // The master password, refused before the account was sent: in a
      // list of leaked passwords.
      setState(() {
        working = false;
        formErrors = {'password': answer.error ?? ''};
      });
      return;
    }
    if (answer.body['accountMade'] == true) {
      // The account is there: signing in is what's left, with the same email.
      setState(() {
        leaveCreating();
        working = false;
        error = answer.error;
      });
      return;
    }
    if (!answer.ok) {
      // What the server or the core said about the new account, such as
      // an email it has already: under the email.
      setState(() {
        working = false;
        formErrors = {
          'email': answer.error ?? 'Couldn\'t make the account. Try again.',
        };
      });
      return;
    }
    signedIn(answer);
  }

  /// Gives up single sign-on's master password step: the core forgets the
  /// session it holds for it, and the screen is back to signing in.
  void startOverAfterSso() {
    Core().cancelSignIn();
    setState(() {
      ssoUnlock = null;
      error = null;
    });
  }

  /// Start over, or Back, from what a sign-in waits for: the core lets go of
  /// it and what it kept of the master password, at once.
  void abandonChallenge() {
    Core().leaveSignIn();
    registeredStrict = null;
    recoveryConfig = null;
    secondStepAfter = null;
    newDevice = null;
    twoStep = null;
    twoStepStart = null;
    lostOffered = null;
    losing = false;
  }

  /// Android's Back goes back a step: from two-step login, the new-device
  /// check, single sign-on, or making an account to signing in, and from
  /// adding an account to the one shown, before it leaves the app. Not while
  /// a call is out.
  @override
  Widget build(BuildContext context) => PopScope(
    canPop:
        twoStep == null &&
        newDevice == null &&
        deviceRequest == null &&
        sso == null &&
        ssoUnlock == null &&
        gettingBack == null &&
        !losing &&
        !creating && settingUp == null &&
        widget.onCancel == null,
    onPopInvokedWithResult: (popped, _) {
      if (popped || working) return;
      if (settingUp != null) {
        setup.currentState?.skip();
      } else if (gettingBackKey.currentState case final back?) {
        back.back();
      } else if (losing) {
        setState(() => losing = false);
      } else if (recovery.currentState != null) {
        recovery.currentState!.back();
      } else if (deviceRequest != null) {
        // The request is given up, and its key with it.
        deviceSignInCalls.giveUp();
        backToPassword(null);
      } else if (ssoUnlock != null) {
        startOverAfterSso();
      } else if (sso != null) {
        // The single sign-on screen stops a browser it was waiting on.
        setState(() => sso = null);
      } else if (newDevice != null) {
        setState(() {
          abandonChallenge();
          error = null;
        });
      } else if (twoStep != null) {
        // The two-step screen stops a security key or Duo it was waiting on.
        setState(() {
          abandonChallenge();
          error = null;
        });
      } else if (creating) {
        setState(leaveCreating);
      } else {
        widget.onCancel?.call();
      }
    },
    child: _screen(context),
  );

  Widget _screen(BuildContext context) {
    if (settingUp case final account?) {
      // After sign-up, or after a recovery that turned two-step login off
      // (which made a new recovery code: never Strict).
      final config = secondStepAfter ?? recoveryConfig!;
      return SignUpSecondStep(key: setup, account: account, server: _sameServer(signInTo),
        strict: registeredStrict ?? false, email: config['sendsEmail'] == true,
        check: config['newDeviceCheck'] == true, done: widget.onSignedIn);
    }
    if (gettingBack case final back?) {
      return GettingBackScreen(
        key: gettingBackKey,
        server: back.server,
        email: back.email,
        fixed: back.fixed,
        resume: back.resume,
        stage: back.stage,
        onSignedIn: recovered,
        onLeave: leftGettingBack,
      );
    }
    if (losing) {
      return LostSecondStepScreen(
        onUseRecoveryCode: () => setState(() {
          losing = false;
          twoStepStart = Method.recoveryCode;
        }),
        onStage: (stage) => setState(() {
          losing = false;
          twoStep = null;
          gettingBack = (
            server: signInTo,
            email: email.text.trim(),
            fixed: false,
            resume: false,
            stage: stage,
          );
        }),
        onSignedIn: (answer) {
          setState(() => losing = false);
          signedIn(answer);
        },
        onBack: () => setState(() => losing = false),
      );
    }
    if (creating && recoveryConfig != null) {
      return SignUpRecovery(key: recovery, server: signInTo, email: email.text.trim(),
        sendsEmail: recoveryConfig!['sendsEmail'] == true, leave: leaveRecovery,
        finish: finishAccount);
    }
    final asked = deviceRequest;
    if (asked != null) {
      return DeviceSignInScreen(
        // Each request's screen starts afresh.
        key: ObjectKey(asked),
        server: deviceServer,
        answer: asked,
        onSignedIn: openAfterSignIn,
        onTwoStep: (offer) => setState(() {
          deviceRequest = null;
          twoStep = offer;
        }),
        onPassword: backToPassword,
      );
    }
    if (ssoUnlock case final account?) {
      return SsoUnlockScreen(
        key: ValueKey(account),
        email: account,
        server: signInTo,
        onSignedIn: openAfterSignIn,
        onStartOver: startOverAfterSso,
      );
    }
    final held = newDevice;
    if (held != null) {
      return NewDeviceScreen(
        // Each sign-in's check starts afresh.
        key: ObjectKey(held),
        answer: held,
        onSignedIn: openAfterSignIn,
        onTwoStep: (offer) => setState(() {
          newDevice = null;
          twoStep = offer;
        }),
        onStartOver: () => setState(abandonChallenge),
      );
    }
    final step = twoStep;
    if (step != null) {
      return TwoStepScreen(
        // Each sign-in's second step starts afresh.
        key: ObjectKey(step),
        offer: step,
        start: twoStepStart,
        onLostSecondStep: lostOffered == true
            ? () => setState(() => losing = true)
            : null,
        onSignedIn: openAfterSignIn,
        onNewDevice: (held) => setState(() {
          twoStep = null;
          newDevice = held;
        }),
        onMasterPassword: (answer) => setState(() {
          twoStep = null;
          ssoUnlock = answer['email'] as String? ?? email.text.trim();
        }),
        onStartOver: () => setState(abandonChallenge),
      );
    }
    if (sso case final chosen?) {
      return SsoScreen(
        // Each choice starts afresh.
        key: ObjectKey(chosen),
        server: signInTo,
        email: email.text.trim(),
        identifier: chosen.identifier,
        mustUse: chosen.mustUse,
        onAnswer: signedIn,
        onBack: () => setState(() => sso = null),
      );
    }
    if (creating) return _createAccount(context);
    return Centered(
      children: [
        heading(
          context,
          widget.adding ? 'Add an account' : 'Sign in to PassBundle',
          managed == null
              ? null
              : 'Your organization\'s server: ${Uri.tryParse(managed!)?.host ?? managed}',
        ),
        // Requests this device keeps for other accounts, as the app opens.
        for (final kept in keptElsewhere)
          if (!_isTyped(kept))
            KeptRequestLine(
              kept: kept,
              account: [
                kept['email'] as String? ?? '',
                if (_sameServer(kept['server'] as String? ?? '') !=
                    _sameServer(ours))
                  Uri.tryParse(kept['server'] as String? ?? '')?.host ?? '',
              ].where((part) => part.isNotEmpty).join(', '),
              onGo: () => goToKept(
                kept['server'] as String? ?? '',
                kept['email'] as String? ?? '',
              ),
            ),
        if (selfHosted) _serverField(),
        TextField(
          controller: email,
          enabled: !working,
          keyboardType: TextInputType.emailAddress,
          autofillHints: const [AutofillHints.email],
          onChanged: (_) {
            if (emailError != null) setState(() => emailError = null);
            askKept();
          },
          decoration: InputDecoration(
            labelText: 'Email',
            errorText: emailError,
          ),
        ),
        const SizedBox(height: 12),
        // A request this device keeps for the account typed: its wait,
        // rather than starting again.
        if (keptHere case final kept? when KeptRequestLine.offered(kept))
          KeptRequestLine(
            kept: kept,
            onGo: () => goToKept(signInTo, email.text.trim()),
          ),
        SecretCopy(
          child: TextField(
            controller: password,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => signIn(),
            decoration: InputDecoration(
              labelText: 'Master password',
              errorText: error,
              // Room for the longest: a role that needs two-step login set
              // up in the web vault first, with its address.
              errorMaxLines: 6,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        ),
        forgotLink(
          context,
          key: const ValueKey('forgot-master-password'),
          onPressed: working ? null : forgot,
        ),
        const SizedBox(height: 8),
        WorkingButton(
          label: 'Sign in',
          // Asking to sign in with a device spins its own button.
          working: working && !startingDevice,
          onPressed: startingDevice ? null : signIn,
        ),
        const SizedBox(height: 4),
        // Instead of the master password: approved on another device where
        // the person is signed in.
        TextButton.icon(
          key: const ValueKey('sign-in-with-device'),
          onPressed: working ? null : signInWithDevice,
          icon: startingDevice
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    semanticsLabel: 'Asking to sign in with a device',
                  ),
                )
              : const Icon(Icons.devices_outlined, size: 20),
          label: const Text('Sign in with a device'),
        ),
        // The organization's sign-in instead (sso.dart).
        TextButton(
          key: const ValueKey('use-sso'),
          onPressed: working ? null : useSso,
          child: const Text('Use single sign-on'),
        ),
        const SizedBox(height: 8),
        if (closedHere)
          // The server takes no new accounts: who to ask, not a form that
          // can only fail. With the link, as tall as "Create account", so
          // nothing moves as the answer comes.
          Padding(
            padding: EdgeInsets.symmetric(
              vertical: onOurs && contactPage != null ? 0 : 12,
            ),
            child: _noNewAccounts('closed'),
          )
        else
          // The other way in, a step quieter than Sign in.
          OutlinedButton(
            onPressed: working
                ? null
                : () => setState(() {
                    creating = true;
                    error = null;
                    emailError = null;
                    refused = null;
                    password.clear();
                    strength = null;
                  }),
            child: const Text('Create account'),
          ),
        // Then the server, and the way back: quieter still.
        if (managed == null) ...[
          const SizedBox(height: 8),
          _quiet(
            selfHosted ? 'Use PassBundle\'s server' : 'Self-hosted?',
            working ? null : switchServer,
          ),
        ],
        if (widget.onCancel != null)
          _quiet(
            widget.backLabel ?? (widget.adding ? 'Cancel' : 'Back to my vault'),
            working ? null : widget.onCancel,
          ),
      ],
    );
  }

  /// Whether a request kept here is for the server and email typed, whose
  /// own line is under the email.
  bool _isTyped(Map<String, dynamic> kept) =>
      _sameServer(kept['server'] as String? ?? '') == _sameServer(signInTo) &&
      (kept['email'] as String? ?? '').toLowerCase() ==
          email.text.trim().toLowerCase();

  /// A link that isn't the screen's main way on: in the muted color.
  Widget _quiet(String label, VoidCallback? onPressed) => TextButton(
    style: TextButton.styleFrom(foregroundColor: context.colors.muted),
    onPressed: onPressed,
    child: Text(label),
  );

  /// The server someone hosts themselves, with what's wrong with it.
  Widget _serverField() => Column(
    children: [
      TextField(
        key: const ValueKey('server'),
        controller: server,
        focusNode: serverFocus,
        enabled: !working,
        keyboardType: TextInputType.url,
        autocorrect: false,
        // Another address is another server: what was said about the last
        // one goes, and what's known about this one shows.
        onChanged: (_) {
          setState(() {
            serverError = null;
            refused = null;
            leaveFormIfClosed();
          });
          askKept();
        },
        decoration: InputDecoration(
          labelText: 'Server',
          hintText: 'vault.example.com',
          errorText: serverError,
          errorMaxLines: 4,
        ),
      ),
      const SizedBox(height: 12),
    ],
  );

  Widget _hideButton() => IconButton(
    tooltip: hidden ? 'Show' : 'Hide',
    icon: Icon(
      hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
    ),
    onPressed: () => setState(() => hidden = !hidden),
  );

  /// Making an account: the email (any address the server takes), a name,
  /// and the master password twice, with the guide above the fields and
  /// Suggest one under the master password's (master_password.dart), on the
  /// same server choice as signing in. No hint: DESIGN.md, "No master password
  /// hint (D64)".
  Widget _createAccount(BuildContext context) => Centered(
    children: [
      heading(
        context,
        'Create a PassBundle account',
        managed == null
            ? null
            : 'Your organization\'s server: ${Uri.tryParse(managed!)?.host ?? managed}',
      ),
      const SizedBox(height: 12),
      Text(
        masterPasswordGuide,
        key: const ValueKey('master-password-guide'),
        style: TextStyle(color: context.colors.muted, fontSize: 13),
      ),
      const SizedBox(height: 12),
      if (selfHosted) _serverField(),
      TextField(
        controller: email,
        enabled: !working,
        keyboardType: TextInputType.emailAddress,
        autofillHints: const [AutofillHints.email],
        onChanged: (_) {
          if (refused != null) setState(() => refused = null);
        },
        decoration: InputDecoration(
          labelText: 'Email',
          errorText: formErrors['email'],
          errorMaxLines: 4,
        ),
      ),
      if (refused case final why?)
        Padding(
          padding: const EdgeInsets.only(left: 14, top: 4),
          child: _noNewAccounts(why, underEmail: true),
        ),
      const SizedBox(height: 12),
      TextField(
        controller: name,
        enabled: !working,
        textCapitalization: TextCapitalization.words,
        autofillHints: const [AutofillHints.name],
        decoration: const InputDecoration(labelText: 'Name (optional)'),
      ),
      const SizedBox(height: 12),
      SecretCopy(
        child: TextField(
          controller: password,
          obscureText: hidden,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          onChanged: (_) => judge(),
          decoration: InputDecoration(
            labelText: 'Master password',
            helperText: 'At least 15 characters',
            errorText: formErrors['password'],
            errorMaxLines: 3,
            suffixIcon: _hideButton(),
          ),
        ),
      ),
      if (strength case final judged?)
        PasswordStrength(
          score: (judged['score'] as num?)?.toInt() ?? 0,
          word: judged['word'] as String? ?? 'weak',
        ),
      // A small link, never a value already in the field.
      Align(
        alignment: Alignment.centerLeft,
        child: TextButton(
          key: const ValueKey('master-password-suggest'),
          style: TextButton.styleFrom(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            minimumSize: const Size(0, 32),
            textStyle: const TextStyle(fontSize: 13),
          ),
          onPressed: working ? null : suggestPassword,
          child: const Text('Suggest one'),
        ),
      ),
      const SizedBox(height: 12),
      SecretCopy(
        child: TextField(
          controller: confirm,
          obscureText: hidden,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          onSubmitted: (_) => createAccount(),
          decoration: InputDecoration(
            labelText: 'Master password again',
            errorText: formErrors['confirm'],
          ),
        ),
      ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Create account',
        working: working,
        onPressed: createAccount,
      ),
      const SizedBox(height: 8),
      TextButton(
        onPressed: working ? null : () => setState(leaveCreating),
        child: const Text('I have an account: sign in'),
      ),
      if (managed == null)
        _quiet(
          selfHosted ? 'Use PassBundle\'s server' : 'Self-hosted?',
          working ? null : switchServer,
        ),
      // Back to the first screen, which "Create account" was picked on.
      if (widget.backLabel case final back? when widget.onCancel != null)
        _quiet(
          back,
          working
              ? null
              : () {
                  setState(leaveCreating);
                  widget.onCancel!();
                },
        ),
    ],
  );

  /// A server that takes no new accounts ([why] "closed"), or none for the
  /// email just tried ("address"): the web vault's sentence for it. On
  /// PassBundle's server, with its link to the website's contact page; on
  /// anyone else's, the person who runs it is who to ask.
  Widget _noNewAccounts(String why, {bool underEmail = false}) {
    final words = switch ((onOurs, why)) {
      (true, 'address') => _notThatAddress,
      (true, _) => _notOpenYet,
      (false, 'address') => _notThatAddressOwnServer,
      (false, _) => _ownServer,
    };
    final page = onOurs ? contactPage : null;
    final theme = Theme.of(context);
    final small = theme.textTheme.bodySmall;
    return Column(
      key: const ValueKey('no-new-accounts'),
      crossAxisAlignment: underEmail
          ? CrossAxisAlignment.start
          : CrossAxisAlignment.center,
      children: [
        Wrap(
          alignment: underEmail ? WrapAlignment.start : WrapAlignment.center,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              words,
              textAlign: underEmail ? TextAlign.start : TextAlign.center,
              style: underEmail
                  ? small?.copyWith(color: theme.colorScheme.error)
                  : null,
            ),
            if (page != null)
              // Next to the sentence, as a link in it; under the email, at
              // the sentence's size.
              TextButton(
                key: const ValueKey('ask-for-account'),
                onPressed: working ? null : () => askForOne(page),
                style: underEmail
                    ? TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                        minimumSize: const Size(0, 32),
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                        textStyle: small?.copyWith(fontWeight: FontWeight.w600),
                      )
                    : TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                      ),
                child: const Text(_askForOne),
              ),
          ],
        ),
        if (page != null && couldntOpen)
          Text(
            'Couldn\'t open $page.',
            textAlign: underEmail ? TextAlign.start : TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 13),
          ),
      ],
    );
  }
}

/// "Forgot your master password?", small, under a master password field:
/// on the sign-in screen and the lock screen.
Widget forgotLink(
  BuildContext context, {
  Key? key,
  required VoidCallback? onPressed,
}) => Align(
  alignment: Alignment.centerRight,
  child: TextButton(
    key: key,
    style: TextButton.styleFrom(
      padding: const EdgeInsets.symmetric(horizontal: 4),
      minimumSize: const Size(0, 32),
      textStyle: const TextStyle(fontSize: 13),
    ),
    onPressed: onPressed,
    child: const Text(forgotTitle),
  ),
);

/// How strong a new master password is, as it's typed: four bars and a
/// word, by zxcvbn in the core (the measure the web vault's and Health's
/// is): weak in red, good in amber, strong in green, as an item's password
/// line says it.
class PasswordStrength extends StatelessWidget {
  const PasswordStrength({super.key, required this.score, required this.word});

  /// zxcvbn's score, 0 to 4.
  final int score;

  /// "weak", "good", or "strong".
  final String word;

  @override
  Widget build(BuildContext context) {
    final c = context.colors;
    final scheme = Theme.of(context).colorScheme;
    final tone = switch (word) {
      'strong' => scheme.primary,
      'good' => ItemKind.note.color(Theme.of(context).brightness),
      _ => scheme.error,
    };
    final bars = score.clamp(1, 4);
    final said = '${word[0].toUpperCase()}${word.substring(1)}';
    return Semantics(
      label: 'Master password strength: $word',
      excludeSemantics: true,
      child: Padding(
        key: const ValueKey('password-strength'),
        padding: const EdgeInsets.fromLTRB(4, 8, 4, 0),
        child: Row(
          children: [
            for (var i = 0; i < 4; i++) ...[
              if (i > 0) const SizedBox(width: 4),
              Expanded(
                child: Container(
                  height: 4,
                  decoration: BoxDecoration(
                    color: i < bars ? tone : c.line,
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
              ),
            ],
            const SizedBox(width: 10),
            Text(
              said,
              style: TextStyle(
                color: tone,
                fontSize: 12,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// What the lock screen says to a master password that doesn't open the
/// vault kept here. That vault opens with the one it had when it came down,
/// also once the account has a new one: changed somewhere else, set for
/// someone whose account was recovered, or set from this device after its
/// wait. Whether the server ended the session is known only where the app
/// heard it ([signedOut]): a Mac and an iPhone don't ask while they're
/// locked, and nobody can offline.
String refusedAtUnlock({required bool signedOut}) => signedOut
    ? "You've been signed out on this device. If your master password was "
          'changed, sign in with the new one.'
    : "That master password isn't right. If you changed it on another "
          'device, sign in with the new one.';

class UnlockScreen extends StatefulWidget {
  const UnlockScreen({
    super.key,
    required this.email,
    required this.server,
    required this.onUnlocked,
    required this.onSignOut,
    this.menu,
    this.promptBiometric = false,
    this.onPrompted,
    this.onForgot,
    this.onReset,
    this.onSignIn,
    this.recoveryWaiting = false,
    this.notice,
  });

  final String email;
  final String server;

  /// What happened to the account while nobody could see it, said over the
  /// field: whether its master password changed, or that locking ended a
  /// sign-in to it (main.dart).
  final String? Function(BuildContext)? notice;

  /// Someone is getting back into this account (recovery_notices.dart,
  /// `LockedRecoveries`): one line says so, with nothing about the request
  /// while it's locked.
  final bool recoveryWaiting;

  /// "Forgot your master password?": getting back into this account by its
  /// server and email (getting_back.dart). Nothing is signed out (the web
  /// build's review, RW-R7); its finish signs this account in again here.
  final VoidCallback? onForgot;

  /// "Set a new master password on this device" (unlocked_reset.dart), or
  /// "I don't remember it" at a "do you still remember it" check: the
  /// unlock made for it opened the vault, and the reset's pages come next.
  final VoidCallback? onReset;

  /// "Sign in", offered with a master password that doesn't open the vault
  /// kept here ([refusedAtUnlock]): signing in to this account again over
  /// it, as the vault's own "Sign in" does. Nothing is signed out, and the
  /// vault here stays as it is until that's done.
  final VoidCallback? onSignIn;

  /// On a phone, as the app opens or comes back to the front locked: ask
  /// for the biometric by itself, once ([onPrompted] says it was), rather
  /// than bringing up the keyboard. Not after the person pressed Lock.
  final bool promptBiometric;
  final VoidCallback? onPrompted;

  /// The accounts signed in here: with more than one, switching to another
  /// (it stays as it is; this one stays locked).
  final AccountsMenu? menu;

  /// How long the master password took to unlock, in milliseconds, or null
  /// when biometrics unlocked it.
  final ValueChanged<int?> onUnlocked;
  final VoidCallback onSignOut;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final password = TextEditingController(
    text: _measuring ? (testSetting('PB_MEASURE_PASSWORD') ?? '') : '',
  );
  final passwordFocus = FocusNode();
  final pin = TextEditingController();
  final pinFocus = FocusNode();
  String? error;
  bool working = false;
  bool hidden = true;

  /// The master password typed last didn't open the vault: [error] says it
  /// may have been changed, and "Sign in" is offered under it.
  bool refused = false;

  /// "Windows Hello" or "Touch ID" when this account can unlock with it here.
  String? method;

  /// Whether biometrics' status is known yet ([method] is set if they're on).
  bool biometricKnown = false;

  /// The account has a PIN here, and the screen shows its field rather than
  /// the master password's ([usingPin]), until the person asks for that.
  bool pinOn = false;
  bool usingPin = false;

  /// The prompt asked for by itself is up ([promptIfAsked]).
  bool prompting = false;

  /// "Do you still remember it" is due (core/src/remember_check.rs), and
  /// asks for the master password this time while a PIN or biometrics is
  /// on ([checking]), until "Not now".
  bool rememberDue = false;
  bool get checking => rememberKnown && rememberDue && (pinOn || method != null);

  /// Whether the core has said if the check is due: not while it's busy
  /// with a slower call (a sync) as the screen opens. Until it has, the
  /// screen asks for the master password, without saying the check is due,
  /// and then offers the PIN or biometrics by itself if it isn't.
  bool rememberKnown = true;

  @override
  void initState() {
    super.initState();
    if (_measuring) {
      WidgetsBinding.instance.addPostFrameCallback((_) => unlock());
    } else {
      // While the core is busy with a slower call, the master password is
      // asked for until the check says otherwise.
      final account = Core.account;
      final check = Core().rememberCheckIfFree(account);
      rememberKnown = check != null;
      rememberDue = check?['due'] == true;
      if (check == null) {
        Core.rememberCheckLater(account).then((answer) {
          if (!mounted || account != Core.account) return;
          rememberChecked(answer.body['due'] == true);
        });
      }
      Core.biometricStatus().then((status) {
        if (!mounted) return;
        final setUp = status['status'] == 'setUp';
        biometricKnown = true;
        if (setUp) setState(() => method = status['method'] as String);
        // On a phone the field waited for this, so the keyboard doesn't come
        // up under the biometric prompt.
        if (setUp) {
          promptIfAsked();
        } else if (isPhone) {
          focusField();
        }
      });
      Core.pinStatus().then((status) {
        if (!mounted || status['status'] != 'on') return;
        // The PIN's field, unless the person is already typing their
        // master password (or unlocking), or the check asks for it: then
        // only the way to it.
        final switching =
            !working && password.text.isEmpty && rememberKnown && !rememberDue;
        setState(() {
          pinOn = true;
          if (switching) usingPin = true;
        });
        // On a phone, not under a biometric prompt to come.
        if (switching && (!isPhone || (biometricKnown && method == null))) {
          focusField();
        }
      });
    }
  }

  /// The check said, after the screen opened while the core was busy: if
  /// it isn't due, the PIN's field or the biometric prompt comes by itself,
  /// unless the person has started typing their master password, which
  /// stays.
  void rememberChecked(bool due) {
    final switching = !due && !working && password.text.isEmpty;
    setState(() {
      rememberKnown = true;
      rememberDue = due;
      if (switching && pinOn) usingPin = true;
    });
    if (!switching) return;
    if (pinOn && (!isPhone || method == null)) focusField();
    if (method != null) promptIfAsked();
  }

  /// The field shown, once it's drawn: the PIN's or the master password's.
  void focusField() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) (usingPin ? pinFocus : passwordFocus).requestFocus();
    });
  }

  /// The PIN's field, or the master password's.
  void usePin(bool on) {
    setState(() {
      usingPin = on;
      error = null;
      refused = false;
      pin.clear();
    });
    focusField();
  }

  @override
  void didUpdateWidget(UnlockScreen old) {
    super.didUpdateWidget(old);
    // Back to the front, locked, with this screen already showing: once
    // it's drawn again.
    if (widget.promptBiometric && !old.promptBiometric) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) promptIfAsked();
      });
    }
  }

  @override
  void dispose() {
    passwordFocus.dispose();
    pin.clear();
    pinFocus.dispose();
    super.dispose();
  }

  /// The phone's own prompt, or the Mac's Touch ID, by itself, when the app
  /// asks for it (it opened or came back locked): once. Cancelling it leaves
  /// the master password.
  void promptIfAsked() {
    if (!ownBiometrics ||
        !widget.promptBiometric ||
        method == null ||
        working ||
        prompting ||
        !rememberKnown ||
        checking) {
      return;
    }
    prompting = true;
    widget.onPrompted?.call();
    unlockWithBiometric(byItself: true).whenComplete(() => prompting = false);
  }

  /// Unlocks with the phone's biometrics, the Mac's Touch ID, or the
  /// desktop agent's Windows Hello. Asked
  /// for [byItself] (the app opened or came back locked), the field stays
  /// as it is meanwhile, and a cancel brings up the keyboard for the master
  /// password instead.
  Future<void> unlockWithBiometric({bool byItself = false}) async {
    setState(() {
      if (!byItself) working = true;
      error = null;
      refused = false;
    });
    final answer = await whileBusy(Core.unlockWithBiometric);
    if (!mounted) return;
    if (answer.ok && answer.body['unlocked'] == true) {
      widget.onUnlocked(null);
      return;
    }
    setState(() {
      working = false;
      error = answer.ok ? null : answer.error;
      // An out-of-date setup was turned off: the master password, then turn it on again.
      if (!answer.ok) method = null;
    });
    if (byItself) focusField();
  }

  /// Unlocks with the account's PIN. A wrong one says how many tries are
  /// left; once there's no PIN to try (the fifth wrong try turned it off,
  /// or it was out of date), the master password's field shows, with why.
  Future<void> unlockWithPin() async {
    final typed = pin.text;
    pin.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.unlockWithPin(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked(null);
      return;
    }
    setState(() {
      working = false;
      error = answer.error;
      if (answer.body['pinOn'] == false) pinOn = usingPin = false;
    });
    focusField();
  }

  /// "Forgot your master password?" under the master password: the
  /// recovery code's path ([UnlockScreen.onForgot]), after the reset from a
  /// device that still unlocks where that applies ([resetFromThisDevice]).
  Future<void> forgot() async {
    password.clear();
    if (await resetFromThisDevice()) return;
    if (mounted) widget.onForgot?.call();
  }

  /// The reset from a device that still unlocks (DESIGN.md in the meta
  /// repo, "A device that still unlocks (D47.5)"; unlocked_reset.dart): where
  /// this account's PIN or biometrics are on ([pinOn], [method]), "Set a new
  /// master password on this device" first, beside "Use my recovery code".
  /// True when it took over (or the person picked neither); false for the
  /// recovery code's path.
  Future<bool> resetFromThisDevice() async {
    if (widget.onReset == null || (!pinOn && method == null)) return false;
    final way = await askHowToGetBackIn(context);
    if (way == 'code') return false;
    if (way == 'here') await resetHere();
    return true;
  }

  /// The unlock made for the reset ([unlockForReset]), then its pages
  /// ([UnlockScreen.onReset]).
  Future<void> resetHere() async {
    password.clear();
    setState(() {
      error = null;
      refused = false;
    });
    final unlocked = await unlockForReset(
      context,
      locked: true,
      pinOn: pinOn,
      method: method,
    );
    if (unlocked && mounted) widget.onReset?.call();
  }

  /// "Not now" to the check: it asks again in a day; the PIN and
  /// biometrics as on any other day.
  void notNow() {
    Core().rememberCheckNotNow(Core.account);
    setState(() {
      rememberDue = false;
      error = null;
      refused = false;
      if (pinOn && password.text.isEmpty) usingPin = true;
    });
    focusField();
  }

  Future<void> unlock() async {
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
      refused = false;
    });
    final answer = await whileBusy(() => Core.unlock(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked((answer.body['ms'] as num).toInt());
    } else {
      setState(() {
        working = false;
        refused =
            answer.body['wrongPassword'] == true && widget.onSignIn != null;
        error = refused
            ? refusedAtUnlock(
                signedOut: answer.body['signedOutByServer'] == true,
              )
            : answer.error;
      });
    }
  }

  @override
  Widget build(BuildContext context) => Centered(
    children: [
      // The account, and under it the server it's on.
      heading(
        context,
        'Unlock PassBundle',
        widget.email,
        detail: Uri.tryParse(widget.server)?.host ?? widget.server,
      ),
      if (widget.recoveryWaiting) ...[
        lockedRecoveryLine(context),
        const SizedBox(height: 16),
      ],
      if (widget.notice?.call(context) case final said?)
        Padding(
          padding: const EdgeInsets.only(bottom: 16),
          child: Semantics(
            liveRegion: true,
            child: Text(
              said,
              key: const ValueKey('lock-screen-notice'),
              textAlign: TextAlign.center,
            ),
          ),
        ),
      if (checking)
        Padding(
          padding: const EdgeInsets.only(bottom: 14),
          child: Text(
            rememberedWords,
            key: const ValueKey('remember-check'),
            textAlign: TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 14),
          ),
        ),
      if (usingPin && !checking && rememberKnown)
        SecretCopy(
          child: TextField(
            key: const ValueKey('unlock-pin'),
            controller: pin,
            focusNode: pinFocus,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            autofocus: !isPhone,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => unlockWithPin(),
            decoration: InputDecoration(
              labelText: 'PIN',
              errorText: error,
              errorMaxLines: 3,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        )
      else
        SecretCopy(
          child: TextField(
            controller: password,
            focusNode: passwordFocus,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            // On a phone, once it's known there's no biometric prompt to come.
            autofocus: !isPhone,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => unlock(),
            decoration: InputDecoration(
              labelText: 'Master password',
              errorText: error,
              // Room for why a PIN was turned off, or that the master
              // password may have changed, and what to do, in full, at the
              // largest text too.
              errorMaxLines: 12,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        ),
      if (refused)
        Align(
          alignment: Alignment.centerRight,
          child: TextButton(
            key: const ValueKey('sign-in-with-the-new-one'),
            onPressed: working
                ? null
                : () {
                    password.clear();
                    widget.onSignIn?.call();
                  },
            child: const Text('Sign in'),
          ),
        ),
      if ((!usingPin || checking || !rememberKnown) && widget.onForgot != null)
        forgotLink(
          context,
          key: const ValueKey('forgot-master-password'),
          onPressed: working ? null : forgot,
        ),
      SizedBox(
        height:
            (!usingPin || checking || !rememberKnown) &&
                widget.onForgot != null
            ? 8
            : 16,
      ),
      WorkingButton(
        label: 'Unlock',
        working: working,
        onPressed: usingPin && !checking && rememberKnown
            ? unlockWithPin
            : unlock,
      ),
      if (checking) ...[
        TextButton(
          key: const ValueKey('remember-check-not-now'),
          onPressed: working ? null : notNow,
          child: const Text('Not now'),
        ),
        if (widget.onReset != null)
          TextButton(
            key: const ValueKey('remember-check-forgot'),
            onPressed: working ? null : resetHere,
            child: const Text(dontRemember),
          ),
      ] else if (pinOn && rememberKnown)
        TextButton(
          key: const ValueKey('pin-or-password'),
          onPressed: working ? null : () => usePin(!usingPin),
          child: Text(
            usingPin
                ? 'Use your master password instead'
                : 'Use your PIN instead',
          ),
        ),
      if (method != null && !checking && rememberKnown) ...[
        const SizedBox(height: 10),
        OutlinedButton.icon(
          // As tall as Unlock above it.
          style: OutlinedButton.styleFrom(minimumSize: const Size(64, 48)),
          onPressed: working ? null : unlockWithBiometric,
          // Face ID (or a phone's face unlock) by its face, as the offer
          // to turn it on shows it; a fingerprint otherwise.
          icon: Icon(
            method!.toLowerCase().contains('face')
                ? Icons.face_unlock_outlined
                : Icons.fingerprint_rounded,
          ),
          label: Text('Unlock with $method'),
        ),
      ],
      // The others: a phone's sheet, or a dialog over a computer's screen,
      // without Sign out (the screen's own is below).
      if (widget.menu case final menu? when menu.several)
        TextButton(
          onPressed: working
              ? null
              : () => isPhone
                    ? showAccounts(context, menu, signOut: false)
                    : showAccountsDialog(context, menu),
          child: const Text('Switch account'),
        ),
      TextButton(
        onPressed: working
            ? null
            : () async {
                final sure = await askToSignOut(
                  context,
                  method: method,
                  email: widget.email,
                  others: widget.menu?.several ?? false,
                );
                if (sure) widget.onSignOut();
              },
        child: const Text('Sign out'),
      ),
    ],
  );
}

/// The lock screen's line while someone is getting back into the account:
/// read out as it shows.
Widget lockedRecoveryLine(BuildContext context) {
  final scheme = Theme.of(context).colorScheme;
  return Semantics(
    liveRegion: true,
    child: Container(
      key: const ValueKey('locked-recovery-line'),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: scheme.errorContainer,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Row(
        children: [
          Icon(Icons.shield_outlined, color: scheme.onErrorContainer),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              lockedLine,
              style: TextStyle(color: scheme.onErrorContainer),
            ),
          ),
        ],
      ),
    ),
  );
}
