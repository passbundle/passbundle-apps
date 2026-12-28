// A new master password from a device that still unlocks (DESIGN.md in the
// meta repo, "Getting back into a personal account": "A device that still
// unlocks (D47.5)", its first part only, so every reset takes the recovery
// code's wait, with the wording for a device without a registered biometric
// key; "Master password rules (D47.3)"; "Settled in our apps"; the core's
// side is core/src/app/unlocked_reset.rs). Where a PIN, biometrics, or
// Windows Hello is set up for the account, the lock screen's "Forgot your
// master password?" first offers "Set a new master password on this
// device" beside "Use my recovery code", and Settings' "Change master
// password" offers "I don't remember it". Either unlocks with that method
// first, made for this ([unlockForReset]: the PIN typed again, a fingerprint
// or face prompt that says "Set a new master password", or Windows Hello's
// own prompt), then [UnlockedResetScreen] goes a page at a time: the
// challenge, the code by email where the server sends one, the new master
// password (the guide, its fields, Suggest one, as the other change screens
// have them), and the second step where the account has one (two_step.dart's
// screen, any method the server offers), whose answer goes with the save at
// once, while its challenge is fresh. The save says why it waits, by what
// unlocked it, word for word from the design, with its date in this
// device's time; a wait of none says "Your master password was changed." and
// opens the vault, signed in again (main.dart, [AccountPasswordChanged]).
// The master password and the PIN go to the core and their fields are
// cleared at once; what the core keeps for the reset goes when it's saved or
// left, or the account locks. A save's answer that comes when the account
// locked meanwhile, and these pages are gone, goes to main.dart
// (account_password.dart, [latePasswordAnswers]).
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'account_password.dart'
    show
        AccountPasswordChanged,
        LatePasswordAnswer,
        latePasswordAnswers,
        movedOn,
        passwordDidntChange;
import 'core.dart';
import 'getting_back.dart'
    show
        emailCodeLabel,
        emailCodeSent,
        forgotTitle,
        newMasterPasswordFields,
        sentAnotherLine,
        useMyCode,
        waitEnds;
import 'secret_copy.dart';
import 'theme.dart';
import 'two_step.dart';
import 'widgets.dart';

// The screens' sentences, word for word from the design where it gives them.
const setNewHere = 'Set a new master password on this device';
const resetTitle = 'Set a new master password';
const dontRemember = "I don't remember it";
const passwordWasChanged = 'Your master password was changed.';

/// The save went out, and its answer never came, or can't be read: this
/// device unlocks as it did, and the server signs it out if it has the new
/// one. Whoever is here forgot the old one, so it isn't mentioned.
const cantTellPasswordSet =
    "PassBundle lost the connection while setting your new master password, "
    "so it can't tell whether it was set. Unlock the way you did before. If "
    "you're then asked to sign in, try the new one.";
const _anyDevice =
    'Until then your old one still works, and any of your devices can cancel this.';

/// Why the new master password waits, by what unlocked the vault for it
/// (the core's `unlockedWith`), with when it takes effect ([waitEnds]).
String whyItWaits(String? unlockedWith, String when) => switch (unlockedWith) {
  'pin' =>
    'A PIN is easier to watch over a shoulder than a fingerprint, so your new master password takes effect on $when. $_anyDevice',
  'windowsHello' =>
    'Windows Hello also takes your Windows PIN, so your new master password takes effect on $when. $_anyDevice',
  _ =>
    "This device can't show our server that it was your fingerprint or face, so your new master password takes effect on $when. $_anyDevice",
};

/// Counts the new master passwords saved from this device that wait to take
/// effect: the must-change screen under the reset's pages looks again, so
/// it says when (must_change_password.dart).
final resetsWaiting = ValueNotifier<int>(0);

/// A request from this device, as Settings, Getting back in lists it
/// (getting_back_in.dart).
String setOnThisDevice(String when) =>
    'A new master password set on this device takes effect on $when.';

/// Where "Forgot your master password?" goes, where this device can set a
/// new one: [setNewHere] ("here"), [useMyCode] ("code"), or neither (null).
Future<String?> askHowToGetBackIn(BuildContext context) => showDialog<String>(
  context: context,
  builder: (context) => AlertDialog(
    key: const ValueKey('forgot-choice'),
    title: const Text(forgotTitle),
    content: SizedBox(
      width: 360,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          FilledButton(
            key: const ValueKey('reset-here'),
            onPressed: () => Navigator.pop(context, 'here'),
            child: const Text(setNewHere, textAlign: TextAlign.center),
          ),
          const SizedBox(height: 8),
          OutlinedButton(
            key: const ValueKey('reset-use-code'),
            onPressed: () => Navigator.pop(context, 'code'),
            child: const Text(useMyCode),
          ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
    ],
  ),
);

/// The unlock made for the reset, on the account the screens show
/// ([Core.account]): its PIN (typed to unlock it, or with the vault open
/// ([locked] false), typed again), its biometrics' prompt that says "Set a
/// new master password", or Windows Hello's own. True once it's done:
/// locked, the vault is open now.
Future<bool> unlockForReset(
  BuildContext context, {
  required bool locked,
  required bool pinOn,
  required String? method,
}) async =>
    await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) =>
          _ResetUnlockDialog(locked: locked, pinOn: pinOn, method: method),
    ) ??
    false;

class _ResetUnlockDialog extends StatefulWidget {
  const _ResetUnlockDialog({
    required this.locked,
    required this.pinOn,
    required this.method,
  });

  final bool locked;
  final bool pinOn;

  /// "Windows Hello", "Touch ID", or the phone's name for its biometrics,
  /// where they're set up for the account.
  final String? method;

  @override
  State<_ResetUnlockDialog> createState() => _ResetUnlockDialogState();
}

class _ResetUnlockDialogState extends State<_ResetUnlockDialog> {
  final pin = TextEditingController();
  late bool pinOn = widget.pinOn;
  bool working = false;
  bool hidden = true;
  String? error;

  @override
  void dispose() {
    pin.clear();
    pin.dispose();
    super.dispose();
  }

  String get firstLine => switch ((pinOn, widget.method)) {
    (true, final method?) => 'First, unlock with your PIN or $method.',
    (true, null) => 'First, unlock with your PIN.',
    (false, final method?) => 'First, unlock with $method.',
    (false, null) => '',
  };

  /// The PIN goes to the core, and the field lets go of it at once.
  Future<void> usePin() async {
    if (working || pin.text.isEmpty) return;
    final typed = pin.text;
    pin.clear();
    setState(() {
      working = true;
      error = null;
    });
    // The reset's own calls: an ordinary unlock is never the unlock made
    // for it (the review, RA-R7).
    final answer = await whileBusy(
      () => widget.locked
          ? Core.resetUnlockWithPin(typed)
          : Core.resetConfirmPin(Core.account, typed),
    );
    if (!mounted) return;
    if (answer.ok) {
      Navigator.pop(context, true);
      return;
    }
    setState(() {
      working = false;
      error = answer.error;
      if (answer.body['pinOn'] == false) pinOn = false;
    });
  }

  /// The biometric prompt made for this; cancelling it leaves the dialog.
  Future<void> useBiometric() async {
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(
      () => widget.locked
          ? Core.unlockWithBiometric(forReset: true)
          : Core.confirmApprovalWithBiometric(Core.account, true),
    );
    if (!mounted) return;
    final done = widget.locked
        ? answer.body['unlocked'] == true
        : answer.body['confirmed'] == true;
    if (answer.ok && done) {
      Navigator.pop(context, true);
      return;
    }
    setState(() {
      working = false;
      error = answer.ok ? null : answer.error;
    });
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !working,
    child: AlertDialog(
      key: const ValueKey('reset-unlock'),
      title: const Text(resetTitle),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(firstLine),
            if (pinOn) ...[
              const SizedBox(height: 12),
              SecretCopy(
                child: TextField(
                  key: const ValueKey('reset-pin'),
                  controller: pin,
                  obscureText: hidden,
                  contextMenuBuilder: SecretCopy.menu,
                  autofocus: !isPhone,
                  enabled: !working,
                  enableSuggestions: false,
                  autocorrect: false,
                  enableIMEPersonalizedLearning: false,
                  onSubmitted: (_) => usePin(),
                  decoration: InputDecoration(
                    labelText: 'PIN',
                    errorText: error,
                    errorMaxLines: 4,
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
            ] else if (error case final said?) ...[
              const SizedBox(height: 12),
              Semantics(
                liveRegion: true,
                child: Text(
                  said,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
            ],
            if (widget.method case final method?) ...[
              const SizedBox(height: 12),
              OutlinedButton.icon(
                key: const ValueKey('reset-biometric'),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(64, 48),
                ),
                onPressed: working ? null : useBiometric,
                icon: Icon(
                  method.toLowerCase().contains('face')
                      ? Icons.face_unlock_outlined
                      : Icons.fingerprint_rounded,
                ),
                label: Text('Use $method'),
              ),
            ],
            if (working) ...[
              const SizedBox(height: 12),
              const LinearProgressIndicator(),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: working ? null : () => Navigator.pop(context, false),
          child: const Text('Cancel'),
        ),
        if (pinOn)
          FilledButton(
            key: const ValueKey('reset-pin-continue'),
            onPressed: working ? null : usePin,
            child: const Text('Continue'),
          ),
      ],
    ),
  );
}

/// What can make the unlock a reset from this device takes, for [account]:
/// its PIN, and its biometrics' name where they're set up.
Future<(bool, String?)> _resetUnlocks(String account) async {
  final pinOn = (await Core.pinStatus(account))['status'] == 'on';
  final biometrics = await Core.biometricStatus(account);
  final method = biometrics['status'] == 'setUp'
      ? biometrics['method'] as String?
      : null;
  return (pinOn, method);
}

/// Whether [account] can set a new master password on this device: a PIN
/// or biometrics is set up for it, to make the unlock the reset takes.
Future<bool> mayResetHere(String account) async {
  final (pinOn, method) = await _resetUnlocks(account);
  return pinOn || method != null;
}

/// Settings' "I don't remember it", for the account [account] ([email] on
/// [server]), whose vault is open: the unlock made for the reset, with its
/// PIN or biometrics where they're set up, then [UnlockedResetScreen] as a
/// page of its own, back to Settings when it's left or it waits.
Future<void> resetFromSettings(
  BuildContext context, {
  required String account,
  required String email,
  required String server,
}) async {
  final navigator = Navigator.of(context);
  final (pinOn, method) = await _resetUnlocks(account);
  if (!navigator.mounted || (!pinOn && method == null)) return;
  final unlocked = await unlockForReset(
    navigator.context,
    locked: false,
    pinOn: pinOn,
    method: method,
  );
  if (!unlocked || !navigator.mounted) return;
  await navigator.push<void>(
    MaterialPageRoute(
      builder: (page) => UnlockedResetScreen(
        account: account,
        email: email,
        server: server,
        onLeave: () => Navigator.of(page).pop(),
      ),
    ),
  );
}

/// The reset's pages, by what they're for ([UnlockedResetScreen]).
enum ResetPage {
  /// The challenge, being asked for, or refused with Try again.
  starting,

  /// The code from the email.
  email,

  /// The new master password.
  password,

  /// The second step (two_step.dart's screen), whose answer saves.
  secondStep,

  /// Saved, waiting to take effect: why, and when.
  waiting,
}

/// A new master password for the account [account] ([email] on [server]),
/// from its open vault, once the unlock made for it is done: a page at a
/// time, from the challenge to the save. Leaving ([onLeave]) drops what the
/// core kept for it; a wait of none tells main.dart
/// ([AccountPasswordChanged]), which opens the vault signed in again.
class UnlockedResetScreen extends StatefulWidget {
  const UnlockedResetScreen({
    super.key,
    required this.account,
    required this.email,
    required this.server,
    required this.onLeave,
  });

  final String account, email, server;
  final VoidCallback onLeave;

  @override
  State<UnlockedResetScreen> createState() => UnlockedResetScreenState();
}

class UnlockedResetScreenState extends State<UnlockedResetScreen> {
  ResetPage page = ResetPage.starting;
  bool working = true;
  bool hidden = true;

  /// The page's own error (the challenge's, or one under no field), and
  /// those under the email's code and the new master password's fields.
  String? error, codeError, passwordError, confirmError;

  /// The challenge's answer: where the email went, the wait, and what
  /// unlocked the vault for this.
  Map<String, dynamic> challenge = const {};

  /// The second step's offer: the challenge's, or the server's again.
  Map<String, dynamic> offer = const {};

  /// The save's answer while it waits.
  Map<String, dynamic> saved = const {};

  bool sentAnother = false;

  /// The core has the new master password: a code by email typed again
  /// goes on from where it was refused.
  bool passwordKept = false;
  Map<String, dynamic>? strength;
  final code = TextEditingController();
  final password = TextEditingController();
  final confirm = TextEditingController();

  String get account => widget.account;
  String get _host => Uri.tryParse(widget.server)?.host ?? widget.server;

  @override
  void initState() {
    super.initState();
    start();
  }

  @override
  void dispose() {
    for (final field in [code, password, confirm]) {
      field.clear();
      field.dispose();
    }
    // Whatever the core still keeps for it (a reset that's saved keeps
    // nothing).
    unawaited(Core.resetLeave(account));
    super.dispose();
  }

  /// The challenge: the first page after it is the email's code where the
  /// server sends one, or the new master password.
  Future<void> start() async {
    setState(() {
      page = ResetPage.starting;
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.resetChallenge(account));
    if (!mounted) return;
    setState(() {
      working = false;
      if (!answer.ok) {
        error = answer.error ?? "PassBundle couldn't start this. Try again.";
        return;
      }
      challenge = answer.body;
      offer = answer.body;
      page = answer.body['sendsEmail'] == true
          ? ResetPage.email
          : ResetPage.password;
    });
  }

  void leave() {
    unawaited(Core.resetLeave(account));
    widget.onLeave();
  }

  Future<void> keepCode() async {
    if (working) return;
    final typed = code.text.trim();
    if (typed.isEmpty) {
      setState(() => codeError = emailCodeSent);
      return;
    }
    setState(() {
      working = true;
      codeError = null;
    });
    final answer = await whileBusy(() => Core.resetEmailCode(account, typed));
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        codeError = answer.error;
      });
      return;
    }
    code.clear();
    sentAnother = false;
    if (passwordKept) return onwards();
    setState(() {
      working = false;
      page = ResetPage.password;
    });
  }

  /// "Send another code": the last one still works.
  Future<void> sendAnother() async {
    setState(() {
      working = true;
      codeError = null;
    });
    final answer = await whileBusy(
      () => Core.resetChallenge(account, sendCode: true),
    );
    if (!mounted) return;
    setState(() {
      working = false;
      if (answer.ok) {
        challenge = answer.body;
        offer = answer.body;
        sentAnother = true;
      } else {
        codeError = answer.error;
      }
    });
  }

  void judge() {
    final typed = password.text;
    setState(() {
      passwordError = null;
      confirmError = null;
      strength = typed.isEmpty
          ? null
          : Core().passwordStrength(typed, [widget.email]);
    });
  }

  /// "Suggest one": six words the rules take for this email, in both
  /// fields, shown so they can be written down.
  void suggest() {
    final suggested = Core().masterPasswordSuggestion(widget.email, '');
    if (suggested.password case final words?) {
      password.text = words;
      confirm.text = words;
      setState(() => hidden = false);
      judge();
    } else {
      setState(() => passwordError = suggested.error ?? '');
    }
  }

  /// The rules here first, then the core's, which has the account's name,
  /// the organization's policy, and the leaked passwords' check; the fields
  /// let go of it as the core gets it. Then the second step, or the save.
  Future<void> choosePassword() async {
    if (working) return;
    final typed = password.text;
    final problem = Core().masterPasswordProblem(widget.email, '', typed);
    if (problem != null || typed != confirm.text) {
      setState(() {
        passwordError = problem;
        confirmError = problem == null
            ? "The two master passwords don't match."
            : null;
      });
      return;
    }
    password.clear();
    confirm.clear();
    setState(() {
      working = true;
      hidden = true;
      strength = null;
      passwordError = confirmError = error = null;
    });
    final answer = await whileBusy(() => Core.resetNewPassword(account, typed));
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        passwordError = answer.error;
      });
      return;
    }
    passwordKept = true;
    await onwards();
  }

  /// With the email's code and the new master password in the core: the
  /// second step, whose answer saves, or where there's none, the save.
  Future<void> onwards() async {
    if (offer['secondStep'] == true) {
      setState(() {
        working = false;
        page = ResetPage.secondStep;
      });
      return;
    }
    setState(() => working = true);
    took(await save(() => whileBusy(() => Core.resetSave(account))));
  }

  /// A save, and where it got to ([_ResetSecondStepCalls.stage]). These
  /// pages go when the account locks: main.dart hears it then.
  Future<Answer> save(Future<Answer> Function() asks) async {
    final asked = movedOn;
    final answer = _ResetSecondStepCalls.stage(await asks());
    if (!mounted) savedLate(answer, asked);
    return answer;
  }

  /// A save's answer ([stage]'s) once these pages are gone.
  void savedLate(Answer answer, int asked) {
    final body = answer.body;
    final stage = answer.ok ? body['stage'] : null;
    if (stage == 'waiting') resetsWaiting.value++;
    latePasswordAnswers.value = stage == 'done'
        ? LatePasswordAnswer.changed(changed(body), asked)
        : LatePasswordAnswer.words(
            account,
            (context) => stage == 'waiting'
                ? waits(context, body)
                : body['changed'] == 'unsure'
                ? cantTellPasswordSet
                : [passwordDidntChange, ?answer.error].join(' '),
            asked,
          );
  }

  /// Why the new master password waits, and until when: a save's answer.
  static String waits(BuildContext context, Map<String, dynamic> saved) {
    final ends = DateTime.tryParse('${saved['endsAt']}');
    final when = ends == null ? '${saved['endsAt']}' : waitEnds(context, ends);
    return whyItWaits(saved['unlockedWith'] as String?, when);
  }

  /// Where a save got to ([_ResetSecondStepCalls.stage]): waiting, the
  /// second step again, saved at once, or back to the field it's about;
  /// otherwise its refusal, on this page.
  void took(Object? taken) {
    if (!mounted) return;
    if (taken is Answer && !taken.ok) {
      if (taken.signedOut) return leave();
      setState(() {
        working = false;
        error = taken.error ?? "PassBundle couldn't save it. Try again.";
      });
      return;
    }
    final body = taken is Answer ? taken.body : taken as Map<String, dynamic>;
    switch (body['stage']) {
      case 'done':
        done(body);
      case 'waiting':
        setState(() {
          working = false;
          saved = body;
          page = ResetPage.waiting;
        });
        resetsWaiting.value++;
      case 'secondStep':
        setState(() {
          working = false;
          offer = body;
          page = ResetPage.secondStep;
        });
      case 'emailCode':
        setState(() {
          working = false;
          codeError = body['error'] as String?;
          page = ResetPage.email;
        });
      case 'password':
        setState(() {
          working = false;
          passwordKept = false;
          passwordError = body['error'] as String?;
          page = ResetPage.password;
        });
    }
  }

  /// Saved at once: every session ended, this one too, and the core signed
  /// in again with the new master password. main.dart opens the vault, or
  /// the sign-in screen at the step that sign-in waits on, or why it didn't
  /// finish.
  void done(Map<String, dynamic> body) => changed(body).dispatch(context);

  /// What main.dart hears of it.
  AccountPasswordChanged changed(Map<String, dynamic> body) {
    final why = body['signInError'] as String?;
    final answer = why == null
        ? Answer(body)
        : Answer({
            ...body,
            'ok': false,
            'error': [
              passwordWasChanged,
              'Sign in with the new one.',
              if (why.isNotEmpty) why,
            ].join(' '),
          });
    return AccountPasswordChanged(account, answer, said: passwordWasChanged);
  }

  Widget _quiet(String label, VoidCallback? onPressed) => TextButton(
    style: TextButton.styleFrom(foregroundColor: context.colors.muted),
    onPressed: onPressed,
    child: Text(label),
  );

  Widget _hideButton() => IconButton(
    tooltip: hidden ? 'Show' : 'Hide',
    icon: Icon(
      hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
    ),
    onPressed: () => setState(() => hidden = !hidden),
  );

  Widget _error(BuildContext context, String said) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: Semantics(
      liveRegion: true,
      child: Text(
        said,
        key: const ValueKey('reset-error'),
        style: TextStyle(color: Theme.of(context).colorScheme.error),
      ),
    ),
  );

  Widget _starting(BuildContext context) => Centered(
    children: [
      heading(context, resetTitle, widget.email, detail: _host),
      if (error case final said?) ...[
        _error(context, said),
        FilledButton(onPressed: start, child: const Text('Try again')),
        const SizedBox(height: 8),
        _quiet('Cancel', leave),
      ] else
        const Center(child: CircularProgressIndicator()),
    ],
  );

  Widget _email(BuildContext context) => Centered(
    children: [
      heading(context, 'Check your email', null),
      const Text(emailCodeSent),
      if (challenge['emailTo'] case final String to when to.isNotEmpty)
        Text(to, style: const TextStyle(fontWeight: FontWeight.w600)),
      const SizedBox(height: 16),
      SecretCopy(
        child: TextField(
          key: const ValueKey('reset-email-code'),
          controller: code,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          autofocus: true,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          autofillHints: const [AutofillHints.oneTimeCode],
          inputFormatters: [LengthLimitingTextInputFormatter(12)],
          onSubmitted: (_) => keepCode(),
          decoration: InputDecoration(
            labelText: emailCodeLabel,
            errorText: codeError,
            errorMaxLines: 4,
          ),
        ),
      ),
      if (sentAnother)
        Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Semantics(
            liveRegion: true,
            child: Text(
              sentAnotherLine,
              style: TextStyle(color: context.colors.muted),
            ),
          ),
        ),
      const SizedBox(height: 16),
      WorkingButton(label: 'Continue', working: working, onPressed: keepCode),
      const SizedBox(height: 4),
      TextButton(
        onPressed: working ? null : sendAnother,
        child: const Text('Send another code'),
      ),
      _quiet('Cancel', working ? null : leave),
    ],
  );

  Widget _password(BuildContext context) => Centered(
    children: [
      heading(context, resetTitle, widget.email, detail: _host),
      if (error case final said?) _error(context, said),
      ...newMasterPasswordFields(
        context,
        password: password,
        confirm: confirm,
        hidden: hidden,
        working: working,
        autofocus: !isPhone,
        passwordError: passwordError,
        confirmError: confirmError,
        strength: strength,
        hideButton: _hideButton(),
        judge: judge,
        suggest: suggest,
        choosePassword: choosePassword,
      ),
      WorkingButton(
        label: 'Continue',
        working: working,
        onPressed: choosePassword,
      ),
      const SizedBox(height: 8),
      _quiet('Cancel', working ? null : leave),
    ],
  );

  Widget _waiting(BuildContext context) => Centered(
    children: [
      heading(context, resetTitle, widget.email, detail: _host),
      Semantics(
        liveRegion: true,
        child: Text(waits(context, saved), key: const ValueKey('reset-waits')),
      ),
      const SizedBox(height: 16),
      FilledButton(
        key: const ValueKey('reset-waiting-done'),
        onPressed: widget.onLeave,
        child: const Text('Done'),
      ),
    ],
  );

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !working,
    child: switch (page) {
      ResetPage.starting => _starting(context),
      ResetPage.email => _email(context),
      ResetPage.password => _password(context),
      ResetPage.secondStep => TwoStepScreen(
        // Each offer starts afresh.
        key: ObjectKey(offer),
        offer: offer,
        recovery: true,
        calls: _ResetSecondStepCalls(account, save),
        onSignedIn: () {},
        onStage: took,
        onStartOver: start,
      ),
      ResetPage.waiting => _waiting(context),
    },
  );
}

/// The reset's second step on [TwoStepScreen]: each method's answer is the
/// save, at once (a security key's and Duo's over a fresh challenge of the
/// reset's own), and nothing is remembered. An email method's code goes to
/// its own address through the challenge.
class _ResetSecondStepCalls extends TwoStepCalls {
  const _ResetSecondStepCalls(this.account, this.save);

  final String account;

  /// [UnlockedResetScreenState.save], for each answer that saves.
  final Future<Answer> Function(Future<Answer> Function() asks) save;

  @override
  Future<Answer> finish(Method method, String code, bool remember) => save(
    () => Core.resetSave(account, provider: method.provider, token: code),
  );

  @override
  Future<Answer> sendEmail() => Core.resetChallenge(account, provider: 1);

  @override
  Future<Answer> securityKey(bool remember) => _key('', false);

  @override
  Future<Answer> securityKeyWithPin(String pin, bool remember, bool lastTry) =>
      _key(pin, lastTry);

  @override
  Future<Answer> duoStart() => Core.resetDuoAddress(account);

  @override
  Future<Answer> duoFinish(String link, bool remember) =>
      save(() => Core.resetDuoFinish(account, link));

  Future<Answer> _key(String pin, bool lastTry) => save(() async {
    final asked = await Core.resetKeyRequest(account);
    if (!asked.ok) return asked;
    return Core.resetKeyAnswer(account, pin, lastTry);
  });

  /// A save's answer, as [UnlockedResetScreenState.took] reads it: a
  /// refusal about the email's code or the new master password is a stage
  /// that goes back to its page, and a save that went through whose sign-in
  /// again didn't finish is "done", with why (`signInError`), and one that
  /// nobody can tell got there says so. The rest as it is: [TwoStepScreen]
  /// shows a second step's refusal itself.
  static Answer stage(Answer answer) {
    if (answer.ok) return answer;
    final field = answer.body['field'];
    if (field == 'emailCode' || field == 'password') {
      return Answer({'ok': true, 'stage': field, 'error': answer.error});
    }
    if (answer.body['stage'] == 'done') {
      return Answer({
        ...answer.body,
        'ok': true,
        'signInError': answer.error ?? '',
      });
    }
    if (answer.body['changed'] == 'unsure') {
      return Answer({...answer.body, 'error': cantTellPasswordSet});
    }
    return answer;
  }
}
