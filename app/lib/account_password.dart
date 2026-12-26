// Settings' "Change master password" for an account (DESIGN.md in the meta
// repo, "Master password rules (D47.3)"; "Settled in our apps", changing an
// account's master password in the apps; "At a key change, an email change,
// deleting an account, and leaving a family", whose table has a master
// password change cancel every request and leave the recovery code as it
// is; "Settled in the web build", where the guide stays D64's text). Beside
// a local vault's (local_vault.dart), for an account with a master password:
// the current one typed again (never a PIN or biometrics), then the new one
// twice with the guide and "Suggest one" (getting_back.dart's fields), and,
// where a request to get back into the account is waiting, one line saying
// the change cancels it. The core checks the current one against the open
// vault first, so a wrong one sends nothing, then the rules, the
// organizations' policy, and the leaked passwords' check, sends upstream's
// password change, and signs in again with the new one
// (core/src/app/personal.rs). Each refusal shows under the field it's about.
// Where the sign-in got to goes to main.dart ([AccountPasswordChanged]),
// which shows the vault with "Changed your master password.", or first the
// step the sign-in waits on (two-step login), as a sign-in does. The same
// dialog is what "This wasn't me" asks for at the next unlock
// (must_change_password.dart), and a fix after a Cancel over the vault
// (recovery_notices.dart). An answer that comes when the account locked
// meanwhile, and the dialog is gone, goes to main.dart as well
// ([latePasswordAnswers]). Where the account's PIN or biometrics are on
// here, "I don't remember it" under the current one sets a new master
// password from this device instead ("A device that still unlocks (D47.5)",
// unlocked_reset.dart).
import 'dart:async';

import 'package:flutter/material.dart';

import 'core.dart';
import 'getting_back.dart' show newMasterPasswordFields;
import 'secret_copy.dart';
import 'unlocked_reset.dart' show dontRemember, resetFromSettings;
import 'widgets.dart';

/// What the vault says once the new master password is in, and the sign-in
/// after it.
const passwordChanged = 'Changed your master password.';

/// Said before the change is sent, while a request to get back into the
/// account is waiting.
const changeCancelsRequests =
    "Changing your master password cancels every request to get back into "
    "your account that's waiting now.";

/// Whether the server has the new master password, when it didn't take it,
/// said before why where the dialog is gone.
const passwordDidntChange = "Your master password didn't change.";

/// The same, when nobody can tell: the change went out, and its answer never
/// came, or can't be read. This device keeps the old one until it knows, so
/// that one unlocks it, and the server signs it out if it has the new one.
const cantTellPasswordChanged =
    "PassBundle lost the connection while changing your master password, so "
    "it can't tell whether it changed. Unlock with your old one. If you're "
    'then asked to sign in, try the new one first.';

/// The core's words for a current master password that isn't the vault's
/// (core/src/error.rs, `WrongPassword`): said under its field.
const _wrongPassword = "That master password isn't right.";

/// How an organization's master password policy starts its refusal of a new
/// one (core/src/master_password_policy.rs): said under the new one's field.
const _policyRefusal = 'Your organization requires';

/// The server took the new master password: what the sign-in with it
/// answered (done, or the step it waits on, as [Core.signIn] answers), or,
/// where that sign-in didn't finish, why, with [passwordChanged] before it.
/// It goes up to main.dart, which shows the vault, or the sign-in screen at
/// that step.
class AccountPasswordChanged extends Notification {
  AccountPasswordChanged(
    this.account,
    this.answer, {
    this.said = passwordChanged,
  });

  /// The account's id on this device.
  final String account;

  /// The sign-in's answer.
  final Answer answer;

  /// What the vault says once it's open: [passwordChanged], or a reset's
  /// "Your master password was changed." (unlocked_reset.dart).
  final String said;
}

/// How many times the person went on to something else that ends what was
/// under way for the account shown: showing another one, adding one, signing
/// in again, signing out, locking it (main.dart). An answer that's asked for
/// before that brings up no screen after it ([LatePasswordAnswer.asked]).
int movedOn = 0;

/// The answer to a new master password, or to a reset's save, that came when
/// the screen that asked for it was gone: the account locked meanwhile, or
/// another one shows. main.dart shows where the sign-in after it got to, or
/// what the lock screen says.
class LatePasswordAnswer {
  /// The server has it.
  LatePasswordAnswer.changed(AccountPasswordChanged this.change, this.asked)
    : account = change.account,
      words = null;

  /// It didn't, it can't tell, or it waits to take effect.
  LatePasswordAnswer.words(
    this.account,
    String Function(BuildContext) this.words,
    this.asked,
  ) : change = null;

  final String account;
  final AccountPasswordChanged? change;

  /// What the person reads, in this device's language for dates.
  final String Function(BuildContext)? words;

  /// [movedOn] when it was asked for.
  final int asked;
}

/// The last answer that came too late for the screen that asked for it.
final latePasswordAnswers = ValueNotifier<LatePasswordAnswer?>(null);

/// Settings' "Change master password" for the account [account], whose
/// email is [email] (the rules keep it out of a new one): a dialog that
/// asks for the current master password and a new one, and once the server
/// has it, says so with [AccountPasswordChanged]. [why] is said first, where
/// an organization's rules ask for the change (must_change_password.dart).
Future<void> changeAccountPassword(
  BuildContext context, {
  required String account,
  required String email,
  String? why,
}) => showDialog<void>(
  context: context,
  barrierDismissible: false,
  builder: (_) =>
      AccountPasswordDialog(account: account, email: email, why: why),
);

/// The dialog [changeAccountPassword] shows.
class AccountPasswordDialog extends StatefulWidget {
  const AccountPasswordDialog({
    super.key,
    required this.account,
    required this.email,
    this.why,
  });

  final String account, email;

  /// Why it's asked for, over the fields.
  final String? why;

  @override
  State<AccountPasswordDialog> createState() => _AccountPasswordDialogState();
}

class _AccountPasswordDialogState extends State<AccountPasswordDialog> {
  final current = TextEditingController();
  final password = TextEditingController();
  final again = TextEditingController();
  bool hidden = true;
  bool working = false;

  /// Asking the server what's waiting: nothing is sent before it answers,
  /// so [changeCancelsRequests] is said first where it applies.
  bool checking = true;
  bool waiting = false;

  /// The core's words, under the current one, the new one, the new one
  /// again, or under them all (the server's, or no connection).
  String? currentError, passwordError, againError, error;

  /// How strong the new one is, as it's typed.
  Map<String, dynamic>? strength;

  /// The account's PIN or biometrics are on here: "I don't remember it"
  /// sets a new master password from this device.
  bool canReset = false;

  @override
  void initState() {
    super.initState();
    checkWaiting();
    checkReset();
  }

  Future<void> checkReset() async {
    final pin = await Core.pinStatus(widget.account);
    final biometrics = await Core.biometricStatus(widget.account);
    if (!mounted) return;
    setState(
      () => canReset = pin['status'] == 'on' || biometrics['status'] == 'setUp',
    );
  }

  /// "I don't remember it": this dialog closes, and the reset from this
  /// device starts with the unlock made for it.
  void dontRememberIt() {
    final navigator = Navigator.of(context);
    final server = Core().state(widget.account)['server'] as String? ?? '';
    navigator.pop();
    unawaited(
      resetFromSettings(
        navigator.context,
        account: widget.account,
        email: widget.email,
        server: server,
      ),
    );
  }

  /// A list that can't be read says nothing here: the change's own answer
  /// says why it couldn't go.
  Future<void> checkWaiting() async {
    final answer = await whileBusy(() => Core.recoveryWaiting(widget.account));
    if (!mounted) return;
    setState(() {
      checking = false;
      waiting = answer.ok && (answer.body['data'] as List? ?? []).isNotEmpty;
    });
  }

  @override
  void dispose() {
    for (final field in [current, password, again]) {
      field.clear();
      field.dispose();
    }
    super.dispose();
  }

  void judge() {
    final typed = password.text;
    setState(() {
      passwordError = null;
      againError = null;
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
      again.text = words;
      setState(() => hidden = false);
      judge();
    } else {
      setState(() => passwordError = suggested.error ?? '');
    }
  }

  bool get mayChange =>
      !working &&
      !checking &&
      current.text.isNotEmpty &&
      password.text.isNotEmpty;

  /// The rules here first, then the core's, which has all three; the
  /// fields let go of them as the core gets them.
  Future<void> change() async {
    if (!mayChange) return;
    final now = current.text;
    final typed = password.text;
    final problem = Core().masterPasswordProblem(widget.email, '', typed);
    if (problem != null || typed != again.text) {
      setState(() {
        passwordError = problem;
        againError = problem == null
            ? 'The two master passwords don\'t match.'
            : null;
      });
      return;
    }
    current.clear();
    password.clear();
    again.clear();
    setState(() {
      working = true;
      hidden = true;
      strength = null;
      currentError = passwordError = againError = error = null;
    });
    final asked = movedOn;
    final answer = await whileBusy(
      () => Core.changeMasterPassword(widget.account, now, typed),
    );
    final why = answer.error;
    // Once the server has it, a sign-in with it that didn't finish says so.
    final changed = answer.ok
        ? AccountPasswordChanged(widget.account, answer)
        : answer.body['changed'] == 'yes'
        ? AccountPasswordChanged(
            widget.account,
            Answer({
              ...answer.body,
              'error': [
                passwordChanged,
                'Sign in with the new one.',
                ?why,
              ].join(' '),
            }),
          )
        : null;
    final unsure = answer.body['changed'] == 'unsure';
    if (!mounted) {
      // The account locked meanwhile, and this dialog went with its vault.
      latePasswordAnswers.value = changed != null
          ? LatePasswordAnswer.changed(changed, asked)
          : LatePasswordAnswer.words(
              widget.account,
              (_) => unsure
                  ? cantTellPasswordChanged
                  : [passwordDidntChange, ?why].join(' '),
              asked,
            );
      return;
    }
    if (changed != null) {
      changed.dispatch(context);
      return;
    }
    setState(() {
      working = false;
      final words = unsure
          ? cantTellPasswordChanged
          : why ??
                'PassBundle couldn\'t change your master password. Try again.';
      if (words == _wrongPassword) {
        currentError = words;
      } else if (answer.body['field'] == 'password' ||
          words.startsWith(_policyRefusal)) {
        passwordError = words;
      } else {
        error = words;
      }
    });
  }

  Widget hideButton() => IconButton(
    tooltip: hidden ? 'Show' : 'Hide',
    icon: Icon(
      hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
    ),
    onPressed: () => setState(() => hidden = !hidden),
  );

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !working,
    child: AlertDialog(
      key: const ValueKey('account-password'),
      title: const Text('Change master password'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (widget.why case final why?) ...[
                Text(why, key: const ValueKey('account-password-why')),
                const SizedBox(height: 16),
              ],
              SecretCopy(
                child: TextField(
                  key: const ValueKey('account-current-password'),
                  controller: current,
                  obscureText: hidden,
                  contextMenuBuilder: SecretCopy.menu,
                  enabled: !working,
                  autofocus: !isPhone,
                  enableSuggestions: false,
                  autocorrect: false,
                  enableIMEPersonalizedLearning: false,
                  textInputAction: TextInputAction.next,
                  onChanged: (_) => setState(() => currentError = null),
                  decoration: InputDecoration(
                    labelText: 'Current master password',
                    errorText: currentError,
                    errorMaxLines: 4,
                    suffixIcon: hideButton(),
                  ),
                ),
              ),
              if (canReset)
                Align(
                  alignment: Alignment.centerRight,
                  child: TextButton(
                    key: const ValueKey('account-password-forgot'),
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 4),
                      minimumSize: const Size(0, 32),
                      textStyle: const TextStyle(fontSize: 13),
                    ),
                    onPressed: working ? null : dontRememberIt,
                    child: const Text(dontRemember),
                  ),
                ),
              const SizedBox(height: 16),
              ...newMasterPasswordFields(
                context,
                password: password,
                confirm: again,
                hidden: hidden,
                working: working,
                autofocus: false,
                passwordError: passwordError,
                confirmError: againError,
                strength: strength,
                hideButton: hideButton(),
                judge: judge,
                suggest: suggest,
                choosePassword: change,
              ),
              if (waiting)
                Text(
                  changeCancelsRequests,
                  key: const ValueKey('account-password-cancels'),
                ),
              if (error case final said?) ...[
                const SizedBox(height: 12),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    said,
                    key: const ValueKey('account-password-error'),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              ],
              if (working || checking) ...[
                const SizedBox(height: 12),
                const LinearProgressIndicator(),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: working ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const ValueKey('account-password-change'),
          onPressed: mayChange ? change : null,
          child: const Text('Change'),
        ),
      ],
    ),
  );
}
