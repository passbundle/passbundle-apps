// The nudges about two-step login above the vault's list (DESIGN.md in the
// meta repo, "A nudge for everyone else"; core/src/two_step_nudge.rs): to set
// it up, for someone with no two-step login at all, and to add a stronger
// method, for someone whose only second step is email codes. The server
// decides who sees which, only for people no rule requires it of, and the
// core asks it with each sync the person starts. A callout, never a dialog,
// in the web vault's and the extension's words. The apps can't set up
// two-step login themselves, so Set it up opens the web vault's two-step
// settings in the browser; Not now tells the server, which hides both for
// 90 days on every device. Offline, or from a server without it, nothing
// shows.
//
// In the nudge's place, two lines of their own (DESIGN.md, "Two-step login at
// sign-up (D47.2)"; "Settled in the web build"):
// - "A week after skipping": for the second week after Skip at sign-up's
//   second step on this device, the line in its server's form (the core's
//   `twoStepSkipped`), with Set it up (the web vault's two-step settings, as
//   the nudge opens them) and Not now (the skip is let go here, and the
//   usual nudge goes on).
// - "The check-up, a week later": where the server says it's due, "Check
//   your second step still works", with Check it (a code from the
//   authenticator app or a YubiKey, or a touch of the security key, as its
//   `providers` offer, checked as a sign-in would) and Not now (asks again
//   the next day). It says "It works." or "That didn't work. Set it up again
//   or use another way." with a link to the web vault's two-step settings;
//   the web vault's words where the design gives none.
import 'package:flutter/material.dart';

import 'core.dart';
import 'secret_copy.dart';
import 'two_step.dart' show checkLastTryFirst, lastTryWarning, notHere;
import 'widgets.dart';

/// The web vault's two-step login settings, after the server's address.
const webVaultTwoStepPath = '/#/settings/security/two-factor';

/// What each nudge says, as the web vault and the extension say it.
const twoStepNudgeWords = {
  'setUp':
      'Your password is all that protects your account. Add a second step, such as an authenticator app, so a stolen password isn\'t enough.',
  'stronger':
      'Codes by email are only as safe as your email account. An authenticator app or a security key is safer.',
};

/// The nudge a sync's answer names (`twoStepNudge`), or null: none, or one
/// this app doesn't know.
String? twoStepNudgeOf(Map<String, dynamic> answer) {
  final nudge = answer['twoStepNudge'];
  return nudge is String && twoStepNudgeWords.containsKey(nudge) ? nudge : null;
}

/// The callout above the list: the nudge's words, Not now, and Set it up.
class TwoStepNudgeBanner extends StatelessWidget {
  const TwoStepNudgeBanner({
    super.key,
    required this.nudge,
    required this.onSetUp,
    required this.onNotNow,
  });

  /// "setUp" or "stronger" ([twoStepNudgeWords]).
  final String nudge;
  final VoidCallback onSetUp;
  final VoidCallback onNotNow;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: ValueKey('two-step-nudge-$nudge'),
    content: Text(twoStepNudgeWords[nudge] ?? ''),
    leading: const Icon(Icons.shield_outlined),
    actions: [
      TextButton(onPressed: onNotNow, child: const Text('Not now')),
      TextButton(onPressed: onSetUp, child: const Text('Set it up')),
    ],
  );
}

/// The line a week after skipping the second step, in each of its server's
/// forms (the core's `twoStepSkipped`), as the design gives them.
const twoStepSkippedWords = {
  'withEmail':
      'Without a second step, your master password and a check by email are enough to sign in on a new device.',
  'checkOff':
      'Without a second step, your master password alone is enough to sign in on a new device.',
  'noEmail':
      'Without a second step, your master password alone can be enough to sign in on a new device.',
};

/// The form of the skip's line a sync's answer names (`twoStepSkipped`), or
/// null: none, or one this app doesn't know.
String? twoStepSkippedOf(Map<String, dynamic> answer) {
  final form = answer['twoStepSkipped'];
  return form is String && twoStepSkippedWords.containsKey(form) ? form : null;
}

/// The skip's line above the list: its words, Not now, and Set it up.
class TwoStepSkippedBanner extends StatelessWidget {
  const TwoStepSkippedBanner({
    super.key,
    required this.form,
    required this.onSetUp,
    required this.onNotNow,
  });

  /// "withEmail", "checkOff", or "noEmail" ([twoStepSkippedWords]).
  final String form;
  final VoidCallback onSetUp;
  final VoidCallback onNotNow;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: ValueKey('two-step-skipped-$form'),
    content: Text(twoStepSkippedWords[form] ?? ''),
    leading: const Icon(Icons.shield_outlined),
    actions: [
      TextButton(onPressed: onNotNow, child: const Text('Not now')),
      TextButton(onPressed: onSetUp, child: const Text('Set it up')),
    ],
  );
}

// The check-up's sentences: the design's, and the web vault's where it
// gives none (passbundle-clients, brand/messages.en.json, the keys starting
// keykeeperTwoStepCheckup).
const checkupLine = 'Check your second step still works';
const checkupTitle = 'Check your second step';
const checkupWorks = 'It works.';
const checkupFailed = "That didn't work. Set it up again or use another way.";
const checkupSettings = 'Go to Two-step login settings';
const _keyPrompt =
    'Use your security key or passkey, as you do when you sign in.';
const _codePrompt = 'Enter the 6-digit code your authenticator app shows.';
const _yubikeyPrompt = 'Put your YubiKey in and touch it.';

/// The check-up a sync's answer carries while it's due (`twoStepCheckup`:
/// `providers`, `securityKey`, `securityKeyWhyNot`), or null.
Map<String, dynamic>? twoStepCheckupOf(Map<String, dynamic> answer) {
  final checkup = answer['twoStepCheckup'];
  return checkup is Map && checkup['due'] == true
      ? Map<String, dynamic>.from(checkup)
      : null;
}

/// The check-up's line above the list: Not now, and Check it.
class TwoStepCheckupBanner extends StatelessWidget {
  const TwoStepCheckupBanner({
    super.key,
    required this.onCheck,
    required this.onNotNow,
  });

  final VoidCallback onCheck;
  final VoidCallback onNotNow;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: const ValueKey('two-step-checkup'),
    content: const Text(checkupLine),
    leading: const Icon(Icons.shield_outlined),
    actions: [
      TextButton(onPressed: onNotNow, child: const Text('Not now')),
      TextButton(onPressed: onCheck, child: const Text('Check it')),
    ],
  );
}

/// "Check it", for the account [account] with the check-up the core
/// answered ([checkup]: `providers`, and `securityKey` where this device
/// reaches one): true once a check worked. [onSettings] opens the web
/// vault's two-step settings.
Future<bool> checkSecondStep(
  BuildContext context, {
  required String account,
  required Map<String, dynamic> checkup,
  required VoidCallback onSettings,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (_) => _CheckupDialog(
        account: account,
        checkup: checkup,
        onSettings: onSettings,
      ),
    ) ??
    false;

/// What "Check it" checks with: a security key, an authenticator app's
/// code, or a YubiKey's.
enum _Checking { key, authenticator, yubikey }

class _CheckupDialog extends StatefulWidget {
  const _CheckupDialog({
    required this.account,
    required this.checkup,
    required this.onSettings,
  });

  final String account;
  final Map<String, dynamic> checkup;
  final VoidCallback onSettings;

  @override
  State<_CheckupDialog> createState() => _CheckupDialogState();
}

class _CheckupDialogState extends State<_CheckupDialog> {
  late final providers = (widget.checkup['providers'] as List? ?? const [])
      .cast<num>()
      .map((p) => p.toInt())
      .toSet();
  late final bool keyHere = widget.checkup['securityKey'] is String;

  /// The key where the account and this device have one; else the
  /// authenticator app, else a YubiKey; a key this device can't use only
  /// when it's all there is, to say so.
  late _Checking checking = providers.contains(7) && keyHere
      ? _Checking.key
      : providers.contains(0)
      ? _Checking.authenticator
      : providers.contains(3)
      ? _Checking.yubikey
      : _Checking.key;

  final code = TextEditingController();
  final keyPin = TextEditingController();
  bool working = false;

  /// "works", "failed", or null before an answer.
  String? result;
  String? error;

  /// The key asked for its PIN (`securityKeyPin`: `why`, `left`).
  Map<String, dynamic>? pinAsked;
  bool useLastTry = false;

  @override
  void dispose() {
    code.dispose();
    keyPin.clear();
    keyPin.dispose();
    super.dispose();
  }

  void heard(Answer answer) {
    if (!mounted) return;
    final asked = answer.body['securityKeyPin'];
    setState(() {
      working = false;
      pinAsked = asked is Map ? Map<String, dynamic>.from(asked) : null;
      useLastTry = false;
      if (answer.ok) {
        result = answer.body['works'] == true ? 'works' : 'failed';
        error = null;
      } else {
        final why = pinAsked?['why'];
        error = answer.error == 'Canceled.' || why == 'asks' || why == 'lastTry'
            ? null
            : answer.error;
      }
    });
  }

  Future<void> checkCode() async {
    if (working) return;
    final typed = code.text;
    code.clear();
    setState(() {
      working = true;
      error = null;
    });
    heard(
      await whileBusy(
        () => Core.twoStepCheckupAnswer(
          widget.account,
          checking == _Checking.yubikey ? 3 : 0,
          typed,
        ),
      ),
    );
  }

  Future<void> checkKey() async {
    if (working) return;
    if (pinAsked?['left'] == 1 && !useLastTry) {
      setState(() => error = checkLastTryFirst);
      return;
    }
    final pin = keyPin.text;
    final lastTry = useLastTry;
    keyPin.clear();
    setState(() {
      working = true;
      error = null;
    });
    final asked = await whileBusy(
      () => Core.twoStepCheckupKeyRequest(widget.account),
    );
    if (!asked.ok) return heard(asked);
    heard(
      await whileBusy(
        () => Core.twoStepCheckupKeyAnswer(widget.account, pin, lastTry),
      ),
    );
  }

  Widget _codeField() => TextField(
    key: const ValueKey('two-step-checkup-code'),
    controller: code,
    enabled: !working,
    autofocus: true,
    keyboardType: checking == _Checking.authenticator
        ? TextInputType.number
        : TextInputType.visiblePassword,
    autocorrect: false,
    enableSuggestions: false,
    autofillHints: const [AutofillHints.oneTimeCode],
    onSubmitted: (_) => checkCode(),
    decoration: InputDecoration(labelText: 'Code', errorText: error),
  );

  List<Widget> _keyParts(BuildContext context) {
    if (!keyHere) {
      return [
        Text(
          widget.checkup['securityKeyWhyNot'] as String? ?? notHere,
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
      ];
    }
    final left = pinAsked?['left'] as int?;
    return [
      const Text(_keyPrompt),
      if (pinAsked != null) ...[
        const SizedBox(height: 12),
        SecretCopy(
          child: TextField(
            key: const ValueKey('two-step-checkup-key-pin'),
            controller: keyPin,
            enabled: !working,
            autofocus: true,
            obscureText: true,
            contextMenuBuilder: SecretCopy.menu,
            enableIMEPersonalizedLearning: false,
            autocorrect: false,
            enableSuggestions: false,
            onSubmitted: (_) => checkKey(),
            decoration: InputDecoration(
              labelText: 'Security key PIN',
              helperText: left == null
                  ? null
                  : left == 1
                  ? '1 try left'
                  : '$left tries left',
            ),
          ),
        ),
        if (left == 1) ...[
          const SizedBox(height: 8),
          Text(
            lastTryWarning,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
          CheckboxListTile(
            value: useLastTry,
            onChanged: working
                ? null
                : (v) => setState(() => useLastTry = v ?? false),
            title: const Text('Use the last try'),
            controlAffinity: ListTileControlAffinity.leading,
            contentPadding: EdgeInsets.zero,
          ),
        ],
      ],
      if (error case final said?) ...[
        const SizedBox(height: 8),
        Text(
          said,
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
      ],
      if (providers.contains(0))
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton(
            key: const ValueKey('two-step-checkup-use-authenticator'),
            onPressed: working
                ? null
                : () => setState(() {
                    checking = _Checking.authenticator;
                    error = null;
                    pinAsked = null;
                  }),
            child: const Text('Use my authenticator app instead'),
          ),
        ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final works = result == 'works';
    return AlertDialog(
      key: const ValueKey('two-step-checkup-dialog'),
      title: const Text(checkupTitle),
      content: SizedBox(
        width: 380,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (works)
                Semantics(
                  liveRegion: true,
                  child: const Text(
                    checkupWorks,
                    key: ValueKey('two-step-checkup-works'),
                  ),
                )
              else ...[
                if (result == 'failed')
                  // A Material of its own, so the link's ink shows on its
                  // color.
                  Material(
                    key: const ValueKey('two-step-checkup-failed'),
                    color: Theme.of(context).colorScheme.errorContainer,
                    borderRadius: BorderRadius.circular(10),
                    child: Padding(
                      padding: const EdgeInsets.fromLTRB(12, 10, 8, 4),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Semantics(
                            liveRegion: true,
                            child: Text(
                              checkupFailed,
                              style: TextStyle(
                                color: Theme.of(context)
                                    .colorScheme
                                    .onErrorContainer,
                              ),
                            ),
                          ),
                          TextButton(
                            key: const ValueKey('two-step-checkup-settings'),
                            onPressed: widget.onSettings,
                            child: const Text(checkupSettings),
                          ),
                        ],
                      ),
                    ),
                  ),
                if (result == 'failed') const SizedBox(height: 12),
                if (checking == _Checking.key)
                  ..._keyParts(context)
                else ...[
                  Text(
                    checking == _Checking.yubikey
                        ? _yubikeyPrompt
                        : _codePrompt,
                  ),
                  const SizedBox(height: 12),
                  _codeField(),
                ],
              ],
              if (working) ...[
                const SizedBox(height: 12),
                const LinearProgressIndicator(),
              ],
            ],
          ),
        ),
      ),
      actions: works
          ? [
              FilledButton(
                key: const ValueKey('two-step-checkup-close'),
                onPressed: () => Navigator.pop(context, true),
                child: const Text('Close'),
              ),
            ]
          : [
              TextButton(
                onPressed: working ? null : () => Navigator.pop(context, false),
                child: const Text('Cancel'),
              ),
              if (checking != _Checking.key)
                FilledButton(
                  key: const ValueKey('two-step-checkup-check'),
                  onPressed: working ? null : checkCode,
                  child: const Text('Check'),
                )
              else if (keyHere)
                FilledButton(
                  key: const ValueKey('two-step-checkup-use-key'),
                  onPressed: working ? null : checkKey,
                  child: const Text('Use my security key'),
                ),
            ],
    );
  }
}
