// "Add a second step" right after a personal sign-up (DESIGN.md in the meta
// repo, "Two-step login at sign-up (D47.2)", "In our apps (R7)"): an
// authenticator app set up in the app through the web vault's own server
// calls (core.dart, authenticatorStart and authenticatorFinish), its QR code
// drawn from the core's encoder (core/src/qr.rs) with its key as text and a
// link an authenticator on this same device can take, and the two-step
// recovery code shown once. A passkey or security key is set up in the web
// vault, which "Use a passkey or security key instead" opens. Skip is on
// every screen of the step until two-step login is on, and asks once first,
// in the words that are true on this server (with email or without, with
// the new-device check or without, and without the recovery code's sentence
// after Strict). However the step ends, the core forgets the master
// password's hash it kept for it (`twoStepSetupDone`); a Skip is kept on
// this device for the line a week later.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'secret_copy.dart';
import 'widgets.dart';

class SignUpSecondStep extends StatefulWidget {
  const SignUpSecondStep({
    super.key,
    required this.account,
    required this.server,
    required this.strict,
    required this.email,
    required this.check,
    required this.done,
  });
  final String account, server;
  final bool strict, email, check;
  final VoidCallback done;

  String get skipText {
    final end = !check
        ? ' with it alone.'
        : email
        ? ' once they get past a check by email.'
        : ": at once if none of your devices can approve it, or after 24 hours if you don't answer.";
    final recovery = strict
        ? ''
        : email
        ? ' If they also get into your email, your recovery code would get them into your vault after 3 days, unless you cancel it from one of your devices.'
        : ' Your recovery code alone would get them into your vault after 3 days, unless you cancel it from one of your devices.';
    return 'Without a second step, someone who gets your master password (from a fake sign-in page, say, or a password you reused somewhere) can sign in on a new device$end$recovery You can add a second step any time in Settings.';
  }

  @override
  State<SignUpSecondStep> createState() => SignUpSecondStepState();
}

class SignUpSecondStepState extends State<SignUpSecondStep> {
  final code = TextEditingController();
  String? secret, uri, recovery, error;
  List<List<int>>? modules;
  bool loading = true, working = false, leaving = false, asking = false;

  @override
  void initState() {
    super.initState();
    start();
  }

  void clear() {
    secret = null;
    uri = null;
    modules = null;
    recovery = null;
  }

  @override
  void dispose() {
    if (!leaving) Core.twoStepSetupDone(widget.account);
    clear();
    code.dispose();
    super.dispose();
  }

  Future<void> start() async {
    setState(() {
      loading = true;
      error = null;
    });
    final answer = await Core.authenticatorStart(widget.account);
    if (!mounted || leaving) return;
    if (answer.ok) {
      final link = answer.body['uri'] as String;
      final qr = await Core.qr(link);
      if (!mounted || leaving) return;
      uri = link;
      secret = answer.body['key'] as String;
      if (qr.ok) {
        modules = [
          for (final row in qr.body['modules'] as List)
            (row as List).cast<int>(),
        ];
      } else {
        error = "Couldn't draw the QR code. Enter the key by hand.";
      }
    } else {
      error = answer.error;
    }
    setState(() => loading = false);
  }

  Future<void> finish() async {
    if (working || asking || leaving || secret == null) return;
    if (code.text.length != 6) {
      setState(() => error = 'Enter the six-digit code.');
      return;
    }
    setState(() {
      error = null;
      working = true;
    });
    final pending = Core.authenticatorFinish(
      widget.account,
      secret!,
      code.text,
    );
    code.clear();
    final answer = await pending;
    if (!mounted) return;
    setState(() {
      working = false;
      if (answer.ok) {
        clear();
        recovery = answer.body['twoStepRecoveryCode'] as String?;
      } else {
        error = answer.error;
      }
    });
    if (answer.ok && recovery == null) await leave(false);
  }

  Future<void> leave(bool skipped) async {
    if (leaving) return;
    final account = widget.account;
    setState(() {
      leaving = true;
      clear();
      code.clear();
    });
    try {
      if (skipped) await Core.twoStepSkipped(account);
    } finally {
      await Core.twoStepSetupDone(account);
    }
    if (mounted) widget.done();
  }

  Future<void> skip() async {
    if (working || leaving || asking) return;
    asking = true;
    final skip = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: const Text('Skip two-step login?'),
        content: Text(widget.skipText),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Set it up'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Skip for now'),
          ),
        ],
      ),
    );
    asking = false;
    if (mounted && skip == true) await leave(recovery == null);
  }

  Future<void> launch(bool authenticator) async {
    bool opened;
    try {
      opened = authenticator
          ? await Core.platform.invokeMethod<bool>('openAuthenticator', {
                  'url': uri,
                }) ==
                true
          : await Core.openWebsite(
              '${widget.server}/#/settings/security/two-factor',
            );
    } on PlatformException {
      opened = false;
    } on MissingPluginException {
      opened = false;
    }
    if (!opened && mounted) {
      setState(
        () => error = authenticator
            ? "Couldn't open an authenticator app. Enter the key by hand."
            : "Couldn't open the web vault.",
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final title = Theme.of(context).textTheme.headlineSmall;
    const keyStyle = TextStyle(
      fontSize: 19,
      fontWeight: FontWeight.w600,
      letterSpacing: 1,
    );
    if (leaving) return const Centered(children: [LinearProgressIndicator()]);
    return Centered(
      children: [
        if (recovery case final once?) ...[
          Text('Two-step login is on', style: title),
          const SizedBox(height: 12),
          const Text(
            "Save this two-step recovery code somewhere safe, away from this device. It's shown only now: if you lose your second step, it turns two-step login off at sign-in.",
          ),
          const SizedBox(height: 12),
          Text(once, style: keyStyle),
          CopySecretButton(once),
          FilledButton(
            onPressed: () => leave(false),
            child: const Text('I saved it'),
          ),
        ] else ...[
          Text('Add a second step', style: title),
          const Text("Then a stolen master password isn't enough to sign in."),
          const SizedBox(height: 16),
          if (loading)
            const LinearProgressIndicator()
          else if (secret case final key?) ...[
            const Text(
              'Scan this code with your authenticator app, or enter the key by hand. Then enter the six-digit code it shows.',
            ),
            const SizedBox(height: 12),
            if (modules case final rows?)
              Center(
                child: Semantics(
                  image: true,
                  label: 'Authenticator QR code',
                  child: CustomPaint(
                    size: const Size.square(244),
                    painter: AuthenticatorQr(rows),
                  ),
                ),
              ),
            const SizedBox(height: 12),
            const Text('Key:'),
            Text(
              RegExp('.{1,4}').allMatches(key).map((m) => m[0]).join(' '),
              style: keyStyle,
            ),
            CopySecretButton(key),
            OutlinedButton(
              onPressed: working ? null : () => launch(true),
              child: const Text('Open in an authenticator app'),
            ),
            const SizedBox(height: 8),
            const Text(
              'Use an authenticator app that keeps its codes on your phone. One that copies them to your email account, or lets you get them back by text message, hands them to anyone who gets into your email or takes over your phone number.',
            ),
            const SizedBox(height: 16),
            SecretCopy(
              child: TextField(
                controller: code,
                enabled: !working,
                contextMenuBuilder: SecretCopy.menu,
                keyboardType: TextInputType.number,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  LengthLimitingTextInputFormatter(6),
                ],
                decoration: const InputDecoration(
                  labelText: 'Verification code',
                ),
                onSubmitted: (_) => finish(),
              ),
            ),
            const SizedBox(height: 12),
            WorkingButton(
              label: 'Turn on',
              working: working,
              onPressed: finish,
            ),
          ] else
            TextButton(onPressed: start, child: const Text('Try again')),
          if (error != null)
            Semantics(
              liveRegion: true,
              child: Text(
                error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          TextButton(
            onPressed: working ? null : () => launch(false),
            child: const Text('Use a passkey or security key instead'),
          ),
        ],
        // Two-step login is on once its recovery code shows: "I saved it" is
        // the way on from there, not Skip.
        if (recovery == null)
          TextButton(
            onPressed: working ? null : skip,
            child: const Text('Skip'),
          ),
      ],
    );
  }
}

class AuthenticatorQr extends CustomPainter {
  const AuthenticatorQr(this.modules);
  final List<List<int>> modules;

  @override
  void paint(Canvas canvas, Size size) {
    final unit = size.shortestSide / (modules.length + 8);
    final ink = Paint()
      ..isAntiAlias = false
      ..color = Colors.white;
    canvas.drawRect(Offset.zero & size, ink);
    ink.color = Colors.black;
    for (var y = 0; y < modules.length; y++) {
      for (var x = 0; x < modules.length; x++) {
        if (modules[y][x] == 1) {
          canvas.drawRect(
            Rect.fromLTWH((x + 4) * unit, (y + 4) * unit, unit, unit),
            ink,
          );
        }
      }
    }
  }

  @override
  bool shouldRepaint(AuthenticatorQr oldDelegate) =>
      modules != oldDelegate.modules;
}
