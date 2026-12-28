// "I lost my second step" (DESIGN.md in the meta repo, "A lost second step
// (D47.4)", "A server that sends no email (R5, decided)", and "People a
// two-step rule covers"), from the two-step screen after a password sign-in
// on a server that sends email (sign_in.dart): first the two-step recovery
// code, since it works at once (the two-step screen's own recovery code);
// otherwise the password sign-in again without a second step, and the
// server emails a code that starts a wait (7 days by default) nobody at
// PassBundle can shorten. The email's code and the wait are getting
// back in's own pages (getting_back.dart). The server's refusals (Strict, a
// server that sends no email, a two-step rule) are said in its words, and
// the sign-in keeps waiting for another way.
import 'package:flutter/material.dart';

import 'core.dart';
import 'getting_back.dart';
import 'theme.dart';
import 'widgets.dart';

/// The page "I lost my second step" opens, for the password sign-in
/// waiting for its second step.
class LostSecondStepScreen extends StatefulWidget {
  const LostSecondStepScreen({
    super.key,
    required this.onUseRecoveryCode,
    required this.onStage,
    required this.onSignedIn,
    required this.onBack,
  });

  /// "Use my two-step recovery code": the two-step screen's recovery code.
  final VoidCallback onUseRecoveryCode;

  /// The request's stage: the email's code, kept by the account's server
  /// and email.
  final ValueChanged<Map<String, dynamic>> onStage;

  /// An account without two-step login just signs in: the sign-in's answer.
  final ValueChanged<Answer> onSignedIn;

  /// Back to the two-step screen.
  final VoidCallback onBack;

  @override
  State<LostSecondStepScreen> createState() => _LostSecondStepScreenState();
}

class _LostSecondStepScreenState extends State<LostSecondStepScreen> {
  bool working = false;
  String? error;

  /// The password sign-in again, without a second step.
  Future<void> start() async {
    if (working) return;
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(gettingBackCalls.lostStart);
    if (!mounted) return;
    setState(() => working = false);
    if (answer.ok && answer.body['stage'] is String) {
      widget.onStage(answer.body);
    } else if (answer.ok) {
      widget.onSignedIn(answer);
    } else {
      setState(() => error = answer.error);
    }
  }

  @override
  Widget build(BuildContext context) => Centered(
    children: [
      heading(context, 'I lost my second step', null),
      const Text(
        'If you have your two-step recovery code, use it instead: it works at once.',
      ),
      const SizedBox(height: 8),
      OutlinedButton(
        key: const ValueKey('use-two-step-recovery-code'),
        onPressed: working ? null : widget.onUseRecoveryCode,
        child: const Text('Use my two-step recovery code'),
      ),
      const SizedBox(height: 24),
      if (error case final said?) ...[
        Semantics(
          liveRegion: true,
          child: Text(
            said,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ),
        const SizedBox(height: 12),
      ],
      WorkingButton(
        label: 'Send a code to my email',
        working: working,
        onPressed: start,
      ),
      const SizedBox(height: 8),
      TextButton(
        style: TextButton.styleFrom(foregroundColor: context.colors.muted),
        onPressed: working ? null : widget.onBack,
        child: const Text('Back'),
      ),
    ],
  );
}
