// The recovery code at personal sign-up (DESIGN.md in the meta repo, "The
// recovery code (D47.1)", "Making it" and "The sheet"): first the choice
// (recovery_choice.dart); for "Keep a way back", the sheet of the 12 words
// the core made for the new account's user key, and two of them typed back
// (recovery_sheet.dart, which the end of getting back in shows too). Only
// then is the account made with the code's proof hash and wrap
// (sign_in.dart, finishAccount); with Strict, with neither. Going back to
// the choice keeps the same code; picking Strict there drops it.
import 'package:flutter/material.dart';

import 'core.dart';
import 'recovery_choice.dart';
import 'recovery_sheet.dart';

class SignUpRecovery extends StatefulWidget {
  const SignUpRecovery({
    super.key,
    required this.server,
    required this.email,
    required this.sendsEmail,
    required this.leave,
    required this.finish,
  });
  final String server, email;
  final bool sendsEmail;
  final Future<void> Function(bool cancel) leave;
  final Future<void> Function(bool strict) finish;

  @override
  State<SignUpRecovery> createState() => SignUpRecoveryState();
}

class SignUpRecoveryState extends State<SignUpRecovery> {
  /// The sheet's page ([RecoverySheetPage]) is up.
  bool showing = false;

  /// A sheet was made for this sign-up: the choice comes back on "Keep a
  /// way back", and picking Strict drops it.
  bool made = false;
  String? error;
  bool working = false;
  final sheetPage = GlobalKey<RecoverySheetPageState>();

  Future<void> run(Future<void> Function() action) async {
    if (working) return;
    setState(() {
      working = true;
      error = null;
    });
    try {
      await action();
    } finally {
      if (mounted) setState(() => working = false);
    }
  }

  /// Back, as the page's own button or Android's: on the sheet's page, as
  /// it goes back; from the choice, out of this step.
  void back() {
    if (working) return;
    if (sheetPage.currentState case final page?) {
      page.back();
    } else {
      run(() => widget.leave(false));
    }
  }

  Future<void> forget() async {
    made = false;
    final answer = await Core.signUpForgetCode();
    if (!answer.ok) error = answer.error;
  }

  /// "Continue to my recovery code": the core makes the sheet (the same one
  /// each time it's asked), then its page shows it.
  Future<void> keep() async {
    final answer = await Core.signUpRecoveryCode();
    if (!mounted) return;
    if (!answer.ok) {
      error =
          answer.error ??
          "PassBundle couldn't make your recovery code. Try again.";
      return;
    }
    made = true;
    showing = true;
  }

  @override
  Widget build(BuildContext context) {
    if (showing) {
      return RecoverySheetPage(
        key: sheetPage,
        words: Core.signUpRecoveryCode,
        email: widget.email,
        server: widget.server,
        sendsEmail: widget.sendsEmail,
        onChecked: () => widget.finish(false),
        onBack: () => setState(() => showing = false),
        onCancel: () => widget.leave(true),
      );
    }
    return recoveryStepsPage(
      context,
      scrollKey: 'choice',
      maxWidth: 900,
      working: working,
      error: error,
      onBack: back,
      onCancel: () => run(() => widget.leave(true)),
      children: [
        RecoveryChoice(
          email: widget.sendsEmail,
          keeping: made,
          forget: () {
            if (made) run(forget);
          },
          keep: () => run(keep),
          strict: () => run(() => widget.finish(true)),
        ),
      ],
    );
  }
}
