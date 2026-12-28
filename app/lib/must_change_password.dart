// A new master password before the vault opens, after "This wasn't me", or
// where the one it was unlocked with doesn't meet an organization's policy
// that's enforced at sign-in (at the end of this comment). After "This wasn't
// me" (DESIGN.md in the meta repo, "Sign-in history and 'This wasn't me'": the
// next unlock on any device asks for a new master password, the current one
// then a new one by the rules, before the vault opens; "Settled in the web
// build": every unlock asks, whatever unlocked it, and a vault already open
// isn't interrupted; "Settled in our apps": changing an account's master
// password in the apps). main.dart shows this in place of the vault for an
// account whose kept sync says `keykeeperMustChangePassword`, read as the
// account unlocks (the master password, a PIN, biometrics, Windows Hello,
// single sign-on, another device's approval) and again after the unlock's
// sync, which may know more: this screen makes that sync itself, in the
// vault's place, and gives way to the vault if the mark is gone. It says
// why, in the web build's sentence, and opens Settings' own "Change master
// password" (account_password.dart); once the server has the new one,
// main.dart shows the vault. An account without
// a master password (single sign-on only) can't set one here: it's sent to
// the web vault, and its vault opens once a sync says the mark is gone.
// While a new master password set from this device waits to take effect
// ("I don't remember it", unlocked_reset.dart), there's nothing to change
// until then: the screen says when, with Lock (the review, RA-R6).
//
// An organization's master password policy with "enforce on sign-in"
// (DESIGN.md, "Business rules in our apps") holds the vault the same way, as
// the web vault does: a master password that doesn't meet it opens the vault
// here, and this screen shows in its place, naming the organization and
// what's missing in the core's words (`policyLine`,
// core/src/master_password_policy.rs). It lasts until a new one is set, or a
// sync says no organization asks any more, whatever unlocks it meanwhile.
import 'dart:async';

import 'package:flutter/material.dart';

import 'account_password.dart';
import 'accounts.dart';
import 'core.dart';
import 'getting_back.dart' show waitEnds;
import 'theme.dart';
import 'unlocked_reset.dart' show resetsWaiting, setOnThisDevice;
import 'widgets.dart';

/// Why the vault waits, in the web build's words.
const mustChangeLine =
    'Someone used "This wasn\'t me" for this account, so set a new master '
    'password before you go on.';

/// The same, for an account without a master password.
const mustChangeWithoutPassword =
    'Someone used "This wasn\'t me" for this account, so it needs a new '
    'master password before you go on. Set one in the web vault, then check '
    'again here.';

/// Why an unlocked account's vault waits for a new master password.
class MustChange {
  const MustChange({required this.masterPassword, this.policyLine});

  /// As the core's flags for the account say ([Core.recoveryFlags]), or null
  /// where nothing asks for a new one. "This wasn't me" is said first, where
  /// both do: the change ends either.
  static MustChange? of(Map<String, dynamic> flags) => switch (flags) {
    {'ok': true, 'mustChangePassword': true} => MustChange(
      masterPassword: flags['masterPassword'] != false,
    ),
    {'ok': true, 'policyLine': final String line} => MustChange(
      masterPassword: true,
      policyLine: line,
    ),
    _ => null,
  };

  /// The account has a master password, to change here.
  final bool masterPassword;

  /// What an organization's policy asks that the master password doesn't
  /// have, in the core's words; null after "This wasn't me".
  final String? policyLine;

  /// What the screen says.
  String get line =>
      policyLine ??
      (masterPassword ? mustChangeLine : mustChangeWithoutPassword);
}

/// What shows in place of an unlocked account's vault while it waits for a
/// new master password: why, and Change master password (or, with no master
/// password, the web vault and Check again), with Lock.
class MustChangePasswordScreen extends StatefulWidget {
  const MustChangePasswordScreen({
    super.key,
    required this.account,
    required this.email,
    required this.server,
    required this.why,
    required this.onLock,
    required this.onCleared,
    this.menu,
  });

  /// The account's id on this device, its email, and its server.
  final String account, email, server;

  /// Why it waits, as the account unlocked or its last sync said.
  final MustChange why;

  /// Locks the account: its lock screen, with "Forgot your master
  /// password?".
  final VoidCallback onLock;

  /// A sync says nothing asks for a new one any more: the vault opens.
  final VoidCallback onCleared;

  /// The accounts signed in here: with more than one, switching to another.
  final AccountsMenu? menu;

  @override
  State<MustChangePasswordScreen> createState() =>
      _MustChangePasswordScreenState();
}

class _MustChangePasswordScreenState extends State<MustChangePasswordScreen> {
  bool checking = false;
  String? said;

  /// Why, as the last sync says.
  late MustChange why = widget.why;

  /// The change was opened once already.
  bool asked = false;

  /// When a new master password set from this device takes effect, while
  /// it waits: nothing to change here until then.
  DateTime? resetEnds;

  @override
  void initState() {
    super.initState();
    // "I don't remember it" in the change, over this screen, saved one that
    // waits: say when.
    resetsWaiting.addListener(findWaitingReset);
    // The unlock's sync, which the vault would have made: the mark may have
    // gone since the kept sync.
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!mounted) return;
      if (await check(quietly: true) || !mounted) return;
      await findWaitingReset();
      if (!mounted || resetEnds != null) return;
      // Then straight to the change, once: it asks for the current master
      // password itself.
      if (why.masterPassword && !asked) unawaited(change());
    });
  }

  @override
  void dispose() {
    resetsWaiting.removeListener(findWaitingReset);
    super.dispose();
  }

  /// This device's own reset, if one waits (the waiting list's `pin-reset`
  /// with `thisDevice`): until it ends, the old master password is the one
  /// forgotten, and the new one doesn't open the vault here.
  Future<void> findWaitingReset() async {
    final list = await Core.recoveryWaiting(widget.account);
    if (!mounted || !list.ok) return;
    for (final r in (list.body['data'] as List? ?? const []).cast<Map>()) {
      if (r['kind'] == 'pin-reset' && r['thisDevice'] == true) {
        final ends = r['endsAt'] is String
            ? DateTime.tryParse(r['endsAt'] as String)
            : null;
        if (ends != null) setState(() => resetEnds = ends);
        return;
      }
    }
  }

  Future<void> change() {
    asked = true;
    return changeAccountPassword(
      context,
      account: widget.account,
      email: widget.email,
      why: why.policyLine,
    );
  }

  /// A sync, then the mark as it says: true once it's gone, and the vault
  /// opens. Unless [quietly], says why it's still here.
  Future<bool> check({bool quietly = false}) async {
    setState(() {
      checking = true;
      said = null;
    });
    final synced = await whileBusy(Core.sync);
    final flags = await Core.recoveryFlags(widget.account);
    if (!mounted) return false;
    final still = MustChange.of(flags.body);
    if (synced.ok && flags.ok && still == null) {
      widget.onCleared();
      return true;
    }
    setState(() {
      checking = false;
      why = still ?? why;
      if (!quietly) {
        said = synced.ok
            ? 'It still needs a new master password. Set one in the web '
                  'vault first.'
            : synced.error ?? 'PassBundle couldn\'t reach your server.';
      }
    });
    return false;
  }

  Future<void> openWebVault() async {
    if (!await Core.openWebsite(widget.server) && mounted) {
      setState(() => said = "Couldn't open the web vault.");
    }
  }

  @override
  Widget build(BuildContext context) => Centered(
    children: [
      heading(
        context,
        'Set a new master password',
        widget.email,
        detail: Uri.tryParse(widget.server)?.host ?? widget.server,
      ),
      Semantics(
        liveRegion: true,
        child: Text(
          why.line,
          key: const ValueKey('must-change-line'),
          textAlign: TextAlign.center,
        ),
      ),
      const SizedBox(height: 20),
      if (resetEnds case final ends?) ...[
        Semantics(
          liveRegion: true,
          child: Text(
            setOnThisDevice(waitEnds(context, ends)),
            key: const ValueKey('must-change-waiting'),
            textAlign: TextAlign.center,
          ),
        ),
        const SizedBox(height: 20),
        FilledButton(
          key: const ValueKey('must-change-lock-waiting'),
          onPressed: widget.onLock,
          child: const Text('Lock'),
        ),
      ] else if (why.masterPassword)
        FilledButton(
          key: const ValueKey('must-change-change'),
          onPressed: change,
          child: const Text('Change master password'),
        )
      else ...[
        FilledButton(
          onPressed: checking ? null : openWebVault,
          child: const Text('Open the web vault'),
        ),
        const SizedBox(height: 8),
        WorkingButton(
          key: const ValueKey('must-change-check-again'),
          label: 'Check again',
          working: checking,
          onPressed: check,
        ),
      ],
      if (said case final words?) ...[
        const SizedBox(height: 12),
        Semantics(
          liveRegion: true,
          child: Text(
            words,
            textAlign: TextAlign.center,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ),
      ],
      const SizedBox(height: 8),
      if (widget.menu case final menu? when menu.several)
        TextButton(
          onPressed: () => isPhone
              ? showAccounts(context, menu, signOut: false)
              : showAccountsDialog(context, menu),
          child: const Text('Switch account'),
        ),
      if (resetEnds == null)
        TextButton(
          key: const ValueKey('must-change-lock'),
          onPressed: widget.onLock,
          style: TextButton.styleFrom(foregroundColor: context.colors.muted),
          child: const Text('Lock'),
        ),
    ],
  );
}
