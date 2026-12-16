// An account's master password (DESIGN.md in the meta repo, "Master password
// rules (D47.3)"; core/src/password_rules.rs, which checks it): the guide
// above the fields where one is set, and what the vault says over itself
// when one that couldn't be checked against leaked passwords when it was set
// turns out to be in a list of them at a later unlock. The apps set an
// account's master password only when making the account; changing it is
// the web vault's, a click away, which is where Change it goes.
import 'package:flutter/material.dart';

import 'core.dart';

/// The guide above the fields when making a personal account, word for
/// word (the core's `GUIDE_SIGN_UP`, and the web vault's).
const masterPasswordGuideSignUp =
    'Your master password is the one password we can\'t reset. Make it a '
    'sentence only you would write: at least 15 characters, used nowhere '
    'else, and not a quote or a song lyric. Spaces are fine. Next you\'ll get '
    'a recovery code. Keep it somewhere safe, like with your passport.';

/// The guide anywhere else a master password is set: its first three
/// sentences.
const masterPasswordGuide =
    'Your master password is the one password we can\'t reset. Make it a '
    'sentence only you would write: at least 15 characters, used nowhere '
    'else, and not a quote or a song lyric. Spaces are fine.';

/// What the vault says, word for word (the core's `LEAKED_LATER`).
const masterPasswordLeakedLater =
    'Your master password is in a list of leaked passwords. Change it.';

/// The web vault's master password settings, after the server's address.
const webVaultPasswordPath = '/#/settings/security/password';

/// Once the unlock's own sync is done: a master password set on this device
/// that couldn't be checked against leaked passwords when it was is asked
/// about now (the core asks Have I Been Pwned itself, never through the
/// server), once per unlock with it. One in a list says so over the vault,
/// with Change it, which opens the web vault's master password settings at
/// [server]. Nothing shows otherwise, offline included: the next unlock
/// asks again.
Future<void> checkMasterPasswordAtUnlock(
  BuildContext context, {
  required String account,
  required String? server,
}) async {
  final answer = await Core.masterPasswordCheckAtUnlock(account);
  if (!answer.ok || answer.body['leaked'] != true || !context.mounted) return;
  final change = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      key: const ValueKey('master-password-leaked'),
      title: const Text('Leaked master password'),
      content: const Text(masterPasswordLeakedLater),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: const Text('Close'),
        ),
        FilledButton(
          key: const ValueKey('master-password-change-it'),
          onPressed: () => Navigator.pop(context, true),
          child: const Text('Change it'),
        ),
      ],
    ),
  );
  await Core.masterPasswordLeakedSaid(account);
  if (change != true) return;
  final opened =
      server != null && await Core.openWebsite('$server$webVaultPasswordPath');
  if (!opened && context.mounted) {
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(const SnackBar(content: Text('Couldn\'t open the web vault.')));
  }
}
