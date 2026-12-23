// Deleting the account from the apps (meta DESIGN.md, "Deleting an account
// (R6, decided)", "In our apps"; App Store guideline 5.1.1(v)): Settings,
// under the account, "Delete account", on computers and phones. It says what
// goes (everything that's the person's own: every item, attachment, and
// Send; an organization's items stay with it), that an organization they own
// needs another owner or deleting first, and that it can't be undone, then
// takes the master password. The core checks it on the device, so a wrong
// one never reaches the server, then the server deletes the account
// (core/src/app/delete_account.rs), and the core signs out of it here and
// removes everything of it on this device. The next account shows, or the
// sign-in screen. When the server keeps it (an organization's only owner),
// the device is offline, or the account has no master password, the dialog
// says so and nothing changes; the web vault is a tap away where it can help.
// A local vault has none of this: "Delete this vault" is its own
// (local_vault.dart).
import 'package:flutter/material.dart';

import 'accounts.dart' show accountsChanged;
import 'core.dart';
import 'secret_copy.dart';
import 'theme.dart';
import 'widgets.dart';

/// Settings' "Delete account", for the account shown ([email], on [server]).
/// On a phone, where the group lists every account, its footer says which
/// these settings are for, and the dialog names it.
class DeleteAccountRow extends StatelessWidget {
  const DeleteAccountRow({super.key, required this.email, this.server});

  final String email;
  final String? server;

  @override
  Widget build(BuildContext context) => ListTile(
    key: const ValueKey('settings-delete-account'),
    leading: const Icon(Icons.delete_forever_outlined),
    title: const Text('Delete account'),
    onTap: () => askToDeleteAccount(context, email: email, server: server),
  );
}

/// Asks, and deletes the account shown once the person says so with its
/// master password: then the app shows the next account, or the sign-in
/// screen (main.dart hears it through [accountsChanged]). True once it's
/// deleted.
Future<bool> askToDeleteAccount(
  BuildContext context, {
  required String email,
  String? server,
}) async {
  final deleted =
      await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => DeleteAccountDialog(email: email, server: server),
      ) ==
      true;
  if (deleted) accountsChanged.value++;
  return deleted;
}

class DeleteAccountDialog extends StatefulWidget {
  const DeleteAccountDialog({super.key, required this.email, this.server});

  final String email;
  final String? server;

  @override
  State<DeleteAccountDialog> createState() => _DeleteAccountDialogState();
}

class _DeleteAccountDialogState extends State<DeleteAccountDialog> {
  final password = TextEditingController();
  bool hidden = true;
  bool working = false;
  String? error;

  /// Where the web vault does what [error] says to: an organization's owners
  /// for its only owner, or the emailed link for an account without a master
  /// password.
  String? webVaultPage;

  @override
  void dispose() {
    password.clear();
    password.dispose();
    super.dispose();
  }

  Future<void> delete() async {
    if (working || password.text.isEmpty) return;
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
      webVaultPage = null;
    });
    final answer = await whileBusy(() => Core.deleteAccount(typed));
    if (!mounted) return;
    if (answer.ok) {
      Navigator.pop(context, true);
      return;
    }
    final webVault = answer.body['webVault'] as String?;
    setState(() {
      working = false;
      error =
          answer.error ??
          'PassBundle couldn\'t delete your account. Try again.';
      webVaultPage = webVault == null
          ? null
          : answer.body['noMasterPassword'] == true
          ? '$webVault/#/recover-delete'
          : '$webVault/#/vault';
    });
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    final host = Uri.tryParse(widget.server ?? '')?.host ?? '';
    final where = host.isEmpty ? widget.email : '${widget.email} on $host';
    return AlertDialog(
      key: const ValueKey('delete-account'),
      title: const Text('Delete your account?'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'This deletes $where, and everything that\'s yours in it: '
                'every item, attachment, and Send. Items in an '
                'organization\'s shared folders stay with the organization.',
                style: muted,
              ),
              const SizedBox(height: 8),
              Text(
                'If you own an organization, first make someone else an '
                'owner of it, or delete it, in the web vault.',
                style: muted,
              ),
              const SizedBox(height: 8),
              Text(
                'It can\'t be undone. PassBundle then signs out of the '
                'account on this device and removes what it kept here.',
                style: muted,
              ),
              const SizedBox(height: 12),
              SecretCopy(
                child: TextField(
                  key: const ValueKey('delete-account-password'),
                  controller: password,
                  obscureText: hidden,
                  contextMenuBuilder: SecretCopy.menu,
                  enabled: !working,
                  enableSuggestions: false,
                  autocorrect: false,
                  enableIMEPersonalizedLearning: false,
                  onChanged: (_) => setState(() {}),
                  onSubmitted: (_) => delete(),
                  decoration: InputDecoration(
                    labelText: 'Master password',
                    errorText: error,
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
              if (webVaultPage case final page?) ...[
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    key: const ValueKey('delete-account-web-vault'),
                    onPressed: () => Core.openWebsite(page),
                    icon: const Icon(Icons.open_in_new_rounded, size: 18),
                    label: const Text('Open the web vault'),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: working ? null : () => Navigator.pop(context, false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const ValueKey('delete-account-confirm'),
          style: dangerButton(context),
          onPressed: working || password.text.isEmpty ? null : delete,
          child: const Text('Delete account'),
        ),
      ],
    );
  }
}
