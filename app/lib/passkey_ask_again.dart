// Asking again before a passkey sign-in (meta DESIGN.md, "Passkeys",
// "Asking again before a passkey sign-in (D38)"): an account's Settings,
// "Passkeys", on computers and phones. It shows the person's own setting,
// from the account's last sync, and each organization that asks for more,
// which the person can't turn off here (the stricter wins); and changes the
// person's own, with their master password, which the core checks and sends
// as the server's hash. Not for a local vault: no server or organization
// reaches one. Android's passkey provider asks by it (PasskeyActivity.kt);
// the browser extension and phones get it from the account, so a computer's
// Settings changes it for them too.
import 'package:flutter/material.dart';

import 'core.dart';
import 'secret_copy.dart';
import 'theme.dart';
import 'vault.dart' show showMessage;
import 'widgets.dart' show WhenFree;

/// What the person's own setting is, in a few words.
String askAgainWords(Map<String, dynamic> setting) =>
    switch (setting['mode']) {
      'everySite' => 'On every site',
      'chosenSites' =>
        'On ${(setting['sites'] as List? ?? const []).join(', ')}',
      _ => 'No, an unlocked vault is enough',
    };

/// What saving says, by the choice saved.
const askAgainSaved = {
  'off': 'Saved. An unlocked vault is enough to sign in with a passkey.',
  'everySite':
      'Saved. You\'ll confirm it\'s you before signing in with a passkey on every site.',
  'chosenSites':
      'Saved. You\'ll confirm it\'s you before signing in with a passkey on the sites you chose.',
};

/// Settings, "Passkeys", for the account shown while it's unlocked.
class PasskeyAskAgainSettings extends StatefulWidget {
  const PasskeyAskAgainSettings({super.key});

  @override
  State<PasskeyAskAgainSettings> createState() =>
      _PasskeyAskAgainSettingsState();
}

class _PasskeyAskAgainSettingsState extends State<PasskeyAskAgainSettings> {
  /// The setting as the core last said it. Read without waiting while the
  /// core is busy with a slower call (a sync): the row shows once it's read.
  Answer setting = Answer({'ok': false});
  late final reader = WhenFree(() {
    if (!mounted) return true;
    final now = read();
    if (now == null) return false;
    setState(() => setting = now);
    return true;
  });

  Answer? read() => Core().ifFree(() => Core().passkeyAskAgain());

  @override
  void initState() {
    super.initState();
    if (read() case final now?) {
      setting = now;
    } else {
      reader.start();
    }
  }

  @override
  void dispose() {
    reader.stop();
    super.dispose();
  }

  Future<void> change() async {
    final saved = await showDialog<String>(
      context: context,
      builder: (_) => PasskeyAskAgainDialog(current: setting.body),
    );
    if (saved == null || !mounted) return;
    showMessage(context, askAgainSaved[saved] ?? 'Saved.');
    if (read() case final now?) {
      setState(() => setting = now);
    } else {
      reader.start();
    }
  }

  @override
  Widget build(BuildContext context) {
    // Locked, or not an account's: nothing to show.
    if (!setting.ok) return const SizedBox.shrink();
    final organizations = (setting.body['organizations'] as List? ?? const [])
        .cast<String>();
    return SettingsGroup(
      title: 'Passkeys',
      footer: organizations.isEmpty ? null : organizations.join('\n'),
      children: [
        ListTile(
          key: const ValueKey('settings-passkey-ask-again'),
          leading: const Icon(Icons.key_rounded),
          title: const Text('Ask again before signing in with a passkey'),
          subtitle: Text(
            askAgainWords(setting.body),
            maxLines: 3,
            overflow: TextOverflow.ellipsis,
          ),
          trailing: const Icon(Icons.chevron_right_rounded),
          onTap: change,
        ),
      ],
    );
  }
}

/// Changing it: the three choices, the sites one per line for the third, and
/// the master password. Pops with the choice saved.
class PasskeyAskAgainDialog extends StatefulWidget {
  const PasskeyAskAgainDialog({super.key, required this.current});

  /// The setting now, as [Core.passkeyAskAgain] answers it.
  final Map<String, dynamic> current;

  @override
  State<PasskeyAskAgainDialog> createState() => _PasskeyAskAgainDialogState();
}

class _PasskeyAskAgainDialogState extends State<PasskeyAskAgainDialog> {
  late String mode = widget.current['mode'] as String? ?? 'off';
  late final sites = TextEditingController(
    text: (widget.current['sites'] as List? ?? const []).join('\n'),
  );
  final password = TextEditingController();
  bool hidden = true;
  bool working = false;
  String? error;

  @override
  void dispose() {
    sites.dispose();
    password.clear();
    password.dispose();
    super.dispose();
  }

  Future<void> save() async {
    if (working || password.text.isEmpty) return;
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await Core.setPasskeyAskAgain(
      mode,
      mode == 'chosenSites' ? sites.text : '',
      typed,
    );
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        error = answer.error ?? 'PassBundle couldn\'t save it. Try again.';
      });
      return;
    }
    Navigator.pop(context, mode);
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Ask again before signing in with a passkey'),
    content: SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            'While your vault is unlocked, signing in to a site with a passkey '
            'asks for nothing more. You can have it ask you to confirm it\'s '
            'you first, with your master password, a PIN, or biometrics.',
            style: TextStyle(color: context.colors.muted, height: 1.35),
          ),
          const SizedBox(height: 8),
          RadioGroup<String>(
            groupValue: mode,
            onChanged: working
                ? (_) {}
                : (m) => setState(() => mode = m ?? mode),
            child: const Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                RadioListTile<String>(
                  key: ValueKey('passkey-ask-again-off'),
                  value: 'off',
                  title: Text('No, an unlocked vault is enough'),
                ),
                RadioListTile<String>(
                  key: ValueKey('passkey-ask-again-everySite'),
                  value: 'everySite',
                  title: Text('On every site'),
                ),
                RadioListTile<String>(
                  key: ValueKey('passkey-ask-again-chosenSites'),
                  value: 'chosenSites',
                  title: Text('On these sites'),
                ),
              ],
            ),
          ),
          if (mode == 'chosenSites') ...[
            const SizedBox(height: 8),
            TextField(
              key: const ValueKey('passkey-sites'),
              controller: sites,
              enabled: !working,
              minLines: 3,
              maxLines: 6,
              autocorrect: false,
              keyboardType: TextInputType.multiline,
              decoration: const InputDecoration(
                labelText: 'Sites',
                helperText:
                    'One per line, such as example.com. A site covers the sites under it too.',
                helperMaxLines: 3,
              ),
            ),
          ],
          const SizedBox(height: 12),
          SecretCopy(
            child: TextField(
              key: const ValueKey('passkey-master-password'),
              controller: password,
              obscureText: hidden,
              contextMenuBuilder: SecretCopy.menu,
              enabled: !working,
              enableSuggestions: false,
              autocorrect: false,
              enableIMEPersonalizedLearning: false,
              onSubmitted: (_) => save(),
              decoration: InputDecoration(
                labelText: 'Master password',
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
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: working ? null : () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        key: const ValueKey('passkey-ask-again-save'),
        onPressed: working ? null : save,
        child: const Text('Save'),
      ),
    ],
  );
}
