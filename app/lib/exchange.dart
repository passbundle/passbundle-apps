// Passwords and passkeys straight from another app on the phone, with no file
// (DESIGN.md in the meta repo, "Straight from another app on the phone"). On
// an iPhone with iOS 26 or later, the person chooses "Export Data to Another
// App" in Apple's Passwords app, then PassBundle; iOS opens PassBundle, and
// Exchange.swift keeps what it was given until an account is unlocked. Here
// is what the screens know of it: whether this phone can, whether one waits,
// the notice over the lock and sign-in screens that says so, and the offer
// after making an account. transfer.dart shows what came in before anything
// is saved, as for a file. The items themselves never come to Dart.
import 'package:flutter/material.dart';

import 'accounts.dart';
import 'core.dart';
import 'theme.dart';

/// Whether another app's items wait to come in, told when that changes.
class Exchange extends ChangeNotifier {
  /// This phone's other apps can hand their passwords to PassBundle.
  bool here = false;

  /// Some wait for an account to be unlocked.
  bool waiting = false;

  /// The account it was to go into has been signed out on the server, so it
  /// waits, unasked for, until the person signs in again (or opens another
  /// account's vault).
  bool signInFirst = false;

  /// The account the person chose for it, where more than one is signed
  /// in: its vault takes it without asking again.
  String? chosen;

  /// An account was made just now: the next vault to open offers this, once.
  bool accountJustMade = false;

  /// Asks the phone, as the app opens and when it says one arrived.
  Future<void> check() async {
    if (!isIPhone) return;
    final status = await Core.exchangeStatus();
    here = status['here'] == true;
    waiting = status['waiting'] == true;
    notifyListeners();
  }

  /// The phone says one arrived: tried afresh, whatever became of the last.
  Future<void> arrived() {
    signInFirst = false;
    chosen = null;
    return check();
  }

  /// "Not now": the phone forgets it, and the items are never asked for.
  Future<void> forget() async {
    waiting = signInFirst = false;
    chosen = null;
    notifyListeners();
    await Core.exchangeForget();
  }

  /// Tells whoever can take one that it still waits.
  void again() => notifyListeners();

  /// Tests only: as before anything was asked.
  @visibleForTesting
  void reset() {
    here = waiting = signInFirst = accountJustMade = false;
    chosen = null;
  }
}

final exchange = Exchange();

/// What to tap in Apple's Passwords app.
const exchangeSteps = [
  'Open the Passwords app, and tap the … button.',
  'Tap Export Data to Another App.',
  'Choose what to bring, then Continue, and Continue on the next page.',
  'Choose PassBundle, and confirm. PassBundle opens again with what you chose.',
];

/// Those steps, in a card: in Import, and in the offer.
class ExchangeSteps extends StatelessWidget {
  const ExchangeSteps({super.key});

  @override
  Widget build(BuildContext context) => SettingsGroup(
    title: 'From Apple\'s Passwords app',
    footer: 'Passkeys and one-time codes come too, with no file in between. They stay in Passwords until you delete them there.',
    children: [
      for (final (i, step) in exchangeSteps.indexed)
        ListTile(
          dense: true,
          leading: Text(
            '${i + 1}.',
            style: TextStyle(color: context.colors.muted, height: 1.35),
          ),
          minLeadingWidth: 16,
          title: Text(step),
        ),
    ],
  );
}

/// How many accounts are signed in here, not counting vaults that are on
/// this device only: as the core last listed them, without waiting on it.
int signedInAccounts() => Core.signedIn.length;

/// Which account another app's passwords go in, asked before they're taken
/// (the phone gives them only once): every signed-in account, locked ones
/// too, the one shown first. Its id, or null for "Not now", which forgets
/// them.
Future<String?> chooseExchangeAccount(
  BuildContext context,
  AccountsMenu menu,
) async {
  final accounts =
      [
        for (final a in menu.accounts)
          if (!a.local) a,
      ]..sort(
        (a, b) => (b.id == menu.shown ? 1 : 0) - (a.id == menu.shown ? 1 : 0),
      );
  final chosen = await showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (context) => SimpleDialog(
      title: const Text('Bring them into which account?'),
      children: [
        for (final a in accounts)
          SimpleDialogOption(
            key: ValueKey('exchange-account-${a.id}'),
            onPressed: () => Navigator.pop(context, a.id),
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
            child: Row(
              children: [
                AccountDot(entry: a, size: 12),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(a.label, overflow: TextOverflow.ellipsis),
                      Text(
                        a.unlocked ? a.email : '${a.email}, locked',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: context.colors.muted,
                          fontSize: 12,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
          child: Align(
            alignment: Alignment.centerRight,
            child: TextButton(
              key: const ValueKey('exchange-account-not-now'),
              onPressed: () => Navigator.pop(context),
              child: const Text('Not now'),
            ),
          ),
        ),
      ],
    ),
  );
  if (chosen == null) await exchange.forget();
  return chosen;
}

/// What the notice over a screen says while another app's items wait and no
/// account's vault can take them.
String exchangeNotice({
  required String? state,
  required bool local,
  bool signInFirst = false,
}) => signInFirst
    ? 'Another app\'s passwords are waiting. You\'ve been signed out, so sign in again to bring them in.'
    : local
    ? 'Another app\'s passwords are waiting. A vault on this device can\'t take them yet: switch to an account, or sign in to one.'
    : state == 'locked'
    ? 'Another app\'s passwords are waiting. Unlock PassBundle to bring them in.'
    : 'Another app\'s passwords are waiting. Sign in or create an account to bring them in.';

/// The notice, above [child].
class ExchangeNotice extends StatelessWidget {
  const ExchangeNotice({super.key, required this.words, required this.child});

  final String words;
  final Widget child;

  @override
  Widget build(BuildContext context) => Column(
    children: [
      Material(
        key: const ValueKey('exchange-notice'),
        color: context.colors.tint,
        child: SafeArea(
          bottom: false,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(20, 10, 8, 10),
            child: Row(
              children: [
                Expanded(
                  child: Text(words, style: const TextStyle(height: 1.35)),
                ),
                const SizedBox(width: 8),
                TextButton(
                  key: const ValueKey('exchange-not-now'),
                  onPressed: exchange.forget,
                  child: const Text('Not now'),
                ),
              ],
            ),
          ),
        ),
      ),
      Expanded(
        child: MediaQuery.removePadding(
          context: context,
          removeTop: true,
          child: child,
        ),
      ),
    ],
  );
}

/// After making an account on a phone that can: once, how to bring passwords
/// over from Apple's Passwords app, and "Not now". True to open Import.
Future<bool> offerExchange(BuildContext context) async {
  if (!exchange.accountJustMade) return false;
  exchange.accountJustMade = false;
  if (!exchange.here) return false;
  return await showModalBottomSheet<bool>(
        context: context,
        isScrollControlled: true,
        builder: (_) => const ExchangeOffer(),
      ) ??
      false;
}

class ExchangeOffer extends StatelessWidget {
  const ExchangeOffer({super.key});

  @override
  Widget build(BuildContext context) => SafeArea(
    child: SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(24, 0, 24, 16),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text(
            'Bring your passwords in',
            textAlign: TextAlign.center,
            style: TextStyle(fontSize: 22, fontWeight: FontWeight.w700),
          ),
          const ExchangeSteps(),
          const SizedBox(height: 16),
          SizedBox(
            height: 48,
            child: OutlinedButton(
              key: const ValueKey('exchange-offer-import'),
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('They\'re somewhere else'),
            ),
          ),
          const SizedBox(height: 8),
          SizedBox(
            height: 48,
            child: TextButton(
              key: const ValueKey('exchange-offer-not-now'),
              onPressed: () => Navigator.of(context).pop(false),
              child: const Text('Not now'),
            ),
          ),
        ],
      ),
    ),
  );
}
