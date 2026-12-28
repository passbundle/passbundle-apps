// Settings, "Sign-in history", for an account (DESIGN.md in the meta repo,
// "Sign-in history and 'This wasn't me'": the history's rows, "Signed in
// now", and "Sign out this device"; "Where a sign-in comes from" for the
// place and its credit). The words are the design's, and the web vault's
// page's where it gives none (passbundle-clients,
// apps/web/src/app/keykeeper/sign-in-history/). First "Signed in now":
// every device with a session now, however long ago it signed in, this one
// marked "This device", each with when it signed in and was last used. Then
// the sign-ins of the last 90 days, newest first as the server sends them,
// one sentence each ("Web vault in Firefox, Berlin, Germany (203.0.113.7),
// December 15 at 10:41, with your master password"), the location
// database's credit once under them where a row shows a place, and how long
// they're kept. Each device signed in now, and each row of one, has "Sign
// out this device", asked first ("Sign out <device>?"), by its identifier,
// since a name isn't unique (core/src/app/personal.rs). This device's own
// signs the account out here too, as Sign out does, and the app shows the
// next account, or the sign-in screen. A page on a phone, a dialog on a
// computer, as Settings is.
import 'package:flutter/material.dart';

import 'accounts.dart' show accountsChanged;
import 'core.dart';
import 'getting_back.dart' show waitEnds;
import 'getting_back_in.dart' show AccountSettingsFrame, placeWords;
import 'push.dart';
import 'sign_in_requests.dart' show LocationCredit;
import 'theme.dart';
import 'vault.dart' show isWide;
import 'widgets.dart';

/// How a sign-in went, in the history's words (the API's `how`).
String? howWords(Object? how) => switch (how) {
  'password' => 'with your master password',
  'sso' => 'with single sign-on',
  'device' => 'approved from another device',
  'api-key' => 'with an API key',
  'recovery' => 'by getting back in',
  _ => null,
};

/// A row of the history, in the design's form: the device, where it came
/// from (the address beside the device where there's no place), when, and
/// how. What isn't known is left out.
String signInWords(BuildContext context, Map<String, dynamic> row) {
  final device = row['device'] as String? ?? 'An unknown device';
  final address = row['ipAddress'] as String? ?? '';
  final place = row['location'] as String?;
  final at = DateTime.tryParse(row['date'] as String? ?? '');
  return [
    if (place == null && address.isNotEmpty)
      '$device ($address)'
    else ...[
      device,
      ?placeWords(place, address),
    ],
    if (at != null) waitEnds(context, at),
    ?howWords(row['how']),
  ].join(', ');
}

/// Opens "Sign-in history" for the account [account]: a page on a phone, a
/// dialog on a computer, as Settings is.
Future<void> openSignInHistory(
  BuildContext context, {
  required String account,
}) {
  final wide = isWide(context);
  final page = SignInHistoryPage(account: account, asDialog: wide);
  if (!wide) {
    return Navigator.of(context)
        .push<void>(MaterialPageRoute(builder: (_) => page));
  }
  return showDialog<void>(
    context: context,
    builder: (context) => Dialog(
      backgroundColor: context.colors.dialogGround,
      clipBehavior: Clip.antiAlias,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 620, maxHeight: 760),
        child: page,
      ),
    ),
  );
}

/// The page [openSignInHistory] shows.
class SignInHistoryPage extends StatefulWidget {
  const SignInHistoryPage({
    super.key,
    required this.account,
    this.asDialog = false,
  });

  final String account;

  /// In a dialog, with Close, rather than a page with its top bar.
  final bool asDialog;

  @override
  State<SignInHistoryPage> createState() => _SignInHistoryPageState();
}

class _SignInHistoryPageState extends State<SignInHistoryPage> {
  /// The server's answer, as the core read it; null until it's in.
  List<Map<String, dynamic>>? devices, rows;
  int keptDays = 90;
  Map<String, dynamic>? locationSource;
  bool loading = true, working = false;

  /// Why the history couldn't be read, or a device couldn't be signed out.
  String? error;

  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load() async {
    if (!loading) setState(() => loading = true);
    final answer = await whileBusy(() => Core.signIns(widget.account));
    if (!mounted) return;
    setState(() {
      loading = false;
      working = false;
      if (!answer.ok) {
        error =
            answer.error ??
            'PassBundle couldn\'t read your sign-in history. Try again.';
        return;
      }
      error = null;
      devices = (answer.body['signedIn'] as List).cast<Map<String, dynamic>>();
      rows = (answer.body['data'] as List).cast<Map<String, dynamic>>();
      keptDays = answer.body['keptDays'] as int;
      locationSource = answer.body['locationSource'] as Map<String, dynamic>?;
    });
  }

  /// "Sign out this device", asked first. This device's push goes first,
  /// while its session works, as Sign out's does.
  Future<void> signOut(Map<String, dynamic> device) async {
    final name = device['device'] as String? ?? 'this device';
    final here = device['thisDevice'] == true;
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        key: const ValueKey('sign-out-device'),
        title: Text('Sign out $name?'),
        content: Text(
          here
              ? 'Its session ends now, and anything it started to get back '
                    'into your account is canceled. PassBundle signs out of '
                    'your account here, and signing in again takes your '
                    'master password, and your second step if you have one.'
              : 'Its session ends now, and anything it started to get back '
                    'into your account is canceled. Signing in there again '
                    'takes your master password, and your second step if you '
                    'have one.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const ValueKey('sign-out-device-confirm'),
            style: dangerButton(context),
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Sign out'),
          ),
        ],
      ),
    );
    if (sure != true || !mounted) return;
    setState(() {
      working = true;
      error = null;
    });
    if (here) await forgetPush(widget.account);
    final answer = await whileBusy(
      () => Core.signOutDevice(
        widget.account,
        device['deviceIdentifier'] as String,
      ),
    );
    // Signed out here: main.dart shows the next account, or signing in.
    if (answer.body['thisDeviceSignedOut'] == true) {
      accountsChanged.value++;
      return;
    }
    // Still signed in here: push is told again of the accounts signed in.
    if (here) accountsChanged.value++;
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        error =
            answer.error ?? 'PassBundle couldn\'t sign out $name. Try again.';
      });
      return;
    }
    await load();
  }

  Widget signOutButton(Map<String, dynamic> row, Key key) => Align(
    alignment: Alignment.centerLeft,
    child: TextButton(
      key: key,
      onPressed: working ? null : () => signOut(row),
      child: const Text('Sign out this device'),
    ),
  );

  Widget thisDevice() => Text(
    'This device',
    style: TextStyle(color: context.colors.muted, fontWeight: FontWeight.w600),
  );

  /// A device signed in now.
  Widget device(Map<String, dynamic> row) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    final signedIn = DateTime.tryParse(row['signedIn'] as String? ?? '');
    final used = DateTime.tryParse(row['lastUsed'] as String? ?? '');
    final id = row['deviceIdentifier'];
    return Padding(
      key: ValueKey('sign-in-history-device-$id'),
      padding: const EdgeInsets.fromLTRB(16, 14, 8, 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            row['device'] as String? ?? 'An unknown device',
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          if (row['thisDevice'] == true) thisDevice(),
          if (signedIn != null)
            Text('Signed in ${waitEnds(context, signedIn)}', style: muted),
          if (used != null)
            Text('Last used ${waitEnds(context, used)}', style: muted),
          if (row['canSignOut'] == true)
            signOutButton(row, ValueKey('sign-out-$id'))
          else
            const SizedBox(height: 10),
        ],
      ),
    );
  }

  /// A sign-in, on a card of its own: the list can be 500 long.
  Widget signIn(Map<String, dynamic> row) => Padding(
    padding: const EdgeInsets.only(bottom: 8),
    child: RestingCard(
      child: Padding(
        key: ValueKey('sign-in-history-row-${row['id']}'),
        padding: const EdgeInsets.fromLTRB(16, 12, 8, 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(signInWords(context, row)),
            if (row['thisDevice'] == true) thisDevice(),
            if (row['canSignOut'] == true)
              signOutButton(row, ValueKey('sign-out-row-${row['id']}'))
            else
              const SizedBox(height: 8),
          ],
        ),
      ),
    ),
  );

  /// Everything before the sign-ins, which come one by one after it.
  Widget top() {
    final signedIn = devices;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (error case final words?)
          Padding(
            padding: const EdgeInsets.fromLTRB(4, 16, 4, 0),
            child: Semantics(
              liveRegion: true,
              child: Text(
                words,
                key: const ValueKey('sign-in-history-error'),
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          ),
        if (signedIn != null) ...[
          SettingsGroup(
            key: const ValueKey('sign-in-history-signed-in'),
            title: 'Signed in now',
            children: [
              if (signedIn.isEmpty)
                const ListTile(
                  title: Text('No device is signed in right now.'),
                ),
              for (final row in signedIn) device(row),
            ],
          ),
          const SectionHeading(
            'Sign-ins',
            padding: EdgeInsets.fromLTRB(4, 20, 4, 8),
          ),
          if (rows?.isEmpty ?? true)
            const Padding(
              padding: EdgeInsets.fromLTRB(4, 0, 4, 8),
              child: Text('No sign-ins to show.'),
            ),
        ],
      ],
    );
  }

  /// Under the sign-ins: the location database's credit, where a row shows
  /// a place from it, and how long they're kept.
  Widget bottom() {
    final source = locationSource;
    final placed = rows?.any((r) => r['location'] != null) ?? false;
    return Padding(
      padding: const EdgeInsets.fromLTRB(4, 4, 4, 0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (source != null && placed)
            LocationCredit(
              name: source['name'] as String,
              url: source['url'] as String?,
            ),
          if (rows != null)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                'Kept for $keptDays days.',
                key: const ValueKey('sign-in-history-kept'),
                style: TextStyle(color: context.colors.muted, fontSize: 13),
              ),
            ),
        ],
      ),
    );
  }

  Widget list(EdgeInsetsGeometry padding) {
    final shown = rows ?? const <Map<String, dynamic>>[];
    return ListView.builder(
      padding: padding,
      itemCount: shown.length + 2,
      itemBuilder: (context, i) {
        if (i == 0) return top();
        if (i == shown.length + 1) return bottom();
        return signIn(shown[i - 1]);
      },
    );
  }

  @override
  Widget build(BuildContext context) => AccountSettingsFrame(
    title: 'Sign-in history',
    asDialog: widget.asDialog,
    working: loading || working,
    list: list(
      widget.asDialog
          ? const EdgeInsets.fromLTRB(20, 0, 20, 24)
          : const EdgeInsets.fromLTRB(16, 0, 16, 28),
    ),
  );
}
