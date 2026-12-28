// Settings: unlocking with Windows Hello, through the desktop agent and
// shared with the browser extension (docs/core.md, "Unlock with Windows
// Hello or Touch ID"), or with the app's own Touch ID on the Mac and
// biometrics on phones ("The Mac without an Apple developer account",
// docs/phones.md), only where it can work (not on a Mac without Touch ID,
// and not on Linux, which has no agent); with a PIN (pin.dart), where the
// device can keep one; and when the app locks by itself
// ("Locking by itself"), within what an organization's policy allows
// ("Locking by policy"). On Android, turning on autofill and passkeys (autofill_offer.dart).
// The account shown, and signing out of it, which says which; on a phone,
// importing and exporting a file (transfer.dart), and the web vault.
// Sign-ins from other devices waiting for an answer
// (sign_in_requests.dart). An account's Security: its own "Change master
// password" where it has one (account_password.dart), "Getting back in"
// (getting_back_in.dart), and "Sign-in history" (sign_in_history.dart). On
// Android and the Mac, updates from PassBundle's releases (updates.dart). On
// macOS and Windows, whether screenshots of
// PassBundle are allowed (window_chrome.dart). The plans, where the server
// enforces them (plan.dart). On a phone, which organizations see how many of
// the person's own passwords are weak, reused, or exposed (own_health.dart),
// as a computer's Health says, and expiration reminders while PassBundle is
// closed (closed_reminders.dart). Under the account, which of its
// organizations see what the person does with their items here, by name
// ([activityLine]).
//
// A vault that stays on this device (local_vault.dart) has its own: its name
// and color, when it locks, the sheet, and "Delete this vault", with the
// device's after them; none of an account's (a server, the web vault,
// sign-in requests, plans, websites' icons). In it, unlocking with a PIN
// and with biometrics, each its own (piece 8), when it was last backed up
// and "Save a backup", and "Change master password" (the second half of
// piece 7). Raising its KDF
// settings comes when the app's defaults change. With any account or vault
// shown, on computers and Android, "Restore a backup" ([RestoreScreen]). Last,
// the version, and the licenses of what the app is made of.
import 'package:flutter/material.dart';

import 'account_password.dart';
import 'accounts.dart';
import 'autofill_offer.dart';
import 'closed_reminders.dart';
import 'core.dart';
import 'getting_back_in.dart';
import 'icons.dart';
import 'local_vault.dart';
import 'own_health.dart';
import 'passkey_ask_again.dart';
import 'pin.dart';
import 'plan.dart';
import 'sign_in_history.dart';
import 'sign_in_requests.dart';
import 'theme.dart';
import 'transfer.dart';
import 'unlock_offer.dart';
import 'updates.dart';
import 'vault.dart' show isWide;
import 'widgets.dart';
import 'window_chrome.dart';
import 'delete_account.dart';

/// What Settings says under the account about the organizations that see
/// what the person does with their items in the apps (meta DESIGN.md,
/// "Activity from the apps"), naming them as the line about the person's own
/// passwords does (own_health.dart); null while none does.
String? activityLine(List<String> names) => names.isEmpty
    ? null
    : 'Admins at ${organizationNames(names)} see when you view, copy, or '
          'fill their items.';

/// The line, as a row of the account's group.
Widget activityRow(String line) => ListTile(
  key: const ValueKey('settings-activity-seen'),
  leading: const Icon(Icons.visibility_outlined),
  title: Text(line, style: const TextStyle(fontSize: 14)),
);

/// The waits offered, in minutes: -1 is "when the app closes", and on phones
/// 0 is "Immediately" (when the app leaves the screen).
List<int> get lockChoices => [if (isPhone) 0, 1, 5, 15, 30, 60, 240, -1];

String lockAfterName(int minutes) => switch (minutes) {
  -1 => 'When the app closes',
  0 => 'Immediately',
  1 => '1 minute',
  60 => '1 hour',
  final m when m % 60 == 0 => '${m ~/ 60} hours',
  final m => '$m minutes',
};

/// The organization's policy, said as the person reads it: what happens, and
/// when, or null if it doesn't limit the wait.
String? policyWait(Map<String, dynamic> policy) {
  final does = policy['signOut'] == true ? 'signs you out' : 'locks PassBundle';
  final max = policy['maxMinutes'] as int?;
  if (policy['immediately'] == true) {
    return isPhone
        ? 'Your organization $does when you leave PassBundle'
        : "Your organization $does when PassBundle's window closes or is minimized";
  }
  if (max != null) {
    return 'Your organization $does after ${lockAfterName(max).toLowerCase()} at most';
  }
  if (policy['signOut'] == true) {
    return 'Your organization signs you out instead of locking';
  }
  return null;
}

String themeName(ThemeMode mode) => switch (mode) {
  ThemeMode.system => 'Follow the system',
  ThemeMode.light => 'Light',
  ThemeMode.dark => 'Dark',
};

/// Every setting, as groups in a column: a heading, rows on a card, and what
/// a policy does under them. On a phone (or a phone-wide window) they're a tab
/// of their own beside the vault ([SettingsPage]); on a computer, a dialog
/// from the sidebar's gear ([SettingsDialog]), which scrolls them.
class SettingsList extends StatefulWidget {
  const SettingsList({
    super.key,
    this.email,
    this.server,
    this.menu,
    this.named,
    this.mode,
    this.onMode,
    this.onSignOut,
    this.local = false,
    this.readOnlyWords,
    this.onRestore,
  });

  /// On a computer, signing out of the account shown ([email]), once the
  /// person says so (main.dart asks): a phone's [menu] has it. For a local
  /// vault, deleting it.
  final VoidCallback? onSignOut;

  /// On a computer, restoring a backup of a vault that stays on a device
  /// (main.dart shows [RestoreScreen]): a phone's [menu] has it.
  final VoidCallback? onRestore;

  /// A local vault's settings ([email] is its name), and where local vaults
  /// aren't allowed now, why it's read-only.
  final bool local;
  final String? readOnlyWords;

  /// With more than one account signed in, the one these settings are for:
  /// its name and color are set here (accounts.dart).
  final AccountEntry? named;

  /// Who's signed in, and where, shown on a phone (a computer's sidebar has it).
  final String? email;
  final String? server;

  /// On a phone, the accounts signed in here (accounts.dart).
  final AccountsMenu? menu;

  /// Light, dark, or following the system, where the screen has no menu for it.
  final ThemeMode? mode;
  final ValueChanged<ThemeMode>? onMode;

  @override
  State<SettingsList> createState() => _SettingsListState();
}

class _SettingsListState extends State<SettingsList> {
  final core = Core();
  late Map<String, dynamic> preferences;
  late Map<String, dynamic> policy;

  /// On a phone, the organizations whose admins see how many of the
  /// person's own passwords are weak, reused, or exposed (own_health.dart).
  late List<String> seenBy;

  /// The account's organizations that see what the person does with their
  /// items here, by name ([activityLine]).
  late List<String> activitySeenBy;
  Map<String, dynamic>? status;

  /// Unlocking with a PIN, as the core says (Core.pinStatus).
  Map<String, dynamic>? pin;

  /// Whether PassBundle's windows may be in screenshots (macOS and Windows).
  late bool screenshots;

  /// Browsers trusted for Android's autofill (none elsewhere).
  List<Map<String, String>> browsers = const [];

  /// A local vault's: when it was last backed up (`pb_local_backup_status`),
  /// read again once one is saved.
  late Map<String, dynamic> backupStatus;

  /// A local vault's website icon setting (`pb_local_icons`): its own, the
  /// device's, and whether they're on for it.
  late Map<String, dynamic> localIcons;

  /// The device's website icon setting, for the local vaults that use it.
  late bool localIconsDevice;

  /// Restoring a backup, where the app has local vaults: whether this
  /// device allows it now, and why not (`pb_local_allowed`), asked first.
  VoidCallback? get onRestore => widget.onRestore ?? widget.menu?.onRestore;
  late Map<String, dynamic>? restoreAllowed;

  /// Whether what's above is read ([read]): "Syncing..." in its place until
  /// then, while a slower call (a sync) has the core.
  bool ready = false;
  late final reader = WhenFree(() {
    if (!mounted || !read()) return !mounted;
    setState(() {});
    return true;
  });

  /// Reads the settings, if the core is free: false while it's busy.
  bool read() {
    final read = core.ifFree(
      () => (
        preferences: core.preferences(),
        policy: core.lockPolicy(),
        seenBy: isPhone && !widget.local
            ? core.ownHealthSeenBy()
            : const <String>[],
        activitySeenBy: widget.local
            ? const <String>[]
            : core.activitySeenBy(),
        screenshots: keepsOutOfScreenshots && core.screenshotsAllowed(),
        backupStatus: widget.local
            ? core.localBackupStatus(Core.account)
            : const <String, dynamic>{},
        localIcons: widget.local
            ? core.localIcons(Core.account)
            : const <String, dynamic>{},
        localIconsDevice: core.localIconsDevice(),
        restoreAllowed: onRestore == null ? null : core.localVaultsAllowed(),
      ),
    );
    if (read == null) return false;
    preferences = read.preferences;
    policy = read.policy;
    seenBy = read.seenBy;
    activitySeenBy = read.activitySeenBy;
    screenshots = read.screenshots;
    backupStatus = read.backupStatus;
    localIcons = read.localIcons;
    localIconsDevice = read.localIconsDevice;
    restoreAllowed = read.restoreAllowed;
    ready = true;
    return true;
  }

  @override
  void dispose() {
    reader.stop();
    super.dispose();
  }

  /// The account has a master password (`Core.recoveryFlags`): its own
  /// "Change master password" shows, beside Getting back in.
  bool masterPassword = false;
  bool working = false;
  String? note;
  late ThemeMode? mode = widget.mode;

  void choose(Map<String, dynamic> changes) {
    final next = {...preferences, ...changes};
    final answer = core.ifFree(() => core.setPreferences(next));
    if (answer == null) {
      // Nothing waits for a slower call (a sync): the person tries again.
      setState(() => note = 'Syncing... Try again in a moment.');
      return;
    }
    setState(() {
      if (answer.ok) {
        preferences = next;
        note = null;
      } else {
        note = answer.error;
      }
    });
  }

  @override
  void initState() {
    super.initState();
    if (!read()) reader.start();
    if (!widget.local && widget.email != null) {
      Core.recoveryFlags(Core.account).then((flags) {
        if (mounted && flags.body['masterPassword'] == true) {
          setState(() => masterPassword = true);
        }
      });
    }
    refresh();
  }

  Future<void> refresh() async {
    // A PIN's row comes on its own, so the rest doesn't wait for it. A
    // local vault's are its own (piece 8), in "This vault"; autofill comes
    // to it with piece 9.
    Core.pinStatus().then((next) {
      if (mounted) setState(() => pin = next);
    });
    final next = await Core.biometricStatus();
    final trusted = widget.local
        ? const <Map<String, String>>[]
        : await Core.trustedBrowsers();
    if (mounted) {
      setState(() {
        status = next;
        browsers = trusted;
      });
    }
  }

  /// A local vault's website icons, in words: its own setting, or the
  /// device's and what that is now.
  String localIconsWords(Map<String, dynamic> icons) =>
      switch (icons['setting']) {
        'on' => 'On',
        'off' => 'Off',
        _ => 'Use the device setting (now ${icons['device'] == true ? 'On' : 'Off'})',
      };

  /// "Website icons" for this local vault: the device's setting, on, or
  /// off. Turning them on asks first.
  Future<void> chooseLocalIcons() async {
    final device = localIcons['device'] == true;
    final wasOn = localIcons['on'] == true;
    final chosen = await chooseOne<String>(
      context,
      title: 'Website icons',
      selected: localIcons['setting'] as String? ?? 'device',
      choices: [
        ('device', 'Use the device setting (now ${device ? 'On' : 'Off'})'),
        ('on', 'On'),
        ('off', 'Off'),
      ],
    );
    if (chosen == null || !mounted) return;
    final turnsOn = !wasOn && (chosen == 'on' || (chosen == 'device' && device));
    if (turnsOn && !await confirmSiteIcons(context)) return;
    final answer = core.setLocalIcons(chosen, Core.account);
    if (!mounted) return;
    setState(() {
      if (answer.ok) {
        localIcons = core.localIcons(Core.account);
        note = null;
      } else {
        note = answer.error;
      }
    });
    siteIcons.localChanged();
  }

  /// The device's website icon setting, for the local vaults that use it.
  /// Turning it on asks first.
  Future<void> turnLocalIconsDevice(bool on) async {
    if (on && !await confirmSiteIcons(context, device: true)) return;
    final answer = core.setLocalIconsDevice(on);
    if (!mounted) return;
    setState(() {
      if (answer.ok) {
        localIconsDevice = on;
        if (widget.local) localIcons = core.localIcons(Core.account);
        note = null;
      } else {
        note = answer.error;
      }
    });
    siteIcons.localChanged();
  }

  /// Sets a PIN (the sheet asks for the master password again), or turns
  /// it off, once the person says so.
  Future<void> turnPin(bool on) async {
    final pin = this.pin;
    if (pin == null) return;
    setState(() => note = null);
    if (on) {
      await setUpPin(context, pin);
      await refresh();
      return;
    }
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Turn off unlocking with a PIN?'),
        content: const Text(
          'PassBundle forgets it on this device. You can set a new one here any time.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Turn off'),
          ),
        ],
      ),
    );
    if (sure != true) return;
    setState(() => working = true);
    final answer = await whileBusy(Core.removePin);
    if (!mounted) return;
    setState(() {
      working = false;
      if (!answer.ok) note = answer.error;
    });
    await refresh();
  }

  /// Unlocking with a PIN: a switch, or why it's off. Nothing where this
  /// device can't keep one.
  Widget pinRow() {
    final pin = this.pin;
    if (!pinOffered(pin)) return const SizedBox.shrink();
    if (pin!['status'] == 'policy') {
      return SwitchListTile(
        key: const ValueKey('pin'),
        value: false,
        onChanged: null,
        title: const Text('Unlock with a PIN'),
        subtitle: const Text(pinPolicyReason),
      );
    }
    return SwitchListTile(
      key: const ValueKey('pin'),
      value: pin['status'] == 'on',
      onChanged: working ? null : turnPin,
      title: const Text('Unlock with a PIN'),
      subtitle: const Text('Instead of your master password, on this device'),
    );
  }

  Future<void> untrust(String package) async {
    await Core.untrustBrowser(package);
    final trusted = await Core.trustedBrowsers();
    if (mounted) setState(() => browsers = trusted);
  }

  Future<void> turn(bool on, String method) async {
    if (!on) {
      final sure = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('Turn off unlocking with $method?'),
          content: Text(
            ownBiometrics || widget.local
                ? 'You can turn it on again here any time.'
                : 'It turns off in your browser extension too.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Turn off'),
            ),
          ],
        ),
      );
      if (sure != true) return;
    }
    setState(() {
      working = true;
      note = null;
    });
    final Answer answer;
    if (on) {
      // The biometric first; only then is the user key sealed behind it.
      answer = await turnOnBiometric();
    } else {
      for (var i = 0; i < 600 && busy.value; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      answer = await whileBusy(Core.removeBiometric);
      // Turned off on purpose: the vault doesn't offer it again for a while.
      if (answer.ok) declineOffer();
    }
    if (!mounted) return;
    setState(() {
      working = false;
      if (!answer.ok) {
        note = answer.error;
      } else if (on && answer.body['on'] != true) {
        note = 'It wasn\'t turned on: $method was canceled.';
      }
    });
    await refresh();
  }

  /// Whether unlocking with biometrics can work here at all: not on a Mac
  /// without Touch ID, or on Linux, which say it's unsupported.
  bool get unlockOffered => status?['status'] != 'unsupported';

  /// Whether the Unlock group has anything to show: biometrics, a PIN, or
  /// the wait for them. A local vault has its own in "This vault".
  bool get unlockGroup => !widget.local && (unlockOffered || pinOffered(pin));

  Widget unlock() {
    final status = this.status;
    final method = (status?['method'] as String?) ?? 'Windows Hello';
    if (status == null) {
      return const SizedBox(
        key: ValueKey('unlock-loading'),
        height: 72,
        child: Center(
          child: SizedBox(
            width: 20,
            height: 20,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
        ),
      );
    }
    // A vault a PIN opened doesn't hand its key to biometrics: the master
    // password first (the core refuses it too).
    if (status['status'] == 'notSetUp' && pin?['openedWithPin'] == true) {
      return SwitchListTile(
        key: const ValueKey('biometric'),
        value: false,
        onChanged: null,
        title: Text('Unlock with $method'),
        subtitle: const Text(biometricsAfterPin),
      );
    }
    if (status['status'] == 'setUp' || status['status'] == 'notSetUp') {
      return SwitchListTile(
        key: const ValueKey('biometric'),
        value: status['status'] == 'setUp',
        onChanged: working ? null : (on) => turn(on, method),
        title: Text('Unlock with $method'),
        subtitle: Text(
          ownBiometrics || widget.local
              ? 'Instead of your master password'
              : 'Also in your browser extension, which shares it',
        ),
      );
    }
    return ListTile(
      title: Text(
        'Unlock with $method',
        style: TextStyle(color: context.colors.muted),
      ),
      subtitle: Text(
        status['status'] == 'noAgent'
            ? 'Needs PassBundle\'s desktop agent, which isn\'t running'
            : '${method[0].toUpperCase()}${method.substring(1)} isn\'t set up on this ${isPhone ? 'phone' : 'computer'}',
      ),
    );
  }

  Widget lockAfter() {
    final chosen = (preferences['lockAfterMinutes'] as int?) ?? -1;
    // What it locks by, as the core holds the person's choice to the policy;
    // their own choice is kept as it is.
    final immediately = policy['immediately'] == true;
    final max = policy['maxMinutes'] as int?;
    final minutes = immediately
        ? 0
        : max == null
        ? chosen
        : chosen < 0
        ? max
        : chosen < max
        ? chosen
        : max;
    final allowed = lockChoices.where(
      (m) => immediately ? m == 0 : max == null || (m >= 0 && m <= max),
    );
    // A wait chosen or set some other way still shows as it is.
    final choices = {...allowed, minutes}.toList()
      ..sort((a, b) => (a < 0 ? 1 << 30 : a).compareTo(b < 0 ? 1 << 30 : b));
    return ListTile(
      title: const Text('Lock after'),
      subtitle: Text(lockAfterName(minutes)),
      enabled: choices.length > 1,
      onTap: () async {
        final m = await chooseOne<int>(
          context,
          title: 'Lock after',
          description: isPhone
              ? 'Away from PassBundle'
              : 'Without using the computer',
          selected: minutes,
          choices: [for (final m in choices) (m, lockAfterName(m))],
        );
        if (m != null && mounted) {
          choose({'lockAfterMinutes': m < 0 ? null : m});
        }
      },
    );
  }

  /// A local vault's own group: on a computer its name, "On this device
  /// only", its name and color, and "Delete this vault"; on a phone (whose
  /// Accounts group has the rest) what's said about it. With the sheet, and
  /// where local vaults aren't allowed now, why it's read-only.
  Widget localVault(AccountEntry? named) => SettingsGroup(
    key: const ValueKey('settings-local-vault'),
    title: 'This vault',
    // What didn't change, where an account's Unlock group would say it.
    footer:
        note ??
        widget.readOnlyWords ??
        'Its name and color are kept on this device, and when it locks is '
            'its own.',
    footerColor: note == null ? null : Theme.of(context).colorScheme.error,
    children: [
      if (widget.menu == null) ...[
        ListTile(
          title: Text(
            named?.label ?? vaultName(widget.email),
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
          subtitle: const Text(onThisDeviceOnly),
        ),
        if (named != null)
          AccountLabelEditor(key: ValueKey(named.id), entry: named),
      ],
      // Its own PIN and biometrics (piece 8), where this device has them; a
      // read-only vault too, since neither is in its file.
      if (status != null && unlockOffered) unlock(),
      if (pinOffered(pin)) pinRow(),
      ListTile(
        key: const ValueKey('settings-sheet'),
        leading: const Icon(Icons.description_outlined),
        title: const Text('Save the sheet'),
        subtitle: const Text(
          'A page to fill in by hand and keep as you\'d keep a passport',
        ),
        onTap: () async {
          final messenger = ScaffoldMessenger.maybeOf(context);
          final said = await saveSheet();
          if (said != null) {
            messenger?.showSnackBar(SnackBar(content: Text(said)));
          }
        },
      ),
      // When it was last backed up, and saving one (no master password).
      ListTile(
        key: const ValueKey('settings-backup'),
        leading: const Icon(Icons.save_alt_rounded),
        title: const Text('Save a backup'),
        subtitle: Text(
          lastBackupWords(backupStatus),
          key: const ValueKey('settings-last-backup'),
        ),
        onTap: () async {
          final messenger = ScaffoldMessenger.maybeOf(context);
          final said = await saveBackup(Core.account, named?.name ?? widget.email);
          if (!mounted) return;
          setState(() => backupStatus = core.localBackupStatus(Core.account));
          if (said != null) {
            messenger?.showSnackBar(SnackBar(content: Text(said)));
          }
        },
      ),
      // Website icons from each site itself (D44): the device's setting,
      // or its own.
      ListTile(
        key: const ValueKey('settings-site-icons'),
        leading: const Icon(Icons.image_outlined),
        title: const Text('Website icons'),
        subtitle: Text(
          localIconsWords(localIcons),
          key: const ValueKey('settings-site-icons-setting'),
        ),
        onTap: chooseLocalIcons,
      ),
      // A new master password, typed twice, after the current one; not
      // while it's read-only.
      ListTile(
        key: const ValueKey('settings-change-password'),
        leading: const Icon(Icons.password_rounded),
        title: const Text('Change master password'),
        enabled: widget.readOnlyWords == null,
        onTap: () => changeMasterPassword(
          context,
          id: Core.account,
          name: named?.name ?? widget.email,
        ),
      ),
      if (widget.onSignOut case final delete? when widget.menu == null)
        ListTile(
          key: const ValueKey('settings-delete-vault'),
          leading: const Icon(Icons.delete_outline_rounded),
          title: const Text('Delete this vault'),
          onTap: delete,
        ),
    ],
  );

  @override
  Widget build(BuildContext context) {
    if (!ready) {
      // Back and Lock work meanwhile; it fills in once the core is free.
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 48),
        child: Center(key: Key('settings-syncing'), child: Text('Syncing...')),
      );
    }
    final scheme = Theme.of(context).colorScheme;
    final sleepNote = [
      if (!isPhone) 'Or when its screen locks',
      if (policy['onSystemLock'] == true) 'Your organization keeps this on',
    ].join('\n');
    final mode = this.mode;
    final onMode = widget.onMode;
    final email = widget.email;
    final webVault = widget.server;
    // With more than one account here: this one's name and color, and
    // whether these settings are its own or the device's.
    final named = widget.named ?? _shownOf(widget.menu);
    final several = named != null;
    Future<void> openWebVault(String path) async {
      final opened = await Core.openWebsite('$webVault$path');
      if (!opened && mounted) {
        setState(() => note = 'Couldn\'t open the web vault.');
      }
    }

    // The master password, two-step login, and the rest of the account's
    // own settings are the web vault's, a click away on every device.
    final accountSettings = webVault == null
        ? null
        : ListTile(
            key: const ValueKey('web-account-settings'),
            title: const Text('Account settings'),
            subtitle: const Text(
              'Your master password, two-step login, and more, in the web vault',
            ),
            trailing: const Icon(Icons.open_in_new_rounded, size: 20),
            onTap: () => openWebVault('/#/settings/account'),
          );
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // On a computer, the account first, in one group: who it is, its
        // name and color where there are others, its settings in the web
        // vault, and signing out of it. What follows is its own until the
        // device's settings, which say so.
        if (widget.local && widget.menu == null && email != null)
          localVault(named)
        else if (widget.menu == null && email != null)
          SettingsGroup(
            title: 'Account',
            footer: several
                ? 'Unlock, locking, and sign-in requests below are this account\'s. Each account has its own.'
                : null,
            children: [
              ListTile(
                title: Text(
                  named?.label ?? email,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                subtitle: Text(
                  [
                    if (named?.name != null) email,
                    if (widget.server case final server?)
                      Uri.tryParse(server)?.host ?? server,
                  ].join(' · '),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              if (activityLine(activitySeenBy) case final line?)
                activityRow(line),
              if (named != null)
                AccountLabelEditor(key: ValueKey(named.id), entry: named),
              ?accountSettings,
              // Signing out of this account, by name; the others stay.
              if (widget.onSignOut case final signOut?)
                ListTile(
                  key: const ValueKey('settings-sign-out'),
                  leading: const Icon(Icons.logout_rounded),
                  title: Text(
                    'Sign out of ${named?.label ?? email}',
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                  onTap: signOut,
                ),
              // Deleting it, on its server, with its master password
              // (delete_account.dart).
              DeleteAccountRow(email: email, server: widget.server),
            ],
          ),
        if (unlockGroup)
          SettingsGroup(
            title: 'Unlock',
            footer: note,
            footerColor: scheme.error,
            children: [
              if (unlockOffered) unlock(),
              if (pinOffered(pin)) pinRow(),
            ],
          )
        else if (note != null && !widget.local)
          // What didn't change, where the Unlock group would have said it.
          Padding(
            padding: const EdgeInsets.fromLTRB(4, 20, 4, 0),
            child: Text(
              note!,
              style: TextStyle(color: scheme.error, fontSize: 13),
            ),
          ),
        // The same card the vault offers as it opens, on or not. Not for a
        // local vault, which autofill fills from with piece 9.
        if (isAndroid && !widget.local)
          const AutofillCard(heading: 'Autofill'),
        if (isIPhone && !widget.local) const AutofillCard(heading: 'AutoFill'),
        SettingsGroup(
          title: 'Locking',
          footer: policyWait(policy),
          children: [
            lockAfter(),
            SwitchListTile(
              value:
                  preferences['lockOnSleep'] == true ||
                  policy['onSystemLock'] == true,
              onChanged: policy['onSystemLock'] == true
                  ? null
                  : (on) => choose({'lockOnSleep': on}),
              title: Text(
                isPhone
                    ? 'Lock when the phone locks'
                    : 'Lock when the computer sleeps',
              ),
              subtitle: sleepNote.isEmpty ? null : Text(sleepNote),
            ),
          ],
        ),
        // Sign-in requests are an account's: a local vault has no server.
        if (!widget.local)
          SignInRequestsSettings(
            email: email,
            touchIdOn: isMac && status?['status'] == 'setUp',
          ),
        // The account's master password, how it gets back in, and where
        // it's signed in (account_password.dart, getting_back_in.dart,
        // sign_in_history.dart). A local vault has its own Change master
        // password, and none of the rest.
        if (!widget.local && email != null && webVault != null)
          SettingsGroup(
            key: const ValueKey('settings-security'),
            title: 'Security',
            children: [
              if (masterPassword)
                ListTile(
                  key: const ValueKey('settings-account-password'),
                  leading: const Icon(Icons.password_rounded),
                  title: const Text('Change master password'),
                  onTap: () => changeAccountPassword(
                    context,
                    account: Core.account,
                    email: email,
                  ),
                ),
              ListTile(
                key: const ValueKey('settings-getting-back-in'),
                leading: const Icon(Icons.support_outlined),
                title: const Text('Getting back in'),
                onTap: () => openGettingBackIn(
                  context,
                  account: Core.account,
                  email: email,
                  server: webVault,
                ),
              ),
              ListTile(
                key: const ValueKey('settings-sign-in-history'),
                leading: const Icon(Icons.history_rounded),
                title: const Text('Sign-in history'),
                onTap: () => openSignInHistory(context, account: Core.account),
              ),
            ],
          ),
        // Asking again before a passkey sign-in: the account's own setting,
        // and what its organizations ask (meta DESIGN.md, "Asking again
        // before a passkey sign-in (D38)").
        if (!widget.local) const PasskeyAskAgainSettings(),
        // On a phone: who sees how many of this account's own passwords are
        // weak, reused, or exposed, as Health says it.
        if (seenByLine(seenBy) case final line?)
          SettingsGroup(
            title: 'Your own passwords',
            children: [
              ListTile(
                key: const ValueKey('settings-own-health-seen-by'),
                leading: const Icon(Icons.visibility_outlined),
                title: Text(line, style: const TextStyle(fontSize: 14)),
              ),
            ],
          ),
        SettingsGroup(
          title: 'Appearance',
          // With more than one account, this and what follows are this
          // device's, for every account on it.
          footer: several
              ? 'This device\'s, for every account on it, as are the settings under it.'
              : null,
          children: [
            // Each icon tells the server a website the person has a login
            // for; upstream's apps let them turn that off. A local vault
            // shows none (choice 8), so it isn't offered there.
            if (!widget.local)
              SwitchListTile(
              key: const ValueKey('show-icons'),
              value: siteIcons.on,
              onChanged: (on) {
                final answer = core.setAppearance({'showIcons': on});
                if (!answer.ok) return;
                setState(() => siteIcons.turn(on));
              },
              title: const Text('Show website icons'),
              subtitle: const Text('From your server, beside each login'),
            ),
            if (mode != null && onMode != null)
              ListTile(
                title: const Text('Theme'),
                subtitle: Text(themeName(mode)),
                onTap: () async {
                  final chosen = await chooseOne<ThemeMode>(
                    context,
                    title: 'Theme',
                    selected: mode,
                    choices: [
                      for (final m in ThemeMode.values) (m, themeName(m)),
                    ],
                  );
                  if (chosen == null || !mounted) return;
                  setState(() => this.mode = chosen);
                  onMode(chosen);
                },
              ),
            // Out of screenshots, recordings, and screen sharing by default,
            // where the OS can keep a window out (window_chrome.dart).
            if (keepsOutOfScreenshots)
              SwitchListTile(
                key: const ValueKey('allow-screenshots'),
                value: screenshots,
                onChanged: (on) async {
                  final answer = core.setScreenshotsAllowed(on);
                  if (!answer.ok) return;
                  await allowScreenshots(on);
                  if (mounted) setState(() => screenshots = on);
                },
                title: const Text('Allow screenshots of PassBundle'),
                subtitle: const Text(
                  'When off, PassBundle stays out of screenshots, recordings, and screen sharing',
                ),
              ),
          ],
        ),
        // On a phone: expiration reminders while PassBundle is closed, the
        // device's, for every account on it.
        if (isPhone) const ClosedRemindersSetting(),
        if (browsers.isNotEmpty && !widget.local)
          SettingsGroup(
            title: 'Browsers you trust for autofill',
            footer: "PassBundle fills a website's logins in these too.",
            children: [
              for (final b in browsers)
                ListTile(
                  title: Text(b['name']!),
                  subtitle: Text(
                    b['package']!,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  trailing: TextButton(
                    onPressed: () => untrust(b['package']!),
                    child: const Text('Stop trusting'),
                  ),
                ),
            ],
          ),
        if (updates case final updates?) UpdatesSection(updates: updates),
        // On a phone, which has no menu for them: importing and exporting
        // a file (transfer.dart).
        if (isPhone)
          SettingsGroup(
            title: widget.local ? 'Export' : 'Import and export',
            children: [
              // A local vault's imports come with piece 10.
              if (!widget.local)
                ListTile(
                key: const ValueKey('import'),
                leading: const Icon(Icons.file_download_outlined),
                title: const Text('Import'),
                subtitle: const Text(
                  'From PassBundle, a browser, 1Password, or LastPass',
                ),
                onTap: () => showImport(context, server: webVault),
              ),
              ListTile(
                key: const ValueKey('export'),
                leading: const Icon(Icons.file_upload_outlined),
                title: const Text('Export'),
                subtitle: const Text('Your own items, to a file'),
                onTap: () async {
                  final messenger = ScaffoldMessenger.maybeOf(context);
                  final said = await showExport(context);
                  if (said != null) {
                    messenger?.showSnackBar(SnackBar(content: Text(said)));
                  }
                },
              ),
            ],
          ),
        // Restoring a backup of a vault that stays on a device, with any
        // account or vault shown: off, with why, where this device doesn't
        // allow local vaults.
        if ((onRestore, restoreAllowed) case (final restore?, final allowed?))
          SettingsGroup(
            title: 'Vaults on this device',
            children: [
              // Website icons for the vaults that use this device's
              // setting (D44): off at first.
              SwitchListTile(
                key: const ValueKey('local-icons-device'),
                value: localIconsDevice,
                onChanged: turnLocalIconsDevice,
                title: const Text('Website icons for vaults on this device'),
                subtitle: Text(
                  '${localIconsDevice ? 'On' : 'Off'}. Each vault can also choose for itself, in its own settings.',
                ),
              ),
              ListTile(
                key: const ValueKey('settings-restore'),
                leading: const Icon(Icons.restore_rounded),
                title: const Text('Restore a backup'),
                subtitle: Text(
                  allowed['allowed'] == true
                      ? 'From a backup file PassBundle saved'
                      : allowed['words'] as String? ?? '',
                ),
                enabled: allowed['allowed'] == true,
                onTap: restore,
              ),
            ],
          ),
        // And the web vault, which opens in the browser, with the account's
        // own settings there.
        if (isPhone && webVault != null)
          SettingsGroup(
            title: 'Web vault',
            footer: 'These open in your browser.',
            children: [
              ListTile(
                key: const ValueKey('web-vault'),
                title: const Text('Open the web vault'),
                trailing: const Icon(Icons.open_in_new_rounded, size: 20),
                onTap: () => openWebVault('/#/vault'),
              ),
              ?accountSettings,
            ],
          ),
        // The plans, where the server enforces them (plan.dart): their
        // state, never a way to pay. An account's only.
        if (!widget.local) const PlanSettings(),
        // On a phone: each account (the one these settings are for marked),
        // adding one, and signing out of this one; then, with more than one,
        // this one's name and color, in the same group.
        if (widget.menu case final menu?) ...[
          // On a phone, a local vault's own first: what's said about it,
          // and the sheet.
          if (widget.local) localVault(null),
          SettingsGroup(
            title: 'Accounts',
            footer: menu.several
                ? 'These settings are for ${email ?? 'the account shown'}. Each account has its own; the name and color are kept on this device.'
                : null,
            children: [
              AccountsList(menu: menu),
              if (activityLine(activitySeenBy) case final line?)
                activityRow(line),
              if (named ?? (widget.local ? menu.entry(menu.shown) : null)
                  case final entry?)
                AccountLabelEditor(key: ValueKey(entry.id), entry: entry),
              // Deleting the account these settings are for, which the
              // footer names where there are others (delete_account.dart).
              // A local vault has its own "Delete this vault".
              if (!widget.local && email != null)
                DeleteAccountRow(email: email, server: widget.server),
            ],
          ),
        ],
        // About: the logo, and this version where the app knows it.
        Padding(
          padding: const EdgeInsets.fromLTRB(4, 32, 4, 8),
          child: Column(
            children: [
              const Wordmark(size: 28),
              if (updates?.version case final version?) ...[
                const SizedBox(height: 8),
                Text(
                  'Version $version',
                  style: TextStyle(color: context.colors.muted, fontSize: 13),
                ),
              ],
              const SizedBox(height: 4),
              TextButton(
                key: const ValueKey('licenses'),
                onPressed: () => showLicenses(context, updates?.version),
                child: const Text('Licenses'),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

/// The account shown, when more than one is signed in.
AccountEntry? _shownOf(AccountsMenu? menu) =>
    (menu?.several ?? false) ? menu!.entry(menu.shown) : null;

/// Settings as a tab of its own, on a phone.
class SettingsPage extends StatelessWidget {
  const SettingsPage({
    super.key,
    this.email,
    this.server,
    this.menu,
    this.mode,
    this.onMode,
    this.local = false,
    this.readOnlyWords,
  });

  final String? email;
  final String? server;
  final AccountsMenu? menu;
  final ThemeMode? mode;
  final ValueChanged<ThemeMode>? onMode;

  /// A local vault's (local_vault.dart).
  final bool local;
  final String? readOnlyWords;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      const PageTitle('Settings'),
      Expanded(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 32),
          children: [
            SettingsList(
              email: email,
              server: server,
              menu: menu,
              mode: mode,
              onMode: onMode,
              local: local,
              readOnlyWords: readOnlyWords,
            ),
          ],
        ),
      ),
    ],
  );
}

/// Shows the licenses of PassBundle ([version]) and of the code and data from
/// others in it (app/assets/licenses.txt, and what Flutter lists itself): a
/// page on a phone, a dialog on a computer, as Settings is.
Future<void> showLicenses(BuildContext context, String? version) {
  final page = LicensePage(
    applicationName: 'PassBundle',
    applicationVersion: version == null ? '' : 'Version $version',
    applicationLegalese:
        'Free software under the GNU General Public License, version 3. '
        'Its source is at github.com/passbundle/passbundle-apps.',
  );
  if (!isWide(context)) {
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

/// Settings over the vault, on a computer.
class SettingsDialog extends StatelessWidget {
  const SettingsDialog({
    super.key,
    this.account,
    this.named,
    this.email,
    this.server,
    this.onSignOut,
    this.local = false,
    this.readOnlyWords,
    this.onRestore,
  });

  /// A local vault's (local_vault.dart).
  final bool local;
  final String? readOnlyWords;

  /// Restoring a backup: Settings closes, then main.dart shows the page.
  final VoidCallback? onRestore;

  /// With more than one account signed in, the one these settings are for.
  final String? account;

  /// And its name and color, which are set here.
  final AccountEntry? named;

  /// The account shown, and where, with signing out of it: Settings closes,
  /// then main.dart asks.
  final String? email;
  final String? server;
  final VoidCallback? onSignOut;

  @override
  Widget build(BuildContext context) => Dialog(
    backgroundColor: context.colors.dialogGround,
    clipBehavior: Clip.antiAlias,
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 480, maxHeight: 760),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 22, 24, 0),
            child: Text(
              'Settings',
              style: Theme.of(context).textTheme.headlineSmall,
            ),
          ),
          // Scrolls on a small screen, or with a large text size.
          Flexible(
            child: SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(20, 0, 20, 8),
              child: SettingsList(
                named: named,
                email: email,
                server: server,
                local: local,
                readOnlyWords: readOnlyWords,
                onSignOut: onSignOut == null
                    ? null
                    : () {
                        Navigator.pop(context);
                        onSignOut!();
                      },
                onRestore: onRestore == null
                    ? null
                    : () {
                        Navigator.pop(context);
                        onRestore!();
                      },
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 4, 16, 12),
            child: Align(
              alignment: Alignment.centerRight,
              child: TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('Close'),
              ),
            ),
          ),
        ],
      ),
    ),
  );
}

/// The gear that opens Settings.
class SettingsButton extends StatelessWidget {
  const SettingsButton({
    super.key,
    this.color,
    this.account,
    this.named,
    this.email,
    this.server,
    this.onSignOut,
    this.local = false,
    this.readOnlyWords,
    this.onRestore,
  });

  /// A local vault's (local_vault.dart).
  final bool local;
  final String? readOnlyWords;

  /// Restoring a backup ([SettingsDialog]).
  final VoidCallback? onRestore;

  final Color? color;

  /// With more than one account signed in, the one Settings is for.
  final String? account;

  /// And its name and color, which are set there.
  final AccountEntry? named;

  /// The account shown, and signing out of it ([SettingsDialog]).
  final String? email;
  final String? server;
  final VoidCallback? onSignOut;

  @override
  Widget build(BuildContext context) => IconButton(
    tooltip: 'Settings',
    icon: Icon(Icons.settings_outlined, color: color),
    onPressed: () => showSettingsDialog(
      context,
      account: account,
      named: named,
      email: email,
      server: server,
      onSignOut: onSignOut,
      local: local,
      readOnlyWords: readOnlyWords,
      onRestore: onRestore,
    ),
  );
}

/// Settings over the vault, on a computer: from the gear, and the Mac's
/// PassBundle menu (Settings…, Command-comma).
Future<void> showSettingsDialog(
  BuildContext context, {
  String? account,
  AccountEntry? named,
  String? email,
  String? server,
  VoidCallback? onSignOut,
  bool local = false,
  String? readOnlyWords,
  VoidCallback? onRestore,
}) => showDialog<void>(
  context: context,
  builder: (_) => SettingsDialog(
    account: account,
    named: named,
    email: email,
    server: server,
    onSignOut: onSignOut,
    local: local,
    readOnlyWords: readOnlyWords,
    onRestore: onRestore,
  ),
);

/// Asks before website icons are turned on for a vault on this device
/// (D44): each site, and anyone who can see the device's traffic, learns
/// there's a login there. True for "Show icons".
Future<bool> confirmSiteIcons(
  BuildContext context, {
  bool device = false,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        key: const ValueKey('confirm-site-icons'),
        title: const Text('Show website icons?'),
        content: Text(
          'PassBundle asks each site in ${device ? 'each vault on this device that uses this setting' : 'this vault'} '
          'for its own icon, then again once a month, and keeps the icons in '
          '${device ? 'that vault' : 'this vault'}. Each site, and anyone who can see this '
          'device\'s internet traffic, can tell that this device has a login there.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const ValueKey('confirm-site-icons-show'),
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Show icons'),
          ),
        ],
      ),
    ) ==
    true;
