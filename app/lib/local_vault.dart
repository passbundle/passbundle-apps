// Vaults that stay on this device (DESIGN.md in the meta repo, "On this
// device only (local vaults)" and "The screens (piece 7)"): the first
// screen, which sends nothing until someone picks; making a vault, its
// master password checked by the core as it's typed, with the update
// check's question; the sheet; a vault's lock screen; and deleting one,
// with its master password or, for someone who has forgotten it, its name
// and "delete". The core does the work (core/src/local, core/src/accounts.rs)
// and says the words; this only draws and asks. A local vault's master
// password goes to the core as UTF-8 bytes and a length (core.dart,
// `_withBytes`), and the fields are cleared once it has it. Nothing here is
// on the iPhone until piece 11.
//
// The second half of piece 7 ("The second half" there): saving a backup with
// Export's pickers, and the reminder to; restoring one with Import's, on a
// page of its own; and a new master password. All accounts with a local
// vault's items and asking where a new item goes are vault.dart's and
// accounts.dart's. Raising the KDF settings waits for the app's defaults to
// change.
//
// Piece 8 ("PIN and biometrics (piece 8)" there): the lock screen with a
// PIN and biometrics, as an account's, and "Checking it's remembered"; the
// switches are in Settings' "This vault" (settings.dart), and a new master
// password says what it turned off and offers each again.
//
// The first screen also offers each request to get back into an account
// that this device keeps ("Go to it": getting_back.dart, KeptRequestLine), so
// nobody who closed PassBundle during its wait starts again.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'accounts.dart';
import 'core.dart';
import 'getting_back.dart';
import 'pin.dart';
import 'secret_copy.dart';
import 'theme.dart';
import 'transfer.dart' show vaultChanged;
import 'unlock_offer.dart' show turnOnBiometric;
import 'updates.dart';
import 'vault.dart' show madeOn;
import 'widgets.dart';

/// What a local vault is called until the person names it.
const onThisDevice = 'On this device';

/// What the account menu says where an account has its email.
const onThisDeviceOnly = 'On this device only';

/// Before any field of making a vault, word for word (DESIGN.md in the meta
/// repo, "The master password").
const vaultSentences = [
  'This vault is only on this device. PassBundle\'s servers never see it.',
  'If you forget its master password, nobody can open it, including PassBundle. There\'s no reset.',
  'If you lose this device or delete the app, a backup file is the only way to get it back. Make one, and keep it somewhere else.',
];

/// The tick box nothing is saved without.
const understandNoReset = 'I understand that nobody can reset this password.';

/// The update check's question (choice 6).
const updatesQuestion =
    'Updates are how security fixes arrive. Checking for one tells GitHub, where PassBundle is published, that someone here uses PassBundle.';

/// The sheet, as the app has it (tools/make-sheet.py writes it).
const sheetAsset = 'assets/sheet/passbundle-sheet.pdf';

/// A local vault's name as the screens say it.
String vaultName(String? name) =>
    (name == null || name.trim().isEmpty) ? onThisDevice : name;

/// Local vaults on this platform: computers and Android. The iPhone waits
/// for piece 11, which keeps them out of its backups (choice 11).
bool get localVaultsHere => !isIPhone;

/// Tests only: whether the app opens as a first start, in place of what
/// the core says. The app's other tests open the sign-in screen as a device
/// past its first start does; the first screen's own tests set it null.
@visibleForTesting
bool? debugFirstStart;

/// A first start: on a computer or Android, no account, no local vault, and
/// no server and email ever signed in to or out of here (`last`). The first
/// screen shows then, and nothing is sent until someone picks.
bool isFirstStart(Map<String, dynamic> accounts) =>
    debugFirstStart ??
    (localVaultsHere &&
        ((accounts['accounts'] as List?) ?? const []).isEmpty &&
        accounts['last'] == null);

/// The update check as the app starts (updates.dart), except on a first
/// start: then it waits for "Sign in" or "Create account", or with a local
/// vault for the question as it's made. tools/desktop-update-test.sh's
/// PB_UPDATE_NOW, which only a build with test hooks reads, updates as the
/// app opens on its empty folder.
void checkOnStart(Map<String, dynamic> accounts) {
  if (!isFirstStart(accounts) || testSetting('PB_UPDATE_NOW') == '1') {
    unawaited(checkForUpdatesOnStart());
  }
}

/// The first screen: Sign in, Create account, and Use PassBundle without an
/// account. It sends nothing; whether this device allows a vault that's
/// only on it comes from where an administrator writes it, read by the
/// core (or handed it by a phone's own code), and the words where it
/// doesn't are the core's.
class FirstScreen extends StatefulWidget {
  const FirstScreen({
    super.key,
    required this.onSignIn,
    required this.onCreate,
    required this.onLocal,
    this.onRestore,
    this.onGoToKept,
  });

  final VoidCallback onSignIn;
  final VoidCallback onCreate;
  final VoidCallback onLocal;

  /// "Restore a backup" ([RestoreScreen]).
  final VoidCallback? onRestore;

  /// "Go to it", for a request this device keeps: its server and email.
  final ValueChanged<({String server, String email})>? onGoToKept;

  @override
  State<FirstScreen> createState() => _FirstScreenState();
}

class _FirstScreenState extends State<FirstScreen> {
  late final Map<String, dynamic> allowed = Core().localVaultsAllowed();

  /// The requests this device keeps to get back into an account (read from
  /// what's kept here: nothing is sent).
  List<Map<String, dynamic>> kept = const [];

  @override
  void initState() {
    super.initState();
    if (widget.onGoToKept != null) askKept();
  }

  /// The kept requests with an end, each offered with "Go to it".
  Future<void> askKept() async {
    final answer = await gettingBackCalls.keptAll();
    if (!mounted || !answer.ok) return;
    setState(
      () => kept = [
        for (final request in answer.body['kept'] as List? ?? const [])
          if (KeptRequestLine.offered(request as Map<String, dynamic>)) request,
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, fontSize: 13);
    return Centered(
      children: [
        heading(context, 'Use PassBundle', null),
        for (final request in kept)
          KeptRequestLine(
            kept: request,
            account: [
              request['email'] as String? ?? '',
              Uri.tryParse(request['server'] as String? ?? '')?.host ?? '',
            ].where((part) => part.isNotEmpty).join(', '),
            onGo: () => widget.onGoToKept?.call((
              server: request['server'] as String? ?? '',
              email: request['email'] as String? ?? '',
            )),
          ),
        FilledButton(
          key: const ValueKey('first-sign-in'),
          onPressed: widget.onSignIn,
          child: const Text('Sign in'),
        ),
        const SizedBox(height: 10),
        OutlinedButton(
          key: const ValueKey('first-create-account'),
          onPressed: widget.onCreate,
          child: const Text('Create account'),
        ),
        const SizedBox(height: 22),
        if (allowed['allowed'] == true) ...[
          OutlinedButton(
            key: const ValueKey('first-local'),
            onPressed: widget.onLocal,
            child: const Text('Use PassBundle without an account'),
          ),
          const SizedBox(height: 6),
          Text(
            'A vault that stays on this device',
            textAlign: TextAlign.center,
            style: muted,
          ),
          if (widget.onRestore case final restore?) ...[
            const SizedBox(height: 10),
            TextButton(
              key: const ValueKey('first-restore'),
              onPressed: restore,
              child: const Text('Restore a backup'),
            ),
          ],
        ] else
          // Not allowed here: why, in the core's words, in the place of
          // making one and of restoring one.
          Text(
            allowed['words'] as String? ??
                'Vaults that are only on this device aren\'t allowed here.',
            key: const ValueKey('first-local-off'),
            textAlign: TextAlign.center,
            style: muted,
          ),
      ],
    );
  }
}

/// Making a vault ("Use PassBundle without an account", and the account
/// menu's "New vault on this device"), on one page: the three sentences, a
/// name and a color, "Suggest one", the master password typed twice and
/// checked by the core as it's typed, the tick box, and where this copy
/// checks for updates itself, the question; then the page that says it's
/// made, with the sheet. [onMade] once the person opens it; [onCancel]
/// with nothing made.
class MakeVaultScreen extends StatefulWidget {
  const MakeVaultScreen({
    super.key,
    required this.onMade,
    required this.onCancel,
    this.taken = const <String>{},
  });

  final VoidCallback onMade;
  final VoidCallback onCancel;

  /// The colors the accounts and vaults here have: the first other one is
  /// chosen at first.
  final Set<String> taken;

  @override
  State<MakeVaultScreen> createState() => _MakeVaultScreenState();
}

class _MakeVaultScreenState extends State<MakeVaultScreen> {
  final core = Core();
  late final Map<String, dynamic> allowed = core.localVaultsAllowed();
  final name = TextEditingController();
  final password = TextEditingController();
  final again = TextEditingController();
  late String tone = accountTones.keys.firstWhere(
    (t) => !widget.taken.contains(t),
    orElse: () => accountTones.keys.first,
  );
  bool hidden = true;
  bool ticked = false;

  /// What the core says is wrong with the master password, under the field
  /// it's about: "password" or "again".
  String? problem;
  String? problemField;

  /// Whether this copy checks for updates itself, so it asks, and the
  /// answer: null until one is picked.
  bool asksUpdates = updates != null;
  bool? checkUpdates;

  bool working = false;
  String? error;

  /// Made: its id, and what's said under the sheet's and the backup's
  /// buttons.
  String? made;
  String? labelNote;
  String? sheetNote;
  String? backupNote;

  @override
  void initState() {
    super.initState();
    // Not where an organization or an app store keeps it up to date.
    final u = updates;
    if (u != null) {
      (u.loaded ? Future<void>.value() : u.load()).then((_) {
        if (mounted) setState(() => asksUpdates = u.store == null);
      });
    }
  }

  @override
  void dispose() {
    name.dispose();
    password.clear();
    again.clear();
    password.dispose();
    again.dispose();
    super.dispose();
  }

  /// The core's checks as it's typed: only the first problem, under the
  /// field it's about; "not the same" only once something's typed again.
  /// Both go as bytes (`Core.localCheckPassword`), never as text: there's no
  /// strength meter, which takes text, and "too easy to guess" is the
  /// core's word for it.
  void check() {
    final typed = password.text;
    if (typed.isEmpty) {
      setState(() {
        problem = null;
        problemField = null;
      });
      return;
    }
    final answer = core.localCheckPassword(
      typed,
      again.text.isEmpty ? typed : again.text,
    );
    setState(() {
      problem = answer.ok ? null : answer.error;
      problemField = answer.ok ? null : answer.body['field'] as String?;
    });
  }

  /// "Suggest one": six random words from the core's generator, in both
  /// fields, shown so they can be written down.
  void suggest() {
    final suggested = core.localSuggest();
    password.text = suggested;
    again.text = suggested;
    setState(() => hidden = false);
    check();
  }

  bool get mayMake =>
      ticked &&
      password.text.isNotEmpty &&
      again.text.isNotEmpty &&
      (!asksUpdates || checkUpdates != null);

  Future<void> make() async {
    if (working || !mayMake) return;
    final typed = password.text;
    final checked = core.localCheckPassword(typed, again.text);
    if (!checked.ok) {
      setState(() {
        problem = checked.error;
        problemField = checked.body['field'] as String?;
      });
      return;
    }
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.localMake(name.text.trim(), typed));
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        error = answer.error ?? 'PassBundle couldn\'t make the vault.';
      });
      return;
    }
    // The core has it: the fields don't keep it.
    password.clear();
    again.clear();
    final id = answer.body['id'] as String;
    final labeled = core.setAccountLabel(name.text.trim(), tone, id);
    // The answer to the question is the updater's own setting, the one
    // Settings' "Check once a day" changes; with yes, the check runs now,
    // as it does as the app starts.
    final u = updates;
    if (asksUpdates && u != null && checkUpdates != null) {
      await u.setAuto(checkUpdates!);
      if (checkUpdates!) unawaited(checkForUpdatesOnStart());
    }
    if (!mounted) return;
    setState(() {
      working = false;
      made = id;
      labelNote = labeled.ok ? null : labeled.error;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (made != null) return ready(context);
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    if (allowed['allowed'] != true) {
      // Not allowed here: why, in the core's words, and the way back.
      return Centered(
        children: [
          heading(context, 'Use PassBundle without an account', null),
          Text(
            allowed['words'] as String? ?? '',
            key: const ValueKey('make-off'),
            style: muted,
          ),
          const SizedBox(height: 16),
          TextButton(onPressed: widget.onCancel, child: const Text('Back')),
        ],
      );
    }
    final brightness = Theme.of(context).brightness;
    return Centered(
      children: [
        heading(context, 'Use PassBundle without an account', null),
        for (final sentence in vaultSentences) ...[
          Text(sentence, style: muted),
          const SizedBox(height: 8),
        ],
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey('vault-name'),
          controller: name,
          enabled: !working,
          maxLength: 40,
          textCapitalization: TextCapitalization.words,
          decoration: const InputDecoration(
            labelText: 'Name',
            hintText: onThisDevice,
            counterText: '',
          ),
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final MapEntry(key: t, value: jewel) in accountTones.entries)
              Semantics(
                label: t,
                selected: t == tone,
                button: true,
                child: InkResponse(
                  key: ValueKey('vault-tone-$t'),
                  onTap: working ? null : () => setState(() => tone = t),
                  radius: 18,
                  child: Container(
                    width: 28,
                    height: 28,
                    decoration: BoxDecoration(
                      color: jewel.color(brightness),
                      shape: BoxShape.circle,
                      border: t == tone
                          ? Border.all(
                              color: Theme.of(context).colorScheme.onSurface,
                              width: 2.5,
                            )
                          : null,
                    ),
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 18),
        // "Suggest one" first: six random words, at least 77 bits.
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton.icon(
            key: const ValueKey('suggest-one'),
            onPressed: working ? null : suggest,
            icon: const Icon(Icons.auto_awesome_outlined, size: 18),
            label: const Text('Suggest one'),
          ),
        ),
        const SizedBox(height: 12),
        SecretCopy(
          child: TextField(
            key: const ValueKey('vault-password'),
            controller: password,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onChanged: (_) => check(),
            decoration: InputDecoration(
              labelText: 'Master password',
              helperText: 'At least 12 characters, and strong',
              errorText: problemField == 'password' ? problem : null,
              errorMaxLines: 3,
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
        const SizedBox(height: 12),
        SecretCopy(
          child: TextField(
            key: const ValueKey('vault-password-again'),
            controller: again,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onChanged: (_) => check(),
            decoration: InputDecoration(
              labelText: 'Master password again',
              errorText: problemField == 'again' && again.text.isNotEmpty
                  ? problem
                  : null,
            ),
          ),
        ),
        const SizedBox(height: 12),
        CheckboxListTile(
          key: const ValueKey('understand-no-reset'),
          value: ticked,
          onChanged: working ? null : (on) => setState(() => ticked = on == true),
          controlAffinity: ListTileControlAffinity.leading,
          contentPadding: EdgeInsets.zero,
          title: const Text(understandNoReset),
        ),
        if (asksUpdates) ...[
          const SizedBox(height: 8),
          RadioGroup<bool>(
            groupValue: checkUpdates,
            onChanged: (on) {
              if (!working) setState(() => checkUpdates = on);
            },
            child: SettingsGroup(
              title: 'Updates',
              footer: 'You can change this in Settings.',
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
                  child: Text(updatesQuestion, style: muted),
                ),
                const RadioListTile<bool>(
                  key: ValueKey('updates-check'),
                  value: true,
                  title: Text('Check once a day'),
                ),
                const RadioListTile<bool>(
                  key: ValueKey('updates-dont'),
                  value: false,
                  title: Text('Don\'t check'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 16),
        if (error case final said?) ...[
          Text(
            said,
            key: const ValueKey('make-error'),
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
          const SizedBox(height: 8),
        ],
        WorkingButton(
          key: const ValueKey('make-vault'),
          label: 'Make vault',
          working: working,
          onPressed: mayMake ? make : null,
        ),
        const SizedBox(height: 8),
        TextButton(
          onPressed: working ? null : widget.onCancel,
          child: const Text('Cancel'),
        ),
      ],
    );
  }

  /// Made: the sheet, then the vault.
  Widget ready(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    return Centered(
      children: [
        heading(
          context,
          'Your vault is ready',
          vaultName(name.text.trim()),
          detail: onThisDeviceOnly,
        ),
        Text(
          'The sheet is a page to fill in by hand: what the vault is called, '
          'its master password, where the backups are, and the date. Keep it '
          'as you\'d keep a passport.',
          style: muted,
        ),
        const SizedBox(height: 14),
        OutlinedButton.icon(
          key: const ValueKey('save-sheet'),
          onPressed: () async {
            final said = await saveSheet();
            if (mounted) setState(() => sheetNote = said);
          },
          icon: const Icon(Icons.description_outlined, size: 18),
          label: const Text('Save the sheet'),
        ),
        if (sheetNote case final said?) ...[
          const SizedBox(height: 6),
          Text(said, style: muted),
        ],
        if (labelNote case final said?) ...[
          const SizedBox(height: 10),
          Text(said, style: muted),
        ],
        // The first backup, offered at once: it's the only way to get the
        // vault back if this device is lost.
        const SizedBox(height: 10),
        OutlinedButton.icon(
          key: const ValueKey('ready-backup'),
          onPressed: () async {
            final said = await saveBackup(made!, name.text.trim());
            if (mounted) setState(() => backupNote = said);
          },
          icon: const Icon(Icons.save_alt_rounded, size: 18),
          label: const Text('Save a backup'),
        ),
        if (backupNote case final said?) ...[
          const SizedBox(height: 6),
          Text(said, key: const ValueKey('ready-backup-note'), style: muted),
        ],
        const SizedBox(height: 20),
        FilledButton(
          key: const ValueKey('open-vault'),
          onPressed: widget.onMade,
          child: const Text('Open the vault'),
        ),
      ],
    );
  }
}

/// Tests only: the sheet's bytes are written here, as a computer's save
/// dialog would answer, in place of asking. Null is the dialog.
@visibleForTesting
String? debugSheetPath;

/// Saves the blank local vault sheet or the supplied recovery PDF using
/// Export's pickers. Delete the phone's hand-off copy even on failure.
/// What to say, or null when nothing was saved.
Future<String?> saveSheet({Uint8List? recovery}) async {
  final name = recovery == null
      ? 'PassBundle sheet.pdf'
      : 'PassBundle recovery code.pdf';
  try {
    final bytes = recovery ?? (await rootBundle.load(sheetAsset)).buffer.asUint8List();
    if (isPhone) {
      final folder = await Core.exportFolder();
      if (folder == null) return null;
      final path = '$folder/$name';
      final copy = File(path);
      try {
        await copy.writeAsBytes(bytes, flush: true);
        return await Core.handOnFile(path, name) ? 'Saved the sheet.' : null;
      } finally {
        if (await copy.exists()) await copy.delete();
      }
    }
    final path =
        debugSheetPath ?? await Core.chooseSaveLocation(name, sheet: true);
    if (path == null) return null;
    await File(path).writeAsBytes(bytes, flush: true);
    return 'Saved the sheet to ${path.split(RegExp(r'[/\\]')).last}.';
  } on FileSystemException {
    return 'PassBundle couldn\'t save the sheet there. Choose another place.';
  } on PlatformException catch (e) {
    return e.message ?? 'PassBundle couldn\'t open the save dialog.';
  }
}

/// "Checking it's remembered" (DESIGN.md in the meta repo, "PIN and
/// biometrics (piece 8)"), over the master password's field where a PIN or
/// biometrics is on and a check is due, word for word.
const rememberedWords =
    'Type your master password this time, to check you still remember it. Nobody can reset it if it\'s forgotten.';

/// A local vault's lock screen: its name, "On this device only", and its
/// master password (as bytes), with the core's words for a
/// wrong one. With a PIN (piece 8), its field first, as an account's, with
/// the way to the master password and back; with biometrics, their button,
/// and on a phone and the Mac their prompt by itself as the app opens and
/// comes back locked ([promptBiometric]). Where "Checking it's remembered"
/// is due and a PIN or biometrics is on, the master password first, with
/// its words and "Not now". A PIN's or a biometric key the vault's file
/// doesn't take (`useMasterPassword`) brings the master password's field,
/// with the core's words. Where local vaults aren't allowed, the words for
/// one that's here. Switch account with others here, and Delete this vault
/// where an account's has Sign out. A vault whose file the core says isn't
/// whole (`notWhole`, whatever password, PIN, or key is tried) offers
/// restoring a backup ([AccountsMenu.onRestore]), and its newest earlier
/// copy that's whole, by its date, where the core has one (`previous`,
/// `previousAt`): "Open the copy from" its date puts it back
/// ([Core.localUsePrevious]), and it then opens as usual. Where local
/// vaults aren't allowed, restoring a backup isn't offered, and why is said;
/// the earlier copy still is, since putting back an earlier save changes
/// nothing in the vault (DESIGN.md in the meta repo, "The managed setting
/// (piece 6)").
class LocalUnlockScreen extends StatefulWidget {
  const LocalUnlockScreen({
    super.key,
    required this.name,
    required this.onUnlocked,
    required this.onDelete,
    this.readOnlyWords,
    this.menu,
    this.promptBiometric = false,
    this.onPrompted,
  });

  final String name;

  /// Opened: with its master password (true), or a PIN or biometrics.
  final ValueChanged<bool> onUnlocked;
  final VoidCallback onDelete;
  final String? readOnlyWords;
  final AccountsMenu? menu;

  /// On a phone and the Mac, as the app opens or comes back to the front
  /// locked: ask for biometrics by itself, once ([onPrompted] says it was).
  final bool promptBiometric;
  final VoidCallback? onPrompted;

  @override
  State<LocalUnlockScreen> createState() => _LocalUnlockScreenState();
}

class _LocalUnlockScreenState extends State<LocalUnlockScreen> {
  final password = TextEditingController();
  final passwordFocus = FocusNode();
  final pin = TextEditingController();
  final pinFocus = FocusNode();
  String? error;
  bool working = false;
  bool hidden = true;

  /// The core said its file isn't whole: restoring a backup is offered.
  bool damaged = false;

  /// "Windows Hello", "Touch ID", or the phone's name for it, when this
  /// vault can unlock with it here.
  String? method;
  bool biometricKnown = false;

  /// It has a PIN here, and the screen shows its field rather than the
  /// master password's ([usingPin]), until the person asks for that.
  bool pinOn = false;
  bool usingPin = false;

  /// "Checking it's remembered" is due ([rememberedDue]), and shown while
  /// a PIN or biometrics is on, until "Not now".
  bool rememberedDue = false;
  bool get checking => rememberedDue && (pinOn || method != null);

  /// The prompt asked for by itself is up.
  bool prompting = false;

  /// Its newest earlier copy that's whole, when the core offers one for a
  /// file that isn't (`previousAt`, milliseconds since 1970), and what
  /// putting it back said.
  num? earlierCopy;
  String? putBack;

  @override
  void initState() {
    super.initState();
    final remembered = Core().localRemembered(Core.account);
    rememberedDue = remembered['due'] == true;
    Core.biometricStatus().then((status) {
      if (!mounted) return;
      final setUp = status['status'] == 'setUp';
      biometricKnown = true;
      if (setUp) setState(() => method = status['method'] as String);
      if (setUp) {
        promptIfAsked();
      } else if (isPhone) {
        focusField();
      }
    });
    Core.pinStatus().then((status) {
      if (!mounted || status['status'] != 'on') return;
      // The PIN's field, unless the person is already typing their master
      // password, or the check asks for it.
      final switching = !working && password.text.isEmpty && !rememberedDue;
      setState(() {
        pinOn = true;
        if (switching) usingPin = true;
      });
      if (switching && (!isPhone || (biometricKnown && method == null))) {
        focusField();
      }
    });
  }

  @override
  void didUpdateWidget(LocalUnlockScreen old) {
    super.didUpdateWidget(old);
    if (widget.promptBiometric && !old.promptBiometric) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) promptIfAsked();
      });
    }
  }

  @override
  void dispose() {
    password.clear();
    password.dispose();
    passwordFocus.dispose();
    pin.clear();
    pin.dispose();
    pinFocus.dispose();
    super.dispose();
  }

  /// The field shown, once it's drawn: the PIN's or the master password's.
  void focusField() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) (usingPin ? pinFocus : passwordFocus).requestFocus();
    });
  }

  /// The PIN's field, or the master password's.
  void usePin(bool on) {
    setState(() {
      usingPin = on;
      error = null;
      pin.clear();
    });
    focusField();
  }

  /// The phone's own prompt, or the Mac's Touch ID, by itself when the app
  /// asks for it: once, and not while the check asks for the master
  /// password. Cancelling it leaves the field.
  void promptIfAsked() {
    if (!ownBiometrics ||
        !widget.promptBiometric ||
        method == null ||
        working ||
        prompting ||
        checking) {
      return;
    }
    prompting = true;
    widget.onPrompted?.call();
    unlockWithBiometric(byItself: true).whenComplete(() => prompting = false);
  }

  /// "Not now" to the check: it asks again in a day; the PIN and
  /// biometrics as on any other day.
  void notNow() {
    Core().localRememberedNotNow(Core.account);
    setState(() {
      rememberedDue = false;
      error = null;
      if (pinOn && password.text.isEmpty) usingPin = true;
    });
    focusField();
  }

  /// A PIN's or a biometric key the vault's file didn't take: the master
  /// password, which tells an old key from a changed file.
  void toMasterPassword(Answer answer) {
    if (answer.body['useMasterPassword'] == true) usingPin = false;
  }

  Future<void> unlockWithBiometric({bool byItself = false}) async {
    setState(() {
      if (!byItself) working = true;
      error = null;
    });
    final answer = await whileBusy(Core.unlockWithBiometric);
    if (!mounted) return;
    if (answer.ok && answer.body['unlocked'] == true) {
      widget.onUnlocked(false);
      return;
    }
    setState(() {
      working = false;
      error = answer.ok ? null : answer.error;
      toMasterPassword(answer);
      if (!answer.ok) sawDamage(answer);
    });
    if (byItself || !answer.ok) focusField();
  }

  Future<void> unlockWithPin() async {
    final typed = pin.text;
    pin.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.unlockWithPin(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked(false);
      return;
    }
    setState(() {
      working = false;
      error = answer.error;
      if (answer.body['pinOn'] == false) pinOn = usingPin = false;
      toMasterPassword(answer);
      sawDamage(answer);
    });
    focusField();
  }

  Future<void> unlock() async {
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.localOpen(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked(true);
      return;
    }
    setState(() {
      working = false;
      error = answer.error;
      sawDamage(answer);
    });
  }

  /// A file that isn't whole, whether the master password, a PIN, or a
  /// biometric key was tried: restoring a backup, and its earlier copy
  /// where the core has one.
  void sawDamage(Answer answer) {
    damaged = answer.body['notWhole'] == true;
    earlierCopy = damaged && answer.body['previous'] == true
        ? answer.body['previousAt'] as num?
        : null;
  }

  /// "Open the copy from" its date: the core makes that copy the vault,
  /// keeping the damaged file, and the vault then opens with its master
  /// password as usual. Never an older one: only the newest whole copy,
  /// which the core finds again as it does it.
  Future<void> usePrevious() async {
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(
      () => Core.localUsePrevious(Core.account),
    );
    if (!mounted) return;
    setState(() {
      working = false;
      if (!answer.ok) {
        error = answer.error ?? 'PassBundle couldn\'t open the earlier copy.';
        return;
      }
      damaged = false;
      earlierCopy = null;
      putBack =
          'PassBundle put back the copy from ${onDay(answer.body['at'])}. '
          'Changes made after it aren\'t in it. Type the master password to '
          'open it.';
    });
  }

  /// Where this device doesn't allow restoring one, the core's words.
  String? get notAllowed => widget.menu?.newVaultWords;

  /// Restoring a backup ([RestoreScreen]), where the app has local vaults.
  VoidCallback? get restore => widget.menu?.onRestore;

  Widget secretField({
    required Key key,
    required TextEditingController controller,
    required FocusNode focus,
    required String label,
    required VoidCallback onSubmitted,
  }) => SecretCopy(
    child: TextField(
      key: key,
      controller: controller,
      focusNode: focus,
      obscureText: hidden,
      contextMenuBuilder: SecretCopy.menu,
      autofocus: !isPhone,
      enabled: !working,
      enableSuggestions: false,
      autocorrect: false,
      enableIMEPersonalizedLearning: false,
      onSubmitted: (_) => onSubmitted(),
      decoration: InputDecoration(
        labelText: label,
        errorText: error,
        errorMaxLines: 4,
        suffixIcon: IconButton(
          tooltip: hidden ? 'Show' : 'Hide',
          icon: Icon(
            hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
          ),
          onPressed: () => setState(() => hidden = !hidden),
        ),
      ),
    ),
  );

  /// Its earlier copy is offered: the core has one. Read-only or not: it
  /// puts back an earlier save, which isn't a change to the vault.
  bool get offersCopy => earlierCopy != null;

  @override
  Widget build(BuildContext context) => Centered(
    children: [
      heading(context, 'Unlock ${widget.name}', onThisDeviceOnly),
      if (checking)
        Padding(
          padding: const EdgeInsets.only(bottom: 14),
          child: Text(
            rememberedWords,
            key: const ValueKey('local-remembered'),
            textAlign: TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 14),
          ),
        ),
      if (usingPin && !checking)
        secretField(
          key: const ValueKey('local-unlock-pin'),
          controller: pin,
          focus: pinFocus,
          label: 'PIN',
          onSubmitted: unlockWithPin,
        )
      else
        secretField(
          key: const ValueKey('local-unlock-password'),
          controller: password,
          focus: passwordFocus,
          label: 'Master password',
          onSubmitted: unlock,
        ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Unlock',
        working: working,
        onPressed: usingPin && !checking ? unlockWithPin : unlock,
      ),
      if (checking)
        TextButton(
          key: const ValueKey('local-remembered-not-now'),
          onPressed: working ? null : notNow,
          child: const Text('Not now'),
        )
      else ...[
        if (pinOn)
          TextButton(
            key: const ValueKey('local-pin-or-password'),
            onPressed: working ? null : () => usePin(!usingPin),
            child: Text(
              usingPin
                  ? 'Use your master password instead'
                  : 'Use your PIN instead',
            ),
          ),
        if (method != null) ...[
          const SizedBox(height: 10),
          OutlinedButton.icon(
            key: const ValueKey('local-unlock-biometric'),
            style: OutlinedButton.styleFrom(minimumSize: const Size(64, 48)),
            onPressed: working ? null : unlockWithBiometric,
            icon: Icon(
              method!.toLowerCase().contains('face')
                  ? Icons.face_unlock_outlined
                  : Icons.fingerprint_rounded,
            ),
            label: Text('Unlock with $method'),
          ),
        ],
      ],
      if (widget.readOnlyWords case final words?) ...[
        const SizedBox(height: 14),
        Text(
          words,
          key: const ValueKey('read-only-words'),
          textAlign: TextAlign.center,
          style: TextStyle(color: context.colors.muted, fontSize: 13),
        ),
      ],
      // A vault that doesn't open: its earlier copy, where the core has
      // one, and restoring a backup where it's allowed.
      if (damaged && (offersCopy || (notAllowed == null && restore != null)))
        Padding(
          padding: const EdgeInsets.only(top: 10),
          child: Wrap(
            alignment: WrapAlignment.center,
            spacing: 8,
            runSpacing: 8,
            children: [
              if (offersCopy)
                OutlinedButton(
                  key: const ValueKey('local-earlier-copy'),
                  onPressed: working ? null : usePrevious,
                  child: Text('Open the copy from ${onDay(earlierCopy)}'),
                ),
              if (notAllowed == null && restore != null)
                OutlinedButton(
                  key: const ValueKey('local-restore'),
                  onPressed: working ? null : restore,
                  child: const Text('Restore a backup'),
                ),
            ],
          ),
        ),
      // Restoring isn't allowed here: why (once: a read-only vault's words
      // above say it).
      if (damaged && notAllowed != null && widget.readOnlyWords == null)
        Padding(
          padding: const EdgeInsets.only(top: 14),
          child: Text(
            notAllowed ?? '',
            key: const ValueKey('local-restore-off'),
            textAlign: TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 13),
          ),
        ),
      if (putBack case final said?)
        Padding(
          padding: const EdgeInsets.only(top: 14),
          child: Text(
            said,
            key: const ValueKey('local-earlier-copy-note'),
            textAlign: TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 13),
          ),
        ),
      if (widget.menu case final menu? when menu.several)
        TextButton(
          onPressed: working
              ? null
              : () => isPhone
                    ? showAccounts(context, menu, signOut: false)
                    : showAccountsDialog(context, menu),
          child: const Text('Switch account'),
        ),
      TextButton(
        key: const ValueKey('local-delete'),
        onPressed: working ? null : widget.onDelete,
        child: const Text('Delete this vault'),
      ),
    ],
  );
}

/// Where local vaults aren't allowed here now, the words for one that's
/// here, over its items: it opens, and nothing that would change it is
/// offered.
class ReadOnlyBanner extends StatelessWidget {
  const ReadOnlyBanner({super.key, required this.words});

  final String words;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: const ValueKey('read-only'),
    content: Text(words),
    leading: const Icon(Icons.lock_outline_rounded),
    actions: const [SizedBox.shrink()],
  );
}

/// Asks before deleting a local vault, and deletes it: with its master
/// password and its name typed, or, for someone who has forgotten the
/// password, its name and "delete", which the core checks. Says when it was
/// last backed up on this device, and while it's [open], offers saving a
/// backup first. True once it's deleted.
Future<bool> askToDeleteVault(
  BuildContext context, {
  required String id,
  required String name,
  bool open = false,
}) async =>
    await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _DeleteVaultDialog(id: id, name: name, open: open),
    ) ==
    true;

class _DeleteVaultDialog extends StatefulWidget {
  const _DeleteVaultDialog({
    required this.id,
    required this.name,
    required this.open,
  });

  final String id;
  final String name;

  /// Unlocked: "Save a backup first" is offered (a locked vault's can't be
  /// saved until it's opened).
  final bool open;

  @override
  State<_DeleteVaultDialog> createState() => _DeleteVaultDialogState();
}

class _DeleteVaultDialogState extends State<_DeleteVaultDialog> {
  late Map<String, dynamic> backup = Core().localBackupStatus(widget.id);
  final password = TextEditingController();
  final typedName = TextEditingController();
  final word = TextEditingController();

  /// The master password is forgotten: its name and "delete" instead.
  bool forgotten = false;
  bool working = false;
  String? error;

  /// What saving a backup first said.
  String? backupNote;

  @override
  void dispose() {
    password.clear();
    password.dispose();
    typedName.dispose();
    word.dispose();
    super.dispose();
  }

  /// Its name, typed as it's shown: white space at either end and case
  /// don't count (the core takes it the same way without the password).
  bool get named =>
      typedName.text.trim().toLowerCase() == widget.name.toLowerCase();

  /// "Save a backup first": then the line about the last one says it.
  Future<void> backUpFirst() async {
    setState(() => working = true);
    final said = await saveBackup(widget.id, widget.name);
    if (!mounted) return;
    setState(() {
      working = false;
      backupNote = said;
      backup = Core().localBackupStatus(widget.id);
    });
  }

  Future<void> delete() async {
    setState(() {
      working = true;
      error = null;
    });
    final typed = password.text;
    password.clear();
    final answer = await whileBusy(
      () => forgotten
          ? Core.localDeleteForgotten(widget.id, typedName.text, word.text)
          : Core.localDelete(widget.id, typed),
    );
    if (!mounted) return;
    if (answer.ok) {
      Navigator.pop(context, true);
      return;
    }
    setState(() {
      working = false;
      error = answer.error ?? 'PassBundle couldn\'t delete the vault.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    final ready = named && (forgotten ? word.text.isNotEmpty : password.text.isNotEmpty);
    return AlertDialog(
      title: Text('Delete ${widget.name}?'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (forgotten)
                Text(
                  'Nobody can open this vault without its master password, so '
                  'nothing in it can be saved first. Deleting it can\'t be '
                  'undone.',
                  style: muted,
                )
              else ...[
                Text(
                  'This deletes the vault and everything in it from this '
                  'device. It can\'t be undone.',
                  style: muted,
                ),
                const SizedBox(height: 8),
                Text(
                  lastBackupWords(backup),
                  key: const ValueKey('last-backup'),
                  style: muted,
                ),
                if (widget.open) ...[
                  const SizedBox(height: 8),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: OutlinedButton.icon(
                      key: const ValueKey('backup-first'),
                      onPressed: working ? null : backUpFirst,
                      icon: const Icon(Icons.save_alt_rounded, size: 18),
                      label: const Text('Save a backup first'),
                    ),
                  ),
                  if (backupNote case final said?) ...[
                    const SizedBox(height: 6),
                    Text(said, key: const ValueKey('backup-first-note'), style: muted),
                  ],
                ],
                const SizedBox(height: 12),
                TextField(
                  key: const ValueKey('delete-password'),
                  controller: password,
                  obscureText: true,
                  enabled: !working,
                  enableSuggestions: false,
                  autocorrect: false,
                  enableIMEPersonalizedLearning: false,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    labelText: 'Master password',
                    errorText: error,
                    errorMaxLines: 4,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              TextField(
                key: const ValueKey('delete-name'),
                controller: typedName,
                enabled: !working,
                autocorrect: false,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: 'Its name',
                  helperText: 'Type ${widget.name}',
                ),
              ),
              if (forgotten) ...[
                const SizedBox(height: 12),
                TextField(
                  key: const ValueKey('delete-word'),
                  controller: word,
                  enabled: !working,
                  autocorrect: false,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    labelText: 'Type delete',
                    errorText: error,
                    errorMaxLines: 4,
                  ),
                ),
              ] else
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton(
                    key: const ValueKey('forgot-master-password'),
                    onPressed: working
                        ? null
                        : () => setState(() {
                            forgotten = true;
                            error = null;
                            password.clear();
                          }),
                    child: const Text('Forgot the master password?'),
                  ),
                ),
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
          key: const ValueKey('delete-vault'),
          style: dangerButton(context),
          onPressed: ready && !working ? delete : null,
          child: const Text('Delete'),
        ),
      ],
    );
  }
}

// Backups (DESIGN.md in the meta repo, "The screens (piece 7)", "The second
// half"): saved with Export's pickers and no master password, the reminder
// to save one, and when the last one was.

/// The largest a vault's file can be, a backup's attachments included: its
/// signature, version, and header's length, a header of 4,096 bytes, its
/// checksum and MAC, a 64 MiB body, and 2 GiB of attachments (DESIGN.md in
/// the meta repo, "The file"). A phone's picker copies no more than this.
const largestBackup = 8 + 4 + 4 + 4096 + 32 + 32 + 67108864 + 2147483648;

/// Tests only: a computer's save dialog for a backup, answered with this
/// path in place of asking. Null is the dialog.
@visibleForTesting
String? debugBackupPath;

/// Tests only: a phone's picker, handed the backup at its path, in place of
/// the picker: true if it kept it (a test copies it where it wants it
/// first). Null is the picker.
@visibleForTesting
Future<bool> Function(String path)? debugHandOn;

/// Tests only: the file a picker answers for a backup to restore (`{path,
/// name}`, or null for none chosen), in place of the picker. Null is the
/// picker.
@visibleForTesting
Future<Map<String, dynamic>?> Function()? debugPickBackup;

/// A backup's file name: "Home backup 2026-12-03.pbvault", keeping only the
/// name's letters, marks, digits, spaces, hyphens, and underscores (or
/// "PassBundle" where none are left), so a name never makes a path.
String backupFileName(String? name, DateTime now) {
  final kept = vaultName(name)
      .replaceAll(RegExp(r'[^\p{L}\p{M}\p{N} _-]', unicode: true), '')
      .trim();
  String two(int n) => n.toString().padLeft(2, '0');
  final date = '${now.year}-${two(now.month)}-${two(now.day)}';
  return '${kept.isEmpty ? 'PassBundle' : kept} backup $date.pbvault';
}

/// A day the core gives (milliseconds since 1970) as the screens say one:
/// "December 3, 2026".
String onDay(Object? at) =>
    madeOn(
      at is num
          ? DateTime.fromMillisecondsSinceEpoch(at.toInt()).toIso8601String()
          : null,
    ) ??
    '';

/// When a local vault was last backed up on this device, from
/// `pb_local_backup_status`, as Settings and the delete dialog say it.
String lastBackupWords(Map<String, dynamic> status) {
  final at = status['lastBackup'];
  if (at is! num) return 'It was never backed up on this device.';
  final when = madeOn(
    DateTime.fromMillisecondsSinceEpoch(at.toInt()).toIso8601String(),
  );
  return 'Last backed up on this device on $when.';
}

/// What the backup reminder says: never backed up here, or changed since
/// the last backup ([lastBackup], milliseconds since 1970).
String backupReminderWords(Object? lastBackup) {
  if (lastBackup is! num) {
    return 'Save a backup of this vault. If you lose this device or delete '
        'the app, a backup is the only way to get it back.';
  }
  final when = madeOn(
    DateTime.fromMillisecondsSinceEpoch(lastBackup.toInt()).toIso8601String(),
  );
  return 'This vault has changed since its last backup, on $when. Save a new one.';
}

/// Saves a backup of the open local vault [id], called [name], with no
/// master password asked: on a computer where the save dialog says (the
/// core never writes over a file, so a "Replace" there gets its words to
/// choose another name); on a phone, the core writes it in the app's own
/// folder, the phone's picker copies it where the person chooses, and it's
/// the last backup only once the picker kept it. That copy is deleted
/// whatever the picker did. Once it's saved, the vault reads itself again,
/// so its reminder goes. What to say, or null when the save dialog was
/// closed.
Future<String?> saveBackup(String id, String? name) async {
  final file = backupFileName(name, DateTime.now());
  try {
    if (isPhone) return await _handBackupOn(id, file);
    final path =
        debugBackupPath ?? await Core.chooseSaveLocation(file, backup: true);
    if (path == null) return null;
    final answer = await whileBusy(() => Core.localBackup(id, path));
    if (!answer.ok) {
      return answer.error ?? 'PassBundle couldn\'t save the backup there.';
    }
    vaultChanged.value++;
    final named = path.split(RegExp(r'[/\\]')).last;
    return 'Saved a backup to $named.${_backupNotes(answer, answer)}';
  } on PlatformException catch (e) {
    return e.message ?? 'PassBundle couldn\'t open the save dialog.';
  }
}

/// A phone's way: written by the core in the folder Export writes in, then
/// handed to the phone's picker, and the copy here deleted either way.
Future<String> _handBackupOn(String id, String file) async {
  final folder = await Core.exportFolder();
  if (folder == null) {
    return 'PassBundle couldn\'t make the backup on this phone. Try again.';
  }
  final path = '$folder/$file';
  try {
    final made = await whileBusy(
      () => Core.localBackup(id, path, handOn: true),
    );
    if (!made.ok) return made.error ?? 'PassBundle couldn\'t make the backup.';
    var kept = false;
    try {
      kept = await (debugHandOn?.call(path) ?? Core.handOnFile(path, file));
    } on PlatformException {
      kept = false;
    }
    if (!kept) return 'The backup wasn\'t saved anywhere, so PassBundle deleted it.';
    final handed = Core().localBackupHandedOn(id);
    if (!handed.ok) {
      return handed.error ?? 'PassBundle couldn\'t note the backup. Make it again.';
    }
    vaultChanged.value++;
    return 'Saved the backup. Open it from where you saved it to check it.'
        '${_backupNotes(made, handed)}';
  } finally {
    // Whatever the picker did: Android's code deletes it as the picker
    // answers, and this deletes it if it's still here.
    try {
      final left = File(path);
      if (left.existsSync()) left.deleteSync();
    } on FileSystemException {
      // Gone already, or the folder with it.
    }
  }
}

/// What else a saved backup says: attachments it doesn't have yet (piece
/// 12), and when the core couldn't note when it was made.
String _backupNotes(Answer made, Answer recorded) {
  final leftOut = (made.body['attachmentsLeftOut'] as num? ?? 0).toInt();
  return [
    if (leftOut == 1)
      '1 attachment isn\'t in it: backups don\'t have attachments yet.'
    else if (leftOut > 1)
      '$leftOut attachments aren\'t in it: backups don\'t have attachments yet.',
    if (recorded.body['recorded'] == false)
      'PassBundle couldn\'t note when it was made, so Settings won\'t show it.',
  ].map((note) => ' $note').join();
}

/// The reminder to save a backup, over a local vault's items, when the core
/// says it's due (`pb_local_backup_status`'s `remind`): "Save a backup" and
/// "Not now", which waits a week.
class BackupReminder extends StatelessWidget {
  const BackupReminder({
    super.key,
    required this.lastBackup,
    required this.onSave,
    required this.onNotNow,
  });

  /// When the last backup was (milliseconds since 1970), or null for none.
  final Object? lastBackup;
  final VoidCallback onSave;
  final VoidCallback onNotNow;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: const ValueKey('backup-reminder'),
    content: Text(backupReminderWords(lastBackup)),
    leading: const Icon(Icons.save_alt_rounded),
    actions: [
      TextButton(
        key: const ValueKey('backup-not-now'),
        onPressed: onNotNow,
        child: const Text('Not now'),
      ),
      TextButton(
        key: const ValueKey('backup-save'),
        onPressed: onSave,
        child: const Text('Save a backup'),
      ),
    ],
  );
}

/// Restoring a backup (DESIGN.md in the meta repo, "The screens (piece 7)",
/// "Restoring"), a page of its own, one step at a time: the file, picked
/// with the pickers Import uses and checked whole by the core; its master
/// password, as bytes; then what it is, and "Restore" as a vault of its
/// own, or with a vault here that's a copy of it, both, and "Replace" where
/// the core allows it. Where this device doesn't allow local vaults, the
/// core's words and the way back. Leaving at any step lets the core let go
/// of the backup it holds (`pb_local_restore_cancel`), and on a phone
/// deletes the picker's copy. [onRestored] with the vault restored, which
/// the core shows; [onCancel] with nothing restored.
class RestoreScreen extends StatefulWidget {
  const RestoreScreen({
    super.key,
    required this.onRestored,
    required this.onCancel,
  });

  final ValueChanged<String> onRestored;
  final VoidCallback onCancel;

  @override
  State<RestoreScreen> createState() => _RestoreScreenState();
}

enum _Restoring { choosing, password, shown }

class _RestoreScreenState extends State<RestoreScreen> {
  final core = Core();
  late final Map<String, dynamic> allowed = core.localVaultsAllowed();
  final password = TextEditingController();
  _Restoring step = _Restoring.choosing;
  bool hidden = true;
  bool working = false;
  String? error;

  /// The file chosen, and whether a phone's picker copied it into the
  /// app's cache, to delete.
  String? path;
  String? fileName;
  bool copied = false;

  /// What the core says it is, once it's open, and the vault here that's
  /// a copy of it, as the account menu lists it.
  Map<String, dynamic> opened = const {};
  AccountEntry? here;

  @override
  void dispose() {
    password.clear();
    password.dispose();
    // Left at any step: the core lets go of the backup, and a phone's copy
    // goes. After a restore the core has let go already.
    core.localRestoreCancel();
    if (copied) unawaited(Core.forgetPicked());
    super.dispose();
  }

  /// Deletes a phone's copy of the file: once the core has read it, or it
  /// isn't a vault.
  void forgetCopy() {
    if (!copied) return;
    copied = false;
    unawaited(Core.forgetPicked());
  }

  Future<void> choose() async {
    setState(() => error = null);
    Map<String, dynamic>? picked;
    try {
      final pick = debugPickBackup;
      picked = pick != null
          ? await pick()
          : await Core.pickFile(largestBackup, restore: true);
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() => error = e.message ?? 'Couldn\'t open the file picker.');
      }
      return;
    }
    if (!mounted || picked == null) return;
    if (picked['tooLarge'] == true) {
      setState(() => error = 'That file is larger than a vault can be.');
      return;
    }
    if (picked['error'] case final String words) {
      setState(() => error = words);
      return;
    }
    final at = picked['path'] as String?;
    if (at == null) return;
    final name = picked['name'] as String? ?? at.split(RegExp(r'[/\\]')).last;
    copied = isPhone && debugPickBackup == null;
    setState(() => working = true);
    final whole = await whileBusy(() => Core.localRestoreCheck(at));
    if (!mounted) return;
    if (!whole.ok) {
      forgetCopy();
      setState(() {
        working = false;
        error = whole.error ?? 'PassBundle couldn\'t read that file.';
      });
      return;
    }
    setState(() {
      working = false;
      path = at;
      fileName = name;
      step = _Restoring.password;
    });
  }

  Future<void> open() async {
    final at = path;
    if (at == null || working || password.text.isEmpty) return;
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.localRestoreOpen(at, typed));
    if (!mounted) {
      // Left while it opened: let go of what it holds now.
      if (answer.ok) core.localRestoreCancel();
      return;
    }
    if (!answer.ok) {
      setState(() {
        working = false;
        error = answer.error ?? 'That master password doesn\'t open this backup.';
      });
      return;
    }
    // The core holds the file open now: a phone's copy can go.
    forgetCopy();
    final copy = answer.body['here'] as Map?;
    setState(() {
      working = false;
      opened = answer.body;
      here = copy == null ? null : listedHere(copy['id'] as String);
      step = _Restoring.shown;
    });
  }

  /// "Restore", or "Replace" the vault here ([replace], its id).
  Future<void> restore([String replace = '']) async {
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.localRestore(replace));
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        working = false;
        error = answer.error ?? 'PassBundle couldn\'t restore the backup.';
      });
      return;
    }
    widget.onRestored(answer.body['id'] as String);
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    if (allowed['allowed'] != true) {
      // Not allowed here: why, in the core's words, and the way back.
      return Centered(
        children: [
          heading(context, 'Restore a backup', null),
          Text(
            allowed['words'] as String? ?? '',
            key: const ValueKey('restore-off'),
            style: muted,
          ),
          const SizedBox(height: 16),
          TextButton(onPressed: widget.onCancel, child: const Text('Back')),
        ],
      );
    }
    final said = error;
    final errorText = said == null
        ? null
        : Text(
            said,
            key: const ValueKey('restore-error'),
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          );
    return Centered(
      children: [
        heading(context, 'Restore a backup', fileName),
        ...switch (step) {
          _Restoring.choosing => [
            Text(
              'Choose the backup file PassBundle saved. Its name ends in '
              '.pbvault.',
              style: muted,
            ),
            const SizedBox(height: 16),
            if (errorText != null) ...[errorText, const SizedBox(height: 8)],
            WorkingButton(
              key: const ValueKey('restore-choose'),
              label: 'Choose a file',
              working: working,
              onPressed: choose,
            ),
          ],
          _Restoring.password => [
            SecretCopy(
              child: TextField(
                key: const ValueKey('restore-password'),
                controller: password,
                obscureText: hidden,
                contextMenuBuilder: SecretCopy.menu,
                autofocus: !isPhone,
                enabled: !working,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                onSubmitted: (_) => open(),
                decoration: InputDecoration(
                  labelText: 'Its master password',
                  errorText: said,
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
            const SizedBox(height: 16),
            WorkingButton(
              key: const ValueKey('restore-open'),
              label: 'Open',
              working: working,
              onPressed: open,
            ),
          ],
          _Restoring.shown => shown(context, muted, errorText),
        },
        const SizedBox(height: 8),
        TextButton(
          key: const ValueKey('restore-cancel'),
          onPressed: working ? null : widget.onCancel,
          child: const Text('Cancel'),
        ),
      ],
    );
  }

  /// What the backup is, and what can be done with it.
  List<Widget> shown(BuildContext context, TextStyle muted, Widget? errorText) {
    final items = _count((opened['items'] as num? ?? 0).toInt());
    final attachments = (opened['attachments'] as num? ?? 0).toInt();
    final missing = (opened['missing'] as num? ?? 0).toInt();
    final here = (opened['here'] as Map?)?.cast<String, dynamic>();
    final name = vaultName(opened['name'] as String?);
    return [
      Text(
        name,
        key: const ValueKey('restore-name'),
        style: Theme.of(context).textTheme.titleMedium,
      ),
      const SizedBox(height: 4),
      Text(
        here == null ? items : 'This backup: $items',
        key: const ValueKey('restore-items'),
        style: muted,
      ),
      if (missing > 0) ...[
        const SizedBox(height: 4),
        Text(
          '$missing of its $attachments '
          '${attachments == 1 ? 'attachment' : 'attachments'} '
          '${missing == 1 ? 'is' : 'are'} missing.',
          style: muted,
        ),
      ],
      // A file this device has never seen: the design's warning, word for
      // word, from the core.
      if (opened['warning'] case final String warning) ...[
        const SizedBox(height: 12),
        Text(
          warning,
          key: const ValueKey('restore-warning'),
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
      ],
      const SizedBox(height: 16),
      if (here == null) ...[
        if (errorText != null) ...[errorText, const SizedBox(height: 8)],
        WorkingButton(
          key: const ValueKey('restore-own'),
          label: 'Restore',
          working: working,
          onPressed: restore,
        ),
      ] else
        ...beside(context, muted, here, errorText),
    ];
  }

  /// A vault here is a copy of it: both, with their counts and how many
  /// saves apart, and "Replace" where the core allows it, else its words.
  /// Replacing keeps the vault here in its folder, under a name that says
  /// when, whatever its master password (D45); under another one, the
  /// vault then opens with the backup's, and its PIN and biometrics go.
  /// There's no "Keep both".
  List<Widget> beside(
    BuildContext context,
    TextStyle muted,
    Map<String, dynamic> here,
    Widget? errorText,
  ) {
    final id = here['id'] as String;
    final entry = this.here ?? AccountEntry({'id': id, 'local': true});
    final counted = here['items'] as num?;
    final apart = (here['savesApart'] as num? ?? 0).toInt();
    String saves(int n) => n == 1 ? '1 more save' : '$n more saves';
    return [
      Text('This vault is on this device already.', style: muted),
      const SizedBox(height: 4),
      Text(
        'On this device, ${entry.label}: '
        '${counted == null ? 'its items can\'t be counted while it\'s locked' : _count(counted.toInt())}',
        key: const ValueKey('restore-here'),
        style: muted,
      ),
      const SizedBox(height: 4),
      Text(
        apart > 0
            ? 'The vault on this device has ${saves(apart)} than this backup.'
            : apart < 0
            ? 'This backup has ${saves(-apart)} than the vault on this device.'
            : 'They\'re the same save.',
        key: const ValueKey('restore-apart'),
        style: muted,
      ),
      const SizedBox(height: 16),
      if (here['mayReplace'] == true) ...[
        Text(
          replaceKeeps,
          key: const ValueKey('restore-replace-keeps'),
          style: muted,
        ),
        if (here['otherPassword'] == true) ...[
          const SizedBox(height: 4),
          Text(
            replaceOtherPassword,
            key: const ValueKey('restore-other-password'),
            style: muted,
          ),
        ],
        const SizedBox(height: 8),
        if (errorText != null) ...[errorText, const SizedBox(height: 8)],
        WorkingButton(
          key: const ValueKey('restore-replace'),
          label: 'Replace',
          working: working,
          onPressed: () => restore(id),
        ),
      ] else
        // Why not, in the core's words, in its place.
        Text(
          here['why'] as String? ?? '',
          key: const ValueKey('restore-why'),
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
    ];
  }

  /// The vault here, as the account menu lists it (its name): read once,
  /// as it's shown, never while a call has the core.
  AccountEntry? listedHere(String id) {
    for (final a in (core.accounts()['accounts'] as List? ?? const [])) {
      if (a is Map && a['id'] == id) {
        return AccountEntry(Map<String, dynamic>.from(a));
      }
    }
    return null;
  }
}

/// "1 item", "12 items".
String _count(int n) => n == 1 ? '1 item' : '$n items';

/// Above "Replace" (D45): what it keeps.
const replaceKeeps =
    'Replacing keeps the vault that\'s on this device now, in its folder, as '
    'a file named for when it was replaced. Only deleting this vault deletes '
    'that file.';

/// Above "Replace", for a backup with another master password than the
/// vault here (D45).
const replaceOtherPassword =
    'This backup has another master password than the vault on this device. '
    'Once it\'s replaced, the vault opens with this backup\'s master '
    'password, and a PIN or biometrics set up for it is turned off, as after '
    'a new master password.';

/// A new master password for the local vault [id], called [name] (DESIGN.md
/// in the meta repo, "The screens (piece 7)", "A local vault's Settings"):
/// the design's sentence first, then the current one typed again (never a
/// PIN), the new one twice with the core's checks as it's typed and
/// "Suggest one"; the core sets it (`pb_local_new_password`, each as
/// bytes). Then a backup is offered.
Future<void> changeMasterPassword(
  BuildContext context, {
  required String id,
  required String? name,
}) => showDialog<void>(
  context: context,
  barrierDismissible: false,
  builder: (_) => _NewPasswordDialog(id: id, name: name),
);

/// What changing the master password says first, word for word.
const oldBackupsSentence =
    'Backups you\'ve already made still open with the old password. Make a '
    'new one and delete them.';

class _NewPasswordDialog extends StatefulWidget {
  const _NewPasswordDialog({required this.id, required this.name});

  final String id;
  final String? name;

  @override
  State<_NewPasswordDialog> createState() => _NewPasswordDialogState();
}

class _NewPasswordDialogState extends State<_NewPasswordDialog> {
  final core = Core();
  final current = TextEditingController();
  final password = TextEditingController();
  final again = TextEditingController();
  bool hidden = true;
  bool working = false;

  /// The core's words: about the current one, the new one ("password" or
  /// "again"), or anything else.
  String? currentError;
  String? problem;
  String? problemField;
  String? error;

  /// Changed: what's said, and what saving a backup then said.
  String? done;
  String? backupNote;

  /// What a new master password turned off (piece 8), offered again: the
  /// PIN's status before ([pinWas], for its sheet), and biometrics' name
  /// where they were on ([methodWas]). What turning one on again said.
  Map<String, dynamic>? pinWas;
  String? methodWas;
  bool pinAgain = false;
  bool biometricAgain = false;
  String? againNote;

  @override
  void dispose() {
    for (final field in [current, password, again]) {
      field.clear();
      field.dispose();
    }
    super.dispose();
  }

  /// The core's checks as it's typed, as making a vault has them.
  void check() {
    final typed = password.text;
    if (typed.isEmpty) {
      setState(() => problem = problemField = null);
      return;
    }
    final answer = core.localCheckPassword(
      typed,
      again.text.isEmpty ? typed : again.text,
    );
    setState(() {
      problem = answer.ok ? null : answer.error;
      problemField = answer.ok ? null : answer.body['field'] as String?;
    });
  }

  void suggest() {
    final suggested = core.localSuggest();
    password.text = suggested;
    again.text = suggested;
    setState(() => hidden = false);
    check();
  }

  bool get mayChange =>
      current.text.isNotEmpty &&
      password.text.isNotEmpty &&
      again.text.isNotEmpty;

  Future<void> change() async {
    if (working || !mayChange) return;
    final typed = password.text;
    final checked = core.localCheckPassword(typed, again.text);
    if (!checked.ok) {
      setState(() {
        problem = checked.error;
        problemField = checked.body['field'] as String?;
      });
      return;
    }
    final now = current.text;
    current.clear();
    setState(() {
      working = true;
      currentError = error = null;
    });
    // What's on now: a new master password turns both off.
    final pinNow = await Core.pinStatus(widget.id);
    final biometricNow = await Core.biometricStatus(widget.id);
    final answer = await whileBusy(
      () => Core.localNewPassword(widget.id, now, typed),
    );
    if (!mounted) return;
    if (!answer.ok && answer.body['notConfirmed'] != true) {
      setState(() {
        working = false;
        final words =
            answer.error ?? 'PassBundle couldn\'t change the master password.';
        // A wrong current one goes under its field.
        if (answer.body['tries'] != null) {
          currentError = words;
        } else {
          error = words;
        }
      });
      return;
    }
    password.clear();
    again.clear();
    final old = (answer.body['oldCopies'] as num? ?? 0).toInt();
    setState(() {
      if (pinNow['status'] == 'on') pinWas = pinNow;
      if (biometricNow['status'] == 'setUp') {
        methodWas = biometricNow['method'] as String?;
      }
      working = false;
      done = answer.ok
          ? [
              'Changed the master password.',
              if (old == 1)
                '1 earlier copy of this vault on this device still opens with the old master password, and PassBundle couldn\'t delete it.'
              else if (old > 1)
                '$old earlier copies of this vault on this device still open with the old master password, and PassBundle couldn\'t delete them.',
            ].join(' ')
          // In use, though the disk didn't confirm it: the core's words.
          : answer.error;
    });
  }

  Future<void> backUp() async {
    setState(() => working = true);
    final said = await saveBackup(widget.id, widget.name);
    if (!mounted) return;
    setState(() {
      working = false;
      backupNote = said;
    });
  }

  /// What the new master password turned off, in one sentence.
  String? get turnedOff {
    final off = [
      if (pinWas != null) 'a PIN',
      ?methodWas,
    ];
    if (off.isEmpty) return null;
    final what = off.length == 1 ? off.single : '${off[0]} and with ${off[1]}';
    final it = off.length == 1 ? 'it' : 'they';
    return 'Unlocking with $what is off now, since $it opened the old master password.';
  }

  /// "Set a PIN" again: its sheet, with the new master password.
  Future<void> setPinAgain() async {
    final status = pinWas;
    if (status == null) return;
    final set = await setUpPin(context, status);
    if (!mounted) return;
    setState(() {
      pinAgain = set;
      if (set) againNote = 'Unlocking with a PIN is on.';
    });
  }

  /// "Turn on" biometrics again: the device asks first.
  Future<void> biometricOnAgain() async {
    final method = methodWas;
    if (method == null) return;
    setState(() => working = true);
    final answer = await turnOnBiometric();
    if (!mounted) return;
    setState(() {
      working = false;
      biometricAgain = answer.ok && answer.body['on'] == true;
      againNote = biometricAgain
          ? 'Unlocking with $method is on.'
          : answer.ok
          ? 'It wasn\'t turned on: $method was canceled.'
          : answer.error;
    });
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    if (done case final said?) {
      return AlertDialog(
        title: const Text('Change master password'),
        content: SizedBox(
          width: 420,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(said, key: const ValueKey('new-password-done')),
              const SizedBox(height: 8),
              Text(oldBackupsSentence, style: muted),
              if (backupNote case final note?) ...[
                const SizedBox(height: 8),
                Text(note, key: const ValueKey('new-password-backup'), style: muted),
              ],
              // What it turned off, offered again (piece 8).
              if (turnedOff case final off?) ...[
                const SizedBox(height: 8),
                Text(off, key: const ValueKey('new-password-turned-off'), style: muted),
              ],
              if (againNote case final note?) ...[
                const SizedBox(height: 8),
                Text(note, key: const ValueKey('new-password-again-note'), style: muted),
              ],
            ],
          ),
        ),
        actions: [
          if (pinWas != null && !pinAgain)
            TextButton(
              key: const ValueKey('new-password-pin-again'),
              onPressed: working ? null : setPinAgain,
              child: const Text('Set a PIN'),
            ),
          if (methodWas case final method? when !biometricAgain)
            TextButton(
              key: const ValueKey('new-password-biometric-again'),
              onPressed: working ? null : biometricOnAgain,
              child: Text('Turn on $method'),
            ),
          TextButton(
            key: const ValueKey('new-password-save-backup'),
            onPressed: working ? null : backUp,
            child: const Text('Save a backup'),
          ),
          FilledButton(
            onPressed: working ? null : () => Navigator.pop(context),
            child: const Text('Done'),
          ),
        ],
      );
    }
    InputDecoration secret(String label, {String? errorText}) =>
        InputDecoration(
          labelText: label,
          errorText: errorText,
          errorMaxLines: 4,
          suffixIcon: IconButton(
            tooltip: hidden ? 'Show' : 'Hide',
            icon: Icon(
              hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
            ),
            onPressed: () => setState(() => hidden = !hidden),
          ),
        );
    Widget field(
      String key,
      TextEditingController controller,
      InputDecoration decoration, {
      bool checks = false,
    }) => SecretCopy(
      child: TextField(
        key: ValueKey(key),
        controller: controller,
        obscureText: hidden,
        contextMenuBuilder: SecretCopy.menu,
        enabled: !working,
        enableSuggestions: false,
        autocorrect: false,
        enableIMEPersonalizedLearning: false,
        onChanged: (_) {
          if (checks) {
            check();
          } else {
            setState(() {});
          }
        },
        decoration: decoration,
      ),
    );
    return AlertDialog(
      title: const Text('Change master password'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              // The design's sentence, before any field.
              Text(
                oldBackupsSentence,
                key: const ValueKey('new-password-sentence'),
                style: muted,
              ),
              const SizedBox(height: 12),
              field(
                'current-password',
                current,
                secret('Current master password', errorText: currentError),
              ),
              const SizedBox(height: 16),
              Align(
                alignment: Alignment.centerLeft,
                child: OutlinedButton.icon(
                  key: const ValueKey('new-password-suggest'),
                  onPressed: working ? null : suggest,
                  icon: const Icon(Icons.auto_awesome_outlined, size: 18),
                  label: const Text('Suggest one'),
                ),
              ),
              const SizedBox(height: 12),
              field(
                'new-password',
                password,
                secret(
                  'New master password',
                  errorText: problemField == 'password' ? problem : null,
                ).copyWith(helperText: 'At least 12 characters, and strong'),
                checks: true,
              ),
              const SizedBox(height: 12),
              field(
                'new-password-again',
                again,
                InputDecoration(
                  labelText: 'New master password again',
                  errorText: problemField == 'again' && again.text.isNotEmpty
                      ? problem
                      : null,
                  errorMaxLines: 3,
                ),
                checks: true,
              ),
              if (error case final said?) ...[
                const SizedBox(height: 12),
                Text(
                  said,
                  key: const ValueKey('new-password-error'),
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: working ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const ValueKey('new-password-change'),
          onPressed: mayChange && !working ? change : null,
          child: const Text('Change'),
        ),
      ],
    );
  }
}
