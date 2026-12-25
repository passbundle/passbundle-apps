// Settings, "Getting back in", for an account (DESIGN.md in the meta repo,
// "Getting back into a personal account", its first part: "Strict: no way
// back (D54)" ("In Settings", "Turning it on is immediate", "Turning it off
// takes 7 days", "Only a passkey or security key", "Businesses"), "The
// recovery code (D47.1)" ("In Settings", "Both offer a key change"),
// "Waits", "Notices and Cancel" ("Settings, 'Getting back in', lists them as
// well", "After a Cancel, the fix for what it shows"), "A server that sends
// no email (R5, decided)", and "Settled in the web build": the key change is
// the web vault's, a sheet shown and not saved says so). The words are the
// design's, in their forms without helpers, and the web vault's page's where
// it gives none (passbundle-clients, apps/web/src/app/keykeeper/
// getting-back-in/). The page shows the Settings object the core answered
// (core/src/app/personal.rs), never a guess: raising a wait takes effect at
// once and lowering one after the old wait, as the server says. A session
// that didn't sign in with the master password or single sign-on gets the
// server's sentence and nothing else.
//
// Every change asks for the master password in a dialog of its own (never a
// PIN or biometrics), which the core checks against the open vault before
// anything is sent, and shows the core's refusal in that dialog. A new
// recovery code's sheet (recovery_sheet.dart) comes before it's saved:
// leaving it drops it, and a save that fails after it says whether the old
// sheet still works (the web build's review, RW-R1). "Change my encryption
// key too" opens the web vault's key change once the change here is saved;
// ticked before a new code, no sheet is made here, since the key change
// makes the one new sheet (RW-R9). Ticking "Only a passkey or security key"
// opens the web vault's page too: the apps don't use passkeys for this (R7).
// Below them, what's waiting to get into the account, each with Cancel, and
// after a Cancel the fix for what it shows; a new master password this
// device set waiting to take effect says so in its own words ("A device that
// still unlocks (D47.5)", unlocked_reset.dart). Then what ended in the last
// 7 days, as the web vault's page lists it, in the words of the lines over
// the vault (recovery_notices.dart), with This wasn't me and Make a new
// recovery code where they apply. A page on a phone, a dialog on a
// computer, as Settings itself is.
import 'dart:async';

import 'package:flutter/material.dart';

import 'account_password.dart';
import 'core.dart';
import 'getting_back.dart'
    show neitherCodeWorks, newSheetNotSaved, recoveryDate, waitEnds;
import 'recovery_notices.dart'
    show NoticeAccount, RecoveryLine, answerNotMe, lineWords, recoveryNotices;
import 'recovery_sheet.dart';
import 'secret_copy.dart';
import 'sign_in_history.dart';
import 'sign_in_requests.dart' show LocationCredit;
import 'theme.dart';
import 'unlocked_reset.dart' show setOnThisDevice;
import 'vault.dart' show isWide;
import 'widgets.dart';

/// The web vault's page with its key change ("Rotate key"), after the
/// server's address.
const keyChangePath = '/#/settings/security/security-keys';

/// The web vault's own "Getting back in", where "Only a passkey or security
/// key" is ticked with one.
const gettingBackInPath = '/#/settings/security/getting-back-in';

// The page's sentences, word for word.
const _keyOffer =
    "Your old sheet still opens your vault's current key from any copy of "
    'our data made before today. If someone may have seen it, change your '
    'encryption key too.';
const _keyTick = 'Change my encryption key too';
const _keyChangeMakesIt =
    "The web vault's key change makes your new recovery code, so none is "
    'made here.';
const _oldStops = 'The old one stops working once the new one is saved.';
const _codeOff =
    'Without a recovery code, a forgotten master password can only be '
    'recovered from a device that still unlocks, or not at all.';
const _noWait =
    'With no wait, someone with your recovery code and your email gets in '
    'at once, and so does anyone who can unlock one of your devices with its '
    'PIN or Windows Hello, and a fingerprint key added to a device works at '
    'once. You hear about it after.';
const _shortWait =
    'With less than 7 days, someone with your master password and your '
    'email gets past your second step that soon.';
const _waitsRule =
    'Raising a wait takes effect at once. Lowering one takes effect only '
    'after the old wait has passed.';
const _noEmail =
    "This server can't send email, so these ways back aren't available "
    'here. Use your recovery code, or ask whoever runs this server to set up '
    'email.';
const _strict =
    'With Strict, nobody can get you back in: not us, not a recovery code. '
    'If you forget your master password, your vault is gone for good.';
const _strictWarning =
    'With Strict, forgetting your master password means losing everything '
    'in your vault.';
const _strictNoCode =
    "No recovery code is made. Keep your master password somewhere you'll "
    'always find it.';
const _strictTick = 'I understand nobody can get me back in';
const _legacyContact =
    'A legacy contact you named can still take over your account after '
    'their wait.';
const _organizationResets =
    'Your organization can still reset your master password.';

/// The same, for someone the organization hasn't let in yet.
String _organizationWill(String name) =>
    'Once ${name.isEmpty ? 'your organization' : name} lets you in, it can '
    'reset your master password.';

/// And for a company's only owner, whose master password nobody there could
/// reset.
String _onlyOwner(String name) =>
    "${name.isEmpty ? 'Your organization' : name}'s account recovery covers "
    'everyone but you, its only owner.';
const _passkeyOnly = 'Only a passkey or security key';
const _passkeyHint =
    'Add a second passkey or security key, in case you lose one. With this '
    'on, nothing else gets you past this step.';
const _passkeyInWebVault =
    'The web vault opened in your browser. Tick it there, with your passkey '
    'or security key.';

/// Said in place of Cancel for a request an organization's policy started.
const policyStarted =
    "Your organization's policy started this, so it can't be canceled.";
const _maybeSaved =
    "PassBundle couldn't tell whether your new recovery code was saved. "
    'Keep both sheets until you can check here.';
const _couldntOpen = "Couldn't open the web vault.";

/// The waits offered, in hours, by what they're called.
const _waits = {
  0: 'None',
  1: '1 hour',
  24: '24 hours',
  72: '3 days',
  168: '7 days',
  336: '14 days',
  720: '30 days',
  2160: '90 days',
};

/// A wait as the page says it: one it offers, or one set some other way
/// ("5 hours").
String _waitName(int hours) => _waits[hours] ?? '$hours hours';

/// A wait in effect, with a lowering on its way after it: "3 days, then
/// none from December 18".
String waitWords(Map<String, dynamic> wait) {
  final now = _waitName(wait['hours'] as int);
  final lowered = wait['lowered'] as Map<String, dynamic>?;
  final from = DateTime.tryParse(lowered?['takesEffect'] as String? ?? '');
  if (lowered == null || from == null) return now;
  final next = lowered['hours'] as int;
  final then = next == 0 ? 'none' : _waitName(next);
  return '$now, then $then from ${recoveryDate(from)}';
}

/// "December 18 at 10:41" for a date the server gave, or null.
String? _when(BuildContext context, Object? iso) {
  final at = iso is String ? DateTime.tryParse(iso) : null;
  return at == null ? null : waitEnds(context, at);
}

/// A request waiting, in the design's words for its kind (the web build's
/// where the design gives none): "Someone is getting back into your
/// account with your recovery code.", a delete's "Your account will be
/// deleted on December 22 at 10:41, after a request by email link.", or
/// Strict's turning off, with "If that wasn't you, cancel it." where it can
/// be canceled. Here and over the vault (recovery_notices.dart).
String waitingLead(BuildContext context, Map<String, dynamic> r) {
  final mayCancel = r['mayCancel'] == true;
  final ends = _when(context, r['endsAt']) ?? '${r['endsAt']}';
  return switch (r['kind']) {
    'code' =>
      'Someone is getting back into your account with your recovery code.',
    'second-step' =>
      'Someone is getting back into your account after losing their '
          'second step.',
    // This device's own reset, in its own words (unlocked_reset.dart).
    'pin-reset' when r['thisDevice'] == true => setOnThisDevice(ends),
    'pin-reset' =>
      'Someone is getting back into your account from an unlocked app on '
          '${r['device'] ?? 'an unknown device'}.',
    'strict-off' =>
      mayCancel
          ? 'Strict turns off on $ends. If that wasn\'t you, cancel it.'
          : 'Strict turns off on $ends.',
    'passkey-only-off' =>
      mayCancel
          ? 'Only a passkey or security key turns off on $ends. If that '
                'wasn\'t you, cancel it.'
          : 'Only a passkey or security key turns off on $ends.',
    'delete' =>
      'Your account will be deleted on $ends, after a request by email link.',
    _ => 'Someone is getting back into your account.',
  };
}

/// The device a request waiting came from: a delete by the emailed link
/// has none, and one a policy started names none either.
String? waitingDevice(Map<String, dynamic> r) =>
    r['device'] as String? ??
    (r['kind'] == 'delete' || r['mayCancel'] != true
        ? null
        : 'An unknown device');

/// Where a request or a sign-in came from: "Berlin, Germany
/// (203.0.113.7)", the place alone, or the address alone; null when
/// neither is known.
String? placeWords(Object? location, Object? address) {
  final place = location is String && location.isNotEmpty ? location : null;
  final ip = address is String && address.isNotEmpty ? address : null;
  if (place == null) return ip;
  return ip == null ? place : '$place ($ip)';
}

/// Opens "Getting back in" for the account [account] ([email] on [server],
/// whose web vault opens for the key change and the passkey tick): a page
/// on a phone, a dialog on a computer, as Settings is.
Future<void> openGettingBackIn(
  BuildContext context, {
  required String account,
  required String email,
  required String server,
}) {
  final wide = isWide(context);
  final page = GettingBackInPage(
    account: account,
    email: email,
    server: server,
    asDialog: wide,
  );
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
        constraints: const BoxConstraints(maxWidth: 560, maxHeight: 760),
        child: page,
      ),
    ),
  );
}

/// The page [openGettingBackIn] shows.
class GettingBackInPage extends StatefulWidget {
  const GettingBackInPage({
    super.key,
    required this.account,
    required this.email,
    required this.server,
    this.asDialog = false,
  });

  final String account, email, server;

  /// In a dialog, with Close, rather than a page with its top bar.
  final bool asDialog;

  @override
  State<GettingBackInPage> createState() => _GettingBackInPageState();
}

class _GettingBackInPageState extends State<GettingBackInPage> {
  /// The server's Settings object, as the core answered it last.
  Map<String, dynamic>? settings;

  /// What Strict's switch says besides, from the first answer (a change's
  /// answer doesn't carry them).
  bool organizationRecovery = false, legacyTakeover = false;
  String? waitingFor;
  List<String> onlyOwnerOf = const [];

  /// Why the page couldn't be read: all it shows then. [offline] adds "Try
  /// again".
  String? refusal;
  bool offline = false;

  /// What's waiting, and whose places they are; null when the list
  /// couldn't be read, which leaves its group out, as the web vault does.
  List<Map<String, dynamic>>? waiting;
  Map<String, dynamic>? locationSource;

  /// What ended in the last 7 days, as the same list has it (`recent`),
  /// newest first.
  List<Map<String, dynamic>>? recent;

  /// Reading the page, making a change, or reading what's waiting again:
  /// the bar under the title shows.
  bool loading = true, working = false, listing = false;

  /// What a change said where it happened: under the recovery code, under
  /// Strict, or under what's waiting.
  String? codeSaid, strictSaid, waitingSaid;

  /// "Only a passkey or security key" sent the person to the web vault.
  String? passkeyNote;

  /// A new sheet is shown and not saved yet: if the page goes meanwhile
  /// (the account locked or switched), the core drops it.
  bool sheetOpen = false;

  String get account => widget.account;
  Map<String, dynamic> get strict =>
      settings!['strict'] as Map<String, dynamic>;
  bool get sendsEmail => settings?['sendsEmail'] != false;

  @override
  void initState() {
    super.initState();
    load();
  }

  @override
  void dispose() {
    if (sheetOpen) unawaited(Core.recoveryNewCodeDrop(account));
    super.dispose();
  }

  /// The settings, then what's waiting.
  Future<void> load() async {
    if (!loading) setState(() => loading = true);
    final answer = await whileBusy(() => Core.recoverySettings(account));
    if (!mounted) return;
    setState(() {
      loading = false;
      if (!answer.ok) {
        refusal =
            answer.error ??
            'PassBundle couldn\'t read how you get back in. Try again.';
        offline = answer.offline;
        return;
      }
      refusal = null;
      settings = answer.body;
      organizationRecovery = answer.body['organizationRecovery'] == true;
      waitingFor = answer.body['waitingFor'] as String?;
      onlyOwnerOf = (answer.body['onlyOwnerOf'] as List).cast<String>();
      legacyTakeover = answer.body['legacyTakeover'] == true;
    });
    if (answer.ok) await loadWaiting();
  }

  Future<void> loadWaiting() async {
    setState(() => listing = true);
    final answer = await whileBusy(() => Core.recoveryWaiting(account));
    if (!mounted) return;
    setState(() {
      listing = false;
      waiting = answer.ok
          ? (answer.body['data'] as List).cast<Map<String, dynamic>>()
          : null;
      recent = answer.ok
          ? ((answer.body['recent'] as List? ?? const [])
                .cast<Map<String, dynamic>>()
                .toList()
              ..sort((x, y) => '${y['at']}'.compareTo('${x['at']}')))
          : null;
      locationSource = answer.ok
          ? answer.body['locationSource'] as Map<String, dynamic>?
          : null;
    });
  }

  /// A change the server saved: its Settings object, and what's waiting
  /// now, since a change can cancel requests.
  Future<void> applied(Answer answer) async {
    setState(() => settings = answer.body);
    await loadWaiting();
  }

  /// The web vault at [path], in the browser: true if it opened.
  Future<bool> openWebVault(String path) =>
      Core.openWebsite('${widget.server}$path');

  /// The master password, in a dialog of its own, for a change [send]
  /// makes with it: what the server answered, and whether "Change my
  /// encryption key too" was ticked; null if left.
  Future<_Changed?> askPassword({
    required String title,
    required String confirm,
    required Future<Answer> Function(String password) send,
    List<String> lines = const [],
    String? warning,
    bool understand = false,
    bool keyOffer = false,
    bool keyChangeInstead = false,
    bool danger = false,
    Future<void> Function()? leftAfter,
  }) => showDialog<_Changed>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _PasswordDialog(
      title: title,
      confirm: confirm,
      send: send,
      lines: lines,
      warning: warning,
      understand: understand,
      keyOffer: keyOffer,
      keyChangeInstead: keyChangeInstead,
      danger: danger,
      leftAfter: leftAfter,
    ),
  );

  /// "Make a new recovery code" ("Make a recovery code" with none): the
  /// master password, the sheet with its two words back, then the save.
  /// Replacing one offers the key change, which, ticked, makes the one new
  /// sheet in the web vault instead.
  Future<void> makeCode() async {
    final replacing = settings?['code'] != null;
    setState(() => codeSaid = null);
    final made = await askPassword(
      title: replacing ? 'Make a new recovery code' : 'Make a recovery code',
      confirm: 'Continue',
      lines: [if (replacing) _oldStops],
      keyOffer: replacing,
      keyChangeInstead: true,
      send: (typed) => Core.recoveryNewCode(account, typed),
      // A sheet made as the page went: nothing will show it.
      leftAfter: () => Core.recoveryNewCodeDrop(account).then((_) {}),
    );
    if (made == null || !mounted) return;
    if (made.rotate) {
      if (!await openWebVault(keyChangePath) && mounted) {
        setState(() => codeSaid = _couldntOpen);
      }
      return;
    }
    await showSheet(made.answer!);
  }

  /// The new code's sheet, on a page of its own, until its two words check
  /// out and it's saved, or it's left, which drops it.
  Future<void> showSheet(Answer words) async {
    final sheet = GlobalKey<RecoverySheetPageState>();
    Answer? saved;
    sheetOpen = true;
    try {
      await Navigator.of(context).push<void>(
        MaterialPageRoute(
          builder: (context) => PopScope(
            canPop: false,
            // Android's Back, as the page's own.
            onPopInvokedWithResult: (popped, _) {
              if (!popped) sheet.currentState?.back();
            },
            child: RecoverySheetPage(
              key: sheet,
              words: () async => words,
              email: widget.email,
              server: widget.server,
              sendsEmail: sendsEmail,
              onBack: () => Navigator.of(context).pop(),
              onCancel: () async => Navigator.of(context).pop(),
              onChecked: () async {
                saved = await whileBusy(
                  () => Core.recoveryNewCodeSave(account),
                );
                if (context.mounted) Navigator.of(context).pop();
              },
            ),
          ),
        ),
      );
    } finally {
      words.body.remove('words');
      sheetOpen = false;
      if (saved == null) await Core.recoveryNewCodeDrop(account);
    }
    final result = saved;
    if (!mounted || result == null) return;
    if (result.ok) {
      await applied(result);
      return;
    }
    // The sheet was shown before the server had it (RW-R1): a gateway's
    // answer may have come after it was saved (RA-R1), and Strict turned on
    // elsewhere deleted the old code too (RA-R2).
    setState(() {
      codeSaid = [
        ?result.error,
        result.body['unknown'] == true
            ? _maybeSaved
            : result.body['codeGone'] == true
            ? neitherCodeWorks
            : newSheetNotSaved,
      ].join(' ');
    });
  }

  /// "Turn off the recovery code", with the key change offered.
  Future<void> turnOffCode() async {
    setState(() => codeSaid = null);
    final done = await askPassword(
      title: 'Turn off the recovery code?',
      confirm: 'Turn off the recovery code',
      lines: [_codeOff],
      keyOffer: true,
      danger: true,
      send: (typed) => Core.recoveryCodeOff(account, typed),
    );
    if (done == null || !mounted) return;
    await applied(done.answer!);
    if (done.rotate && !await openWebVault(keyChangePath) && mounted) {
      setState(() => codeSaid = _couldntOpen);
    }
  }

  /// One of the two waits: the choices, then the master password, with the
  /// design's warning first where the choice needs it.
  Future<void> chooseWait({required bool code}) async {
    final name = code ? 'Recovery code wait' : 'Lost second step wait';
    final wait =
        (settings!['waits'] as Map)[code ? 'code' : 'secondStep']
            as Map<String, dynamic>;
    final hours = wait['hours'] as int;
    final lowered = (wait['lowered'] as Map?)?['hours'] as int?;
    final going = lowered ?? hours;
    // The one it's going to is marked: choosing the one in effect while a
    // lowering is on its way calls the lowering off. One set some other way
    // is offered as it is.
    final chosen = await chooseOne<int>(
      context,
      title: name,
      selected: going,
      choices: [
        for (final h in {..._waits.keys, hours, ?lowered}.toList()..sort())
          (h, _waitName(h)),
      ],
    );
    if (chosen == null || chosen == going || !mounted) return;
    final done = await askPassword(
      title: '$name: ${_waitName(chosen)}',
      confirm: 'Save',
      warning: code
          ? (chosen == 0 ? _noWait : null)
          : (chosen < 168 ? _shortWait : null),
      send: (typed) => Core.recoverySetWaits(
        account,
        typed,
        code ? chosen : -1,
        code ? -1 : chosen,
      ),
    );
    if (done != null && mounted) await applied(done.answer!);
  }

  /// Strict's switch: on at once, with the sign-up step's warning and its
  /// tick, then the key change offered; off after 7 days.
  Future<void> turnStrict(bool on) async {
    setState(() => strictSaid = null);
    if (on) {
      final done = await askPassword(
        title: 'Strict: no way back',
        confirm: 'Turn on Strict',
        warning: _strictWarning,
        lines: [_strictNoCode],
        understand: true,
        keyOffer: true,
        danger: true,
        send: (typed) => Core.recoveryStrictOn(account, typed),
      );
      if (done == null || !mounted) return;
      await applied(done.answer!);
      if (done.rotate && !await openWebVault(keyChangePath) && mounted) {
        setState(() => strictSaid = _couldntOpen);
      }
      return;
    }
    final done = await askPassword(
      title: 'Turn off Strict?',
      confirm: 'Turn off Strict',
      lines: [
        sendsEmail
            ? 'Turning Strict off takes 7 days, and every device and your '
                  'email are told first.'
            : 'Turning Strict off takes 7 days, and every device is told '
                  'first.',
      ],
      send: (typed) => Core.recoveryStrictOff(account, typed, false),
    );
    if (done != null && mounted) await applied(done.answer!);
  }

  /// "Only a passkey or security key": ticked in the web vault, with one
  /// (R7); unticked here, after 7 days.
  Future<void> turnPasskeyOnly(bool on) async {
    setState(() => strictSaid = passkeyNote = null);
    if (on) {
      final opened = await openWebVault(gettingBackInPath);
      if (mounted) {
        setState(
          () => passkeyNote = opened ? _passkeyInWebVault : _couldntOpen,
        );
      }
      return;
    }
    final done = await askPassword(
      title: 'Turn off Only a passkey or security key?',
      confirm: 'Turn it off',
      lines: [
        sendsEmail
            ? 'Turning Only a passkey or security key off takes 7 days, and '
                  'every device and your email are told first.'
            : 'Turning Only a passkey or security key off takes 7 days, and '
                  'every device is told first.',
      ],
      send: (typed) => Core.recoveryStrictOff(account, typed, true),
    );
    if (done != null && mounted) await applied(done.answer!);
  }

  /// Cancel, for Strict turning off or a request waiting: the settings and
  /// the list again, then the fix for what it showed, by its kind.
  Future<void> cancel(String id, {required bool listed}) async {
    setState(() {
      working = true;
      strictSaid = waitingSaid = null;
    });
    final answer = await whileBusy(() => Core.recoveryCancel(account, id));
    if (!mounted) return;
    if (!answer.ok) {
      final said = answer.error ?? 'PassBundle couldn\'t cancel it. Try again.';
      setState(() {
        working = false;
        if (listed) {
          waitingSaid = said;
        } else {
          strictSaid = said;
        }
      });
      return;
    }
    final device = answer.body['device'] as String? ?? '';
    final fix = await Core.recoveryAfterCancel(
      answer.body['kind'] as String,
      device,
      answer.body['afterRelease'] == true,
    );
    await load();
    if (!mounted) return;
    setState(() => working = false);
    if (fix.body['sentence'] case final String sentence) {
      await afterCancel(sentence, fix.body['action'] as String?, device);
    }
  }

  /// "Request canceled", with the fix's sentence and its action: a new
  /// recovery code here, Change master password, the sign-in history to
  /// sign the device out, or the web vault's key change.
  Future<void> afterCancel(
    String sentence,
    String? action,
    String device,
  ) async {
    final label = switch (action) {
      'newCode' => 'Make a new recovery code',
      'changePassword' => 'Change master password',
      // Where it goes: the waiting list carries no device identifier, so
      // the device is signed out there, with its own Sign out.
      'signOutDevice' => 'Sign-in history',
      'keyChange' => 'Change encryption key',
      _ => null,
    };
    final go = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        key: const ValueKey('after-cancel'),
        title: const Text('Request canceled'),
        content: Text(sentence),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Close'),
          ),
          if (label != null)
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(label),
            ),
        ],
      ),
    );
    if (go != true || !mounted) return;
    switch (action) {
      case 'newCode':
        await makeCode();
      case 'changePassword':
        await changeAccountPassword(
          context,
          account: account,
          email: widget.email,
        );
      case 'signOutDevice':
        await openSignInHistory(context, account: account);
        if (mounted) await loadWaiting();
      case 'keyChange':
        if (!await openWebVault(keyChangePath) && mounted) {
          setState(() => waitingSaid = _couldntOpen);
        }
    }
  }

  /// A line of what a change said, read out as it shows.
  Widget said(String words, {bool error = true}) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
    child: Semantics(
      liveRegion: true,
      child: Text(
        words,
        style: TextStyle(
          color: error
              ? Theme.of(context).colorScheme.error
              : context.colors.muted,
          height: 1.35,
        ),
      ),
    ),
  );

  /// A plain line in a group.
  Widget line(String words, {Key? key}) => ListTile(
    key: key,
    title: Text(words, style: const TextStyle(fontSize: 14)),
  );

  Widget codeGroup(Map<String, dynamic> page) {
    final code = page['code'] as Map<String, dynamic>?;
    final made = DateTime.tryParse(code?['createdAt'] as String? ?? '');
    return SettingsGroup(
      key: const ValueKey('getting-back-in-code'),
      title: 'Recovery code',
      children: [
        ?(codeSaid == null ? null : said(codeSaid!)),
        if (strict['on'] == true)
          line("With Strict, there's no recovery code.")
        else ...[
          line(
            code == null
                ? 'You have no recovery code.'
                : 'Made ${made == null ? 'on an unknown day' : recoveryDate(made)}',
            key: const ValueKey('getting-back-in-made'),
          ),
          ListTile(
            key: const ValueKey('getting-back-in-make-code'),
            leading: const Icon(Icons.add_rounded),
            title: Text(
              code == null
                  ? 'Make a recovery code'
                  : 'Make a new recovery code',
            ),
            onTap: working ? null : makeCode,
          ),
          if (code != null)
            ListTile(
              key: const ValueKey('getting-back-in-code-off'),
              leading: const Icon(Icons.remove_circle_outline_rounded),
              title: const Text('Turn off the recovery code'),
              onTap: working ? null : turnOffCode,
            ),
        ],
      ],
    );
  }

  Widget waitRow(Map<String, dynamic> wait, {required bool code}) => ListTile(
    key: ValueKey(
      code ? 'getting-back-in-code-wait' : 'getting-back-in-second-wait',
    ),
    title: Text(code ? 'Recovery code wait' : 'Lost second step wait'),
    subtitle: Text(waitWords(wait)),
    trailing: const Icon(Icons.chevron_right_rounded),
    onTap: working ? null : () => chooseWait(code: code),
  );

  Widget waitsGroup(Map<String, dynamic> page) {
    final waits = page['waits'] as Map<String, dynamic>;
    return SettingsGroup(
      title: 'Waits',
      footer: _waitsRule,
      children: [
        waitRow(waits['code'] as Map<String, dynamic>, code: true),
        // Where the lost second step's wait would be, on a server that
        // can't send its email (R5).
        if (sendsEmail)
          waitRow(waits['secondStep'] as Map<String, dynamic>, code: false)
        else
          line(_noEmail, key: const ValueKey('getting-back-in-no-email')),
      ],
    );
  }

  /// Turning off on its way: when, and Cancel, or the organization's
  /// sentence for one its policy started.
  Widget turningOff(Map<String, dynamic> request, String what) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 12, 8, 4),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '$what turns off on '
          '${_when(context, request['endsAt']) ?? request['endsAt']}.',
        ),
        if (request['mayCancel'] == true)
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              onPressed: working
                  ? null
                  : () => cancel(request['id'] as String, listed: false),
              child: const Text('Cancel'),
            ),
          )
        else
          Padding(
            padding: const EdgeInsets.only(top: 4, bottom: 8),
            child: Text(
              policyStarted,
              style: TextStyle(color: context.colors.muted),
            ),
          ),
      ],
    ),
  );

  Widget strictGroup() {
    final on = strict['on'] == true;
    final policy = strict['policy'];
    final organization =
        strict['organization'] as String? ?? 'Your organization';
    final byPolicy = policy == 'on' || policy == 'off';
    final off = strict['turningOff'] as Map<String, dynamic>?;
    final passkeyOff = strict['passkeyOnlyTurningOff'] as Map<String, dynamic>?;
    return SettingsGroup(
      key: const ValueKey('getting-back-in-strict'),
      title: 'Strict',
      children: [
        ?(strictSaid == null ? null : said(strictSaid!)),
        SwitchListTile(
          key: const ValueKey('getting-back-in-strict-switch'),
          value: on,
          onChanged: working || byPolicy || off != null ? null : turnStrict,
          title: const Text('Strict: no way back'),
          subtitle: const Text(_strict),
        ),
        // The two ways in Strict leaves, where they apply, and who has no
        // such way in a company that has it.
        if (legacyTakeover)
          line(_legacyContact, key: const ValueKey('getting-back-in-legacy')),
        if (organizationRecovery)
          line(
            _organizationResets,
            key: const ValueKey('getting-back-in-organization'),
          ),
        if (waitingFor != null)
          line(
            _organizationWill(waitingFor!),
            key: const ValueKey('getting-back-in-waiting-for'),
          ),
        for (final company in onlyOwnerOf) line(_onlyOwner(company)),
        if (byPolicy)
          line(
            policy == 'on'
                ? "$organization's policy keeps Strict on."
                : on
                ? "$organization's policy turns Strict off."
                : "$organization's policy keeps Strict off.",
            key: const ValueKey('getting-back-in-policy'),
          ),
        ?(off == null ? null : turningOff(off, 'Strict')),
        if (on)
          CheckboxListTile(
            key: const ValueKey('getting-back-in-passkey-only'),
            value: strict['passkeyOnly'] == true,
            controlAffinity: ListTileControlAffinity.leading,
            onChanged: working || passkeyOff != null
                ? null
                : (ticked) => turnPasskeyOnly(ticked == true),
            title: const Text(_passkeyOnly),
            subtitle: const Text(_passkeyHint),
          ),
        ?(passkeyOff == null ? null : turningOff(passkeyOff, _passkeyOnly)),
        ?(passkeyNote == null
            ? null
            : said(passkeyNote!, error: passkeyNote == _couldntOpen)),
      ],
    );
  }

  /// One request waiting: its kind in the design's words, the device, the
  /// place with its credit, when it started and when it ends, and Cancel.
  Widget request(Map<String, dynamic> r) {
    final kind = r['kind'] as String?;
    final mayCancel = r['mayCancel'] == true;
    final ends = _when(context, r['endsAt']) ?? '${r['endsAt']}';
    final lead = waitingLead(context, r);
    final device = waitingDevice(r);
    final place = placeWords(r['location'], r['ipAddress']);
    final source = locationSource;
    final started = _when(context, r['startedAt']);
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    return Padding(
      key: ValueKey('getting-back-in-request-${r['id']}'),
      padding: const EdgeInsets.fromLTRB(16, 14, 8, 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(lead, style: const TextStyle(fontWeight: FontWeight.w600)),
          if (device != null) Text(device),
          if (place != null) Text(place),
          if (r['location'] != null && source != null)
            LocationCredit(
              name: source['name'] as String,
              url: source['url'] as String?,
            ),
          if (started != null) Text('Started $started.', style: muted),
          if (r['stage'] == 'released')
            Text(
              "It was opened at that device's request; finishing is still "
              'possible until you cancel.',
              style: muted,
            )
          else if (kind == 'code' ||
              kind == 'second-step' ||
              (kind == 'pin-reset' && r['thisDevice'] != true))
            Text('It opens on $ends.', style: muted),
          if (r['endsTwoStep'] == true)
            Text('When it ends, two-step login is turned off.', style: muted),
          if (mayCancel)
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                onPressed: working
                    ? null
                    : () => cancel(r['id'] as String, listed: true),
                child: const Text('Cancel'),
              ),
            )
          else
            Padding(
              padding: const EdgeInsets.only(top: 4, bottom: 8),
              child: Text(policyStarted, style: muted),
            ),
        ],
      ),
    );
  }

  Widget waitingGroup(List<Map<String, dynamic>> requests) => SettingsGroup(
    key: const ValueKey('getting-back-in-waiting'),
    title: 'Waiting now',
    children: [
      ?(waitingSaid == null ? null : said(waitingSaid!)),
      if (requests.isEmpty) line('Nothing is waiting right now.'),
      for (final r in requests) request(r),
    ],
  );

  /// The account as the lines over the vault name it, for their words and
  /// This wasn't me (recovery_notices.dart).
  NoticeAccount get noticeAccount =>
      NoticeAccount(account, widget.email, widget.server);

  /// "Ended in the last 7 days", as the web build has it: each with the
  /// words its line over the vault has, and its action: This wasn't me
  /// for a recovery another device finished (with Sign-in history), and
  /// Make a new recovery code after a wrong second step. A recovery this
  /// device finished has none.
  Widget recentGroup(List<Map<String, dynamic>> ended) {
    final lines = [
      for (final r in ended) RecoveryLine(noticeAccount, 'ended', r),
    ].where((l) => lineWords(context, l).isNotEmpty).toList();
    return SettingsGroup(
      key: const ValueKey('getting-back-in-recent'),
      title: 'Ended in the last 7 days',
      children: [
        if (lines.isEmpty) line('Nothing ended in the last 7 days.'),
        for (final l in lines) recentItem(l),
      ],
    );
  }

  Widget recentItem(RecoveryLine l) {
    const recoveries = {'code', 'second-step', 'pin-reset', 'helper'};
    // This wasn't me only for a recovery another device finished: never
    // for Strict, or only a passkey, turning off (the recheck's RA2-4).
    final recovered =
        l.what == 'finished' &&
        l.item['thisDevice'] != true &&
        recoveries.contains(l.item['kind']);
    final answers = recovered && l.item['mayAnswer'] != false;
    final small = TextButton.styleFrom(
      visualDensity: VisualDensity.compact,
      padding: const EdgeInsets.symmetric(horizontal: 8),
    );
    return ListTile(
      key: ValueKey('getting-back-in-recent-${l.id}-${l.what}'),
      title: Text(lineWords(context, l), style: const TextStyle(fontSize: 14)),
      subtitle: Wrap(
        spacing: 4,
        children: [
          if (recovered)
            TextButton(
              style: small,
              onPressed: working ? null : () => notMe(l),
              child: const Text("This wasn't me"),
            ),
          if (answers)
            TextButton(
              style: small,
              onPressed: working
                  ? null
                  : () => openSignInHistory(context, account: account),
              child: const Text('Sign-in history'),
            ),
          if (l.what == 'wrong-second-step')
            TextButton(
              style: small,
              onPressed: working ? null : makeCode,
              child: const Text('Make a new recovery code'),
            ),
        ],
      ),
    );
  }

  /// This wasn't me for a recovery another device finished: once it's
  /// answered, its line over the vault is marked shown here, as answering
  /// it there does, so the vault doesn't ask again (the recheck's RA2-4).
  Future<void> notMe(RecoveryLine l) async {
    if (!await answerNotMe(context, noticeAccount, l.item)) return;
    await Core.recoverySeen(account, l.id, 'finished');
    await Core.recoveredNoticeSeen(account, l.id);
    unawaited(recoveryNotices.check());
    if (mounted) await loadWaiting();
  }

  List<Widget> children() {
    final page = settings;
    if (refusal case final words?) {
      return [
        Padding(
          padding: const EdgeInsets.only(top: 16),
          child: Semantics(
            liveRegion: true,
            child: Text(words, key: const ValueKey('getting-back-in-refusal')),
          ),
        ),
        if (offline)
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              onPressed: loading ? null : load,
              child: const Text('Try again'),
            ),
          ),
      ];
    }
    return [
      if (page != null) ...[
        codeGroup(page),
        waitsGroup(page),
        strictGroup(),
        ?(waiting == null ? null : waitingGroup(waiting!)),
        ?(recent == null ? null : recentGroup(recent!)),
      ],
    ];
  }

  @override
  Widget build(BuildContext context) => AccountSettingsFrame(
    title: 'Getting back in',
    asDialog: widget.asDialog,
    working: loading || working || listing,
    // A dialog as tall as what's in it, up to its most.
    list: ListView(
      shrinkWrap: widget.asDialog,
      padding: widget.asDialog
          ? const EdgeInsets.fromLTRB(20, 0, 20, 24)
          : const EdgeInsets.fromLTRB(16, 0, 16, 28),
      children: children(),
    ),
  );
}

/// One of Settings' pages for an account (this one, and the sign-in
/// history): in a dialog with Close on a computer, or a page with its top
/// bar on a phone. While it's working, a bar shows under the title,
/// wherever [list] is scrolled to.
class AccountSettingsFrame extends StatelessWidget {
  const AccountSettingsFrame({
    super.key,
    required this.title,
    required this.asDialog,
    required this.working,
    required this.list,
  });

  final String title;
  final bool asDialog, working;

  /// What's on the page, scrolling under the title.
  final Widget list;

  @override
  Widget build(BuildContext context) {
    final bar = SizedBox(
      height: 4,
      child: working ? const LinearProgressIndicator() : null,
    );
    if (!asDialog) {
      return Scaffold(
        appBar: AppBar(
          title: Text(title),
          bottom: PreferredSize(
            preferredSize: const Size.fromHeight(4),
            child: bar,
          ),
        ),
        body: SafeArea(
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 680),
              child: list,
            ),
          ),
        ),
      );
    }
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(8, 8, 16, 4),
          child: Row(
            children: [
              IconButton(
                tooltip: 'Close',
                icon: const Icon(Icons.close_rounded),
                onPressed: () => Navigator.of(context).maybePop(),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Semantics(
                  header: true,
                  child: Text(
                    title,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                ),
              ),
            ],
          ),
        ),
        bar,
        Flexible(child: list),
      ],
    );
  }
}

/// What a change's dialog answered: the server's Settings object (or the
/// new code's words), and whether the key change was ticked. With
/// "Change my encryption key too" ticked before a new code, nothing was
/// sent, and [answer] is null.
typedef _Changed = ({Answer? answer, bool rotate});

/// The master password for one change, in a dialog of its own: its lines
/// and warning, Strict's tick where it's turned on, the key change offered
/// where the change can leave an old sheet working, and the field, whose
/// refusal it shows under it.
class _PasswordDialog extends StatefulWidget {
  const _PasswordDialog({
    required this.title,
    required this.confirm,
    required this.send,
    required this.lines,
    required this.warning,
    required this.understand,
    required this.keyOffer,
    required this.keyChangeInstead,
    required this.danger,
    required this.leftAfter,
  });

  final String title, confirm;
  final Future<Answer> Function(String password) send;
  final List<String> lines;

  /// Said first, as a warning.
  final String? warning;

  /// "I understand nobody can get me back in", ticked before it's sent.
  final bool understand;

  /// "Change my encryption key too", with its line, off at first.
  final bool keyOffer;

  /// Ticked, the key change takes the place of this change: nothing is
  /// sent, and the web vault opens (a new code, RW-R9).
  final bool keyChangeInstead;

  /// The confirming button is red.
  final bool danger;

  /// The change was made after the dialog went: what undoes what it left.
  final Future<void> Function()? leftAfter;

  @override
  State<_PasswordDialog> createState() => _PasswordDialogState();
}

class _PasswordDialogState extends State<_PasswordDialog> {
  final password = TextEditingController();
  bool hidden = true, working = false, understood = false, rotate = false;
  String? error;

  @override
  void dispose() {
    password.clear();
    password.dispose();
    super.dispose();
  }

  bool get instead => widget.keyChangeInstead && rotate;

  bool get ready =>
      !working &&
      (!widget.understand || understood) &&
      (instead || password.text.isNotEmpty);

  Future<void> submit() async {
    if (!ready) return;
    if (instead) {
      Navigator.pop<_Changed>(context, (answer: null, rotate: true));
      return;
    }
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => widget.send(typed));
    if (!mounted) {
      if (answer.ok) await widget.leftAfter?.call();
      return;
    }
    if (answer.ok) {
      Navigator.pop<_Changed>(context, (answer: answer, rotate: rotate));
      return;
    }
    setState(() {
      working = false;
      error = answer.error ?? 'PassBundle couldn\'t save it. Try again.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    final warning = widget.warning;
    return PopScope(
      canPop: !working,
      child: AlertDialog(
        key: const ValueKey('getting-back-in-dialog'),
        title: Text(widget.title),
        content: SizedBox(
          width: 440,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (warning != null) ...[
                  Text(
                    warning,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                      fontWeight: FontWeight.w600,
                      height: 1.35,
                    ),
                  ),
                  const SizedBox(height: 8),
                ],
                for (final words in widget.lines) ...[
                  Text(words, style: muted),
                  const SizedBox(height: 8),
                ],
                if (widget.understand)
                  CheckboxListTile(
                    key: const ValueKey('getting-back-in-understand'),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: understood,
                    onChanged: working
                        ? null
                        : (ticked) =>
                              setState(() => understood = ticked == true),
                    title: const Text(_strictTick),
                  ),
                if (widget.keyOffer) ...[
                  const SizedBox(height: 4),
                  Text(_keyOffer, style: muted),
                  CheckboxListTile(
                    key: const ValueKey('getting-back-in-key-change'),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: rotate,
                    onChanged: working
                        ? null
                        : (ticked) => setState(() {
                            rotate = ticked == true;
                            if (instead) {
                              password.clear();
                              error = null;
                            }
                          }),
                    title: const Text(_keyTick),
                  ),
                ],
                if (instead)
                  Semantics(
                    liveRegion: true,
                    child: Text(
                      _keyChangeMakesIt,
                      key: const ValueKey(
                        'getting-back-in-key-change-makes-it',
                      ),
                    ),
                  )
                else ...[
                  const SizedBox(height: 8),
                  SecretCopy(
                    child: TextField(
                      key: const ValueKey('getting-back-in-password'),
                      controller: password,
                      obscureText: hidden,
                      contextMenuBuilder: SecretCopy.menu,
                      enabled: !working,
                      autofocus: !isPhone,
                      enableSuggestions: false,
                      autocorrect: false,
                      enableIMEPersonalizedLearning: false,
                      onChanged: (_) => setState(() => error = null),
                      onSubmitted: (_) => submit(),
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
                ],
                if (working) ...[
                  const SizedBox(height: 12),
                  const LinearProgressIndicator(),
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
            key: const ValueKey('getting-back-in-confirm'),
            style: widget.danger && !instead ? dangerButton(context) : null,
            onPressed: ready ? submit : null,
            child: Text(instead ? 'Open the web vault' : widget.confirm),
          ),
        ],
      ),
    );
  }
}
