// What tells the person that someone is getting back into their account,
// over the vault and on the lock screen (DESIGN.md in the meta repo,
// "Getting back into a personal account": "Notices and Cancel", every
// bullet; "After a Cancel, the fix for what it shows"; "Release and
// Cancel"; "Sign-in history and 'This wasn't me'", "This wasn't me" and
// "After a recovery someone else finished"; "A server that sends no email",
// "Turning email off tells everyone it affects"; "Deleting an account", a
// delete's prompt; "Strict", turning it off; "Settled in the web build",
// where the signed-in "This wasn't me" ends with the sessions; and
// "Settled in our apps", which says what asks on each platform). The words
// are the design's, and the web build's where it gives none
// (passbundle-clients, libs/common/src/auth/keykeeper/recovery-waiting.ts).
//
// While a vault is unlocked and the app is on screen, every unlocked
// account's waiting list is asked for every 10 seconds, and right after each
// unlock's sync, before anything else is offered over the vault
// (vault.dart). Each open request that isn't this device's own, and wasn't
// answered "It's me" here, prompts once per unlock, one at a time, naming the
// account when several are signed in: what it is, the device, the place with
// its credit, and when it ends, with Cancel it (Keep my account, for a
// delete) and It's me. Cancel it says the fix for what it shows, with its
// action. It's me is kept on this device by the core, so it never asks
// again here (core/src/app/personal.rs, `Noticed`). What ended lately, a
// recovery another device finished (with This wasn't me), and the server's
// line about email are one line each over the vault, each shown once on
// this device.
//
// Locked, on Windows, Linux, and Android, the app asks every 60 seconds for
// each locked account, with the refresh token the device keeps beside the
// vault, and the lock screen says only "Someone is getting back into your
// account. Unlock to review it." ([LockedRecoveries]). The Mac and the
// iPhone keep no refresh token outside the vault, so nothing is asked there
// while locked. An answer that says the session is over, or that can't
// reach the server, shows nothing and signs nothing out.
import 'dart:async';

import 'package:flutter/material.dart';

import 'account_password.dart';
import 'accounts.dart' show accountsChanged;
import 'core.dart';
import 'getting_back.dart' show recoveryDate, waitEnds;
import 'getting_back_in.dart'
    show
        keyChangePath,
        openGettingBackIn,
        placeWords,
        policyStarted,
        waitingDevice,
        waitingLead;
import 'sign_in_history.dart' show openSignInHistory;
import 'sign_in_requests.dart' show LocationCredit;
import 'unlocked_reset.dart' show mayResetHere, resetFromSettings, resetTitle;
import 'theme.dart';
import 'vault.dart' show showMessage;
import 'widgets.dart';

/// The server's line when it stopped sending email, as the design has it
/// before helpers ship.
const emailStoppedLine =
    'This server stopped sending email, so recovering a lost second step is '
    'off until it does. Your recovery code still works.';

/// The lock screen's line while a request waits on a locked account: no
/// details while locked.
const lockedLine =
    'Someone is getting back into your account. Unlock to review it.';

/// The server's sentence for a recovery the account's sessions ended after
/// (`MayAnswer` false): This wasn't me opens the sign-in history instead.
const sessionsEndedSince =
    'Every device was signed out after this recovery, that one too, so This '
    "wasn't me has nothing left to do here. If a device you don't know is "
    'signed in now, sign it out in Sign-in history.';

const _couldntOpen = "Couldn't open the web vault.";

/// An account the notices are about: its id on this device, its email, and
/// its server, and how the prompt and the lines name it ([label]).
@immutable
class NoticeAccount {
  const NoticeAccount(this.id, this.email, this.server, [String? label])
    : label = label ?? email;

  final String id, email, server;

  /// Its email, with its server's address where another account here has
  /// the same email: "ana@example.test · vault.example.com".
  final String label;
}

/// An open request to get into an account, as its waiting list has it.
class WaitingRequest {
  WaitingRequest(this.account, this.item, this.source);

  final NoticeAccount account;
  final Map<String, dynamic> item;

  /// The waiting list's location database, to credit beside a place.
  final Map<String, dynamic>? source;

  String get id => item['id'] as String;
  String get kind => item['kind'] as String? ?? '';
  bool get mayCancel => item['mayCancel'] == true;

  /// Which request of which account: two accounts can't share one, but the
  /// prompt is per account.
  String get key => '${account.id} $id';
}

/// A line over the vault: a recovery another device finished, as the
/// account's latest sign-in carried it (`recovered`); what ended lately
/// (`ended`, an item of the waiting list's `recent`); or the server's line
/// about email (`emailStopped`).
class RecoveryLine {
  RecoveryLine(this.account, this.kind, [this.item = const {}]);

  final NoticeAccount account;
  final String kind;
  final Map<String, dynamic> item;

  String get id => item['id'] as String? ?? '';
  String get what => kind == 'ended' ? item['what'] as String? ?? '' : kind;
  String get key => '${account.id} $kind $id $what';
}

/// "10:41 AM on December 21" for a date the server gave, as the web build
/// says a moment, in this device's 12- or 24-hour form; null for none.
String? atTime(BuildContext context, Object? iso) {
  final at = iso is String ? DateTime.tryParse(iso) : null;
  if (at == null) return null;
  final time = TimeOfDay.fromDateTime(at.toLocal()).format(context);
  return '$time on ${recoveryDate(at)}';
}

/// A request's title over the vault, by its kind.
String requestTitle(String kind) => switch (kind) {
  'strict-off' => 'Strict is turning off',
  'passkey-only-off' => 'Only a passkey or security key is turning off',
  'delete' => 'Account deletion requested',
  _ => 'Someone is getting back into your account',
};

/// Who or what canceled a request, said after "was canceled".
String _canceledBy(Object? by) {
  if (by is! Map) return '';
  return switch (by['by']) {
    'device' when by['device'] is String => ' by ${by['device']}',
    'device' => ' by one of your devices',
    'email' => ' by an email link',
    'sign-out' => ' when that device was signed out',
    'key-change' => ' when your encryption key changed',
    'password-change' => ' when your master password changed',
    'email-change' => ' when your email address changed',
    'not-me' => " by This wasn't me",
    'no-email' => ' because this server stopped sending email',
    'policy' => " by your organization's policy",
    _ => '',
  };
}

/// A line's sentence.
String lineWords(BuildContext context, RecoveryLine line) {
  final device = line.item['device'] as String? ?? 'an unknown device';
  final at = atTime(context, line.item['at']) ?? 'an unknown time';
  return switch (line.what) {
    'finished' when line.item['kind'] == 'strict-off' => 'Strict is off now.',
    'finished' when line.item['kind'] == 'passkey-only-off' =>
      'Only a passkey or security key is off now.',
    'recovered' ||
    'finished' => 'Your account was recovered on $device at $at.',
    'wrong-second-step' =>
      'Your recovery code was used on $device at $at, but the second step '
          "after it was wrong. If that wasn't you, someone has your recovery "
          'code: make a new one.',
    'canceled' when line.item['kind'] == 'delete' =>
      'A request to delete your account was canceled'
          '${_canceledBy(line.item['canceledBy'])}.',
    'canceled' =>
      'A request to get into your account from $device was canceled'
          '${_canceledBy(line.item['canceledBy'])}.',
    'not-deleted' =>
      "Your account wasn't deleted, because you're an organization's only "
          'owner.',
    'emailStopped' => line.item['notice'] as String? ?? emailStoppedLine,
    _ => '',
  };
}

/// The kinds of request that end with someone back in the account.
const _recoveries = {'code', 'second-step', 'pin-reset', 'helper'};

/// The ended items a line is shown for.
const _endedKinds = {
  'finished',
  'canceled',
  'not-deleted',
  'wrong-second-step',
};

/// The accounts signed in here that aren't local vaults, the one shown
/// first: each with its state. Null while the core is busy: asked on a
/// timer, this turn is skipped rather than waited for.
List<(NoticeAccount, String)>? _accounts() {
  final all = Core().accountsNow();
  return all == null ? null : _accountsOf(all);
}

/// [_accounts], from the core's list of them.
List<(NoticeAccount, String)> _accountsOf(Map<String, dynamic> all) {
  final shown = Core.account;
  final listed = [
    for (final a in (all['accounts'] as List? ?? const []))
      if ((a as Map)['local'] != true && a['id'] is String) a,
  ];
  final emails = [for (final a in listed) a['email']];
  return [
    for (final a in listed)
      (
        NoticeAccount(
          a['id'] as String,
          a['email'] as String? ?? '',
          a['server'] as String? ?? '',
          emails.where((e) => e == a['email']).length > 1
              ? '${a['email']} · '
                    '${Uri.tryParse('${a['server']}')?.authority ?? a['server']}'
              : null,
        ),
        a['state'] as String? ?? '',
      ),
  ]..sort((a, b) => (a.$1.id == shown ? 0 : 1) - (b.$1.id == shown ? 0 : 1));
}

/// What's waiting to get into each unlocked account, and the lines over
/// the vault, asked for every 10 seconds while a vault is open and the app
/// is on screen ([start], [pause], [resume], [stop]). Each request prompts
/// once per unlock ([unprompted]); It's me and each line shown are kept by
/// the core, so they don't come back here.
class RecoveryNotices extends ChangeNotifier {
  static const every = Duration(seconds: 10);

  /// The open requests to prompt for: not this device's own, not answered
  /// "It's me" here.
  List<WaitingRequest> requests = const [];

  /// The lines over the vault, the account shown's first.
  List<RecoveryLine> lines = const [];

  /// More than one account or vault is signed in here: the prompt and the
  /// lines name the account.
  bool several = false;

  /// Each account's requests and lines as its last answer had them: an
  /// account whose list couldn't be read keeps what it had.
  final _requestsOf = <String, List<WaitingRequest>>{};
  final _linesOf = <String, List<RecoveryLine>>{};

  /// What each account's kept sync and latest sign-in said, read once per
  /// unlock: whether the server stopped sending email, and a recovery
  /// another device finished.
  final _emailStopped = <String, bool>{};
  final _recovered = <String, Map<String, dynamic>?>{};

  final _prompted = <String>{};

  /// Lines closed here, until the core's next answer says they were shown.
  final _closed = <String>{};

  Timer? _timer;
  bool _asking = false;
  bool _running = false;
  bool _skipped = false;

  /// Counts each stop: an answer asked for before one is dropped.
  int _session = 0;

  /// The vault opened: asks now, even beside a slow call (it's part of the
  /// unlock: vault.dart waits for it before offering anything), then every
  /// 10 seconds. Done once the first answers are in.
  Future<void> start() {
    if (!_running) busy.addListener(_busyChanged);
    _running = true;
    _timer?.cancel();
    _timer = Timer.periodic(every, (_) => check());
    return check(evenIfBusy: true);
  }

  void _busyChanged() {
    if (!busy.value && _skipped) {
      _skipped = false;
      check();
    }
  }

  /// The app left the screen: stops asking until it's back.
  void pause() {
    _timer?.cancel();
    _timer = null;
  }

  Future<void> resume() {
    if (!_running) return Future.value();
    _timer?.cancel();
    _timer = Timer.periodic(every, (_) => check());
    return check();
  }

  /// The vault closed (it locked, or the screens show another account):
  /// forgets every request and line, and what was prompted for. Nothing is
  /// told: what listened goes with the vault. An answer still on its way is
  /// dropped when it comes.
  void stop() {
    if (_running) busy.removeListener(_busyChanged);
    _running = false;
    _session++;
    _asking = false;
    _skipped = false;
    pause();
    requests = const [];
    lines = const [];
    _requestsOf.clear();
    _linesOf.clear();
    _emailStopped.clear();
    _recovered.clear();
    _prompted.clear();
    _closed.clear();
  }

  /// Asks the core for each unlocked account's waiting list (and, once per
  /// unlock, its flags and its recovered notice). Never beside a slow call
  /// (but the unlock's, [evenIfBusy]), nor twice at once.
  Future<void> check({bool evenIfBusy = false}) async {
    if (!_running || _asking) return;
    if (busy.value && !evenIfBusy) {
      _skipped = true;
      return;
    }
    _asking = true;
    final session = _session;
    bool stale() => !_running || session != _session;
    try {
      var all = _accounts();
      // The unlock's own ask, beside the unlock's sync: asked again after
      // each frame until the core is free, rather than skipped.
      while (all == null && evenIfBusy && !stale()) {
        await WidgetsBinding.instance.endOfFrame;
        all = _accounts();
      }
      if (all == null || stale()) return;
      several = all.length > 1 || Core.locals.isNotEmpty;
      final unlocked = [
        for (final (a, state) in all)
          if (state == 'unlocked') a,
      ];
      for (final a in unlocked) {
        if (!_emailStopped.containsKey(a.id)) {
          final flags = await Core.recoveryFlags(a.id);
          final notice = await Core.recoveredNotice(a.id);
          if (stale()) return;
          _emailStopped[a.id] = flags.body['emailStopped'] == true;
          _recovered[a.id] = notice.ok
              ? notice.body['notice'] as Map<String, dynamic>?
              : null;
        }
        final answer = await Core.recoveryWaiting(a.id);
        if (stale()) return;
        if (!answer.ok) {
          // Offline, or signed out: what it showed stays, and nothing new.
          _linesOf[a.id] = _recoveredLine(a);
          continue;
        }
        _read(a, answer.body);
      }
      final ids = {for (final a in unlocked) a.id};
      _requestsOf.removeWhere((id, _) => !ids.contains(id));
      _linesOf.removeWhere((id, _) => !ids.contains(id));
      final before = _shown;
      requests = [for (final a in unlocked) ...?_requestsOf[a.id]];
      lines = [for (final a in unlocked) ...?_linesOf[a.id]];
      // The vault draws again only when something it shows changed.
      if (_shown != before) notifyListeners();
    } finally {
      if (session == _session) _asking = false;
    }
  }

  /// What the vault shows of these, to tell a change: each request and
  /// line, as listed, and whether accounts are named.
  String get _shown => [
    several,
    for (final r in requests) '${r.key} ${r.item}',
    for (final l in lines) l.key,
  ].join('\n');

  /// The recovered notice's line, while it's there.
  List<RecoveryLine> _recoveredLine(NoticeAccount a) {
    final notice = _recovered[a.id];
    if (notice == null) return [];
    final line = RecoveryLine(a, 'recovered', notice);
    return [if (!_closed.contains(line.key)) line];
  }

  void _read(NoticeAccount a, Map<String, dynamic> list) {
    final source = list['locationSource'] as Map<String, dynamic>?;
    _requestsOf[a.id] = [
      for (final r in (list['data'] as List? ?? const []).cast<Map>())
        if (r['thisDevice'] != true && r['itsMe'] != true && r['id'] is String)
          WaitingRequest(a, Map<String, dynamic>.from(r), source),
    ];
    final recovered = _recovered[a.id];
    final ended = [
      for (final r in (list['recent'] as List? ?? const []).cast<Map>())
        if (_endedKinds.contains(r['what']) &&
            r['shown'] != true &&
            r['thisDevice'] != true &&
            // The recovered notice says it already.
            !(r['what'] == 'finished' && r['id'] == recovered?['id']))
          Map<String, dynamic>.from(r),
    ]..sort((x, y) => '${x['at']}'.compareTo('${y['at']}'));
    final notice = list['notice'] as String?;
    final emailStopped =
        list['emailStoppedShown'] != true &&
        (notice != null || _emailStopped[a.id] == true);
    _linesOf[a.id] = [
      ..._recoveredLine(a),
      for (final r in ended)
        if (!_closed.contains(RecoveryLine(a, 'ended', r).key))
          RecoveryLine(a, 'ended', r),
      if (emailStopped &&
          !_closed.contains(RecoveryLine(a, 'emailStopped').key))
        RecoveryLine(a, 'emailStopped', {'notice': ?notice}),
    ];
  }

  /// The next request to prompt for, now marked as prompted.
  WaitingRequest? unprompted() {
    for (final r in requests) {
      if (_prompted.add(r.key)) return r;
    }
    return null;
  }

  /// The request as listed now, or null once it's gone (canceled from
  /// elsewhere, or ended).
  WaitingRequest? stillWaiting(WaitingRequest request) {
    for (final r in requests) {
      if (r.key == request.key) return r;
    }
    return null;
  }

  /// One was answered here (It's me, or canceled): gone from the list at
  /// once.
  void answered(WaitingRequest request) {
    _requestsOf[request.account.id]?.removeWhere((r) => r.key == request.key);
    requests = [
      for (final r in requests)
        if (r.key != request.key) r,
    ];
    notifyListeners();
  }

  /// It's me: kept on this device by the core, so this request never asks
  /// again here, and gone from the list.
  Future<void> itsMe(WaitingRequest request) async {
    answered(request);
    await Core.recoverySeen(request.account.id, request.id, 'itsMe');
  }

  /// A line was closed (or its action taken): gone here at once, and kept by
  /// the core as shown, so this device doesn't show it again. A recovered
  /// notice is shown for its finished item too.
  Future<void> closed(RecoveryLine line) async {
    _closed.add(line.key);
    _linesOf[line.account.id]?.removeWhere((l) => l.key == line.key);
    lines = [
      for (final l in lines)
        if (l.key != line.key) l,
    ];
    notifyListeners();
    final account = line.account.id;
    switch (line.kind) {
      case 'recovered':
        _recovered[account] = null;
        await Core.recoveredNoticeSeen(account, line.id);
        await Core.recoverySeen(account, line.id, 'finished');
      case 'ended':
        await Core.recoverySeen(account, line.id, line.what);
      case 'emailStopped':
        await Core.recoverySeen(account, '', 'emailStopped');
    }
  }
}

/// The app's: the vault starts and stops it (vault.dart).
final recoveryNotices = RecoveryNotices();

/// Shows a request over the vault: canceled (and then the fix for what it
/// shows), It's me, or gone. Says what happened.
Future<void> reviewRecoveryRequest(
  BuildContext context,
  WaitingRequest request, {
  RecoveryNotices? notices,
}) async {
  final list = notices ?? recoveryNotices;
  final done = await showDialog<(String, Answer?)>(
    context: context,
    barrierDismissible: false,
    builder: (_) => RecoveryPromptDialog(request: request, notices: list),
  );
  if (done == null || !context.mounted) return;
  final (what, answer) = done;
  switch (what) {
    case 'itsMe':
      await list.itsMe(request);
    case 'gone':
      showMessage(context, "That request isn't waiting any more.");
    case 'canceled':
      list.answered(request);
      final body = answer!.body;
      final device = body['device'] as String? ?? '';
      final fix = await Core.recoveryAfterCancel(
        body['kind'] as String? ?? request.kind,
        device,
        body['afterRelease'] == true,
      );
      if (!context.mounted) return;
      if (fix.body['sentence'] case final String sentence) {
        await afterCancel(
          context,
          request.account,
          sentence,
          fix.body['action'] as String?,
          device,
        );
      } else {
        showMessage(context, 'Canceled.');
      }
      unawaited(list.check());
  }
}

/// "Request canceled", with the fix's sentence and its action: Make a new
/// recovery code (Settings, Getting back in), Change master password, the
/// sign-in history to sign the device out, or the web vault's key change.
Future<void> afterCancel(
  BuildContext context,
  NoticeAccount account,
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
      key: const ValueKey('recovery-after-cancel'),
      title: const Text('Request canceled'),
      content: SizedBox(width: 420, child: Text(sentence)),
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
  if (go != true || !context.mounted) return;
  await _fix(context, account, action);
}

/// The fix an action names, for its account.
Future<void> _fix(
  BuildContext context,
  NoticeAccount account,
  String? action,
) async {
  switch (action) {
    case 'newCode':
      await openGettingBackIn(
        context,
        account: account.id,
        email: account.email,
        server: account.server,
      );
    case 'changePassword':
      await changeAccountPassword(
        context,
        account: account.id,
        email: account.email,
      );
    case 'signOutDevice':
      await openSignInHistory(context, account: account.id);
    case 'keyChange':
      final opened = await Core.openWebsite('${account.server}$keyChangePath');
      if (!opened && context.mounted) showMessage(context, _couldntOpen);
  }
}

/// The prompt over the vault for one request: its title, the account when
/// several are signed in, what it is, the device, the place with its
/// credit, when it started and when it ends, and whether two-step login is
/// turned off at its end; Cancel it (Keep my account, for a delete) and
/// It's me, or for one an organization's policy started, its sentence and
/// It's me alone. Pops what happened ("canceled" with the server's answer,
/// "itsMe", or "gone").
class RecoveryPromptDialog extends StatefulWidget {
  const RecoveryPromptDialog({
    super.key,
    required this.request,
    required this.notices,
  });

  final WaitingRequest request;
  final RecoveryNotices notices;

  @override
  State<RecoveryPromptDialog> createState() => _RecoveryPromptDialogState();
}

class _RecoveryPromptDialogState extends State<RecoveryPromptDialog> {
  late WaitingRequest request = widget.request;
  bool working = false;
  String? error;

  @override
  void initState() {
    super.initState();
    widget.notices.addListener(listed);
  }

  @override
  void dispose() {
    widget.notices.removeListener(listed);
    super.dispose();
  }

  /// The list changed: the same request, as it's listed now, or gone.
  void listed() {
    if (!mounted || working || closing) return;
    final now = widget.notices.stillWaiting(request);
    if (now == null) {
      close(('gone', null));
      return;
    }
    setState(() => request = now);
  }

  /// Closing with what happened: once, so the list changing as it goes
  /// (It's me, a Cancel) pops nothing more.
  bool closing = false;
  void close((String, Answer?) what) {
    if (closing || !(ModalRoute.of(context)?.isCurrent ?? false)) return;
    closing = true;
    Navigator.of(context).pop(what);
  }

  Future<void> cancel() async {
    if (working) return;
    setState(() {
      working = true;
      error = null;
    });
    final r = request;
    final answer = await whileBusy(
      () => Core.recoveryCancel(r.account.id, r.id),
    );
    if (!mounted) return;
    if (answer.ok) {
      close(('canceled', answer));
      return;
    }
    setState(() {
      working = false;
      error = answer.error ?? "PassBundle couldn't cancel it. Try again.";
    });
  }

  @override
  Widget build(BuildContext context) {
    final r = request.item;
    final colors = context.colors;
    final kind = request.kind;
    final device = waitingDevice(r);
    final place = placeWords(r['location'], r['ipAddress']);
    final source = request.source;
    final started = _date(r['startedAt']);
    final ends = _date(r['endsAt']);
    final muted = TextStyle(color: colors.muted, height: 1.35);
    Widget detail(String label, String value) => Padding(
      padding: const EdgeInsets.only(top: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 96,
            child: Text(label, style: TextStyle(color: colors.muted)),
          ),
          Expanded(child: Text(value)),
        ],
      ),
    );
    return AlertDialog(
      key: ValueKey('recovery-prompt-${request.id}'),
      title: Text(requestTitle(kind)),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                waitingLead(context, r),
                style: const TextStyle(fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 8),
              // The account it's about, which may not be the one shown.
              if (widget.notices.several)
                detail('Account', request.account.label),
              ?(device == null ? null : detail('Device', device)),
              ?(place == null ? null : detail('Where', place)),
              if (r['location'] != null && source != null)
                Padding(
                  padding: const EdgeInsets.only(top: 6, left: 96),
                  child: LocationCredit(
                    key: const ValueKey('recovery-location-source'),
                    name: source['name'] as String,
                    url: source['url'] as String?,
                  ),
                ),
              if (started != null)
                detail('Started', waitEnds(context, started)),
              if (ends != null &&
                  const {'code', 'second-step', 'pin-reset'}.contains(kind))
                detail('Ends', waitEnds(context, ends)),
              const SizedBox(height: 12),
              if (r['stage'] == 'released')
                Text(
                  "It was opened at that device's request; finishing is still "
                  'possible until you cancel.',
                  style: muted,
                ),
              if (r['endsTwoStep'] == true)
                Text(
                  'When it ends, two-step login is turned off.',
                  style: muted,
                ),
              if (!request.mayCancel) Text(policyStarted, style: muted),
              if (error case final said?) ...[
                const SizedBox(height: 12),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    said,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const ValueKey('recovery-its-me'),
          onPressed: working ? null : () => close(('itsMe', null)),
          child: const Text("It's me"),
        ),
        if (request.mayCancel)
          WorkingButton(
            key: const ValueKey('recovery-cancel-it'),
            label: kind == 'delete' ? 'Keep my account' : 'Cancel it',
            working: working,
            onPressed: cancel,
          ),
      ],
    );
  }
}

DateTime? _date(Object? iso) => iso is String ? DateTime.tryParse(iso) : null;

/// One line over the vault, with its action and Close: This wasn't me and
/// It was me for a recovery another device finished; Make a new recovery
/// code after a wrong second step; Close alone otherwise. The account is
/// named when several are signed in.
class RecoveryLineBanner extends StatelessWidget {
  const RecoveryLineBanner({
    super.key,
    required this.line,
    required this.several,
    required this.onClose,
    required this.onAction,
  });

  final RecoveryLine line;
  final bool several;

  /// Closed: kept as shown.
  final VoidCallback onClose;

  /// Its action: "notMe" or "newCode".
  final ValueChanged<String> onAction;

  /// A recovery another device finished, which This wasn't me answers;
  /// not Strict turning off.
  bool get recovered =>
      line.what == 'recovered' ||
      (line.what == 'finished' && _recoveries.contains(line.item['kind']));

  @override
  Widget build(BuildContext context) {
    final colors = context.colors;
    return MaterialBanner(
      key: ValueKey('recovery-line-${line.what}'),
      leading: Icon(
        line.what == 'emailStopped'
            ? Icons.mail_outline_rounded
            : Icons.shield_outlined,
      ),
      content: Semantics(
        liveRegion: true,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(lineWords(context, line)),
            if (several)
              Text(
                line.account.label,
                style: TextStyle(color: colors.muted, fontSize: 13),
              ),
          ],
        ),
      ),
      actions: [
        if (recovered) ...[
          TextButton(
            key: const ValueKey('recovery-not-me'),
            onPressed: () => onAction('notMe'),
            child: const Text("This wasn't me"),
          ),
          TextButton(
            key: const ValueKey('recovery-it-was-me'),
            onPressed: onClose,
            child: const Text('It was me'),
          ),
        ] else ...[
          if (line.what == 'wrong-second-step')
            TextButton(
              onPressed: () => onAction('newCode'),
              child: const Text('Make a new recovery code'),
            ),
          TextButton(
            key: const ValueKey('recovery-line-close'),
            onPressed: onClose,
            child: const Text('Close'),
          ),
        ],
      ],
    );
  }
}

/// A line's action, over the vault: This wasn't me, or Make a new recovery
/// code (Settings, Getting back in). The line goes once it's done.
Future<void> lineAction(
  BuildContext context,
  RecoveryLine line,
  String action, {
  RecoveryNotices? notices,
}) async {
  final list = notices ?? recoveryNotices;
  if (action == 'newCode') {
    await list.closed(line);
    if (!context.mounted) return;
    await _fix(context, line.account, 'newCode');
    return;
  }
  if (await answerNotMe(context, line.account, line.item) && context.mounted) {
    await list.closed(line);
  }
}

/// "This wasn't me" for a recovery another device finished
/// ([recovered]: its `id`, `device`, and `mayAnswer`): where the account's
/// sessions have ended since, the server's sentence and the sign-in
/// history; otherwise asked once ("Sign out `<device>` and change your
/// master password?"), then the server signs that device out, has every device ask
/// for a new master password at its next unlock, and cancels what waits;
/// and then what the design says to do next. True once it's said and done
/// with (the line can go); false when the person said no, or it didn't go.
Future<bool> answerNotMe(
  BuildContext context,
  NoticeAccount account,
  Map<String, dynamic> recovered,
) async {
  final device = recovered['device'] as String? ?? 'An unknown device';
  if (recovered['mayAnswer'] == false) {
    await _sessionsEnded(context, account);
    return true;
  }
  final sure = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      key: const ValueKey('not-me-question'),
      title: const Text("This wasn't me"),
      content: SizedBox(
        width: 420,
        child: Text('Sign out $device and change your master password?'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const ValueKey('not-me-confirm'),
          style: dangerButton(context),
          onPressed: () => Navigator.pop(context, true),
          child: const Text('Sign it out'),
        ),
      ],
    ),
  );
  if (sure != true || !context.mounted) return false;
  final answer = await whileBusy(
    () => Core.recoveredNotMe(account.id, recovered['id'] as String),
  );
  // This device's session ended with it: main.dart shows the next account,
  // or signing in.
  if (answer.body['thisDeviceSignedOut'] == true) {
    accountsChanged.value++;
    return true;
  }
  if (!context.mounted) return false;
  if (!answer.ok) {
    if (answer.error == sessionsEndedSince) {
      await _sessionsEnded(context, account);
      return true;
    }
    showMessage(
      context,
      answer.error ?? "PassBundle couldn't do that. Try again.",
    );
    return false;
  }
  final signedOut = answer.body['signedOut'] as String? ?? device;
  // That device set a new master password the person never knew: nothing
  // asks for it (the server marks nothing, RW2-1), and where this device
  // unlocks with a PIN or biometrics, they set their own here, without it.
  final newPasswordSet = answer.body['newPasswordSet'] == true;
  final resetHere =
      newPasswordSet &&
      account.id == Core.account &&
      await mayResetHere(account.id);
  if (!context.mounted) return true;
  final words = newPasswordSet
      ? notMeSetYourOwn(signedOut)
      : answer.body['mustChangePassword'] == true
      ? '$signedOut was signed out. Every device will ask for a new master '
            'password at its next unlock.'
      : '$signedOut was signed out.';
  final reset = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      key: const ValueKey('not-me-done'),
      title: const Text("This wasn't me"),
      content: SizedBox(width: 420, child: Text(words)),
      actions: [
        if (resetHere) ...[
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Close'),
          ),
          FilledButton(
            key: const ValueKey('not-me-reset-here'),
            onPressed: () => Navigator.pop(context, true),
            child: const Text(resetTitle),
          ),
        ] else
          FilledButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Close'),
          ),
      ],
    ),
  );
  if (reset == true && context.mounted) {
    await resetFromSettings(
      context,
      account: account.id,
      email: account.email,
      server: account.server,
    );
  }
  return true;
}

/// "This wasn't me" done, where that device set a new master password the
/// person never knew (the web build's words): set their own from a device
/// that still unlocks, which never asks for it, then change the key.
String notMeSetYourOwn(String device) =>
    "$device was signed out. It set a new master password, which you don't "
    'know. Set your own from PassBundle on a phone or computer of yours that '
    "still unlocks: it won't ask for the one that device set. Then change "
    'your encryption key in the web vault.';

/// The server's sentence for a recovery the sessions ended after, with the
/// sign-in history a button away.
Future<void> _sessionsEnded(BuildContext context, NoticeAccount account) async {
  final history = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      key: const ValueKey('not-me-sessions-ended'),
      title: const Text("This wasn't me"),
      content: const SizedBox(width: 420, child: Text(sessionsEndedSince)),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: const Text('Close'),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context, true),
          child: const Text('Sign-in history'),
        ),
      ],
    ),
  );
  if (history == true && context.mounted) {
    await openSignInHistory(context, account: account.id);
  }
}

/// Whether this device asks while an account is locked: where it keeps a
/// refresh token beside the vault (Windows, Linux, and Android). Not the
/// Mac, which seals its refresh token under a key from the user key, nor
/// the iPhone ("Settled in our apps").
bool get asksWhileLocked => !isMac && !isIPhone;

/// Locked accounts with a request waiting that isn't this device's own and
/// wasn't answered "It's me" here: asked for every 60 seconds while the app
/// runs, and at once when an account locks, with the refresh token the
/// device keeps beside the vault (main.dart; [asksWhileLocked]). Only
/// whether one waits: nothing about it shows while locked.
class LockedRecoveries extends ChangeNotifier {
  static const every = Duration(seconds: 60);

  /// The locked accounts, by id, with one waiting.
  final waiting = <String>{};

  List<String> _locked = const [];
  Timer? _timer;
  bool _asking = false;

  /// Counts each stop: an answer asked for before one is dropped.
  int _session = 0;

  /// The locked accounts now (local vaults left out): asks at once for any
  /// newly locked, then every 60 seconds while any is.
  void watch(List<String> locked) {
    if (!asksWhileLocked) return;
    final added = locked.any((id) => !_locked.contains(id));
    _locked = List.of(locked);
    final before = waiting.length;
    waiting.removeWhere((id) => !locked.contains(id));
    if (waiting.length != before) notifyListeners();
    if (locked.isEmpty) {
      _timer?.cancel();
      _timer = null;
      return;
    }
    _timer ??= Timer.periodic(every, (_) => check());
    if (added) check();
  }

  /// Asks for each locked account. An answer that isn't one (signed out,
  /// offline) shows nothing, and changes nothing else.
  Future<void> check() async {
    if (_asking) return;
    _asking = true;
    final session = _session;
    try {
      var changed = false;
      for (final id in List.of(_locked)) {
        final answer = await Core.recoveryWaiting(id);
        if (session != _session) return;
        if (!_locked.contains(id)) continue;
        final waits =
            answer.ok &&
            (answer.body['data'] as List? ?? const []).any(
              (r) => (r as Map)['thisDevice'] != true && r['itsMe'] != true,
            );
        changed |= waits ? waiting.add(id) : waiting.remove(id);
      }
      if (changed) notifyListeners();
    } finally {
      if (session == _session) _asking = false;
    }
  }

  /// Stops asking (the app's screens went); an answer still on its way is
  /// dropped when it comes.
  void stop() {
    _timer?.cancel();
    _timer = null;
    _session++;
    _asking = false;
    _locked = const [];
    waiting.clear();
  }
}

/// The app's (main.dart).
final lockedRecoveries = LockedRecoveries();
