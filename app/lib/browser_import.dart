// Importing the passwords saved in this computer's browsers (DESIGN.md in
// the meta repo, "Automatic import"; the core's browser_import.rs). On a
// computer, after unlocking, it's offered once by itself, and it's always in
// the menu ("Import from browsers").
//
// The person sees every browser profile here, which is which (its name, the
// account it's signed in to, whether it's the browser's default), and which
// are chosen and why: every one, or with a company involved, the ones for
// work, and personal ones never. Nothing is read until they
// choose Import, each time. A Firefox profile with a Primary Password asks
// for it, used once and never kept. A browser whose passwords only it can
// read (Chrome on Windows, Safari) goes to its own Export, said in plain
// words, then to importing that file here (transfer.dart), with that
// browser chosen and its export's steps. Afterwards, each
// profile read has its own password saving turned off (what it saved
// stays), on this computer only: one whose browser could carry that to the
// person's other computers is left as it was, said with how to do it. An
// open browser is asked to close first.
//
// In a work account that "Remove individual vault" binds, the import sorts
// each login first (DESIGN.md, "Work and personal", "Imports sort before
// saving"): work ones to the person's own folder, personal ones to their
// personal account when it's unlocked on this computer, and the rest on
// one short review ("Work or personal?") before anything is saved.
import 'package:flutter/material.dart';

import 'core.dart';
import 'theme.dart';
import 'transfer.dart';
import 'widgets.dart';

/// After unlocking, on a computer: the import, offered once per account
/// here, when there's a browser profile to import from (the core says).
Future<void> offerBrowserImport(
  BuildContext context, {
  String? email,
  String? server,
}) async {
  if (isPhone) return;
  final offer = await Core.browserImportOffer();
  if (!offer || !context.mounted) return;
  await showBrowserImport(context, email: email, server: server);
}

Future<void> showBrowserImport(
  BuildContext context, {
  String? email,
  String? server,
}) => showDialog<void>(
  context: context,
  barrierDismissible: false,
  builder: (_) => BrowserImportDialog(email: email, server: server),
);

/// A browser by the name people call it: "Chrome", "Edge", "Firefox".
String browserOf(Map<String, dynamic> p) =>
    p['browserShort'] as String? ?? p['browserName'] as String? ?? 'Browser';

/// A profile by the name its browser shows: Firefox's own name for its
/// default profile ("default-release") reads as "Default".
String profileOf(Map<String, dynamic> p) {
  final name = p['name'] as String? ?? '';
  if (p['browser'] == 'firefox' &&
      RegExp(r'^default(-[a-z]+)?$').hasMatch(name)) {
    return 'Default';
  }
  return name;
}

/// A profile with its browser, one way everywhere: "Chrome: Work".
String profileName(Map<String, dynamic> p) => '${browserOf(p)}: ${profileOf(p)}';

enum _Stage { finding, choosing, importing, review, primaryPassword, done }

/// The sentence for an import that waits for the person's own folder.
String ownFolderNotReady(String organization) =>
    'Your folder in $organization isn\'t ready yet. It\'s made the next time an owner or admin has PassBundle open. Try again later.';

class BrowserImportDialog extends StatefulWidget {
  const BrowserImportDialog({super.key, this.email, this.server});

  final String? email;

  /// The web vault's address, for the formats it imports.
  final String? server;

  @override
  State<BrowserImportDialog> createState() => _BrowserImportDialogState();
}

class _BrowserImportDialogState extends State<BrowserImportDialog> {
  Map<String, dynamic> found = const {};
  final chosen = <String>{};
  _Stage stage = _Stage.finding;
  String? error;

  @override
  void initState() {
    super.initState();
    find();
  }

  /// Whether this import sorts first, and where to (`Core.importSorting`).
  Map<String, dynamic> sorting = const {};
  bool get sorts => sorting['sorts'] == true;
  String get organization => sorting['organization'] as String? ?? '';
  Map<String, dynamic>? get personal =>
      sorting['personal'] as Map<String, dynamic>?;
  bool get personalHere => personal?['unlocked'] == true;

  /// The profiles here, and which the rules chose: nothing secret.
  Future<void> find() async {
    final answer = await Core.browserProfiles();
    final sorted = await Core.importSorting();
    if (!mounted) return;
    setState(() {
      sorting = sorted.ok ? sorted.body : const {};
      found = answer.body;
      chosen
        ..clear()
        ..addAll([
          for (final p in profiles)
            if (p['chosen'] == true) p['id'] as String,
        ]);
      stage = _Stage.choosing;
    });
  }

  /// What the imports so far came to, added up.
  int added = 0, toCheck = 0, alreadyThere = 0, empty = 0, unreadable = 0;
  final checkFolders = <String>{};

  /// A sorted import's counts besides: to Work and to the personal
  /// account, and what wasn't imported, and why.
  int toWork = 0, differ = 0, toPersonal = 0, notImported = 0, skipped = 0;
  int weak = 0, reused = 0;
  String? personalEmail;

  /// The review: each row nothing said was work or personal, and where
  /// it goes now ("work", "personal", or "skip").
  List<Map<String, dynamic>> review = const [];
  List<String> answers = const [];

  /// Each profile read, with how many it had; each that goes to its
  /// browser's own Export, with why.
  final read = <Map<String, dynamic>>[];
  final guided = <Map<String, dynamic>>[];

  /// Firefox profiles waiting for their Primary Password, the one asked
  /// for now first, and whether the last one given was wrong.
  final waiting = <Map<String, dynamic>>[];
  bool wrong = false;
  final primary = TextEditingController();

  /// Turning off each read profile's own password saving: its result.
  final turnedOff = <String, Map<String, dynamic>>{};

  List<Map<String, dynamic>> get profiles =>
      ((found['profiles'] as List?) ?? const []).cast<Map<String, dynamic>>();

  List<Map<String, dynamic>> get guidedBrowsers =>
      ((found['guided'] as List?) ?? const []).cast<Map<String, dynamic>>();

  @override
  void dispose() {
    primary.dispose();
    super.dispose();
  }

  Future<void> import(
    List<String> ids, [
    Map<String, String>? passwords,
  ]) async {
    setState(() {
      stage = _Stage.importing;
      error = null;
    });
    if (sorts) return sortThenReview(ids, passwords ?? const {});
    final answer = await whileBusy(
      () => Core.browserImport(ids, passwords ?? const {}),
    );
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        error = answer.error;
        stage = waiting.isEmpty ? _Stage.choosing : _Stage.primaryPassword;
      });
      return;
    }
    await afterImport(answer.body);
  }

  /// Reads and sorts, then asks about the logins nothing sorted, if any,
  /// before anything is saved.
  Future<void> sortThenReview(
    List<String> ids,
    Map<String, String> passwords,
  ) async {
    final answer = await whileBusy(
      () => Core.browserImportSort(ids, passwords),
    );
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        error = answer.error;
        stage = waiting.isEmpty ? _Stage.choosing : _Stage.primaryPassword;
      });
      return;
    }
    final rows = ((answer.body['review'] as List?) ?? const [])
        .cast<Map<String, dynamic>>();
    if (rows.isEmpty) return finishSorted(const []);
    setState(() {
      review = rows;
      answers = [for (final r in rows) r['start'] as String? ?? 'skip'];
      stage = _Stage.review;
    });
  }

  /// Saves what was sorted, with the review's answers.
  Future<void> finishSorted(List<String?> chosen) async {
    setState(() {
      stage = _Stage.importing;
      error = null;
    });
    final answer = await whileBusy(() => Core.browserImportFinish(chosen));
    if (!mounted) return;
    if (!answer.ok) {
      setState(() {
        error = answer.error;
        stage = waiting.isEmpty ? _Stage.choosing : _Stage.primaryPassword;
      });
      return;
    }
    final body = answer.body;
    int count(String key) => (body[key] as num?)?.toInt() ?? 0;
    toWork += count('toWork');
    differ += count('differ');
    toPersonal += count('toPersonal');
    notImported += count('notImported');
    skipped += count('skipped');
    weak += count('weak');
    reused += count('reused');
    personalEmail = body['personalEmail'] as String? ?? personalEmail;
    // "Check these" in the personal account; the rest as a plain import.
    await afterImport({
      ...body,
      'added': count('toPersonal') + count('toWork'),
      'toCheck': count('toCheck'),
    });
  }

  /// What an import came to, added up, and each profile read has its own
  /// password saving turned off.
  Future<void> afterImport(Map<String, dynamic> body) async {
    int count(String key) => (body[key] as num?)?.toInt() ?? 0;
    added += count('added');
    toCheck += count('toCheck');
    alreadyThere += count('alreadyThere');
    empty += count('empty');
    unreadable += count('unreadable');
    checkFolders.addAll(((body['checkFolders'] as List?) ?? []).cast<String>());
    final results = ((body['profiles'] as List?) ?? [])
        .cast<Map<String, dynamic>>();
    wrong = false;
    waiting.removeWhere((w) => results.any((r) => r['id'] == w['id']));
    for (final result in results) {
      switch (result['outcome']) {
        case 'read':
          read.add(result);
        case 'needsPrimaryPassword':
          waiting.add(result);
        case 'wrongPrimaryPassword':
          waiting.insert(0, result);
          wrong = true;
        case 'guided':
          guided.add(result);
      }
    }
    // Then each profile read has its own password saving turned off.
    final readIds = [
      for (final r in results)
        if (r['outcome'] == 'read') r['id'] as String,
    ];
    if (readIds.isNotEmpty) await turnOff(readIds);
    if (!mounted) return;
    primary.clear();
    setState(
      () => stage = waiting.isEmpty ? _Stage.done : _Stage.primaryPassword,
    );
  }

  Future<void> turnOff(List<String> ids) async {
    final answer = await Core.browserTurnOff(ids);
    for (final p
        in ((answer.body['profiles'] as List?) ?? [])
            .cast<Map<String, dynamic>>()) {
      turnedOff[p['id'] as String] = p;
    }
    if (mounted) setState(() {});
  }

  /// The browser's own Export, then its file imported here (transfer.dart),
  /// with that browser chosen and its export's steps; the vault shows what
  /// came in.
  Future<void> importWithItsExport(String? browser) =>
      showImport(context, format: browser, server: widget.server);

  @override
  Widget build(BuildContext context) => Dialog(
    backgroundColor: context.colors.dialogGround,
    clipBehavior: Clip.antiAlias,
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 520, maxHeight: 760),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 22, 24, 0),
            child: Text(switch (stage) {
              _Stage.primaryPassword => 'Firefox\'s Primary Password',
              _Stage.review => 'Work or personal?',
              // "Imported" only once something was; else the summary says why not.
              _Stage.done when added > 0 => 'Imported from your browsers',
              _ => 'Import from your browsers',
            }, style: Theme.of(context).textTheme.headlineSmall),
          ),
          Flexible(
            child: SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(20, 8, 20, 8),
              child: switch (stage) {
                _Stage.choosing => choosing(context),
                _Stage.finding || _Stage.importing => const Padding(
                  padding: EdgeInsets.symmetric(vertical: 48),
                  child: Center(child: CircularProgressIndicator()),
                ),
                _Stage.primaryPassword => primaryPassword(context),
                _Stage.review => reviewRows(context),
                _Stage.done => summary(context),
              },
            ),
          ),
          if (error case final error?)
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 0, 24, 4),
              child: Text(
                error,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 4, 16, 12),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: actions(context),
            ),
          ),
        ],
      ),
    ),
  );

  /// Import is offered: Personal takes it, or it sorts, with the person's
  /// own folder made.
  bool get mayImport =>
      sorts ? sorting['ownFolder'] == true : found['keepsItemsOut'] == null;

  List<Widget> actions(BuildContext context) => switch (stage) {
    _Stage.choosing => [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: Text(mayImport ? 'Not now' : 'Close'),
      ),
      if (mayImport && profiles.isNotEmpty) ...[
        const SizedBox(width: 8),
        FilledButton(
          onPressed: chosen.isEmpty ? null : () => import(chosen.toList()),
          child: const Text('Import'),
        ),
      ],
    ],
    _Stage.finding || _Stage.importing => const [],
    _Stage.review => [
      TextButton(
        onPressed: () {
          Core.browserImportCancel();
          setState(() {
            review = const [];
            stage = _Stage.choosing;
          });
        },
        child: const Text('Cancel'),
      ),
      const SizedBox(width: 8),
      FilledButton(
        onPressed: () => finishSorted(List<String?>.of(answers)),
        child: const Text('Import'),
      ),
    ],
    _Stage.primaryPassword => [
      TextButton(
        onPressed: () {
          // This profile is left out; the next one, if any, is asked for.
          setState(() {
            waiting.removeAt(0);
            wrong = false;
            primary.clear();
            stage = waiting.isEmpty ? _Stage.done : _Stage.primaryPassword;
          });
        },
        child: const Text('Skip'),
      ),
      const SizedBox(width: 8),
      FilledButton(
        onPressed: () {
          final id = waiting.first['id'] as String;
          import([id], {id: primary.text});
        },
        child: const Text('Continue'),
      ),
    ],
    _Stage.done => [
      FilledButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Done'),
      ),
    ],
  };

  Widget choosing(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    if (found['ok'] == false) {
      return Text(found['error'] as String? ?? 'Something went wrong.');
    }
    if (sorts && sorting['ownFolder'] != true) {
      return Text(ownFolderNotReady(organization), style: muted);
    }
    if (found['keepsItemsOut'] case final String org when !sorts) {
      return Text(
        '$org keeps items out of Personal, so PassBundle can\'t import your browsers\' passwords there.',
        style: muted,
      );
    }
    final byBrowser = <String, List<Map<String, dynamic>>>{};
    for (final p in profiles) {
      byBrowser.putIfAbsent(browserOf(p), () => []).add(p);
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          profiles.isEmpty
              ? 'PassBundle didn\'t find a browser profile on this computer to import from.'
              : found['ask'] == true
              ? 'Choose the profiles that hold your passwords for work. PassBundle couldn\'t tell which ones are, and it reads nothing until you choose Import.'
              : profiles.any((p) => p['rule'] == 'everyProfile')
              ? 'PassBundle chose every profile, so all your passwords come in. Uncheck any you don\'t want: it reads nothing until you choose Import.'
              : 'PassBundle chose the profiles below for you. Change them if you like: it reads nothing until you choose Import.',
          style: muted,
        ),
        for (final MapEntry(key: browser, value: list) in byBrowser.entries)
          SettingsGroup(
            title: browser,
            children: [for (final p in list) profileTile(context, p)],
          ),
        for (final g in guidedBrowsers)
          SettingsGroup(
            title: browserOf(g),
            footer: g['words'] as String,
            children: [
              ListTile(
                title: const Text('Import with its own Export'),
                trailing: const Icon(Icons.chevron_right_rounded, size: 20),
                onTap: () => importWithItsExport(g['browser'] as String?),
              ),
            ],
          ),
        if (profiles.isNotEmpty)
          Padding(
            padding: const EdgeInsets.fromLTRB(4, 16, 4, 0),
            child: Text(
              'After importing, PassBundle turns off password saving in the profiles it imported from. Where that could reach your other computers, it leaves saving as it is and tells you what to do. The passwords they saved stay where they are.',
              style: muted.copyWith(fontSize: 13),
            ),
          ),
        if (sorts && personal != null && !personalHere)
          Padding(
            padding: const EdgeInsets.fromLTRB(4, 12, 4, 0),
            child: Text(
              'Unlock ${personal!['email']} to bring your personal logins in too.',
              key: const ValueKey('unlock personal'),
              style: muted.copyWith(fontSize: 13),
            ),
          ),
      ],
    );
  }

  /// The review: each login nothing said was work or personal, pre-sorted,
  /// with Work, Personal (when there's a personal account to put it in),
  /// and Skip, and one Import for all of them.
  Widget reviewRows(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          'PassBundle couldn\'t tell where these go. Check each one, then choose Import.',
          style: muted,
        ),
        const SizedBox(height: 12),
        for (var i = 0; i < review.length; i++)
          Padding(
            key: ValueKey('review ${review[i]['site']} ${review[i]['username']}'),
            padding: const EdgeInsets.only(bottom: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(review[i]['site'] as String? ?? ''),
                Text(review[i]['username'] as String? ?? '', style: muted),
                const SizedBox(height: 6),
                SegmentedButton<String>(
                  showSelectedIcon: false,
                  segments: [
                    const ButtonSegment(value: 'work', label: Text('Work')),
                    if (personalHere)
                      const ButtonSegment(
                        value: 'personal',
                        label: Text('Personal'),
                      ),
                    const ButtonSegment(value: 'skip', label: Text('Skip')),
                  ],
                  selected: {answers[i]},
                  onSelectionChanged: (chosen) =>
                      setState(() => answers[i] = chosen.first),
                ),
              ],
            ),
          ),
      ],
    );
  }

  /// A profile: its name, who it's signed in as, and why it's chosen or not.
  Widget profileTile(BuildContext context, Map<String, dynamic> p) {
    final id = p['id'] as String;
    final email = p['email'] as String?;
    final notes = <String>[
      email == null ? 'Not signed in' : 'Signed in as $email',
      if (p['default'] == true) '${p['browserShort']}\'s default profile',
      if (p['managedBy'] case final String domain) 'Managed by $domain',
      switch (p['rule']) {
        'yourEmail' => 'Chosen: your PassBundle email',
        'workDomain' => 'Chosen: your organization\'s domain',
        'browserDefault' => 'Chosen: the default profile',
        _ when p['personal'] == true => 'Another account, so it\'s not chosen',
        _ => '',
      },
    ].where((n) => n.isNotEmpty).toList();
    return CheckboxListTile(
      key: ValueKey('profile $id'),
      value: chosen.contains(id),
      onChanged: (on) =>
          setState(() => on == true ? chosen.add(id) : chosen.remove(id)),
      title: Text(profileOf(p)),
      subtitle: Text(notes.join('\n')),
      isThreeLine: notes.length > 1,
      controlAffinity: ListTileControlAffinity.leading,
    );
  }

  Widget primaryPassword(BuildContext context) {
    final p = waiting.first;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          'Firefox protects the passwords in its ${profileOf(p)} profile with a Primary Password. Type it to import them. PassBundle uses it for this import only and doesn\'t keep it.',
          style: TextStyle(color: context.colors.muted, height: 1.35),
        ),
        const SizedBox(height: 16),
        TextField(
          key: const ValueKey('primary password'),
          controller: primary,
          obscureText: true,
          enableIMEPersonalizedLearning: false,
          autofocus: true,
          enableSuggestions: false,
          autocorrect: false,
          decoration: InputDecoration(
            labelText: 'Primary Password',
            errorText: wrong
                ? 'That isn\'t this profile\'s Primary Password.'
                : null,
          ),
          onSubmitted: (_) {
            final id = p['id'] as String;
            import([id], {id: primary.text});
          },
        ),
      ],
    );
  }

  /// The browsers read, by the names people call them: "Chrome", or
  /// "Chrome and Firefox".
  String get browsersRead {
    final names = <String>{for (final r in read) browserOf(r)}.toList();
    if (names.isEmpty) return 'your browser';
    if (names.length == 1) return names.first;
    return '${names.sublist(0, names.length - 1).join(', ')} and ${names.last}';
  }

  /// A sorted import's last screen, in the design's words.
  List<String> sortedLines() {
    String plural(int n, String one, String many) => n == 1 ? one : many;
    return [
      if (toWork > 0) '$toWork went to My items in $organization.',
      if (toPersonal > 0)
        '$toPersonal went to your personal account${personalEmail == null ? '' : ' ($personalEmail)'}.',
      if (notImported > 0)
        '$notImported personal ${plural(notImported, 'login wasn\'t', 'logins weren\'t')} imported. ${plural(notImported, 'It\'s', 'They\'re')} still in $browsersRead, with its password saving off. To bring them in, sign in to your personal account in the PassBundle app or the browser extension and import again.',
      if (skipped > 0) '$skipped ${plural(skipped, 'was', 'were')} skipped.',
      if (differ > 0)
        '$differ ${plural(differ, 'differs', 'differ')} from a login you already have: compare them in My items.',
      if (toCheck > 0)
        '$toCheck ${plural(toCheck, 'has', 'have')} a different password from a login in your personal account, so ${plural(toCheck, 'it\'s', 'they\'re')} in ${checkFolders.map((f) => '"$f"').join(' and ')} there for you to compare.',
      if (alreadyThere > 0)
        '$alreadyThere ${plural(alreadyThere, 'was', 'were')} already there.',
      if (weak > 0 || reused > 0)
        '$weak ${plural(weak, 'has a weak password', 'have weak passwords')} and $reused ${plural(reused, 'is', 'are')} reused. Health lists them.',
      if (empty > 0)
        '$empty saved ${plural(empty, 'sign-in had', 'sign-ins had')} no password, so ${plural(empty, 'it was', 'they were')} skipped.',
      if (unreadable > 0)
        '$unreadable couldn\'t be read. Export them from the browser to bring them in.',
      if (toWork + toPersonal + notImported + skipped + alreadyThere == 0)
        'Nothing was imported.',
    ];
  }

  Widget summary(BuildContext context) {
    final muted = TextStyle(color: context.colors.muted, height: 1.35);
    String plural(int n, String one, String many) => n == 1 ? one : many;
    final added = this.added - toCheck;
    final lines = sorts ? sortedLines() : <String>[
      if (added > 0)
        '$added new ${plural(added, 'password is', 'passwords are')} in your vault.'
      else if (toCheck == 0 && alreadyThere > 0)
        'No new passwords: everything was already in your vault.'
      else if (toCheck == 0)
        'Nothing was imported.',
      // Besides the new ones, never among them.
      if (toCheck > 0)
        '${added > 0 ? '$toCheck more' : '$toCheck'} ${plural(toCheck, 'has', 'have')} a different password from a login you already have, so ${plural(toCheck, 'it\'s', 'they\'re')} in ${checkFolders.map((f) => '"$f"').join(' and ')} for you to compare.',
      if (alreadyThere > 0)
        '$alreadyThere ${plural(alreadyThere, 'was', 'were')} already in your vault.',
      if (empty > 0)
        '$empty saved ${plural(empty, 'sign-in had', 'sign-ins had')} no password, so ${plural(empty, 'it was', 'they were')} skipped.',
      if (unreadable > 0)
        '$unreadable couldn\'t be read. Export them from the browser to bring them in.',
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (final line in lines)
          Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: Text(line, style: muted),
          ),
        if (read.isNotEmpty)
          SettingsGroup(
            title: 'Imported from',
            children: [for (final r in read) turnOffTile(context, r)],
          ),
        for (final g in guided)
          SettingsGroup(
            title: profileName(g),
            footer: g['words'] as String?,
            children: [
              ListTile(
                title: const Text('Import with its own Export'),
                trailing: const Icon(Icons.chevron_right_rounded, size: 20),
                onTap: () => importWithItsExport(g['browser'] as String?),
              ),
            ],
          ),
      ],
    );
  }

  /// A profile read, and its own password saving.
  Widget turnOffTile(BuildContext context, Map<String, dynamic> r) {
    final id = r['id'] as String;
    final short = browserOf(r);
    final result = turnedOff[id];
    final count = (r['logins'] as num?)?.toInt() ?? 0;
    final saving = switch (result?['result']) {
      'done' => 'Password saving is off now.',
      'alreadyOff' => 'Password saving was already off.',
      'closeFirst' =>
        'Close $short, then choose Turn off to stop it saving passwords.',
      'shared' => result!['shared'] as String,
      'companyOff' => 'Your company already turned off password saving here.',
      'companyOn' => 'Your company keeps password saving on here, so PassBundle can\'t turn it off.',
      _ => (result?['byHand'] as String?) ?? '',
    };
    return ListTile(
      title: Text(profileName(r)),
      subtitle: Text(
        '$count saved ${count == 1 ? 'password' : 'passwords'}. $saving',
      ),
      isThreeLine: true,
      trailing: result?['result'] == 'closeFirst'
          ? TextButton(
              onPressed: () => turnOff([id]),
              child: const Text('Turn off'),
            )
          : null,
    );
  }
}
