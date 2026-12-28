// The recovery code's sheet and the check after it (DESIGN.md in the meta
// repo, "The recovery code (D47.1)", "The sheet"), one piece for each screen
// that shows a new code: personal sign-up (sign_up_recovery.dart) and the
// end of getting back in ("Using it", step 8: getting_back.dart). The 12
// words the core made, numbered in two columns with the account, the
// server, the date, and the sheet's own lines, and Save as PDF, Print (the
// OS's own dialog, recovery_pdf.dart), and Copy (as a secret, cleared after
// its time); then, once "I saved my recovery code" is ticked, two of the
// words back at positions picked at random, a wrong one showing the sheet
// again. The words come from the caller each time they're needed (the
// core's sheet), and the page lets go of them as the sheet goes; nothing is
// sent until the two words check out, which the caller then acts on.
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'local_vault.dart' show saveSheet;
import 'recovery_pdf.dart';
import 'secret_copy.dart';

/// A page of the recovery code's steps, as sign-up's choice and the sheet
/// lay them out: what's wrong at the top (read out as it changes), the
/// page's own [children], a bar while [working] (when nothing on it takes a
/// tap or the keyboard), and Back and Cancel at the foot. [scrollKey] names
/// the page, so each starts at its top.
Widget recoveryStepsPage(
  BuildContext context, {
  required String scrollKey,
  required double maxWidth,
  required bool working,
  required String? error,
  required List<Widget> children,
  required VoidCallback onBack,
  required VoidCallback onCancel,
}) => Scaffold(
  body: SafeArea(
    child: Center(
      child: SingleChildScrollView(
        key: ValueKey(scrollKey),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
        child: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: maxWidth),
          child: AbsorbPointer(
            absorbing: working,
            child: ExcludeFocus(
              excluding: working,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (error != null)
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        error,
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    ),
                  ...children,
                  if (working) const LinearProgressIndicator(),
                  Wrap(
                    alignment: WrapAlignment.center,
                    children: [
                      TextButton(onPressed: onBack, child: const Text('Back')),
                      TextButton(
                        onPressed: onCancel,
                        child: const Text('Cancel'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    ),
  ),
);

/// The sheet for a new recovery code, then its two words typed back, on a
/// page of its own ([recoveryStepsPage]).
class RecoverySheetPage extends StatefulWidget {
  const RecoverySheetPage({
    super.key,
    required this.words,
    required this.email,
    required this.server,
    required this.sendsEmail,
    required this.onChecked,
    required this.onBack,
    required this.onCancel,
  });

  /// The code's 12 words, in order, as the core has them for the sheet
  /// (`{ok, words}`), or why it couldn't make them: asked as the sheet shows
  /// and again to check the two words, and the same each time.
  final Future<Answer> Function() words;

  /// The account and the server the sheet names.
  final String email, server;

  /// Whether the server sends email: the sheet's first sentence says so.
  final bool sendsEmail;

  /// Both words came back right: what the code is for (making the account,
  /// or finishing getting back in). The page shows it's working meanwhile.
  final Future<void> Function() onChecked;

  /// Back from the sheet itself; from the check, Back shows the sheet again.
  final VoidCallback onBack;

  /// Cancel, from the sheet or the check.
  final Future<void> Function() onCancel;

  @override
  State<RecoverySheetPage> createState() => RecoverySheetPageState();
}

class RecoverySheetPageState extends State<RecoverySheetPage> {
  RecoverySheet? sheet;
  String? date, error;
  bool working = false, saved = false, checking = false;
  (int, int)? positions;
  final first = TextEditingController();
  final second = TextEditingController();

  @override
  void initState() {
    super.initState();
    run(showSheet);
  }

  @override
  void dispose() {
    first.dispose();
    second.dispose();
    sheet = null;
    super.dispose();
  }

  Future<void> run(Future<void> Function() action) async {
    if (working) return;
    setState(() {
      working = true;
      error = null;
    });
    try {
      await action();
    } finally {
      if (mounted) setState(() => working = false);
    }
  }

  void clearAnswers() {
    first.clear();
    second.clear();
    saved = false;
    checking = false;
  }

  /// Back, as the page's own button or Android's: from the check to the
  /// sheet, and from the sheet to the caller ([RecoverySheetPage.onBack]).
  void back() {
    if (working) return;
    if (checking) {
      clearAnswers();
      run(showSheet);
    } else {
      widget.onBack();
    }
  }

  Future<void> showSheet() async {
    final answer = await widget.words();
    if (!mounted) return;
    if (!answer.ok) {
      error =
          answer.error ??
          "PassBundle couldn't make your recovery code. Try again.";
      return;
    }
    if (date == null) {
      final fallback = MaterialLocalizations.of(context)
          .formatMediumDate(DateTime.now());
      try {
        date =
            await Core.platform.invokeMethod<String>('sheetDate') ?? fallback;
      } on MissingPluginException {
        date = fallback;
      } on PlatformException {
        date = fallback;
      }
    }
    if (!mounted) return;
    sheet = RecoverySheet(
      (answer.body['words'] as List).cast<String>(),
      widget.email,
      widget.server,
      date!,
      widget.sendsEmail,
    );
  }

  void ask() {
    final random = Random.secure();
    (int, int) pair;
    do {
      final a = random.nextInt(12);
      final b = random.nextInt(11);
      pair = b >= a ? (a, b + 1) : (b, a);
    } while (pair == positions);
    setState(() {
      sheet = null;
      positions = pair;
      checking = true;
      error = null;
    });
  }

  // As in the web word check, allow a number and punctuation around
  // one word. Hyphens belong to the word, and only ASCII is accepted.
  String? readWord(String input) {
    if (input.codeUnits.any((c) => c > 127)) return null;
    final matches = RegExp('[a-z-]+').allMatches(input.trim().toLowerCase());
    return matches.length == 1 ? matches.single.group(0) : null;
  }

  Future<void> verify() async {
    final answer = await widget.words();
    if (!mounted) return;
    final words = answer.body['words'] as List?;
    final (a, b) = positions!;
    final right =
        words != null &&
        readWord(first.text) == words[a] &&
        readWord(second.text) == words[b];
    first.clear();
    second.clear();
    if (right) {
      await widget.onChecked();
    } else {
      clearAnswers();
      await showSheet();
      error ??=
          "One of those words wasn't right. Check your sheet and try again.";
    }
  }

  Future<void> output(bool printPage) async {
    final region = View.of(context).platformDispatcher.locale.countryCode;
    final letter = const {'US', 'CA', 'MX'}.contains(region);
    final page = await sheet!.render(letter);
    try {
      if (!mounted) return;
      final raster = printPage && (Platform.isWindows || Platform.isLinux);
      // The native raster paths use top-down BGRA. Swap channels even
      // for a color glyph in the email or server address.
      if (raster) {
        final rgba = page.pixels;
        for (var i = 0; i < rgba.length; i += 4) {
          final red = rgba[i];
          rgba[i] = rgba[i + 2];
          rgba[i + 2] = red;
        }
      }
      final bytes = raster
          ? page.pixels
          : pagePdf(page.pixels, page.width, page.height, letter);
      try {
        if (printPage) {
          final result = await Core.platform.invokeMethod<bool>('printSheet', {
            if (raster) 'pixels': bytes else 'pdf': bytes,
            'width': page.width,
            'height': page.height,
          });
          if (result == false) error = "PassBundle couldn't print the sheet.";
        } else {
          final said = await saveSheet(recovery: bytes);
          if (mounted && said != null) {
            ScaffoldMessenger.of(context)
                .showSnackBar(SnackBar(content: Text(said)));
          }
        }
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
    } on PlatformException {
      error = "PassBundle couldn't open the dialog.";
    } on MissingPluginException {
      error = "Printing isn't available on this device.";
    } finally {
      page.pixels.fillRange(0, page.pixels.length, 0);
    }
  }

  Widget field(int position, TextEditingController controller, bool last) =>
      SecretCopy(
        child: TextField(
          controller: controller,
          contextMenuBuilder: SecretCopy.menu,
          decoration: InputDecoration(labelText: 'Word ${position + 1}'),
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
          textCapitalization: TextCapitalization.none,
          textInputAction: last ? TextInputAction.done : TextInputAction.next,
          onSubmitted: last ? (_) => run(verify) : null,
        ),
      );

  List<Widget> check(BuildContext context) {
    final (a, b) = positions!;
    return [
      Text(
        'Type word ${a + 1} and word ${b + 1} from your sheet',
        style: Theme.of(context).textTheme.headlineSmall,
      ),
      const SizedBox(height: 20),
      field(a, first, false),
      const SizedBox(height: 12),
      field(b, second, true),
      const SizedBox(height: 16),
      FilledButton(onPressed: () => run(verify), child: const Text('Continue')),
    ];
  }

  List<Widget> page(BuildContext context, RecoverySheet sheet) => [
    Text(sheetTitle, style: Theme.of(context).textTheme.headlineSmall),
    const SizedBox(height: 12),
    for (final line in sheet.details) Text(line),
    const SizedBox(height: 16),
    Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final start in [0, 6])
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                for (var i = start; i < start + 6; i++)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Text(
                      sheet.numbered(i),
                      key: ValueKey('sheet-word-$i'),
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 19,
                      ),
                    ),
                  ),
              ],
            ),
          ),
      ],
    ),
    const SizedBox(height: 16),
    Text(sheet.instructions),
    Wrap(
      spacing: 8,
      children: [
        TextButton.icon(
          onPressed: () => run(() => output(false)),
          icon: const Icon(Icons.save_alt),
          label: const Text('Save as PDF'),
        ),
        TextButton.icon(
          onPressed: () => run(() => output(true)),
          icon: const Icon(Icons.print_outlined),
          label: const Text('Print'),
        ),
        CopySecretButton(List.generate(12, sheet.numbered).join('\n')),
      ],
    ),
    CheckboxListTile(
      contentPadding: EdgeInsets.zero,
      controlAffinity: ListTileControlAffinity.leading,
      value: saved,
      onChanged: (v) => setState(() => saved = v == true),
      title: const Text('I saved my recovery code'),
    ),
    FilledButton(onPressed: saved ? ask : null, child: const Text('Continue')),
  ];

  @override
  Widget build(BuildContext context) => recoveryStepsPage(
    context,
    scrollKey: checking ? 'check' : 'sheet',
    maxWidth: 500,
    working: working,
    error: error,
    onBack: back,
    onCancel: () => run(widget.onCancel),
    children: [
      if (checking)
        ...check(context)
      else if (sheet case final shown?)
        ...page(context, shown),
    ],
  );
}
