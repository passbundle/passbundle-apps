// The recovery code at personal sign-up (DESIGN.md in the meta repo, "The
// recovery code (D47.1)", "Making it" and "The sheet"): first the choice
// (recovery_choice.dart); for "Keep a way back", the 12 words the core made
// for the new account's user key, numbered in two columns with the account,
// the server, the date, and the sheet's own lines, and Save as PDF, Print
// (the OS's own dialog, recovery_pdf.dart), and Copy (as a secret, cleared
// after its time); then, once "I saved my recovery code" is ticked, two of
// the words back at positions picked at random, a wrong one showing the
// sheet again. Only then is the account made with the code's proof hash
// and wrap (sign_in.dart, finishAccount); with Strict, with neither. Going
// back to the choice keeps the same code; picking Strict there drops it.
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'local_vault.dart' show saveSheet;
import 'recovery_choice.dart';
import 'recovery_pdf.dart';
import 'secret_copy.dart';

class SignUpRecovery extends StatefulWidget {
  const SignUpRecovery({
    super.key,
    required this.server,
    required this.email,
    required this.sendsEmail,
    required this.leave,
    required this.finish,
  });
  final String server, email;
  final bool sendsEmail;
  final Future<void> Function(bool cancel) leave;
  final Future<void> Function(bool strict) finish;

  @override
  State<SignUpRecovery> createState() => SignUpRecoveryState();
}

class SignUpRecoveryState extends State<SignUpRecovery> {
  RecoverySheet? sheet;
  String? date, error;
  bool working = false, saved = false, checking = false;
  (int, int)? positions;
  final first = TextEditingController();
  final second = TextEditingController();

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

  void back() {
    if (working) return;
    if (checking) {
      clearAnswers();
      run(showSheet);
    } else if (sheet != null) {
      setState(() {
        sheet = null;
        error = null;
        saved = false;
      });
    } else {
      run(() => widget.leave(false));
    }
  }

  Future<void> forget() async {
    date = null;
    positions = null;
    final answer = await Core.signUpForgetCode();
    if (!answer.ok) error = answer.error;
  }

  Future<void> showSheet() async {
    final answer = await Core.signUpRecoveryCode();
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
    final answer = await Core.signUpRecoveryCode();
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
      await widget.finish(false);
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
  Widget build(BuildContext context) {
    final choosing = sheet == null && !checking;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            key: ValueKey(
              choosing
                  ? 'choice'
                  : checking
                  ? 'check'
                  : 'sheet',
            ),
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
            child: ConstrainedBox(
              constraints: BoxConstraints(maxWidth: choosing ? 900 : 500),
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
                            error!,
                            style: TextStyle(
                              color: Theme.of(context).colorScheme.error,
                            ),
                          ),
                        ),
                      if (checking)
                        ...check(context)
                      else if (sheet case final shown?)
                        ...page(context, shown)
                      else
                        RecoveryChoice(
                          email: widget.sendsEmail,
                          keeping: date != null,
                          forget: () {
                            if (date != null) run(forget);
                          },
                          keep: () => run(showSheet),
                          strict: () => run(() => widget.finish(true)),
                        ),
                      if (working) const LinearProgressIndicator(),
                      Wrap(
                        alignment: WrapAlignment.center,
                        children: [
                          TextButton(
                            onPressed: back,
                            child: const Text('Back'),
                          ),
                          TextButton(
                            onPressed: () => run(() => widget.leave(true)),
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
  }
}
