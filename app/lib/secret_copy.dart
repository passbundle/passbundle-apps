// Copy and Cut in a field that can show a secret (a password, a PIN, a
// card's number), once the person shows it: what's selected goes to the
// clipboard through the core, as the Copy buttons' secrets do (kept out of
// clipboard history and the cloud clipboard, on this Mac only, and cleared
// after 30 seconds; on a phone, marked sensitive or kept on the phone),
// never through Flutter's own clipboard. The field's menu ([SecretCopy.menu])
// and the keyboard (Command-C and -X, Control-C and -X, Control-Insert and
// Shift-Delete), with the Mac's Edit menu (main.dart), land in one place,
// [copySelected]. Paste, Select all, and the rest are Flutter's, as in any
// field. A hidden field offers neither Copy nor Cut, as Flutter has it
// (EditableTextState.copyEnabled and cutEnabled). The meta repo's
// docs/core.md, "Memory".
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'core.dart';

/// A [TextField] that can show a secret, with Copy and Cut through the core.
/// The field takes [SecretCopy.menu] as its `contextMenuBuilder`; this
/// catches the keyboard's Copy and Cut (`CopySelectionTextIntent`), which
/// Flutter's field lets an [Actions] above it take over.
class SecretCopy extends StatelessWidget {
  const SecretCopy({super.key, this.secret = true, required this.child});

  /// False for a field that's a secret only sometimes (a custom field that
  /// isn't hidden, a card's detail that isn't secret): then it's Flutter's
  /// own field, menu and all, and the field keeps its place when that
  /// changes.
  final bool secret;
  final TextField child;

  @override
  Widget build(BuildContext context) {
    assert(
      child.contextMenuBuilder == menu,
      'A secret field takes SecretCopy.menu as its contextMenuBuilder.',
    );
    return Actions(
      actions: secret
          ? {CopySelectionTextIntent: _copySecret}
          : const <Type, Action<Intent>>{},
      child: child,
    );
  }

  /// The field's menu as Flutter draws it, with its Copy and Cut through the
  /// core. Flutter's own, not the iPhone's system menu, whose Copy and Cut
  /// put the text on the pasteboard themselves.
  static Widget menu(BuildContext context, EditableTextState field) {
    final secret =
        field.context.findAncestorWidgetOfExactType<SecretCopy>()?.secret ??
        true;
    if (!secret) {
      // TextField's own, as Flutter builds it.
      return SystemContextMenu.isSupportedByField(field)
          ? SystemContextMenu.editableText(editableTextState: field)
          : AdaptiveTextSelectionToolbar.editableText(editableTextState: field);
    }
    return AdaptiveTextSelectionToolbar.buttonItems(
      anchors: field.contextMenuAnchors,
      buttonItems: [
        for (final item in field.contextMenuButtonItems)
          switch (item.type) {
            ContextMenuButtonType.copy => item.copyWith(
              onPressed: () => copySelected(
                field,
                cut: false,
                cause: SelectionChangedCause.toolbar,
              ),
            ),
            ContextMenuButtonType.cut => item.copyWith(
              onPressed: () => copySelected(
                field,
                cut: true,
                cause: SelectionChangedCause.toolbar,
              ),
            ),
            _ => item,
          },
      ],
    );
  }
}

/// The keyboard's Copy and Cut in a secret field, in place of Flutter's.
final _copySecret = _CopySecret();

class _CopySecret extends ContextAction<CopySelectionTextIntent> {
  @override
  Object? invoke(CopySelectionTextIntent intent, [BuildContext? context]) {
    // The keyboard's: the context is the focused field's, inside it.
    final field = switch (context) {
      StatefulElement(state: final EditableTextState state) => state,
      final BuildContext inside =>
        inside.findAncestorStateOfType<EditableTextState>(),
      null => null,
    };
    if (field != null) {
      copySelected(field, cut: intent.collapseSelection, cause: intent.cause);
    }
    return null;
  }
}

/// Copies what's selected in a secret field the person showed, through the
/// core, as a secret (`Core.copyTyped`), and says so as the Copy buttons do.
/// Cut then takes it out of the field, once it's copied: where the
/// clipboard can't be used, what was typed stays. Nothing while the field is
/// hidden, with nothing selected, or, to cut, if it can't be changed, as
/// Flutter's own Copy and Cut.
Future<void> copySelected(
  EditableTextState field, {
  required bool cut,
  required SelectionChangedCause cause,
}) async {
  final before = field.textEditingValue;
  final selection = before.selection;
  if (field.widget.obscureText ||
      !field.widget.selectionEnabled ||
      !selection.isValid ||
      selection.isCollapsed ||
      (cut && field.widget.readOnly)) {
    return;
  }
  // Copy keeps the selection's handles, as Flutter's does; Cut doesn't.
  if (cause == SelectionChangedCause.toolbar) field.hideToolbar(cut);
  final messenger = ScaffoldMessenger.maybeOf(field.context);
  final answer = await Core().copyTyped(selection.textInside(before.text));
  if (!field.mounted) return;
  // Unless it changed meanwhile (a phone's copying answers later).
  if (answer.ok && field.textEditingValue == before) {
    if (cut) {
      field.userUpdateTextEditingValue(before.replaced(selection, ''), cause);
    } else if (cause == SelectionChangedCause.toolbar &&
        defaultTargetPlatform == TargetPlatform.android) {
      // Android's Copy lets go of the selection, as Flutter's does there.
      field.userUpdateTextEditingValue(
        before.copyWith(selection: TextSelection.collapsed(offset: selection.end)),
        cause,
      );
    }
  }
  messenger
    ?..removeCurrentSnackBar()
    ..showSnackBar(
      SnackBar(
        content: Text(
          answer.ok
              ? 'Copied. It clears in 30 seconds.'
              : answer.error ?? 'Couldn\'t copy.',
        ),
      ),
    );
}

/// Buttons for secrets that are shown once during account setup.
class CopySecretButton extends StatelessWidget {
  const CopySecretButton(this.value, {super.key});
  final String value;

  @override
  Widget build(BuildContext context) => TextButton.icon(
    icon: const Icon(Icons.copy_outlined),
    label: const Text('Copy'),
    onPressed: () async {
      final answer = await Core().copyTyped(value);
      if (!context.mounted) return;
      ScaffoldMessenger.of(context)
        ..removeCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(answer.ok
            ? 'Copied. It clears in 30 seconds.'
            : answer.error ?? "Couldn't copy.")));
    },
  );
}
