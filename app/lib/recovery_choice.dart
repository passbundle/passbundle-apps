// "If you forget your master password", the step of personal sign-up right
// after the master password (DESIGN.md in the meta repo, "Strict: no way
// back (D54)", "At personal sign-up, a step of its own", and the mockup the
// owner approved, docs/mockups/signup-strict-step.html): two cards of the
// same size, each one radio choice that a tap, Space, or Enter picks, with
// nothing picked at first and the other faded once one is; each with its
// drawing (recovery_art.dart), its path from "Forgot your master password?",
// and its three lines. Strict shows its warning and a tick that's unticked
// each time Strict is picked, and the button and the line under the cards
// say what comes next. Picking Strict throws away a code already shown.
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';

import 'recovery_art.dart';
import 'theme.dart';

class RecoveryChoice extends StatefulWidget {
  const RecoveryChoice({
    super.key,
    required this.email,
    required this.keep,
    required this.strict,
    required this.forget,
    required this.keeping,
  });
  final bool email, keeping;
  final VoidCallback keep, strict, forget;

  @override
  State<RecoveryChoice> createState() => _RecoveryChoiceState();
}

class _RecoveryChoiceState extends State<RecoveryChoice> {
  late bool? strict = widget.keeping ? false : null;
  bool acknowledged = false;

  void pick(bool choice) {
    setState(() {
      strict = choice;
      acknowledged = false;
    });
    if (choice) widget.forget();
  }

  @override
  Widget build(BuildContext context) {
    final colors = context.colors;
    final warning = strict == true;
    final hint = switch (strict) {
      null => 'Pick one to continue.',
      false => 'Next: your 12-word recovery code.',
      true when acknowledged =>
        'Next: your second step. No recovery code is made.',
      true => 'Tick the box to continue with Strict.',
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          'If you forget your master password',
          style: Theme.of(context).textTheme.headlineSmall,
        ),
        const SizedBox(height: 8),
        Text(
          'Pick one. This decides whether you can ever get back into your vault.',
          style: TextStyle(color: colors.muted, fontSize: 16),
        ),
        const SizedBox(height: 24),
        _Pair(
          children: [
            for (final choice in [false, true])
              _Card(
                strict: choice,
                email: widget.email,
                selected: strict,
                onTap: () => pick(choice),
              ),
          ],
        ),
        if (warning)
          // A Material of its own, so the tick's ink shows on its color.
          Padding(
            padding: const EdgeInsets.only(top: 18),
            child: Material(
              color: recoveryRed.withValues(alpha: .08),
              shape: RoundedRectangleBorder(
                side: const BorderSide(color: recoveryRed),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    RecoveryArt.warning.draw(),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'With Strict, forgetting your master password means losing everything in your vault.',
                            style: TextStyle(fontWeight: FontWeight.bold),
                          ),
                          const Text(
                            "No recovery code is made. Keep your master password somewhere you'll always find it.",
                          ),
                          CheckboxListTile(
                            value: acknowledged,
                            contentPadding: EdgeInsets.zero,
                            controlAffinity: ListTileControlAffinity.leading,
                            onChanged: (v) =>
                                setState(() => acknowledged = v == true),
                            title: const Text(
                              'I understand nobody can get me back in',
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        const SizedBox(height: 20),
        Semantics(
          liveRegion: true,
          child: Text(hint, textAlign: TextAlign.center),
        ),
        const SizedBox(height: 8),
        Center(
          child: FilledButton(
            style: warning
                ? FilledButton.styleFrom(
                    backgroundColor: recoveryRed,
                    foregroundColor: Colors.white,
                    disabledBackgroundColor: recoveryRed.withValues(alpha: .45),
                    disabledForegroundColor: Colors.white,
                  )
                : null,
            onPressed: switch (strict) {
              false => widget.keep,
              true when acknowledged => widget.strict,
              _ => null,
            },
            child: Text(switch (strict) {
              false => 'Continue to my recovery code',
              true => 'Turn on Strict',
              null => 'Continue',
            }),
          ),
        ),
        const SizedBox(height: 12),
        Text(
          'You can change this later in Settings, under Getting back in.',
          style: TextStyle(color: colors.muted),
          textAlign: TextAlign.center,
        ),
      ],
    );
  }
}

// Measure both at the available width, including wrapped lines and text
// scaling. Give them the taller height in either orientation.
class _Pair extends MultiChildRenderObjectWidget {
  const _Pair({required super.children});
  @override
  RenderObject createRenderObject(BuildContext context) => _CardLayout();
}

/// Where each card goes, as the layout sets it.
class _PairData extends ContainerBoxParentData<RenderBox> {}

class _CardLayout extends RenderBox
    with
        ContainerRenderObjectMixin<RenderBox, _PairData>,
        RenderBoxContainerDefaultsMixin<RenderBox, _PairData> {
  @override
  void setupParentData(RenderBox child) {
    if (child.parentData is! _PairData) child.parentData = _PairData();
  }

  @override
  void performLayout() {
    const gap = 20.0;
    final wide = constraints.maxWidth >= 720;
    final w = wide ? (constraints.maxWidth - gap) / 2 : constraints.maxWidth;
    final loose = BoxConstraints.tightFor(width: w);
    final cards = [firstChild!, lastChild!];
    double h = 0;
    for (final card in cards) {
      card.layout(loose, parentUsesSize: true);
      if (card.size.height > h) h = card.size.height;
    }
    for (final card in cards) {
      card.layout(
        BoxConstraints.tightFor(width: w, height: h),
        parentUsesSize: true,
      );
    }
    (lastChild!.parentData! as BoxParentData).offset = wide
        ? Offset(w + gap, 0)
        : Offset(0, h + gap);
    size = Size(constraints.maxWidth, wide ? h : 2 * h + gap);
  }

  @override
  void paint(PaintingContext context, Offset offset) =>
      defaultPaint(context, offset);

  @override
  bool hitTestChildren(BoxHitTestResult result, {required Offset position}) =>
      defaultHitTestChildren(result, position: position);
}

class _Card extends StatelessWidget {
  const _Card({
    required this.strict,
    required this.email,
    required this.selected,
    required this.onTap,
  });
  final bool strict, email;
  final bool? selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final colors = context.colors;
    final checked = selected == strict;
    final accent = strict ? recoveryRed : recoveryBlue;
    final title = strict ? 'Strict: no way back' : 'Keep a way back';
    final tag = strict
        ? 'For people who never forget'
        : 'Most people pick this';
    final facts = strict
        ? const [
            (
              RecoveryArt.no,
              'Only your master password and your second step open your account.',
            ),
            (
              RecoveryArt.no,
              'Nobody can get you back in: not us, not a code, not anyone.',
            ),
            (
              RecoveryArt.info,
              'You can turn it off later in Settings. That takes 7 days, and every device is told first.',
            ),
          ]
        : const [
            (
              RecoveryArt.yes,
              'Next you get 12 words to write down or print, and keep somewhere safe.',
            ),
            (
              RecoveryArt.yes,
              "We still can't read your vault. The code opens it on your device, never on ours.",
            ),
            (
              RecoveryArt.yes,
              "The wait gives you time to cancel if it wasn't you.",
            ),
          ];
    Widget chip(String text, [RecoveryArt? icon, Color? end]) {
      final crossed = strict && end == null;
      final dark = Theme.of(context).brightness == Brightness.dark;
      return Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
        decoration: BoxDecoration(
          color: end?.withValues(alpha: .09) ?? colors.raised,
          border: Border.all(color: end?.withValues(alpha: .4) ?? colors.line),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (icon != null) ...[icon.draw(), const SizedBox(width: 6)],
            Flexible(
              child: Text(
                text,
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: end == null ? null : FontWeight.w600,
                  color: crossed ? colors.muted : (dark ? colors.text : end),
                  decoration: crossed ? TextDecoration.lineThrough : null,
                ),
              ),
            ),
          ],
        ),
      );
    }

    final path = strict
        ? 'No recovery code or emailed code. Your vault is gone.'
        : "Recovery code plus ${email ? 'emailed code plus ' : ''}3-day wait. You're back in.";
    return Opacity(
      key: ValueKey(strict ? 'strict-card' : 'keep-card'),
      opacity: selected == null || checked ? 1 : .55,
      child: Semantics(
        container: true,
        focusable: true,
        checked: checked,
        inMutuallyExclusiveGroup: true,
        label:
            '$title. $tag. Forgot your master password? $path ${facts.map((f) => f.$2).join(' ')}',
        onTap: onTap,
        child: CallbackShortcuts(
          bindings: {
            const SingleActivator(LogicalKeyboardKey.space): onTap,
            const SingleActivator(LogicalKeyboardKey.enter): onTap,
          },
          child: Material(
            color: colors.raised,
            clipBehavior: Clip.antiAlias,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: BorderSide(color: checked ? accent : colors.line, width: 2),
            ),
            child: InkWell(
              onTap: onTap,
              excludeFromSemantics: true,
              focusColor: colors.selectedRing.withValues(alpha: .25),
              child: ExcludeSemantics(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Container(
                      height: 150,
                      margin: const EdgeInsets.all(2),
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: const Alignment(-.36, -1),
                          end: const Alignment(.36, 1),
                          colors: strict
                              ? const [Color(0xfffdf1ed), Color(0xfff8dcd3)]
                              : const [Color(0xffeef4fe), Color(0xffdce9fc)],
                        ),
                      ),
                      child: Stack(
                        children: [
                          Center(
                            child: FittedBox(
                              child:
                                  (strict
                                          ? RecoveryArt.strict
                                          : RecoveryArt.keep)
                                      .draw(),
                            ),
                          ),
                          Positioned(
                            top: 12,
                            right: 12,
                            child: Container(
                              width: 24,
                              height: 24,
                              decoration: BoxDecoration(
                                shape: BoxShape.circle,
                                color: Colors.white,
                                border: Border.all(
                                  width: 2,
                                  color: checked
                                      ? accent
                                      : const Color(0xff9aa5b3),
                                ),
                              ),
                              child: checked
                                  ? Icon(Icons.circle, size: 12, color: accent)
                                  : null,
                            ),
                          ),
                        ],
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.all(18),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            title,
                            style: const TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 9,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: strict
                                  ? const Color(0xfffcece7)
                                  : const Color(0xffeaf1fc),
                              borderRadius: BorderRadius.circular(30),
                            ),
                            child: Text(
                              tag,
                              style: TextStyle(
                                color: accent,
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                          Container(
                            width: double.infinity,
                            margin: const EdgeInsets.symmetric(vertical: 14),
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: colors.well,
                              borderRadius: BorderRadius.circular(10),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  'Forgot your master password?',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: colors.muted,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 8),
                                Wrap(
                                  spacing: 6,
                                  runSpacing: 6,
                                  crossAxisAlignment: WrapCrossAlignment.center,
                                  children: [
                                    chip(
                                      'Recovery code',
                                      strict ? null : RecoveryArt.code,
                                    ),
                                    if (!strict && email) const Text('+'),
                                    if (strict || email)
                                      chip(
                                        'Emailed code',
                                        strict ? null : RecoveryArt.mail,
                                      ),
                                    if (!strict) ...[
                                      const Text('+'),
                                      chip('3-day wait', RecoveryArt.clock),
                                    ],
                                    // The app's font has no arrow: the
                                    // icon font's, in the muted color.
                                    Icon(
                                      Icons.arrow_forward_rounded,
                                      size: 14,
                                      color: colors.muted,
                                      semanticLabel: 'then',
                                    ),
                                    chip(
                                      strict
                                          ? 'Your vault is gone'
                                          : "You're back in",
                                      null,
                                      strict ? recoveryRed : recoveryGreen,
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                          for (final (mark, line) in facts)
                            Padding(
                              padding: const EdgeInsets.only(bottom: 9),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  mark.draw(),
                                  const SizedBox(width: 10),
                                  Expanded(child: Text(line)),
                                ],
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
