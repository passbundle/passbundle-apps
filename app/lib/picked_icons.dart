// An icon the person picks for a login (the meta repo's DESIGN.md, "Website
// icons for a local vault, and icons people pick (D44)";
// core/src/picked_icon.rs): one of the folder icons' symbols in one of
// their tones, or a small PNG the core drew from a picture of their own.
// It's kept in the login itself, in a hidden field, so it goes wherever the
// login goes (every device, the web vault, the extension, an export), and
// it wins over the website's icon. The core gives it with each login
// (`picked`: `{symbol, tone}` or `{png}`), and the editor sends it back the
// same way (`icon`), or null for none.
import 'dart:convert';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'folder_looks.dart';
import 'glyphs.dart';
import 'icons.dart';
import 'theme.dart';
import 'widgets.dart';

abstract final class PickedIcons {
  /// The symbols, in the picker's order, with the names a screen reader
  /// says: the folder icons' (folder_looks.dart), the same as the web
  /// vault's.
  static const symbols = <(String, String)>[
    ('key', 'Key'),
    ('lock', 'Lock'),
    ('shield', 'Shield'),
    ('bank', 'Bank'),
    ('coins', 'Money'),
    ('card', 'Card'),
    ('envelope', 'Email'),
    ('chat', 'Chat'),
    ('people', 'People'),
    ('globe', 'Globe'),
    ('browser', 'Browser'),
    ('server', 'Server'),
    ('terminal', 'Terminal'),
    ('code', 'Code'),
    ('phone', 'Phone'),
    ('laptop', 'Laptop'),
    ('desktop', 'Computer'),
    ('wifi', 'Wi-Fi'),
    ('identity', 'ID card'),
    ('license', 'License'),
    ('note', 'Document'),
    ('star', 'Star'),
    ('lifebuoy', 'Help'),
    ('folder', 'Folder'),
  ];

  /// The tones, by their everyday names.
  static const tones = <(String, String)>[
    ('sapphire', 'Blue'),
    ('aquamarine', 'Sky blue'),
    ('turquoise', 'Teal'),
    ('emerald', 'Green'),
    ('gold', 'Gold'),
    ('topaz', 'Orange'),
    ('garnet', 'Red'),
    ('ruby', 'Pink'),
    ('amethyst', 'Purple'),
    ('onyx', 'Gray'),
  ];

  /// What a new pick starts at.
  static const startSymbol = 'key';
  static const startTone = 'sapphire';

  /// A symbol's flat tile: its glyph in its tone, or the key's glyph, or
  /// gray, for a name this app doesn't know (a newer one).
  static Jewel jewel(String symbol, String tone) {
    final (light, dark) = FolderLooks.tones[tone] ?? FolderLooks.tones['onyx']!;
    return Jewel(FolderLooks.icons[symbol] ?? Glyphs.key, light, dark);
  }

  /// What the editor's "Icon" row says it is.
  static String words(Map? icon) => switch (icon) {
    {'symbol': String _, 'tone': String _} => 'Symbol',
    {'png': String _} => 'Your picture',
    _ => 'Website icon or letter',
  };

  /// The most bytes of a picked PNG (core/src/picked_icon.rs, `MOST_PNG`).
  static const mostPng = 2700;
}

/// A login's picked picture on the white tile a website's icon has, drawn
/// once; its letter while it's drawn, or if it won't draw.
class PickedPictureTile extends StatefulWidget {
  const PickedPictureTile({
    super.key,
    required this.png,
    required this.size,
    required this.letter,
  });

  /// The PNG, in base64, as the core gives it.
  final String png;
  final double size;
  final Widget letter;

  @override
  State<PickedPictureTile> createState() => _PickedPictureTileState();
}

class _PickedPictureTileState extends State<PickedPictureTile> {
  /// Pictures drawn already, by their base64: the same login shows in more
  /// than one list.
  static final _drawn = <String, ui.Image>{};

  ui.Image? image;

  @override
  void initState() {
    super.initState();
    load();
  }

  @override
  void didUpdateWidget(PickedPictureTile old) {
    super.didUpdateWidget(old);
    if (old.png != widget.png) load();
  }

  void load() {
    final png = widget.png;
    image = _drawn[png];
    if (image != null) return;
    final Future<ui.Image?> drawing;
    try {
      drawing = SiteIcons.picture(base64Decode(png));
    } on FormatException {
      return;
    }
    drawing.then((drawn) {
      if (drawn == null) return;
      _drawn[png] = drawn;
      while (_drawn.length > 256) {
        _drawn.remove(_drawn.keys.first);
      }
      if (mounted && widget.png == png) setState(() => image = drawn);
    });
  }

  @override
  Widget build(BuildContext context) {
    final image = this.image;
    if (image == null) return widget.letter;
    final c = context.colors;
    final size = widget.size;
    return Container(
      key: const ValueKey('picked-picture'),
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: c.siteTile,
        borderRadius: BorderRadius.circular(size * 0.28),
        border: Border.all(color: c.siteTileEdge),
      ),
      alignment: Alignment.center,
      child: RawImage(
        image: image,
        width: size * 0.58,
        height: size * 0.58,
        fit: BoxFit.contain,
        filterQuality: FilterQuality.medium,
      ),
    );
  }
}

/// The editor's "Icon", for a login: the tile as it is now, what it is, and
/// "Change", which opens [chooseIcon].
class IconRow extends StatelessWidget {
  const IconRow({
    super.key,
    required this.name,
    required this.icon,
    required this.onChanged,
    this.iconHost,
  });

  /// The login's name, for its letter.
  final String name;

  /// Its picked icon as the editor will send it: null for none.
  final Map<String, dynamic>? icon;
  final ValueChanged<Map<String, dynamic>?> onChanged;

  /// Its website, whose icon shows when it has none of its own.
  final String? iconHost;

  @override
  Widget build(BuildContext context) {
    final c = context.colors;
    return Row(
      key: const ValueKey('editor-icon'),
      children: [
        Avatar(
          name: name,
          kind: 'login',
          picked: icon,
          iconHost: iconHost,
          size: 40,
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Icon'),
              Text(
                PickedIcons.words(icon),
                key: const ValueKey('editor-icon-is'),
                style: TextStyle(color: c.muted),
              ),
            ],
          ),
        ),
        TextButton(
          key: const ValueKey('editor-icon-change'),
          onPressed: () async {
            final chosen = await chooseIcon(context, name: name, icon: icon);
            if (chosen != null) onChanged(chosen.icon);
          },
          child: const Text('Change'),
        ),
      ],
    );
  }
}

/// "Choose an icon": the website's icon or letter, a symbol and a color, or
/// a picture of the person's own. Null if canceled; otherwise the icon
/// chosen, null in it for none.
Future<({Map<String, dynamic>? icon})?> chooseIcon(
  BuildContext context, {
  required String name,
  Map<String, dynamic>? icon,
}) => showDialog<({Map<String, dynamic>? icon})>(
  context: context,
  builder: (context) => _IconDialog(name: name, icon: icon),
);

class _IconDialog extends StatefulWidget {
  const _IconDialog({required this.name, this.icon});

  final String name;
  final Map<String, dynamic>? icon;

  @override
  State<_IconDialog> createState() => _IconDialogState();
}

class _IconDialogState extends State<_IconDialog> {
  /// "letter", "symbol", or "picture".
  late String choice = switch (widget.icon) {
    {'symbol': String _} => 'symbol',
    {'png': String _} => 'picture',
    _ => 'letter',
  };
  late String symbol = widget.icon?['symbol'] as String? ?? PickedIcons.startSymbol;
  late String tone = widget.icon?['tone'] as String? ?? PickedIcons.startTone;
  late String? png = widget.icon?['png'] as String?;
  String? error;
  bool working = false;

  Map<String, dynamic>? get chosen => switch (choice) {
    'symbol' => {'symbol': symbol, 'tone': tone},
    'picture' when png != null => {'png': png},
    _ => null,
  };

  /// The device's own picker, then the core makes the picture an icon.
  Future<void> pickPicture() async {
    setState(() {
      error = null;
      working = true;
    });
    Map<String, dynamic>? picked;
    try {
      picked = await Core.pickFile(5 * 1024 * 1024, picture: true);
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() {
          working = false;
          error = e.message ?? 'Couldn\'t open the file picker.';
        });
      }
      return;
    }
    if (!mounted) return;
    if (picked == null) {
      setState(() => working = false);
      return;
    }
    final path = picked['path'] as String?;
    if (picked['tooLarge'] == true || path == null) {
      final words = picked['tooLarge'] == true
          ? 'That picture is too large. Use one under 5 MB and 4,096 pixels a side.'
          : picked['error'] as String? ?? 'Couldn\'t open that file.';
      await Core.forgetPicked();
      if (!mounted) return;
      setState(() {
        working = false;
        error = words;
      });
      return;
    }
    final answer = await Core.iconPicture(path);
    await Core.forgetPicked();
    if (!mounted) return;
    setState(() {
      working = false;
      if (answer.ok && answer.body['png'] is String) {
        png = answer.body['png'] as String;
        choice = 'picture';
      } else {
        error = answer.error ?? 'PassBundle couldn\'t read that picture.';
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final c = context.colors;
    final scheme = Theme.of(context).colorScheme;
    final chosen = this.chosen;
    return AlertDialog(
      key: const ValueKey('choose-icon'),
      title: const Text('Choose an icon'),
      contentPadding: const EdgeInsets.fromLTRB(0, 16, 0, 8),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: RadioGroup<String>(
            groupValue: choice,
            onChanged: (value) => setState(() {
              choice = value ?? choice;
              error = null;
            }),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Center(
                  child: Avatar(
                    key: const ValueKey('choose-icon-preview'),
                    name: widget.name,
                    kind: 'login',
                    picked: chosen,
                    size: 56,
                  ),
                ),
                const SizedBox(height: 8),
                const RadioListTile<String>(
                  key: ValueKey('icon-letter'),
                  value: 'letter',
                  title: Text('Website icon or letter'),
                ),
                const RadioListTile<String>(
                  key: ValueKey('icon-symbol'),
                  value: 'symbol',
                  title: Text('Symbol'),
                ),
                if (choice == 'symbol') ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(24, 4, 24, 8),
                    child: Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final (id, label) in PickedIcons.symbols)
                          _Choice(
                            key: ValueKey('icon-symbol-$id'),
                            label: label,
                            selected: id == symbol,
                            onTap: () => setState(() => symbol = id),
                            child: JewelTile(
                              jewel: PickedIcons.jewel(id, tone),
                              size: 36,
                            ),
                          ),
                      ],
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(24, 4, 24, 8),
                    child: Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final (id, label) in PickedIcons.tones)
                          _Choice(
                            key: ValueKey('icon-tone-$id'),
                            label: label,
                            selected: id == tone,
                            onTap: () => setState(() => tone = id),
                            child: _ToneDot(tone: id),
                          ),
                      ],
                    ),
                  ),
                ],
                const RadioListTile<String>(
                  key: ValueKey('icon-picture'),
                  value: 'picture',
                  title: Text('Picture'),
                ),
                if (choice == 'picture')
                  Padding(
                    padding: const EdgeInsets.fromLTRB(24, 0, 24, 8),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'It\'s made into a small square and kept in this login, so your other devices show it too.',
                          style: TextStyle(color: c.muted, height: 1.35),
                        ),
                        const SizedBox(height: 8),
                        OutlinedButton(
                          key: const ValueKey('icon-choose-picture'),
                          onPressed: working ? null : pickPicture,
                          child: Text(
                            png == null ? 'Choose a picture' : 'Choose another picture',
                          ),
                        ),
                      ],
                    ),
                  ),
                if (error != null)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(24, 4, 24, 0),
                    child: Semantics(
                      liveRegion: true,
                      child: Text(
                        error!,
                        key: const ValueKey('icon-error'),
                        style: TextStyle(color: scheme.error, height: 1.35),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const ValueKey('icon-use'),
          // A picture to choose, before there's one: nothing to use yet.
          onPressed: choice == 'picture' && png == null
              ? null
              : () => Navigator.pop(context, (icon: chosen)),
          child: const Text('Use this icon'),
        ),
      ],
    );
  }
}

/// One symbol or color to pick: named for screen readers, and outlined
/// when it's the one picked.
class _Choice extends StatelessWidget {
  const _Choice({
    super.key,
    required this.label,
    required this.selected,
    required this.onTap,
    required this.child,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Tooltip(
      message: label,
      child: Semantics(
        label: label,
        button: true,
        selected: selected,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(12),
          child: Container(
            padding: const EdgeInsets.all(3),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                width: 2,
                color: selected ? scheme.primary : Colors.transparent,
              ),
            ),
            child: ExcludeSemantics(child: child),
          ),
        ),
      ),
    );
  }
}

/// A tone, as a dot of its color.
class _ToneDot extends StatelessWidget {
  const _ToneDot({required this.tone});

  final String tone;

  @override
  Widget build(BuildContext context) {
    final (light, dark) = FolderLooks.tones[tone] ?? FolderLooks.tones['onyx']!;
    final color = Theme.of(context).brightness == Brightness.dark ? dark : light;
    return Container(
      width: 24,
      height: 24,
      decoration: BoxDecoration(color: color, shape: BoxShape.circle),
    );
  }
}
