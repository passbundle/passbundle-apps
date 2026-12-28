// Small pieces every screen uses: the mark, item avatars, the busy flag, and
// the theme menu.
import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import 'core.dart';
import 'glyphs.dart';
import 'icons.dart';
import 'picked_icons.dart';
import 'theme.dart';

/// True while a slow core call runs; the screens don't read from the core then.
final busy = ValueNotifier<bool>(false);

/// True while one of an upload's steps has the core (attaching.dart): a slow
/// call that ends then leaves the busy flag up.
var uploadHasCore = false;

/// How many slow calls [whileBusy] has running now.
var _slowCalls = 0;

/// Whether [whileBusy] has a slow call running now.
bool get slowCallRunning => _slowCalls > 0;

/// Something a tap asked of the core while it was busy with a slower call
/// (Core.ifFree), tried again until it's done: as soon as a slow call ends
/// ([busy]), after each frame drawn meanwhile, and a few times a second
/// besides. [attempt] says whether it was (false while the core is still
/// busy). [stop] when the screen that asked is gone, or what it asked no
/// longer applies.
class WhenFree {
  WhenFree(this.attempt, {this.failed});

  final FutureOr<bool> Function() attempt;

  /// What's done instead when a try fails for another reason than the core
  /// being busy, after which it isn't tried again (a button that showed it
  /// waited is free again). Without it, the failure is reported.
  final VoidCallback? failed;
  Timer? _timer;
  bool _trying = false;

  /// How often it's tried again, at least.
  static const every = Duration(milliseconds: 250);

  /// Whether it waits for the core.
  bool get waiting => _timer != null;

  /// Tries again from now on, until it's done.
  void start() {
    if (_timer != null) return;
    _timer = Timer.periodic(every, (_) => _try());
    busy.addListener(_busyChanged);
    _afterNextFrame();
  }

  void _busyChanged() {
    if (!busy.value) _try();
  }

  void _afterNextFrame() =>
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!waiting) return;
        _try();
        _afterNextFrame();
      });

  Future<void> _try() async {
    if (_trying) return;
    _trying = true;
    try {
      if (await attempt()) stop();
    } catch (_) {
      // Not that the core is busy: it isn't tried again.
      stop();
      final failed = this.failed;
      if (failed == null) rethrow;
      failed();
    } finally {
      _trying = false;
    }
  }

  void stop() {
    if (_timer == null) return;
    _timer?.cancel();
    _timer = null;
    busy.removeListener(_busyChanged);
  }
}

/// For tests: no slow call counts as running, as when the app starts. A
/// test ends without waiting for the calls it started, which then never
/// finish (test/flutter_test_config.dart).
@visibleForTesting
void forgetSlowCalls() {
  _slowCalls = 0;
  busy.value = uploadHasCore;
}

/// Runs a slow call with the busy flag up, until it and every other slow
/// call running beside it are done.
Future<Answer> whileBusy(Future<Answer> Function() call) async {
  _slowCalls++;
  busy.value = true;
  try {
    return await call();
  } finally {
    _slowCalls--;
    busy.value = _slowCalls > 0 || uploadHasCore;
  }
}

/// The PassBundle mark: a padlock whose body is three bands.
class Mark extends StatelessWidget {
  const Mark({super.key, this.size = 28, this.color});

  final double size;
  final Color? color;

  @override
  Widget build(BuildContext context) => CustomPaint(
    size: Size(size * 26 / 32, size),
    painter: _MarkPainter(color ?? Theme.of(context).colorScheme.primary),
  );
}

class _MarkPainter extends CustomPainter {
  _MarkPainter(this.color);

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.scale(size.width / 26, size.height / 32);
    const r85 = Radius.circular(8.5), r45 = Radius.circular(4.5);
    final path = Path()
      // The shackle.
      ..moveTo(4.5, 13)
      ..lineTo(4.5, 8.5)
      ..arcToPoint(const Offset(21.5, 8.5), radius: r85)
      ..lineTo(21.5, 13)
      ..lineTo(17.5, 13)
      ..lineTo(17.5, 8.5)
      ..arcToPoint(const Offset(8.5, 8.5), radius: r45, clockwise: false)
      ..lineTo(8.5, 13)
      ..close()
      // The top band.
      ..moveTo(4.5, 13)
      ..lineTo(21.5, 13)
      ..arcToPoint(const Offset(26, 17.5), radius: r45)
      ..lineTo(26, 18)
      ..lineTo(0, 18)
      ..lineTo(0, 17.5)
      ..arcToPoint(const Offset(4.5, 13), radius: r45)
      ..close()
      // The middle band.
      ..addRect(const Rect.fromLTWH(0, 20, 26, 5))
      // The bottom band.
      ..moveTo(0, 27)
      ..lineTo(26, 27)
      ..lineTo(26, 27.5)
      ..arcToPoint(const Offset(21.5, 32), radius: r45)
      ..lineTo(4.5, 32)
      ..arcToPoint(const Offset(0, 27.5), radius: r45)
      ..close();
    canvas.drawPath(path, Paint()..color = color);
  }

  @override
  bool shouldRepaint(_MarkPainter old) => old.color != color;
}

/// PassBundle's logo, as the web vault and the extension show it
/// (passbundle-clients, brand/wordmark.py): the glossy emerald tile with the
/// mark in white, then the name in lower case, "pass" bold and "bundle"
/// lighter, in the brand's two tones. [size] is the tile's; the rest keeps
/// the logo's proportions (a 42-unit tile, 12 to the name, the name at 31).
class Wordmark extends StatelessWidget {
  const Wordmark({super.key, this.size = 42});

  final double size;

  @override
  Widget build(BuildContext context) {
    final c = context.colors;
    final u = size / 42;
    final font = 31 * u;
    TextStyle style(double weight, Color color) => TextStyle(
      fontFamily: passBundleFontFamily,
      fontSize: font,
      fontWeight: weight >= 600 ? FontWeight.w700 : FontWeight.w400,
      fontVariations: [FontVariation('wght', weight)],
      letterSpacing: -0.02 * font,
      height: 1,
      color: color,
    );
    return Semantics(
      label: 'PassBundle',
      excludeSemantics: true,
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          LogoTile(
            size: size,
            // The lock is 18 of the tile's 42 units wide.
            child: Mark(size: 18 * u * 32 / 26, color: Colors.white),
          ),
          SizedBox(width: 12 * u),
          // The logo doesn't grow with the text size: it's a picture.
          Text.rich(
            TextSpan(
              children: [
                TextSpan(text: 'pass', style: style(700, c.wordmarkPass)),
                TextSpan(text: 'bundle', style: style(450, c.wordmarkBundle)),
              ],
            ),
            textScaler: TextScaler.noScaling,
            maxLines: 1,
            softWrap: false,
          ),
        ],
      ),
    );
  }
}

/// An item's tile: a login's website's icon on a white tile, or its first
/// letter on a tint of the login color where there's none, and everything
/// else, items made from a template with a look of its own included, its
/// category's flat tile (passbundle-clients, item-tile.component.ts), so a
/// list is never a column of identical keys. The same on a phone, a
/// computer, and in the web vault.
class Avatar extends StatelessWidget {
  const Avatar({
    super.key,
    required this.name,
    required this.kind,
    this.category,
    this.template,
    this.iconHost,
    this.account,
    this.picked,
    this.size = 36,
  });

  /// Its summary from the core (`name`, `kind`, `category`, `templateId`,
  /// `iconHost`), as lists have it.
  Avatar.of(Map<String, dynamic> item, {Key? key, double size = 36})
    : this(
        key: key,
        name: item['name'] as String,
        kind: item['kind'] as String,
        category: item['category'] as String?,
        template: item['templateId'] as String?,
        iconHost: item['iconHost'] as String?,
        account: item['account'] as String?,
        picked: item['picked'] as Map?,
        size: size,
      );

  final String name;
  final String kind;

  /// Its category (core/src/templates.rs), its kind's when null.
  final String? category;

  /// The template it was made from, by id: a built-in one may have a glyph
  /// of its own on its category's tile (a database, a router).
  final String? template;

  /// A login's website, for its icon (core/src/icons.rs).
  final String? iconHost;

  /// Its account, when it's listed beside other accounts' ("All
  /// accounts"): its icon comes from that account's server.
  final String? account;

  /// A login's picked icon (picked_icons.dart): `{symbol, tone}` or `{png}`,
  /// which wins over its website's icon and its category.
  final Map? picked;
  final double size;

  /// The first letter or digit of a name, or nothing when it has none.
  static String letter(String name) {
    for (final c in name.characters) {
      if (RegExp(r'[\p{L}\p{N}]', unicode: true).hasMatch(c)) {
        return c.toUpperCase();
      }
    }
    return '';
  }

  @override
  Widget build(BuildContext context) {
    if (kind == 'login') {
      switch (picked) {
        case {'symbol': final String symbol, 'tone': final String tone}:
          return JewelTile(
            key: const ValueKey('picked-symbol'),
            jewel: PickedIcons.jewel(symbol, tone),
            size: size,
          );
        case {'png': final String png}:
          return PickedPictureTile(
            png: png,
            size: size,
            letter: letterTile(context),
          );
      }
    }
    final category = this.category ?? (kind == 'login' ? 'login' : null);
    if (category != 'login') {
      return JewelTile(
        jewel: category == null
            ? ItemKind.of(kind)
            : Categories.forItem(category, template),
        size: size,
      );
    }
    final host = iconHost;
    if (host != null) {
      return _SiteIcon(
        host: host,
        account: account,
        size: size,
        letter: letterTile(context),
      );
    }
    return letterTile(context);
  }

  Widget letterTile(BuildContext context) {
    final c = context.colors;
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: c.letterTile,
        borderRadius: BorderRadius.circular(size * 0.28),
      ),
      alignment: Alignment.center,
      child: Text(
        letter(name),
        // The tile doesn't grow with the text size, so its letter doesn't either.
        textScaler: TextScaler.noScaling,
        style: TextStyle(
          color: c.letter,
          fontWeight: FontWeight.w700,
          fontSize: size * 0.44,
        ),
      ),
    );
  }
}

/// A login's website's icon on a white tile, once the core has it; its
/// letter until then, and where there's none.
class _SiteIcon extends StatefulWidget {
  const _SiteIcon({
    required this.host,
    this.account,
    required this.size,
    required this.letter,
  });

  final String host;
  final String? account;
  final double size;
  final Widget letter;

  @override
  State<_SiteIcon> createState() => _SiteIconState();
}

class _SiteIconState extends State<_SiteIcon> {
  ui.Image? icon;
  StreamSubscription<void>? changes;

  @override
  void initState() {
    super.initState();
    ask();
    changes = siteIcons.changes.stream.listen((_) => ask());
  }

  @override
  void didUpdateWidget(_SiteIcon old) {
    super.didUpdateWidget(old);
    if (old.host != widget.host || old.account != widget.account) ask();
  }

  void ask() {
    final known = siteIcons.now(widget.host, widget.account);
    if (!identical(known, SiteIcons.unknown)) {
      setState(() => icon = known as ui.Image?);
      return;
    }
    icon = null;
    final (host, account) = (widget.host, widget.account);
    siteIcons.of(host, account).then((found) {
      if (mounted && widget.host == host && widget.account == account) {
        setState(() => icon = found);
      }
    });
  }

  @override
  void dispose() {
    changes?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final icon = this.icon;
    if (icon == null || !siteIcons.shows(widget.account)) return widget.letter;
    final c = context.colors;
    final size = widget.size;
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: c.siteTile,
        borderRadius: BorderRadius.circular(size * 0.28),
        border: Border.all(color: c.siteTileEdge),
      ),
      alignment: Alignment.center,
      // Drawn already, no larger than a tile needs (icons.dart).
      child: RawImage(
        image: icon,
        width: size * 0.58,
        height: size * 0.58,
        fit: BoxFit.contain,
        filterQuality: FilterQuality.medium,
      ),
    );
  }
}

/// A kind of item's tile, flat, as passbundle.com and the web vault have it:
/// a rounded square tinted with the jewel's tone, and its glyph in the tone
/// itself; in the dark, a lighter tone for both. No sheen and no shadow:
/// only the logo's tile ([LogoTile]) is glossy. The same in the menu, the
/// list, an item, and the New picker, on every screen.
class JewelTile extends StatelessWidget {
  const JewelTile({super.key, required this.jewel, this.size = 36});

  final Jewel jewel;
  final double size;

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: jewel.tint(brightness),
        borderRadius: BorderRadius.circular(size * 0.28),
      ),
      alignment: Alignment.center,
      child: Glyph(
        jewel.glyph,
        size: size * 0.56,
        color: jewel.color(brightness),
        strokeWidth: size < 28 ? 2.2 : 1.9,
      ),
    );
  }
}

/// The logo's tile, the one glossy tile (passbundle-clients,
/// brand/wordmark.py, and the app icons): emerald with a little sheen from
/// the top left, a light top edge, a shade at the bottom, and a soft shadow,
/// like a cut stone, holding [child] (the mark).
class LogoTile extends StatelessWidget {
  const LogoTile({super.key, this.size = 42, required this.child});

  /// The logo's emerald, in the light and the dark alike.
  static const emerald = Color(0xFF0E7A5A);

  final double size;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    final radius = BorderRadius.circular(size * 0.28);
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: emerald,
        borderRadius: radius,
        boxShadow: [
          BoxShadow(
            color: dark ? const Color(0x40000000) : const Color(0x3810201B),
            offset: const Offset(0, 1),
            blurRadius: 2,
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: radius,
        child: Stack(
          fit: StackFit.expand,
          children: [
            // The sheen, from the top left: a two-color gradient, which
            // every renderer draws without a texture of its own.
            DecoratedBox(
              decoration: BoxDecoration(
                gradient: RadialGradient(
                  center: const Alignment(-0.44, -0.64),
                  radius: 0.55,
                  colors: [
                    Color(dark ? 0x4DFFFFFF : 0x52FFFFFF),
                    const Color(0x00FFFFFF),
                  ],
                ),
              ),
            ),
            // The light along the top edge, and the shade at the bottom.
            const Positioned(
              top: 0,
              left: 0,
              right: 0,
              height: 1,
              child: ColoredBox(color: Color(0x59FFFFFF)),
            ),
            Positioned(
              left: 0,
              right: 0,
              bottom: 0,
              height: size * 0.22,
              child: DecoratedBox(
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topCenter,
                    end: Alignment.bottomCenter,
                    colors: [
                      const Color(0x00000000),
                      Color(dark ? 0x40000000 : 0x33000000),
                    ],
                  ),
                ),
              ),
            ),
            Center(child: child),
          ],
        ),
      ),
    );
  }
}

/// The light or dark button, as on the website: a moon while the app is
/// light and a sun while it's dark, and a tap switches. Switching back to
/// what the computer uses follows the computer again; Settings keeps the
/// three-way choice.
class ThemeButton extends StatelessWidget {
  const ThemeButton({super.key, required this.onMode, this.color});

  final ValueChanged<ThemeMode> onMode;
  final Color? color;

  /// What a tap chooses, when the app shows [dark] and the computer uses
  /// [system].
  static ThemeMode next({required bool dark, required Brightness system}) {
    final wanted = dark ? Brightness.light : Brightness.dark;
    if (wanted == system) return ThemeMode.system;
    return dark ? ThemeMode.light : ThemeMode.dark;
  }

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return IconButton(
      tooltip: dark ? 'Switch to light mode' : 'Switch to dark mode',
      icon: Glyph(dark ? Glyphs.sun : Glyphs.moon, size: 22, color: color),
      onPressed: () => onMode(
        next(dark: dark, system: MediaQuery.platformBrightnessOf(context)),
      ),
    );
  }
}

/// A centered card for the sign-in and unlock screens.
class Centered extends StatelessWidget {
  const Centered({super.key, required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final page = Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 400),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: children,
          ),
        ),
      ),
    );
    // Under what's along the top: a computer's window strip
    // (window_chrome.dart), or a phone's clock and camera, which a page that
    // the keyboard pushes up, or one that's longer than the screen, would
    // otherwise slide under.
    return _Typing(
      // Asked for here, above the Scaffold, which takes the keyboard's room
      // out of what its body is told.
      keyboard: isPhone && MediaQuery.viewInsetsOf(context).bottom > 0,
      child: Scaffold(body: SafeArea(child: page)),
    );
  }
}

/// Whether a phone's keyboard is up over a [Centered] page. Only a change of
/// that rebuilds what asks, not each step of the keyboard sliding in.
class _Typing extends InheritedWidget {
  const _Typing({required this.keyboard, required super.child});

  final bool keyboard;

  static bool of(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<_Typing>()?.keyboard ?? false;

  @override
  bool updateShouldNotify(_Typing old) => old.keyboard != keyboard;
}

/// The logo at the top of a [heading], and the space under it. It fades out
/// while a phone's keyboard is up, so the title and the fields have the room,
/// and comes back when the keyboard goes.
class _HeadingLogo extends StatelessWidget {
  const _HeadingLogo();

  @override
  Widget build(BuildContext context) {
    const logo = Padding(
      padding: EdgeInsets.only(bottom: 28),
      child: Center(child: Wordmark(size: 44)),
    );
    final typing = _Typing.of(context);
    // With animations off (iOS's Reduce Motion), there or not, at once.
    if (MediaQuery.disableAnimationsOf(context)) {
      return typing ? const SizedBox.shrink() : logo;
    }
    return AnimatedCrossFade(
      duration: const Duration(milliseconds: 200),
      sizeCurve: Curves.easeOut,
      crossFadeState: typing
          ? CrossFadeState.showSecond
          : CrossFadeState.showFirst,
      firstChild: logo,
      secondChild: const SizedBox(width: double.infinity),
    );
  }
}

/// The logo (away while a phone's keyboard is up), the screen's title, and
/// under it what it's about (an email), with [detail] smaller under that (its
/// server).
Widget heading(
  BuildContext context,
  String title,
  String? subtitle, {
  String? detail,
}) => Column(
  children: [
    const _HeadingLogo(),
    Text(
      title,
      textAlign: TextAlign.center,
      style: Theme.of(context).textTheme.headlineSmall
          ?.copyWith(fontWeight: FontWeight.w700),
    ),
    if (subtitle != null) ...[
      const SizedBox(height: 6),
      Text(
        subtitle,
        textAlign: TextAlign.center,
        style: TextStyle(color: context.colors.muted),
      ),
    ],
    if (detail != null) ...[
      const SizedBox(height: 2),
      Text(
        detail,
        textAlign: TextAlign.center,
        style: TextStyle(color: context.colors.muted, fontSize: 12),
      ),
    ],
    const SizedBox(height: 28),
  ],
);

/// The last step of something that can't be undone (moving to the trash,
/// deleting, clearing history): a red button, as the web vault's
/// confirmations have it, in place of the green one.
ButtonStyle dangerButton(BuildContext context) {
  final scheme = Theme.of(context).colorScheme;
  return FilledButton.styleFrom(
    backgroundColor: scheme.error,
    foregroundColor: scheme.onError,
  );
}

/// What's in a dialog on a computer, under its title and Close: as tall as
/// what's in it, up to the dialog's most, scrolling past that. A phone shows
/// the same on a page of its own, with its top bar.
class DialogPage extends StatelessWidget {
  const DialogPage({
    super.key,
    required this.title,
    required this.children,
    this.closeTooltip = 'Close',
    this.onClose,
    this.padding = const EdgeInsets.fromLTRB(20, 4, 20, 24),
  });

  final String title;
  final List<Widget> children;
  final String closeTooltip;

  /// What Close does: closes the dialog without an answer, unless given.
  final VoidCallback? onClose;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(8, 8, 16, 4),
        child: Row(
          children: [
            IconButton(
              tooltip: closeTooltip,
              icon: const Icon(Icons.close_rounded),
              onPressed: onClose ?? () => Navigator.of(context).maybePop(),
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
      Flexible(
        child: ListView(shrinkWrap: true, padding: padding, children: children),
      ),
    ],
  );
}

/// A button that shows a spinner while its work runs.
class WorkingButton extends StatelessWidget {
  const WorkingButton({
    super.key,
    required this.label,
    required this.working,
    required this.onPressed,
    this.style,
  });

  final String label;
  final bool working;

  /// Null keeps it off, as while another of the screen's calls is out.
  final VoidCallback? onPressed;

  /// Its look, where it isn't the primary one ([dangerButton]).
  final ButtonStyle? style;

  @override
  Widget build(BuildContext context) => FilledButton(
    style: style,
    onPressed: working ? null : onPressed,
    child: working
        ? const SizedBox(
            width: 18,
            height: 18,
            child: CircularProgressIndicator(strokeWidth: 2),
          )
        : Text(label),
  );
}

/// One of a few choices, in a dialog: null if dismissed. A list of radio
/// rows, so each choice has the width it needs, at any text size.
Future<T?> chooseOne<T>(
  BuildContext context, {
  required String title,
  String? description,
  required T selected,
  required List<(T, String)> choices,
}) => showDialog<T>(
  context: context,
  builder: (context) => AlertDialog(
    title: Text(title),
    contentPadding: const EdgeInsets.fromLTRB(0, 16, 0, 8),
    content: SingleChildScrollView(
      child: RadioGroup<T>(
        groupValue: selected,
        onChanged: (value) => Navigator.pop(context, value),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (description != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 0, 24, 8),
                child: Text(
                  description,
                  style: TextStyle(color: context.colors.muted),
                ),
              ),
            for (final (value, label) in choices)
              RadioListTile<T>(
                value: value,
                title: Text(label),
                contentPadding: const EdgeInsets.symmetric(horizontal: 12),
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
    ],
  ),
);

/// A phone screen's title, big, with what goes beside it: the vault's Sync
/// and Lock, say, or a way back.
class PageTitle extends StatelessWidget {
  const PageTitle(
    this.title, {
    super.key,
    this.leading,
    this.actions = const [],
  });

  final String title;
  final Widget? leading;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) => Padding(
    padding: EdgeInsets.fromLTRB(leading == null ? 20 : 6, 8, 8, 4),
    child: ConstrainedBox(
      constraints: const BoxConstraints(minHeight: 52),
      child: Row(
        children: [
          ?leading,
          Expanded(
            child: Semantics(
              header: true,
              child: Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: leading == null ? 30 : 24,
                  fontWeight: FontWeight.w700,
                  letterSpacing: -0.3,
                ),
              ),
            ),
          ),
          ...actions,
        ],
      ),
    ),
  );
}
