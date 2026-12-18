// Websites' icons on logins' tiles, as the web vault and the extension show
// them: for an account, from its server's icon service, through the core,
// which keeps them in memory while the vault is open (core/src/icons.rs). A
// few at a time, once each, drawn no larger than a tile needs, and none at
// all when Settings turns them off. Nothing of them is written to the
// device. A local vault's come from each site itself, only while its own
// setting is on: the core asks the sites that are due as the vault opens
// and keeps the icons inside the vault, encrypted, for a month
// (core/src/site_icons.rs; the meta repo's DESIGN.md, "Website icons for a
// local vault, and icons people pick (D44)").
import 'dart:async';
import 'dart:collection';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';

import 'core.dart';

/// Whether logins show their websites' icons (Settings, "Show website
/// icons"): read once from the core, and told when it changes.
final siteIcons = SiteIcons();

class SiteIcons {
  /// The most a side of an icon may be, as the core has it (`MAX_SIDE`):
  /// one that says it's larger isn't drawn at all.
  static const maxSide = 256;

  /// How large icons are drawn, at most, in pixels: a tile's size on the
  /// densest screens.
  static const drawn = 128;

  /// Each host's icon, drawn, or null for none, once known.
  final _known = <String, ui.Image?>{};
  final _waiting = <String, Completer<ui.Image?>>{};
  final _queue = Queue<String>();
  int _running = 0;

  /// Bumped by [forget], so an answer asked for before isn't kept after.
  int _session = 0;

  /// Bumped when icons are turned on or off, so tiles ask again.
  final changes = StreamController<void>.broadcast();

  bool? _on;

  /// Whether accounts' logins show their websites' icons (Settings, "Show
  /// website icons"), which never reaches a local vault.
  bool get on => _on ??= Core().appearance()['showIcons'] != false;

  /// Whether each local vault's website icons are on, by its id: its own
  /// setting, or the device's, as the core last said.
  final _localOn = <String, bool>{};

  /// The local vaults whose due sites were asked since they opened, and
  /// those being asked now.
  final _refreshed = <String>{};
  final _refreshing = <String>{};

  void turn(bool on) {
    _on = on;
    _forgetIcons();
    changes.add(null);
  }

  /// Whether the logins of [account] (the one shown, when null) show their
  /// websites' icons: a local vault's own setting, or the device's, and
  /// for an account, "Show website icons".
  bool shows([String? account]) {
    final id = account ?? Core.account;
    if (!Core.isLocal(id)) return on;
    return _localOn[id] ??= Core().localIcons(id)['on'] == true;
  }

  /// A local vault's website icon setting changed (its own, or the
  /// device's): what each shows is asked again, and a vault that turned
  /// them on asks its sites that are due.
  void localChanged() {
    _localOn.clear();
    _refreshed.clear();
    _forgetIcons();
    changes.add(null);
  }

  /// Forgets every icon, and the setting, as the vault closes (it locks, or
  /// the person signs out): the next vault's are asked for again.
  void forget() {
    _on = null;
    _localOn.clear();
    _refreshed.clear();
    _forgetIcons();
  }

  /// Asks the sites of the local vault [id] that are due, once each time
  /// it opens: in the core, which keeps what they answer in the vault.
  /// Once any came, the vault's tiles ask again.
  void _refresh(String id) {
    if (_refreshed.contains(id) || _refreshing.contains(id)) return;
    _refreshed.add(id);
    _refreshing.add(id);
    Core.localIconsRefresh(id).then(
      (answer) {
        _refreshing.remove(id);
        final kept = (answer.body['kept'] as num?) ?? 0;
        if (!answer.ok || kept == 0) return;
        _known.removeWhere((key, _) => key.startsWith('$id '));
        changes.add(null);
      },
      onError: (Object _) {
        _refreshing.remove(id);
      },
    );
  }

  void _forgetIcons() {
    _session++;
    _known.clear();
    _queue.clear();
    for (final waiting in _waiting.values) {
      waiting.complete(null);
    }
    _waiting.clear();
  }

  /// Each icon is kept by its account and host: asked of that account's own
  /// server, for its own logins ("All accounts" lists several accounts').
  static String _key(String host, String? account) =>
      '${account ?? Core.account} $host';

  /// What's known for a host now, without waiting: the icon, null for none,
  /// or [unknown]. For a login of [account], or of the account shown.
  Object? now(String host, [String? account]) {
    final key = _key(host, account);
    return _known.containsKey(key) ? _known[key] : unknown;
  }

  static const unknown = Object();

  /// A host's icon, or null: asked of the core four at a time, of [account]'s
  /// server (the account shown's when null). For a local vault, what it
  /// keeps, once its sites that are due were asked.
  Future<ui.Image?> of(String host, [String? account]) {
    if (!shows(account)) return Future.value(null);
    final id = account ?? Core.account;
    if (Core.isLocal(id)) _refresh(id);
    final key = _key(host, account);
    if (_known.containsKey(key)) return Future.value(_known[key]);
    final waiting = _waiting[key];
    if (waiting != null) return waiting.future;
    final made = Completer<ui.Image?>();
    _waiting[key] = made;
    _queue.add(key);
    _next();
    return made.future;
  }

  void _next() {
    while (_running < 4 && _queue.isNotEmpty) {
      final key = _queue.removeFirst();
      final split = key.indexOf(' ');
      final (account, host) = (key.substring(0, split), key.substring(split + 1));
      final session = _session;
      _running++;
      Core.icon(host, account)
          .then<ui.Image?>(
            (bytes) => bytes == null ? null : draw(bytes),
            onError: (Object _) => null,
          )
          .then((icon) {
            _running--;
            if (session == _session) {
              _known[key] = icon;
              _waiting.remove(key)?.complete(icon);
            }
            _next();
          });
    }
  }

  /// A login's picked picture (picked_icons.dart), drawn as an icon is.
  static Future<ui.Image?> picture(Uint8List bytes) => draw(bytes);

  /// An icon drawn from its file, no larger than [drawn] a side; null for
  /// a file whose header says it's larger than an icon ([maxSide]), which
  /// isn't drawn at all, or one Flutter doesn't read (an SVG, say).
  @visibleForTesting
  static Future<ui.Image?> draw(Uint8List bytes) async {
    ui.ImmutableBuffer? buffer;
    ui.ImageDescriptor? descriptor;
    try {
      buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
      descriptor = await ui.ImageDescriptor.encoded(buffer);
      final (w, h) = (descriptor.width, descriptor.height);
      final side = math.max(w, h);
      if (w < 1 || h < 1 || side > maxSide) return null;
      final scale = side > drawn ? drawn / side : 1.0;
      final codec = await descriptor.instantiateCodec(
        targetWidth: math.max(1, (w * scale).round()),
        targetHeight: math.max(1, (h * scale).round()),
      );
      final frame = await codec.getNextFrame();
      codec.dispose();
      return frame.image;
    } catch (_) {
      return null;
    } finally {
      descriptor?.dispose();
      buffer?.dispose();
    }
  }
}
