// When the person can't reach what an organization shared anymore (DESIGN.md
// in the meta repo, "When access goes"; core/src/app/access.rs):
// removed from the organization, a shared folder taken back, or the session
// ended by the server. The core has already taken the items off this device
// by the time a screen hears of it. Here: the lines over the vault that say
// so, the organizations that wait for two-step login before letting someone
// in (the web vault's and the extension's words), and closing whatever still
// shows an item that's gone.
import 'package:flutter/material.dart';

import 'core.dart';
import 'own_health.dart' show organizationNames;

/// Over the vault once the server ended the session.
const signedOutWords =
    'You\'ve been signed out on the server. Sign in again to get changes.';

/// The same, where what organizations shared went with it.
const signedOutSharedGoneWords =
    'You\'ve been signed out on the server, so items shared with you are gone '
    'from this device until you sign in again.';

/// What the editor closed over an item that's gone leaves to say: nothing
/// typed in it was saved.
String notSavedWords(String name) =>
    '"$name" isn\'t on this device anymore, so changes to it weren\'t saved.';

/// What the web vault and the extension say to someone who accepted an
/// organization's invitation and can't get in without two-step login.
const twoStepNeededTitle = 'Turn on two-step login to finish joining';
String twoStepNeededWords(List<String> names) =>
    '${organizationNames(names)} requires two-step login before you can get '
    'in.';

/// The screens open now that show one item, in the order they opened.
final _showing = <_ShowsItemState>[];

/// Closes each screen whose item isn't on this device anymore, the last one
/// opened first, with whatever it opened over itself: after a sync that may
/// have taken items away.
void closeWhatsGone() {
  for (final screen in _showing.reversed.toList()) {
    screen.closeIfGone();
  }
}

/// Around a screen of its own (a page or a dialog) about one item:
/// [closeWhatsGone] closes it once the item is gone, answering [gone].
class ShowsItem<T> extends StatefulWidget {
  const ShowsItem({
    super.key,
    required this.core,
    required this.id,
    required this.child,
    this.gone,
  });

  final Core core;

  /// Null for a new item, which nothing takes away.
  final String? id;
  final T? Function()? gone;
  final Widget child;

  @override
  State<ShowsItem<T>> createState() => _ShowsItemState<T>();
}

class _ShowsItemState<T> extends State<ShowsItem<T>> {
  @override
  void initState() {
    super.initState();
    _showing.add(this);
  }

  @override
  void dispose() {
    _showing.remove(this);
    super.dispose();
  }

  void closeIfGone() {
    final id = widget.id;
    if (!mounted || id == null || widget.core.item(id) != null) return;
    final route = ModalRoute.of(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    navigator.popUntil((r) => r == route);
    navigator.pop<T>(widget.gone?.call());
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

/// What the person can no longer reach ([Core.accessLost]), over the vault
/// until they close it. Where having no two-step login may be why, that and
/// "Set it up" (the web vault's two-step settings).
class AccessLostBanner extends StatelessWidget {
  const AccessLostBanner({
    super.key,
    required this.lines,
    required this.twoStep,
    required this.onClose,
    required this.onSetUp,
  });

  final List<String> lines;
  final String? twoStep;
  final VoidCallback onClose;
  final VoidCallback onSetUp;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: const ValueKey('access-lost'),
    content: Text([...lines, ?twoStep].join('\n')),
    leading: const Icon(Icons.no_accounts_outlined),
    actions: [
      TextButton(onPressed: onClose, child: const Text('Close')),
      if (twoStep != null)
        TextButton(onPressed: onSetUp, child: const Text('Set it up')),
    ],
  );
}

/// The organizations that can't let the person in until they turn on
/// two-step login, by name: shown until the server says otherwise.
class TwoStepNeededBanner extends StatelessWidget {
  const TwoStepNeededBanner({
    super.key,
    required this.names,
    required this.onSetUp,
  });

  final List<String> names;
  final VoidCallback onSetUp;

  @override
  Widget build(BuildContext context) => MaterialBanner(
    key: const ValueKey('two-step-needed'),
    content: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        const Text(
          twoStepNeededTitle,
          style: TextStyle(fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 2),
        Text(twoStepNeededWords(names)),
      ],
    ),
    leading: const Icon(Icons.shield_outlined),
    actions: [
      TextButton(
        onPressed: onSetUp,
        child: const Text('Turn on two-step login'),
      ),
    ],
  );
}
