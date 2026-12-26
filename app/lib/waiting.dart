// The page that covers everything while something the person asked for waits
// for the core, which is busy with a slower call (a sync, say): "Switching
// accounts...", "Signing out...".
import 'dart:async';

import 'package:flutter/material.dart';

import 'accounts.dart';
import 'theme.dart';

/// What the page says PassBundle is doing.
const switchingAccounts = 'Switching accounts...';
const openingVault = 'Opening your vault...';
const goingBack = 'Going back...';

/// What it says it waits for.
const waitingForServer = 'Waiting for your server to answer.';

/// The same, once it has lasted a while ([slowAfter]).
const serverIsSlow =
    'The connection to your server is slow. This can take a few minutes.';

/// How long a page waits before it says the connection is slow.
const slowAfter = Duration(seconds: 10);

/// Says what PassBundle is doing ([doing]) and what it waits for, on screen
/// and to a screen reader, and after a while that the connection is slow.
/// Nothing of any vault is on it, nor behind it.
class WaitingPage extends StatefulWidget {
  const WaitingPage({super.key, required this.doing, this.menu, this.onLock});

  final String doing;

  /// To ask for another account instead, where that makes sense.
  final AccountsMenu? menu;

  /// Lock, while anything is unlocked.
  final VoidCallback? onLock;

  @override
  State<WaitingPage> createState() => _WaitingPageState();
}

class _WaitingPageState extends State<WaitingPage> {
  bool slow = false;
  late final Timer timer = Timer(slowAfter, () => setState(() => slow = true));

  @override
  void initState() {
    super.initState();
    timer;
  }

  @override
  void dispose() {
    timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: widget.menu == null && widget.onLock == null
        ? null
        : AppBar(
            automaticallyImplyLeading: false,
            actions: [
              if (widget.menu case final menu?)
                AccountMenuButton(
                  menu: menu,
                  signOut: false,
                  child: const Padding(
                    padding: EdgeInsets.all(12),
                    child: Icon(Icons.account_circle_outlined),
                  ),
                ),
              if (widget.onLock case final lock?)
                TextButton.icon(
                  onPressed: lock,
                  icon: const Icon(Icons.lock_outline_rounded, size: 18),
                  label: const Text('Lock'),
                ),
              const SizedBox(width: 8),
            ],
          ),
    body: Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const CircularProgressIndicator(),
            const SizedBox(height: 16),
            // Read out as the page shows, and again as it says it's slow.
            MergeSemantics(
              child: Semantics(
                liveRegion: true,
                child: Column(
                  children: [
                    Text(widget.doing, textAlign: TextAlign.center),
                    const SizedBox(height: 6),
                    Text(
                      slow ? serverIsSlow : waitingForServer,
                      textAlign: TextAlign.center,
                      style: TextStyle(color: context.colors.muted),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    ),
  );
}
