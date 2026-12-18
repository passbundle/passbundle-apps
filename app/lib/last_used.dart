// When each login was last used (meta DESIGN.md, "When a login was last
// used", and Health's "Not used in 6 months"; core/src/last_used.rs): the
// core keeps the account's days, the same on each of its devices, and says
// which logins haven't been used in 6 months. Until the account has counted
// for 6 months, a login never used since it started counting can't be told
// from one nobody uses, so the report says so plainly.
import 'package:flutter/material.dart';

import 'theme.dart';

/// What Health's "Not used in 6 months" says while the account hasn't
/// counted for 6 months, from `pb_health`'s `lastUsed` (`{since, sinceWords,
/// fullFrom, fullFromWords, full}`): null once it has, or before it started.
String? notUsedCountingLine(Map<String, dynamic>? counting) {
  if (counting == null || counting['full'] == true) return null;
  final since = counting['sinceWords'] as String?;
  final from = counting['fullFromWords'] as String?;
  if (since == null || from == null) return null;
  return 'PassBundle started counting on $since. Logins never used since then '
      'show here from $from.';
}

/// Over Health's "Not used in 6 months", on a computer and a phone, while
/// it's chosen and the account hasn't counted for 6 months.
class NotUsedCountingLine extends StatelessWidget {
  const NotUsedCountingLine(this.words, {super.key});

  final String words;

  @override
  Widget build(BuildContext context) => Text(
    words,
    key: const ValueKey('not-used-counting'),
    style: TextStyle(color: context.colors.muted, fontSize: 13),
  );
}
