// When each login was last used (meta DESIGN.md, "When a login was last
// used", and Health's "Not used in the last 30, 90 or 180 days";
// core/src/last_used.rs): the core keeps the account's days, the same on each
// of its devices, and says for each span which logins weren't used in it and
// what the report says over its list. The span is picked here, 90 days each
// time the vault opens, and isn't kept.
import 'package:flutter/material.dart';

import 'places.dart';

/// The spans the report offers, in days.
const notUsedSpans = [30, 90, 180];

/// The span it shows first.
const defaultNotUsedSpan = 90;

/// Health's items as the core judged them (`pb_health`'s `items`, by id),
/// with each item's `notUsed` for [span] only: what it says for that span
/// ("Last used March 2026", "Not used yet"), or null. An item that's in
/// Health only for another span is left out, so Health's lists, counts, and
/// reports all go by the span picked.
Map<String, Map<String, dynamic>> healthForSpan(
  Map<String, Map<String, dynamic>> judged,
  int span,
) {
  final shown = <String, Map<String, dynamic>>{};
  for (final MapEntry(key: id, value: issues) in judged.entries) {
    final notUsed = (issues['notUsed'] as Map?)?['$span'] as String?;
    if (toFixCounts(issues) || notUsed != null) {
      shown[id] = {...issues, 'notUsed': notUsed};
    }
  }
  return shown;
}

/// Whether any login isn't used in one of the spans: the report is offered
/// then, whichever span is picked, so another can be.
bool anyNotUsed(Map<String, Map<String, dynamic>> judged) => judged.values.any(
  (issues) =>
      (issues['notUsed'] as Map?)?.values.any((words) => words != null) ??
      false,
);

/// The core's words for [span], from `pb_health`'s `lastUsed`.
String? _words(Map<String, dynamic>? lastUsed, int span) {
  final spans = lastUsed?['spans'] as Map?;
  final said = spans?['$span'] as Map?;
  return said?['heading'] as String?;
}

/// What the report says over its list for [span], as the core words it
/// (`pb_health`'s `lastUsed`): "Not used in the last 90 days", "Not used
/// since December 17, 2026 (12 days)", or that nothing was counted yet.
/// Null for a local vault, which keeps no last-used days, and in counting's
/// first week, when the empty list says it instead ([notUsedSettling]).
String? notUsedHeading(Map<String, dynamic>? lastUsed, int span) =>
    notUsedSettlingOffered(lastUsed) ? null : _words(lastUsed, span);

/// In counting's first week, when the report lists nothing yet: "Counting
/// started on December 17. This list fills in after a week.", as the core
/// words it. Null otherwise.
String? notUsedSettling(Map<String, dynamic>? lastUsed, int span) =>
    notUsedSettlingOffered(lastUsed) ? _words(lastUsed, span) : null;

/// Whether the report is offered while it lists nothing: in counting's
/// first week, so the person sees when it fills in.
bool notUsedSettlingOffered(Map<String, dynamic>? lastUsed) =>
    lastUsed?['settling'] == true;

/// The span picker and the heading, over the report's list while it's
/// chosen, on a computer and a phone.
class NotUsedHeader extends StatelessWidget {
  const NotUsedHeader({
    super.key,
    required this.span,
    required this.heading,
    required this.onSpan,
  });

  final int span;
  final String? heading;
  final ValueChanged<int> onSpan;

  @override
  Widget build(BuildContext context) => Column(
    key: const ValueKey('not-used-header'),
    crossAxisAlignment: CrossAxisAlignment.start,
    mainAxisSize: MainAxisSize.min,
    children: [
      SegmentedButton<int>(
        key: const ValueKey('not-used-span'),
        showSelectedIcon: false,
        segments: [
          for (final days in notUsedSpans)
            ButtonSegment(value: days, label: Text('$days days')),
        ],
        selected: {span},
        onSelectionChanged: (picked) => onSpan(picked.first),
      ),
      if (heading case final words?) ...[
        const SizedBox(height: 10),
        Text(
          words,
          key: const ValueKey('not-used-heading'),
          style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
        ),
      ],
    ],
  );
}

/// What the report's list says with nothing in it for the span picked.
const notUsedNone = 'Every login has been used in that time.';
