// Settings' Plan group (DESIGN.md in the meta repo, "Plans and billing"): the
// person's own plan, and the plan of each organization they own or are an
// admin of, with its state and dates in words, as the server said them at the
// last sync (core/src/plans.rs). The words are the web vault's Plan page's.
// For whoever manages a plan, its perk (free for life), its price lock, and
// its referral code with Copy ("Perks, referral codes and the price lock").
//
// The apps never sell a plan: no buying, and no link to pay (the design's
// "Not yet", for Apple's and Google's rules). The one price shown is the one
// a price lock keeps, the person's own. Nothing here works out a state or a
// date: where the server doesn't say one, it's left out. Where the server
// doesn't enforce plans, there's no Plan group at all.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'theme.dart';

/// A date the server gave (ISO 8601), in words, where the person is:
/// "December 15, 2026".
String planDate(String iso) {
  final at = DateTime.tryParse(iso)?.toLocal();
  if (at == null) return iso;
  const months = [
    'January',
    'February',
    'March',
    'April',
    'May',
    'June',
    'July',
    'August',
    'September',
    'October',
    'November',
    'December',
  ];
  return '${months[at.month - 1]} ${at.day}, ${at.year}';
}

/// A plan's name: "Premium", "Business", or "No plan" for an organization
/// with none.
String planName(Object? plan) => switch (plan) {
  'free' => 'Free',
  'premium' => 'Premium',
  'families' => 'Families',
  'business' => 'Business',
  'msp' => 'MSP seat pool',
  _ => 'No plan',
};

/// Whether the plan gives what it gives right now, as the server said.
bool planInEffect(Map<String, dynamic> plan) =>
    const {'trial', 'active', 'paymentDue'}.contains(plan['state']);

/// A plan's state and dates, a line each. The dates, and a payment due, are
/// only for whoever manages the plan: anyone else is told the state alone.
List<String> planStatus(
  Map<String, dynamic> plan, [
  String Function(String) date = planDate,
]) {
  final freeUntil = plan['freeUntil'];
  final until = plan['until'];
  final endsAt = plan['endsAt'];
  switch (plan['state']) {
    case 'trial':
      if (freeUntil is! String) return const ['Trial'];
      return [
        plan['freeWhy'] == 'offer'
            ? 'Free until ${date(freeUntil)}'
            : 'Trial until ${date(freeUntil)}',
      ];
    case 'active':
      if (until is! String) return const ['Active'];
      // One date, said once.
      return [
        switch (plan['renews']) {
          true => 'Renews on ${date(until)}',
          false => 'Ends on ${date(until)}',
          _ => 'Paid through ${date(until)}',
        },
      ];
    case 'paymentDue':
      if (until is! String) return const ['Payment due'];
      return [
        endsAt is String
            ? 'Payment due. Paid through ${date(until)}; it ends on ${date(endsAt)}.'
            : 'Payment due. Paid through ${date(until)}.',
      ];
    case 'ended':
      return [endsAt is String ? 'Ended on ${date(endsAt)}' : 'Ended'];
    default:
      return const [];
  }
}

/// A price the server gave, in cents of its currency, as the Plan page says
/// it: US dollars as "$15", or "$1.50" with cents; any other currency as its
/// amount and code, "15.00 EUR".
String planPrice(int cents, String? currency) {
  final whole = cents ~/ 100;
  final rest = (cents % 100).toString().padLeft(2, '0');
  if (currency == null || currency.toLowerCase() == 'usd') {
    return cents % 100 == 0 ? '\$$whole' : '\$$whole.$rest';
  }
  return '$whole.$rest ${currency.toUpperCase()}';
}

/// ", from FAMILY" for a perk from a code; nothing for one given by hand.
String _fromCode(Map perk) {
  final code = perk['code'];
  return code is String && code.isNotEmpty ? ', from $code' : '';
}

/// The plan's own perk, in place of its state: "Free for life, from
/// FAMILY", "Free for life" (given by hand), or "Free until March 1, 2028,
/// from FAMILY". Null without one, or while the plan isn't active, which
/// is when a perk is what's in effect.
String? planPerk(
  Map<String, dynamic> plan, [
  String Function(String) date = planDate,
]) {
  final perk = plan['perk'];
  if (perk is! Map || plan['state'] != 'active') return null;
  final endsAt = perk['endsAt'];
  return endsAt is String
      ? 'Free until ${date(endsAt)}${_fromCode(perk)}'
      : 'Free for life${_fromCode(perk)}';
}

/// A person's own Families perk, which covers the family they make: who
/// it's free for, and how to make the family while there's none.
String familiesPerk(Map perk, [String Function(String) date = planDate]) {
  final endsAt = perk['endsAt'];
  final free = endsAt is String
      ? 'free until ${date(endsAt)},'
      : 'free for life';
  final family = perk['family'];
  final name = family is Map ? family['name'] : null;
  return name is String
      ? 'Families is $free for $name${_fromCode(perk)}.'
      : 'Families is $free for you${_fromCode(perk)}. Make your family with New organization, then A family or a group.';
}

/// A plan's price lock: "Your price is locked: $15 a year, for life", "Your
/// seat prices are locked for life" (billed by the day), or "Your price will
/// be locked for life when you first pay." Null without one.
String? planPriceLock(Map<String, dynamic> plan) {
  final lock = plan['priceLock'];
  if (lock is! Map) return null;
  if (lock['seatPrices'] == true) return 'Your seat prices are locked for life';
  final cents = lock['amountCents'];
  if (cents is! int) {
    return 'Your price will be locked for life when you first pay.';
  }
  final currency = lock['currency'];
  final every = switch (lock['interval']) {
    'year' => ' a year',
    'month' => ' a month',
    _ => '',
  };
  return 'Your price is locked: ${planPrice(cents, currency is String ? currency : null)}$every, for life';
}

/// The share line under a referral code, where the server shares anything.
String referralShare(int percent) =>
    'When someone signs up with your code and pays, you get $percent% of what they pay, for as long as they pay.';

/// One row of the Plan group: whose plan, and its lines.
class PlanRow {
  const PlanRow({
    required this.key,
    required this.title,
    required this.lines,
    this.organization,
    this.manages = false,
  });

  final String key;
  final String title;
  final List<String> lines;

  /// The organization whose plan it is (its id); null for the person's own.
  final String? organization;

  /// Whether the person manages this plan, so its referral code is theirs.
  final bool manages;
}

/// The Plan group's rows: the person's own plan, then each organization's,
/// as the core lists them. None where the server doesn't enforce plans.
List<PlanRow> planRows(
  Map<String, dynamic> plans, [
  String Function(String) date = planDate,
]) {
  if (plans['enforced'] != true) return const [];
  final rows = <PlanRow>[];
  final own = plans['own'];
  if (own is Map) {
    final plan = Map<String, dynamic>.from(own);
    // A person's Families perk is for a family, not their own plan.
    final perk = plan['perk'];
    final families = perk is Map && perk['perk'] == 'families' ? perk : null;
    final free = families == null ? planPerk(plan, date) : null;
    final locked = planPriceLock(plan);
    rows.add(
      PlanRow(
        key: 'plan-own',
        title: planName(plan['plan']),
        manages: plan['canManage'] == true,
        lines: [
          if (free != null) free else ...planStatus(plan, date),
          if (families != null) familiesPerk(families, date),
          if (locked != null) locked,
          if (plans['premiumFromOrganization'] == true && !planInEffect(plan))
            "You get Premium's features through an organization or an MSP you belong to.",
          if (plan['state'] == 'ended')
            "You're on Free now. Everything you saved stays, and files you attached can still be downloaded and removed.",
        ],
      ),
    );
  }
  final organizations = plans['organizations'];
  for (final entry in organizations is List ? organizations : const []) {
    if (entry is! Map) continue;
    final org = Map<String, dynamic>.from(entry);
    final found = org['plan'];
    final plan = found is Map ? Map<String, dynamic>.from(found) : <String, dynamic>{};
    final coveredBy = plan['coveredBy'];
    final name = org['name'];
    final id = org['id'];
    final free = planPerk(plan, date);
    final locked = planPriceLock(plan);
    rows.add(
      PlanRow(
        key: 'plan-org-$id',
        title: name is String ? name : '',
        organization: id is String ? id : null,
        manages: id is String && plan['canManage'] == true,
        lines: [
          planName(plan['plan']),
          if (free != null) free else ...planStatus(plan, date),
          if (locked != null) locked,
          if (coveredBy is Map && coveredBy['name'] is String)
            'Covered by ${coveredBy['name']}',
          if (plan['state'] == 'ended')
            "This organization's plan has ended, so nothing new can be added. Everything in it can still be opened, changed, exported, and deleted.",
        ],
      ),
    );
  }
  return rows;
}

/// Settings' Plan group, or nothing where the server doesn't enforce plans.
class PlanSettings extends StatefulWidget {
  const PlanSettings({super.key, this.plans, this.referralCode});

  /// The plans as the core says them; the core's own when null (tests give
  /// theirs).
  final Map<String, dynamic>? plans;

  /// Asks the server for the referral code of a plan the person manages
  /// ([Core.referralCode]: null for their own, else an organization's id).
  /// The core's when [plans] is null too; tests that give plans give this,
  /// or nothing is asked.
  final Future<Answer> Function(String? organization)? referralCode;

  @override
  State<PlanSettings> createState() => _PlanSettingsState();
}

class _PlanSettingsState extends State<PlanSettings> {
  late final List<PlanRow> rows = planRows(widget.plans ?? Core().plans());

  /// Each plan's referral code, by its row's key, once the server answered
  /// with one: `code` and `sharePercent`.
  final referrals = <String, Map<String, dynamic>>{};

  @override
  void initState() {
    super.initState();
    final ask =
        widget.referralCode ??
        (widget.plans == null ? Core.referralCode : null);
    if (ask == null) return;
    for (final row in rows) {
      if (row.manages) lookUp(ask, row);
    }
  }

  /// The referral code of a plan the person manages, from the server. A
  /// plan without one (not paying yet, or not theirs), or no answer, shows
  /// nothing.
  Future<void> lookUp(
    Future<Answer> Function(String? organization) ask,
    PlanRow row,
  ) async {
    final answer = await ask(row.organization);
    final code = answer.body['code'];
    if (!mounted || !answer.ok || code is! String || code.isEmpty) return;
    setState(() => referrals[row.key] = answer.body);
  }

  @override
  Widget build(BuildContext context) {
    if (rows.isEmpty) return const SizedBox.shrink();
    return SettingsGroup(
      key: const ValueKey('plan'),
      title: 'Plan',
      children: [
        for (final row in rows)
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(
                key: ValueKey(row.key),
                title: Text(row.title),
                subtitle: row.lines.isEmpty
                    ? null
                    : Text(row.lines.join('\n')),
              ),
              if (referrals[row.key] case final referral?)
                ReferralCodeTile(
                  key: ValueKey('referral-${row.key}'),
                  code: referral['code'] as String,
                  sharePercent: switch (referral['sharePercent']) {
                    final int percent => percent,
                    _ => 0,
                  },
                ),
            ],
          ),
      ],
    );
  }
}

/// A plan's referral code, with Copy, and what whoever referred someone gets
/// where the server shares anything ("Referral codes").
class ReferralCodeTile extends StatelessWidget {
  const ReferralCodeTile({
    super.key,
    required this.code,
    required this.sharePercent,
  });

  final String code;
  final int sharePercent;

  /// Copies the code as it is: it isn't a secret, and it's for sharing, so
  /// the clipboard keeps it, as a website's address copied from an item.
  Future<void> copy(BuildContext context) async {
    final messenger = ScaffoldMessenger.maybeOf(context);
    await Clipboard.setData(ClipboardData(text: code));
    messenger?.showSnackBar(
      const SnackBar(content: Text('Copied the referral code')),
    );
  }

  @override
  Widget build(BuildContext context) => ListTile(
    title: Text('Your referral code: $code'),
    subtitle: sharePercent > 0 ? Text(referralShare(sharePercent)) : null,
    trailing: TextButton(
      onPressed: () => copy(context),
      child: const Text('Copy'),
    ),
  );
}
