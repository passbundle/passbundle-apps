// Saying plainly what's the company's (core/src/company_notice.rs; the meta
// repo's DESIGN.md, "Work and personal", "Saying plainly what's the
// company's"): in a work account, one sentence says that its organization's
// admins, and its MSP's staff for an MSP's client, can see everything in
// it, the person's own folder included, and that personal passwords belong
// in a personal account. Shown once with "OK" the first time the account
// unlocks after joining, per organization on this device, and as a line at
// the top of the person's own folder. Only words: nothing is asked or sent.
import 'package:flutter/material.dart';

import 'core.dart';
import 'theme.dart';

/// Whether the notice shows: always, but in the app's tests that aren't
/// about it, where test/support.dart turns it off with each sample vault it
/// opens (company_notice_test.dart turns it on again).
bool companyNoticeShows = true;

/// The notice, once per organization this account joined that keeps items
/// out of Personal, as the core says it (`Core.companyNotice`); "OK"
/// remembers it on this device. Nothing when it was shown already.
Future<void> showCompanyNotice(BuildContext context, Core core) async {
  if (!companyNoticeShows) return;
  // One for each such organization, which is one with single organization.
  for (var i = 0; i < 5; i++) {
    final notice = core.companyNotice();
    if (notice == null || !context.mounted) return;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        key: const ValueKey('company-notice'),
        content: Text(notice['words'] as String? ?? ''),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
    core.companyNoticeShown(notice['organizationId'] as String? ?? '');
  }
}

/// The line at the top of the person's own folder: small and muted.
class CompanyLine extends StatelessWidget {
  const CompanyLine(this.words, {super.key});

  final String words;

  @override
  Widget build(BuildContext context) => Semantics(
    container: true,
    child: Text(
      words,
      key: const ValueKey('company-line'),
      style: TextStyle(color: context.colors.muted, fontSize: 13, height: 1.35),
    ),
  );
}
