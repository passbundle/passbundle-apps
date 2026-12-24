// The browser extensions on this computer, for the organizations that see
// them (meta DESIGN.md, "Browser extension management"): after a sync, the
// core tells the server which extensions are in the browsers' profiles here,
// never what's done in the browser, only while an organization the person
// has joined sees them, which it asks the server first (`seen-by`). Every
// profile on a computer the install command set up; work profiles only
// elsewhere. The person is told in Settings, on a computer.

/// What the person is told while an organization sees the browser
/// extensions on this computer, or null while none does.
String? extensionInventoryLine(
  List<String> names, {
  required bool everyProfile,
}) {
  if (names.isEmpty) return null;
  return everyProfile
      ? 'Your organization sees which browser extensions are on this '
            'computer, for every profile. Never what you do in the browser.'
      : 'Your organization sees which browser extensions are in your work '
            'profiles on this computer. Never what you do in the browser.';
}
