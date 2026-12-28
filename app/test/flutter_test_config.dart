// Every test file here: each test starts with no slow call of an earlier
// test still counted as running (widgets.dart, `whileBusy`), as the app
// starts with none.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/widgets.dart' show forgetSlowCalls;

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  setUp(forgetSlowCalls);
  await testMain();
}
