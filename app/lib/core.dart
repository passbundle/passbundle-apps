// The core (Rust), through its C bridge (core/src/ffi.rs). No key crosses
// here, and a secret only when the person reveals it or edits it
// (docs/core.md, "Memory"). Slow calls (signing in, unlocking, syncing,
// saving) run on a background isolate; the screens don't read while one runs.
//
// Several accounts can be signed in at once (DESIGN.md in the meta repo,
// "Several accounts in the apps"). Every call about an account names the one
// the screens show ([Core.account]) as it was when the call was made, so a
// call can't land on another account the screens switched to meanwhile.
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show ValueNotifier, visibleForTesting;
import 'package:flutter/services.dart';

typedef _Str0 = Pointer<Utf8> Function();
typedef _Str1 = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _Str2 = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _Str3 = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef _Str4 = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef _Str5 = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef _WaitsNative = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Int32, Int32);
typedef _Waits = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, int, int);
typedef _CheckupNative = Pointer<Utf8> Function(Pointer<Utf8>, Uint8, Pointer<Utf8>);
typedef _Checkup = Pointer<Utf8> Function(Pointer<Utf8>, int, Pointer<Utf8>);
typedef _FlagNative = Pointer<Utf8> Function(Bool);
typedef _Flag = Pointer<Utf8> Function(bool);
typedef _FinishNative = Pointer<Utf8> Function(Uint8, Pointer<Utf8>, Bool);
typedef _Finish = Pointer<Utf8> Function(int, Pointer<Utf8>, bool);
// A local vault's calls take its master password as bytes and a length
// (core/src/ffi.rs, `pb_local_*`), never as text the core would cut or change.
typedef _StrBytesNative = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Uint8>, UintPtr);
typedef _StrBytes = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Uint8>, int);
typedef _Str2BytesNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint8>,
  UintPtr,
);
typedef _Str2Bytes = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint8>,
  int,
);
typedef _Str3BytesNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint8>,
  UintPtr,
);
typedef _Str3Bytes = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint8>,
  int,
);
typedef _TwoBytesNative = Pointer<Utf8> Function(
  Pointer<Uint8>,
  UintPtr,
  Pointer<Uint8>,
  UintPtr,
);
// A local vault's PIN (pb_local_pin_set): its id, its master password as
// bytes and a length, then the PIN as text, as an account's.
typedef _StrBytesStrNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Uint8>,
  UintPtr,
  Pointer<Utf8>,
);
typedef _StrBytesStr = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Uint8>,
  int,
  Pointer<Utf8>,
);
typedef _StrTwoBytesNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Uint8>,
  UintPtr,
  Pointer<Uint8>,
  UintPtr,
);
typedef _StrTwoBytes = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
);
typedef _Str2FlagNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Bool,
);
typedef _Str2Flag = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, bool);
// Getting back in (core/src/getting_back.rs): the first step's server,
// email, and words, with "I lost my second step too"; a second step's
// provider and code; a security key's PIN, with whether it's its last try.
typedef _Str3FlagNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Bool,
);
typedef _Str3Flag = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  bool,
);
typedef _ProviderNative = Pointer<Utf8> Function(Uint8, Pointer<Utf8>);
typedef _ResetChallengeNative = Pointer<Utf8> Function(Pointer<Utf8>, Bool, Int32);
typedef _ResetChallenge = Pointer<Utf8> Function(Pointer<Utf8>, bool, int);
typedef _ResetSaveNative = Pointer<Utf8> Function(Pointer<Utf8>, Int32, Pointer<Utf8>);
typedef _ResetSave = Pointer<Utf8> Function(Pointer<Utf8>, int, Pointer<Utf8>);
typedef _Provider = Pointer<Utf8> Function(int, Pointer<Utf8>);
typedef _StrFlagNative = Pointer<Utf8> Function(Pointer<Utf8>, Bool);
typedef _StrFlag = Pointer<Utf8> Function(Pointer<Utf8>, bool);
typedef _TwoBytes = Pointer<Utf8> Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
);

/// A product build: `flutter build` in release mode, as the releases are.
const product = bool.fromEnvironment('dart.vm.product');

/// Whether this build takes test settings from its environment (PB_MEASURE,
/// PB_MEASURE_PASSWORD, PB_MEASURE_FILE, PB_THEME): tests and debug builds,
/// and the release-mode builds CI makes for the measuring tools
/// (`--dart-define=PB_TEST_HOOKS=true`, with the core's test-hooks feature).
/// The releases are built without, so they ignore all of these.
const testHooks = !product || bool.fromEnvironment('PB_TEST_HOOKS');

/// A test setting from the environment, or null where [testHooks] is off.
String? testSetting(String name) =>
    testHooks ? Platform.environment[name] : null;

DynamicLibrary _open() {
  // Tests and tools point at a library they built. Never in a product
  // build: whatever library this opens is the core, and gets the master
  // password and the keychain's trust.
  if (!product) {
    final override = Platform.environment['PB_CORE_LIB'];
    if (override != null) return DynamicLibrary.open(override);
  }
  final dir = File(Platform.resolvedExecutable).parent.path;
  if (Platform.isLinux) {
    return DynamicLibrary.open('$dir/lib/libpassbundle_core.so');
  }
  if (Platform.isWindows) {
    return DynamicLibrary.open('$dir\\passbundle_core.dll');
  }
  if (Platform.isMacOS) {
    return DynamicLibrary.open('$dir/../Frameworks/libpassbundle_core.dylib');
  }
  if (Platform.isAndroid) return DynamicLibrary.open('libpassbundle_core.so');
  return DynamicLibrary.process();
}

/// A phone: biometric unlock is the phone's own, with no desktop agent or
/// browser extension sharing it.
bool get isPhone => debugPhone ?? (Platform.isAndroid || Platform.isIOS);

/// The Mac app, whose Touch ID is its own too (app/macos/Runner/TouchID.swift),
/// not the desktop agent's, until the app is signed with an Apple developer
/// team (the meta repo's docs/core.md, "The Mac without an Apple developer
/// account"). Tests on a Mac keep the computer's way unless they ask for this.
bool get isMac => debugMac ?? (Platform.isMacOS && _notTesting);

/// Tests only: the Mac's Touch ID, with a stand-in for its Swift (its method
/// channel). Null is what this is.
@visibleForTesting
bool? debugMac;

/// Biometric unlock is the app's own, through its native code: a phone's
/// biometrics, and the Mac's Touch ID. Elsewhere it's the desktop agent's.
bool get ownBiometrics => isPhone || isMac;

/// Not tests: flutter test runs on computers too. A product build never takes
/// FLUTTER_TEST from its environment.
final _notTesting =
    product || !Platform.environment.containsKey('FLUTTER_TEST');

/// Tests only: the phone's screens and words on a computer, with a stand-in
/// for the phone's own code (its method channel). Null is what this is.
@visibleForTesting
bool? debugPhone;

/// Android, where the app helps turn on its autofill service and passkey
/// provider (autofill_offer.dart).
bool get isAndroid => debugAndroid ?? Platform.isAndroid;

/// Tests only: Android's autofill setup on a computer, with a stand-in for
/// the phone's own code. Null is what this is.
@visibleForTesting
bool? debugAndroid;

/// An iPhone, where the app helps turn on its AutoFill extension
/// (autofill_offer.dart) and gives iOS its suggestions.
bool get isIPhone => debugIPhone ?? Platform.isIOS;

/// Tests only: an iPhone's AutoFill setup on a computer, with a stand-in for
/// the phone's own code. Null is what this is.
@visibleForTesting
bool? debugIPhone;

/// An answer from a call that can fail: ok, or the core's words (plain
/// words with what to do next; core/src/error.rs).
class Answer {
  Answer(Map<String, dynamic> json)
    : ok = json['ok'] == true,
      error = json['error'] as String?,
      signedOut = json['signedOut'] == true,
      offline = json['offline'] == true,
      aboutTheServer = json['field'] == 'server',
      body = json;

  final bool ok;
  final String? error;
  final bool signedOut;

  /// This device couldn't reach the server: offline, or the server is down.
  final bool offline;

  /// It's about the server's address (it can't be reached, or isn't a
  /// PassBundle server), not the email or master password: the sign-in
  /// screen says it under the server field.
  final bool aboutTheServer;
  final Map<String, dynamic> body;
}

class Core {
  Core() : _lib = _open();

  final DynamicLibrary _lib;

  late final _openAt = _lib
      .lookupFunction<
        Pointer<Utf8> Function(Pointer<Utf8>, Bool),
        Pointer<Utf8> Function(Pointer<Utf8>, bool)
      >('pb_open');
  late final _version = _lib.lookupFunction<_Str0, _Str0>('pb_version');
  late final _useAgentHome = _lib.lookupFunction<_Str2, _Str2>(
    'pb_use_agent_home',
  );
  late final _startAgent = _lib.lookupFunction<_Str0, _Str0>('pb_start_agent');
  late final _bioStatus = _lib.lookupFunction<_Str1, _Str1>('pb_biometric_status');
  late final _bioEnroll = _lib.lookupFunction<_Str1, _Str1>('pb_biometric_enroll');
  late final _bioUnlock = _lib.lookupFunction<_Str1, _Str1>('pb_biometric_unlock');
  late final _bioRemove = _lib.lookupFunction<_Str1, _Str1>('pb_biometric_remove');
  late final _bioConfirmApproval = _lib.lookupFunction<_Str1, _Str1>('pb_confirm_approval_with_biometric');
  late final _resetUnlockBiometric = _lib.lookupFunction<_Str1, _Str1>(
    'pb_reset_unlock_biometric',
  );
  late final _resetConfirmBiometric = _lib.lookupFunction<_Str1, _Str1>(
    'pb_reset_confirm_biometric',
  );
  late final _pinStatus = _lib.lookupFunction<_Str1, _Str1>('pb_pin_status');
  late final _pinSet = _lib.lookupFunction<_Str3, _Str3>('pb_pin_set');
  late final _pinUnlock = _lib.lookupFunction<_Str2, _Str2>('pb_pin_unlock');
  late final _pinRemove = _lib.lookupFunction<_Str1, _Str1>('pb_pin_remove');
  late final _accessLost = _lib.lookupFunction<_Str1, _Str1>('pb_access_lost');
  late final _accessLostSaid = _lib.lookupFunction<_Str1, _Str1>(
    'pb_access_lost_said',
  );
  late final _pinTurnedOffSaid = _lib.lookupFunction<_Str1, _Str1>(
    'pb_pin_turned_off_said',
  );
  late final _resetUnlockPin = _lib.lookupFunction<_Str2, _Str2>(
    'pb_reset_unlock_pin',
  );
  late final _testDeviceSeal = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_test_device_seal',
  );
  late final _state = _lib.lookupFunction<_Str1, _Str1>('pb_state');
  late final _servers = _lib.lookupFunction<_Str0, _Str0>('pb_servers');
  late final _localAllowed = _lib.lookupFunction<_Str0, _Str0>(
    'pb_local_allowed',
  );
  late final _localMake = _lib.lookupFunction<_StrBytesNative, _StrBytes>(
    'pb_local_make',
  );
  late final _localOpen = _lib.lookupFunction<_StrBytesNative, _StrBytes>(
    'pb_local_open',
  );
  late final _localDelete = _lib.lookupFunction<_StrBytesNative, _StrBytes>(
    'pb_local_delete',
  );
  late final _localUsePrevious = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_use_previous',
  );
  late final _localDeleteForgotten = _lib.lookupFunction<_Str3, _Str3>(
    'pb_local_delete_forgotten',
  );
  late final _localCheckPassword = _lib
      .lookupFunction<_TwoBytesNative, _TwoBytes>('pb_local_check_password');
  late final _localSuggest = _lib.lookupFunction<_Str0, _Str0>(
    'pb_local_suggest',
  );
  late final _localConfirmMasterPassword = _lib
      .lookupFunction<_Str2BytesNative, _Str2Bytes>(
        'pb_local_confirm_master_password',
      );
  late final _localConfirmExport = _lib
      .lookupFunction<_StrBytesNative, _StrBytes>('pb_local_confirm_export');
  late final _localBulk = _lib.lookupFunction<_Str3BytesNative, _Str3Bytes>(
    'pb_local_bulk',
  );
  late final _localBackupStatus = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_backup_status',
  );
  late final _localBackup = _lib.lookupFunction<_Str2FlagNative, _Str2Flag>(
    'pb_local_backup',
  );
  late final _localBackupHandedOn = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_backup_handed_on',
  );
  late final _localBackupNotNow = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_backup_not_now',
  );
  late final _localRestoreCheck = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_restore_check',
  );
  late final _localRestoreOpen = _lib
      .lookupFunction<_StrBytesNative, _StrBytes>('pb_local_restore_open');
  late final _localRestore = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_restore',
  );
  late final _localRestoreCancel = _lib.lookupFunction<_Str0, _Str0>(
    'pb_local_restore_cancel',
  );
  late final _localNewPassword = _lib
      .lookupFunction<_StrTwoBytesNative, _StrTwoBytes>('pb_local_new_password');
  late final _localPinSet = _lib
      .lookupFunction<_StrBytesStrNative, _StrBytesStr>('pb_local_pin_set');
  late final _localRemembered = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_remembered',
  );
  late final _localRememberedNotNow = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_remembered_not_now',
  );
  late final _testManaged = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_managed',
  );
  late final _testNetwork = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_test_network',
  );
  late final _testUnconfirmed = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_unconfirmed',
  );
  late final _signIn = _lib.lookupFunction<_Str3, _Str3>('pb_sign_in');
  late final _checkServer = _lib.lookupFunction<_Str1, _Str1>(
    'pb_check_server',
  );
  late final _passwordStrength = _lib.lookupFunction<_Str2, _Str2>(
    'pb_password_strength',
  );
  late final _masterPasswordCheck = _lib.lookupFunction<_Str3, _Str3>(
    'pb_master_password_check',
  );
  late final _masterPasswordSuggest = _lib.lookupFunction<_Str2, _Str2>(
    'pb_master_password_suggest',
  );
  late final _masterPasswordCheckAtUnlock = _lib.lookupFunction<_Str1, _Str1>(
    'pb_master_password_check_at_unlock',
  );
  late final _masterPasswordLeakedSaid = _lib.lookupFunction<_Str1, _Str1>(
    'pb_master_password_leaked_said',
  );
  late final _testPwnedPasswords = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_pwned_passwords',
  );
  late final _signUpPrepare = _lib.lookupFunction<_Str4, _Str4>(
    'pb_sign_up_prepare',
  );
  late final _signUpRecoveryCode = _lib.lookupFunction<_Str0, _Str0>(
    'pb_sign_up_recovery_code',
  );
  late final _signUpForgetCode = _lib.lookupFunction<_Str0, _Str0>(
    'pb_sign_up_forget_code',
  );
  late final _signUpFinish = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_sign_up_finish',
  );
  late final _signUpDrop = _lib.lookupFunction<_Str0, _Str0>(
    'pb_sign_up_drop',
  );
  late final _serverRecoveryConfig = _lib.lookupFunction<_Str1, _Str1>(
    'pb_server_recovery_config',
  );
  late final _signingKeyCheck = _lib.lookupFunction<_Str1, _Str1>(
    'pb_signing_key_check',
  );
  late final _recoveryFlags = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_flags',
  );
  late final _recoveryFlagsIfFree = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_flags_now',
  );
  late final _recoveredNotice = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovered_notice',
  );
  late final _recoveredNoticeSeen = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovered_notice_seen',
  );
  late final _recoveredNotMe = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovered_not_me',
  );
  late final _recoverySettings = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_settings',
  );
  late final _recoverySetWaits = _lib.lookupFunction<_WaitsNative, _Waits>(
    'pb_recovery_set_waits',
  );
  late final _recoveryNewCode = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_new_code',
  );
  late final _recoveryNewCodeSave = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_new_code_save',
  );
  late final _recoveryNewCodeDrop = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_new_code_drop',
  );
  late final _recoveryCodeOff = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_code_off',
  );
  late final _recoveryStrictOn = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_strict_on',
  );
  late final _recoveryStrictOff = _lib.lookupFunction<_Str2FlagNative, _Str2Flag>(
    'pb_recovery_strict_off',
  );
  late final _recoveryWaiting = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_waiting',
  );
  late final _recoverySeen = _lib.lookupFunction<_Str3, _Str3>(
    'pb_recovery_seen',
  );
  late final _recoveryCancel = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_cancel',
  );
  late final _recoveryAfterCancel = _lib.lookupFunction<_Str2FlagNative, _Str2Flag>(
    'pb_recovery_after_cancel',
  );
  late final _signIns = _lib.lookupFunction<_Str1, _Str1>(
    'pb_sign_ins',
  );
  late final _signOutDevice = _lib.lookupFunction<_Str2, _Str2>(
    'pb_sign_out_device',
  );
  late final _twoStepCheckup = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_checkup',
  );
  late final _twoStepCheckupNotNow = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_checkup_not_now',
  );
  late final _twoStepCheckupAnswer = _lib.lookupFunction<_CheckupNative, _Checkup>(
    'pb_two_step_checkup_answer',
  );
  late final _twoStepCheckupKeyRequest = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_checkup_key_request',
  );
  late final _twoStepCheckupKeyAnswer = _lib.lookupFunction<_Str2FlagNative, _Str2Flag>(
    'pb_two_step_checkup_key_answer',
  );
  late final _twoStepSetupDone = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_setup_done',
  );
  late final _authenticatorStart = _lib.lookupFunction<_Str1, _Str1>(
    'pb_authenticator_start',
  );
  late final _authenticatorFinish = _lib.lookupFunction<_Str3, _Str3>(
    'pb_authenticator_finish',
  );
  late final _qr = _lib.lookupFunction<_Str1, _Str1>(
    'pb_qr',
  );
  late final _changeMasterPassword = _lib.lookupFunction<_Str3, _Str3>(
    'pb_change_master_password',
  );
  late final _twoStepSkipped = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_skipped',
  );
  late final _twoStepSkippedNotNow = _lib.lookupFunction<_Str1, _Str1>(
    'pb_two_step_skipped_not_now',
  );
  late final _resetConfirmPin = _lib.lookupFunction<_Str2, _Str2>(
    'pb_reset_confirm_pin',
  );
  late final _resetChallenge = _lib.lookupFunction<_ResetChallengeNative, _ResetChallenge>(
    'pb_reset_challenge',
  );
  late final _resetEmailCode = _lib.lookupFunction<_Str2, _Str2>(
    'pb_reset_email_code',
  );
  late final _resetNewPassword = _lib.lookupFunction<_Str2, _Str2>(
    'pb_reset_new_password',
  );
  late final _resetSave = _lib.lookupFunction<_ResetSaveNative, _ResetSave>(
    'pb_reset_save',
  );
  late final _resetKeyRequest = _lib.lookupFunction<_Str1, _Str1>(
    'pb_reset_key_request',
  );
  late final _resetKeyAnswer = _lib.lookupFunction<_Str2FlagNative, _Str2Flag>(
    'pb_reset_key_answer',
  );
  late final _resetDuoAddress = _lib.lookupFunction<_Str1, _Str1>(
    'pb_reset_duo_address',
  );
  late final _resetDuoFinish = _lib.lookupFunction<_Str2, _Str2>(
    'pb_reset_duo_finish',
  );
  late final _resetLeave = _lib.lookupFunction<_Str1, _Str1>(
    'pb_reset_leave',
  );
  late final _rememberCheck = _lib.lookupFunction<_Str1, _Str1>(
    'pb_remember_check',
  );
  late final _rememberCheckIfFree = _lib.lookupFunction<_Str1, _Str1>(
    'pb_remember_check_now',
  );
  late final _rememberCheckNotNow = _lib.lookupFunction<_Str1, _Str1>(
    'pb_remember_check_not_now',
  );
  late final _testSignupSheet = _lib.lookupFunction<_Str4, _Str4>(
    'pb_test_signup_sheet',
  );
  late final _recoveryStart = _lib.lookupFunction<_Str3FlagNative, _Str3Flag>(
    'pb_recovery_start',
  );
  late final _recoverySecondStep = _lib.lookupFunction<_ProviderNative, _Provider>(
    'pb_recovery_second_step',
  );
  late final _recoveryKeyRequest = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_key_request',
  );
  late final _recoveryKeyAnswer = _lib.lookupFunction<_StrFlagNative, _StrFlag>(
    'pb_recovery_key_answer',
  );
  late final _recoveryLostSecondStep = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_lost_second_step',
  );
  late final _recoveryEmailCode = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_email_code',
  );
  late final _recoveryKept = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_kept',
  );
  late final _recoveryKeptAll = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_kept_all',
  );
  late final _recoveryStatus = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_status',
  );
  late final _recoveryForget = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_forget',
  );
  late final _recoveryRelease = _lib.lookupFunction<_Str3, _Str3>(
    'pb_recovery_release',
  );
  late final _recoveryNewPassword = _lib.lookupFunction<_Str1, _Str1>(
    'pb_recovery_new_password',
  );
  late final _recoveryNewSheet = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_new_sheet',
  );
  late final _recoveryFinish = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_finish',
  );
  late final _recoveryLeave = _lib.lookupFunction<_Str0, _Str0>(
    'pb_recovery_leave',
  );
  late final _lostSecondStepStart = _lib.lookupFunction<_Str0, _Str0>(
    'pb_lost_second_step_start',
  );
  late final _lostSecondStepFinish = _lib.lookupFunction<_Str3, _Str3>(
    'pb_lost_second_step_finish',
  );
  late final _finish = _lib.lookupFunction<_FinishNative, _Finish>(
    'pb_finish_sign_in',
  );
  late final _sendEmail = _lib.lookupFunction<_Str0, _Str0>(
    'pb_send_email_code',
  );
  late final _newDeviceStatus = _lib.lookupFunction<_Str0, _Str0>(
    'pb_new_device_status',
  );
  late final _newDeviceEmail = _lib.lookupFunction<_Str0, _Str0>(
    'pb_new_device_email',
  );
  late final _newDeviceCode = _lib.lookupFunction<_Str1, _Str1>(
    'pb_new_device_code',
  );
  late final _signInWithDevice = _lib.lookupFunction<_Str2, _Str2>(
    'pb_sign_in_with_device',
  );
  late final _deviceSignInStatus = _lib.lookupFunction<_Str0, _Str0>(
    'pb_device_sign_in_status',
  );
  late final _duoStart = _lib.lookupFunction<_Str0, _Str0>('pb_duo_start');
  late final _duoFinish = _lib
      .lookupFunction<
        Pointer<Utf8> Function(Pointer<Utf8>, Bool),
        Pointer<Utf8> Function(Pointer<Utf8>, bool)
      >('pb_duo_finish');
  late final _securityKey = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_security_key_sign_in',
  );
  late final _securityKeyWithPin = _lib
      .lookupFunction<
        Pointer<Utf8> Function(Pointer<Utf8>, Bool, Bool),
        Pointer<Utf8> Function(Pointer<Utf8>, bool, bool)
      >('pb_security_key_sign_in_with_pin');
  late final _securityKeyCancel = _lib.lookupFunction<_Str0, _Str0>(
    'pb_security_key_cancel',
  );
  late final _handOverLink = _lib.lookupFunction<_Str1, _Str1>(
    'pb_hand_over_link',
  );
  late final _ssoIdentifier = _lib.lookupFunction<_Str2, _Str2>(
    'pb_sso_identifier',
  );
  late final _ssoStart = _lib.lookupFunction<_Str3, _Str3>('pb_sso_start');
  late final _ssoWait = _lib.lookupFunction<_Str0, _Str0>('pb_sso_wait');
  late final _ssoCancel = _lib.lookupFunction<_Str0, _Str0>('pb_sso_cancel');
  late final _ssoFinish = _lib.lookupFunction<_Str1, _Str1>('pb_sso_finish');
  late final _ssoUnlock = _lib.lookupFunction<_Str1, _Str1>('pb_sso_unlock');
  late final _handedOverLink = _lib.lookupFunction<_Str0, _Str0>(
    'pb_handed_over_link',
  );
  late final _unlock = _lib.lookupFunction<_Str2, _Str2>('pb_unlock');
  late final _saveAttachment = _lib.lookupFunction<_Str3, _Str3>('pb_save_attachment');
  late final _attachFile = _lib.lookupFunction<_Str4, _Str4>('pb_attach_file');
  late final _uploadProgress = _lib.lookupFunction<_Str0, _Str0>('pb_upload_progress');
  late final _uploadGo = _lib.lookupFunction<Void Function(Uint64), void Function(int)>('pb_upload_go');
  late final _uploadCancel = _lib.lookupFunction<Void Function(), void Function()>('pb_upload_cancel');
  late final _attachLimit = _lib.lookupFunction<_Str0, _Str0>('pb_attach_limit');
  late final _deleteAttachment = _lib.lookupFunction<_Str3, _Str3>('pb_delete_attachment');
  late final _sends = _lib.lookupFunction<_Str1, _Str1>('pb_sends');
  late final _send = _lib.lookupFunction<_Str2, _Str2>('pb_send');
  late final _saveSend = _lib.lookupFunction<_Str4, _Str4>('pb_save_send');
  late final _sendFile = _lib.lookupFunction<_Str5, _Str5>('pb_send_file');
  late final _sendFileLimit = _lib.lookupFunction<_Str0, _Str0>('pb_send_file_limit');
  late final _removeSendPassword = _lib.lookupFunction<_Str2, _Str2>('pb_remove_send_password');
  late final _deleteSend = _lib.lookupFunction<_Str2, _Str2>('pb_delete_send');
  late final _confirmMasterPassword = _lib.lookupFunction<_Str3, _Str3>('pb_confirm_master_password');
  late final _signInRequests = _lib.lookupFunction<_Str1, _Str1>('pb_sign_in_requests');
  late final _answerSignInRequest = _lib.lookupFunction<_Str4, _Str4>('pb_answer_sign_in_request');
  late final _answerNewDeviceCheck = _lib.lookupFunction<_Str4, _Str4>('pb_answer_new_device_check');
  late final _confirmWithMasterPassword = _lib.lookupFunction<_Str2, _Str2>('pb_confirm_with_master_password');
  late final _approvals = _lib.lookupFunction<_Str1, _Str1>('pb_approvals');
  late final _setApprovals = _lib.lookupFunction<_Str2, _Str2>('pb_set_approvals');
  late final _sync = _lib.lookupFunction<_Str1, _Str1>('pb_sync');
  late final _syncOpening = _lib.lookupFunction<_Str1, _Str1>(
    'pb_sync_opening',
  );
  late final _recoveryAtUnlock = _lib.lookupFunction<_Str2, _Str2>(
    'pb_recovery_at_unlock',
  );
  late final _dismissTwoStepNudge = _lib.lookupFunction<_Str1, _Str1>(
    'pb_dismiss_two_step_nudge',
  );
  late final _passkeyAskAgain = _lib.lookupFunction<_Str1, _Str1>(
    'pb_passkey_ask_again',
  );
  late final _setPasskeyAskAgain = _lib.lookupFunction<_Str4, _Str4>(
    'pb_set_passkey_ask_again',
  );
  late final _syncSettings = _lib.lookupFunction<_Str1, _Str1>('pb_sync_settings');
  late final _lock = _lib.lookupFunction<_Str1, _Str1>('pb_lock');
  late final _signOut = _lib.lookupFunction<_Str1, _Str1>('pb_sign_out');
  late final _deleteAccount = _lib.lookupFunction<_Str2, _Str2>('pb_delete_account');
  late final _preferences = _lib.lookupFunction<_Str1, _Str1>('pb_preferences');
  late final _lockPolicy = _lib.lookupFunction<_Str1, _Str1>('pb_lock_policy');
  late final _setPreferences = _lib.lookupFunction<_Str2, _Str2>('pb_set_preferences');
  late final _used = _lib.lookupFunction<_Str1, _Str1>('pb_used');
  late final _tick = _lib.lookupFunction<_Str0, _Str0>('pb_tick');
  late final _sleeping = _lib.lookupFunction<_Str0, _Str0>('pb_sleeping');
  late final _left = _lib.lookupFunction<_Str0, _Str0>('pb_left');
  late final _ending = _lib.lookupFunction<_Str0, _Str0>('pb_ending');
  late final _places = _lib.lookupFunction<_Str1, _Str1>('pb_places');
  late final _templates = _lib.lookupFunction<_Str1, _Str1>('pb_templates');
  late final _templateFromItem = _lib.lookupFunction<_Str2, _Str2>(
    'pb_template_from_item',
  );
  late final _restrictedKinds = _lib.lookupFunction<_Str1, _Str1>('pb_restricted_kinds');
  late final _icon = _lib.lookupFunction<_Str2, _Str2>('pb_icon');
  late final _testIcons = _lib.lookupFunction<_Str1, _Str1>('pb_test_icons');
  late final _localIcons = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_icons',
  );
  late final _setLocalIcons = _lib.lookupFunction<_Str2, _Str2>(
    'pb_set_local_icons',
  );
  late final _localIconsDevice = _lib.lookupFunction<_Str0, _Str0>(
    'pb_local_icons_device',
  );
  late final _setLocalIconsDevice = _lib.lookupFunction<_Str1, _Str1>(
    'pb_set_local_icons_device',
  );
  late final _localIconsRefresh = _lib.lookupFunction<_Str1, _Str1>(
    'pb_local_icons_refresh',
  );
  late final _iconPicture = _lib.lookupFunction<_Str1, _Str1>(
    'pb_icon_picture',
  );
  late final _testSiteIcons = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_site_icons',
  );
  late final _keepGenerated = _lib.lookupFunction<_Str2, _Str2>('pb_keep_generated');
  late final _copyTyped = _lib.lookupFunction<_Str2, _Str2>('pb_copy_typed');
  late final _keepTyped = _lib.lookupFunction<_Str2, _Str2>('pb_keep_typed');
  late final _generatorHistory = _lib.lookupFunction<_Str1, _Str1>('pb_generator_history');
  late final _clearGeneratorHistory = _lib.lookupFunction<_Str1, _Str1>('pb_clear_generator_history');
  late final _appearance = _lib.lookupFunction<_Str0, _Str0>('pb_appearance');
  late final _setAppearance = _lib.lookupFunction<_Str1, _Str1>(
    'pb_set_appearance',
  );
  late final _screenshots = _lib.lookupFunction<_Str0, _Str0>(
    'pb_screenshots',
  );
  late final _setScreenshots = _lib.lookupFunction<_Str1, _Str1>(
    'pb_set_screenshots',
  );
  late final _health = _lib.lookupFunction<_Str1, _Str1>('pb_health');
  late final _ownHealthSeenBy = _lib.lookupFunction<_Str1, _Str1>(
    'pb_own_health_seen_by',
  );
  late final _testOwnHealthSeenBy = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_own_health_seen_by',
  );
  late final _reminders = _lib.lookupFunction<_Str2, _Str2>('pb_reminders');
  late final _reminderPlan = _lib.lookupFunction<_Str0, _Str0>(
    'pb_reminder_plan',
  );
  late final _testExpiration = _lib.lookupFunction<_Str1, _Str1>(
    'pb_test_expiration',
  );
  late final _testFields = _lib.lookupFunction<_Str1, _Str1>('pb_test_fields');
  late final _browserProfiles = _lib.lookupFunction<_Str1, _Str1>(
    'pb_browser_profiles',
  );
  late final _browserImportOffer = _lib.lookupFunction<_Str1, _Str1>(
    'pb_browser_import_offer',
  );
  late final _browserImport = _lib.lookupFunction<_Str2, _Str2>(
    'pb_browser_import',
  );
  late final _browserTurnOff = _lib.lookupFunction<_Str2, _Str2>(
    'pb_browser_turn_off',
  );
  late final _testBrowsers = _lib.lookupFunction<_Str3, _Str3>(
    'pb_test_browsers',
  );
  late final _testBrowsersRead = _lib.lookupFunction<_Str0, _Str0>(
    'pb_test_browsers_read',
  );
  late final _history = _lib.lookupFunction<_Str2, _Str2>('pb_history');
  late final _itemVersion = _lib.lookupFunction<_Str4, _Str4>('pb_item_version');
  late final _restoreVersion = _lib.lookupFunction<_Str3, _Str3>('pb_restore_version');
  late final _deleteHistory = _lib.lookupFunction<_Str3, _Str3>('pb_delete_history');
  late final _setFavorite = _lib.lookupFunction<_Str3, _Str3>('pb_set_favorite');
  late final _archived = _lib.lookupFunction<_Str2, _Str2>('pb_archived');
  late final _trashed = _lib.lookupFunction<_Str2, _Str2>('pb_trashed');
  late final _setArchived = _lib.lookupFunction<_Str3, _Str3>('pb_set_archived');
  late final _exportInfo = _lib.lookupFunction<_Str1, _Str1>('pb_export_info');
  late final _confirmExport = _lib.lookupFunction<_Str2, _Str2>('pb_confirm_export');
  late final _export = _lib.lookupFunction<_Str4, _Str4>('pb_export');
  late final _importRead = _lib.lookupFunction<_Str4, _Str4>('pb_import_read');
  late final _importSave = _lib.lookupFunction<_Str2, _Str2>('pb_import_save');
  late final _importCancel = _lib.lookupFunction<_Str1, _Str1>('pb_import_cancel');
  late final _list = _lib.lookupFunction<_Str2, _Str2>('pb_list');
  late final _item = _lib.lookupFunction<_Str2, _Str2>('pb_item');
  late final _reveal = _lib.lookupFunction<_Str3, _Str3>('pb_reveal');
  late final _copy = _lib.lookupFunction<_Str3, _Str3>('pb_copy');
  late final _activity = _lib.lookupFunction<_Str3, _Str3>('pb_activity');
  late final _activitySeen = _lib.lookupFunction<_Str1, _Str1>(
    'pb_activity_seen',
  );
  late final _totp = _lib.lookupFunction<_Str2, _Str2>('pb_totp');
  late final _fieldCode = _lib.lookupFunction<_Str3, _Str3>('pb_field_code');
  late final _save = _lib.lookupFunction<_Str3, _Str3>('pb_save');
  late final _trash = _lib.lookupFunction<_Str2, _Str2>('pb_trash');
  late final _bulkPlan = _lib.lookupFunction<_Str3, _Str3>('pb_bulk_plan');
  late final _bulk = _lib.lookupFunction<_Str4, _Str4>('pb_bulk');
  late final _createFolder = _lib.lookupFunction<_Str2, _Str2>('pb_create_folder');
  late final _createCollection = _lib.lookupFunction<_Str3, _Str3>('pb_create_collection');
  late final _changePasswordPage = _lib.lookupFunction<_Str2, _Str2>('pb_change_password_page');
  late final _renameFolder = _lib.lookupFunction<_Str3, _Str3>('pb_rename_folder');
  late final _deleteFolder = _lib.lookupFunction<_Str2, _Str2>('pb_delete_folder');
  late final _generate = _lib.lookupFunction<_Str2, _Str2>('pb_generate');
  late final _generatorOptions = _lib.lookupFunction<_Str1, _Str1>('pb_generator_options');
  late final _generatorPolicy = _lib.lookupFunction<_Str1, _Str1>('pb_generator_policy');
  late final _plans = _lib.lookupFunction<_Str1, _Str1>('pb_plans');
  late final _updateStatus = _lib.lookupFunction<_Str0, _Str0>(
    'pb_update_status',
  );
  late final _updateCheck = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_update_check',
  );
  late final _updateInstall = _lib.lookupFunction<_Str0, _Str0>(
    'pb_update_install',
  );
  late final _updateProgress = _lib.lookupFunction<_Str0, _Str0>(
    'pb_update_progress',
  );
  late final _updateAuto = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_update_auto',
  );
  late final _updateStarted = _lib.lookupFunction<_Str0, _Str0>(
    'pb_update_started',
  );
  late final _accounts = _lib.lookupFunction<_Str0, _Str0>('pb_accounts');
  late final _accountsNow = _lib.lookupFunction<_Str0, _Str0>('pb_accounts_now');
  late final _testUsedAgo = _lib.lookupFunction<
    Pointer<Utf8> Function(Pointer<Utf8>, Uint64),
    Pointer<Utf8> Function(Pointer<Utf8>, int)
  >('pb_test_used_ago');
  late final _ifFree = _lib.lookupFunction<_FlagNative, _Flag>('pb_if_free');
  late final _testOsQuiet = _lib.lookupFunction<_FlagNative, _Flag>(
    'pb_test_os_quiet',
  );
  late final _testBusy = _lib.lookupFunction<
    Pointer<Utf8> Function(Uint64),
    Pointer<Utf8> Function(int)
  >('pb_test_busy');
  late final _testHold = _lib.lookupFunction<
    Pointer<Utf8> Function(Uint64),
    Pointer<Utf8> Function(int)
  >('pb_test_hold');
  late final _testHeld = _lib.lookupFunction<_Str0, _Str0>('pb_test_held');
  late final _testLetGo = _lib.lookupFunction<_Str0, _Str0>('pb_test_let_go');
  late final _listAll = _lib.lookupFunction<_Str1, _Str1>('pb_list_all');
  late final _setAccountLabel = _lib.lookupFunction<_Str2, _Str2>(
    'pb_set_account_label',
  );
  late final _switch = _lib.lookupFunction<_Str1, _Str1>('pb_switch');
  late final _cancelSignIn = _lib.lookupFunction<_Str0, _Str0>(
    'pb_cancel_sign_in',
  );
  late final _leaveSignIn = _lib.lookupFunction<_Str0, _Str0>(
    'pb_leave_sign_in',
  );
  late final _free = _lib
      .lookupFunction<
        Void Function(Pointer<Utf8>),
        void Function(Pointer<Utf8>)
      >('pb_free');

  dynamic _answer(Pointer<Utf8> result) {
    if (result == nullptr) return null;
    try {
      return jsonDecode(result.toDartString());
    } finally {
      _free(result);
    }
  }

  /// [texts] as UTF-8 bytes in memory of their own, each with its length,
  /// for the calls that take a local vault's master password that way:
  /// never cut at a zero byte or changed, and overwritten before they're
  /// freed, as [_with] does. A lone half of a surrogate pair becomes
  /// U+FFFD, which the core refuses as broken text.
  T _withBytes<T>(
    List<String> texts,
    T Function(List<(Pointer<Uint8>, int)>) call,
  ) {
    final made = <(Pointer<Uint8>, int)>[];
    try {
      for (final text in texts) {
        final bytes = utf8.encode(text);
        final copy = malloc<Uint8>(bytes.isEmpty ? 1 : bytes.length);
        copy.asTypedList(bytes.length).setAll(0, bytes);
        bytes.fillRange(0, bytes.length, 0);
        made.add((copy, bytes.length));
      }
      return call(made);
    } finally {
      for (final (copy, length) in made) {
        copy.asTypedList(length).fillRange(0, length, 0);
        malloc.free(copy);
      }
    }
  }

  T _with<T>(List<String> args, T Function(List<Pointer<Utf8>>) call) {
    final pointers = [for (final a in args) a.toNativeUtf8()];
    try {
      return call(pointers);
    } finally {
      for (final p in pointers) {
        // Wipe before freeing: passwords pass through here.
        final bytes = p.cast<Uint8>().asTypedList(p.length);
        bytes.fillRange(0, bytes.length, 0);
        malloc.free(p);
      }
    }
  }

  /// Runs a slow call on a background isolate (the core is the same library
  /// there), for the account the screens show now ([account]), whichever
  /// they show by the time it runs.
  static Future<Answer> _background(
    dynamic Function(Core core, String account) call,
  ) async {
    final account = Core.account;
    final answer = Answer(
      Map<String, dynamic>.from(
        await Isolate.run(() => call(Core(), account) as Map),
      ),
    );
    if (answer.signedOut) signedOutSaid.value++;
    return answer;
  }

  /// Counts the answers that said a session is over, whichever call and
  /// account they were for: the vault looks whether it's the one it shows
  /// (vault.dart, `sessionMayBeOver`).
  static final signedOutSaid = ValueNotifier<int>(0);

  /// The account the screens show, by its id on this device: every call
  /// about an account is for this one, as it is when the call is made. Empty
  /// while none is signed in, or one is being added. A local vault's id
  /// when the screens show one ([locals]).
  static String account = '';

  /// The ids here that are local vaults' (DESIGN.md in the meta repo, "The
  /// screens (piece 7)"), as the core last listed them (`local: true` in
  /// [accounts]): what a call about one of them sends as bytes, and what
  /// the screens show differently.
  static final locals = <String>{};

  /// Whether [id] (the one shown, without one) is a local vault's.
  static bool isLocal([String? id]) => locals.contains(id ?? account);

  /// Keeps [locals] as an answer listing the accounts says, and answers it.
  static T _listed<T>(T answer) {
    if (answer is Map && answer['accounts'] is List) {
      locals
        ..clear()
        ..addAll([
          for (final a in answer['accounts'] as List)
            if (a is Map && a['local'] == true) a['id'] as String,
        ]);
    }
    return answer;
  }

  String version() => _answer(_version()) as String;

  // Updates on Windows and Linux (core/src/updates; updates.dart): the
  // checking and downloading on a background isolate.
  Map<String, dynamic> _map(Pointer<Utf8> result) =>
      Map<String, dynamic>.from(_answer(result) as Map? ?? {'ok': false});

  Map<String, dynamic> updateStatus() => _map(_updateStatus());

  Map<String, dynamic> updateProgress() => _map(_updateProgress());

  Map<String, dynamic> updateStarted() => _map(_updateStarted());

  void updateAuto(bool on) => _map(_updateAuto(on));

  static Future<Map<String, dynamic>> updateCheck(bool quiet) =>
      Isolate.run(() {
        final core = Core();
        return core._map(core._updateCheck(quiet));
      });

  static Future<Map<String, dynamic>> updateInstall() => Isolate.run(() {
    final core = Core();
    return core._map(core._updateInstall());
  });

  /// The app on a folder of its own: Android's app folder, or a test's, with
  /// the refresh tokens in memory for tests and tools. The screens show the
  /// account shown last ([accounts]).
  Map<String, dynamic> openAt(String dir, {bool memorySecrets = true}) {
    folder = dir;
    final opened = _listed(
      _with([dir], (p) => _answer(_openAt(p[0], memorySecrets)))
          as Map<String, dynamic>,
    );
    account = opened['active'] as String? ?? '';
    return opened;
  }

  /// The accounts signed in here: `active` (the one the screens show, or
  /// null), `accounts` (each `{id, server, email, state}`, in the order they
  /// were added; with `signingIn`, the number of the sign-in to it that waits
  /// for its second step, or null, which [signIn] answers too; `signInEnded`
  /// once a lock ended one, until it unlocks or signs in again; and `locks`,
  /// how many times it locked other than by its time), `most` (how many may
  /// be), and `last` (`{server, email}` last signed in to or out of); with
  /// the state of the active one (`state`, `server`, `email`).
  Map<String, dynamic> accounts() =>
      _listed(_answer(_accounts()) as Map<String, dynamic>);

  /// Runs [reads], calls on the screens' own isolate, only if the core
  /// isn't busy with a slower call (a sync, say): null if one of them found
  /// it busy, which none waits for, and then what they read is dropped. For
  /// what a tap reads: its screen says "Syncing..." meanwhile, and reads again
  /// once the core is free (widgets.dart, [WhenFree]).
  T? ifFree<T extends Object>(T Function() reads) {
    _answer(_ifFree(true));
    T? value;
    Object? failed;
    StackTrace? where;
    try {
      value = reads();
    } catch (e, s) {
      // A busy answer where the call's own answer was expected.
      failed = e;
      where = s;
    }
    final busy = (_answer(_ifFree(false)) as Map)['busy'] == true;
    if (busy) return null;
    if (failed != null) Error.throwWithStackTrace(failed, where!);
    return value;
  }

  /// [copy], or null while the core is busy with a slower call, instead of
  /// waiting (Android's copy doesn't wait, and says it couldn't): the screen
  /// copies once it's free ([ifFree]). Android's "couldn't" counts only
  /// once [settled]: before, it may have met the core busy for a moment,
  /// and null asks for another try.
  Future<Answer?> copyIfFree(
    String id,
    String what, {
    bool settled = true,
  }) async {
    if (isPhone) {
      if (accountsNow() == null) return null;
      final answer = await copy(id, what);
      if (answer.ok) return answer;
      return !settled || accountsNow() == null ? null : answer;
    }
    final body = ifFree(
      () =>
          _with([account, id, what], (p) => _answer(_copy(p[0], p[1], p[2])))
              as Map<String, dynamic>,
    );
    return body == null ? null : Answer(body);
  }

  /// [accounts], or null while the core is busy with a slower call (a sync,
  /// say): for what's asked on a timer, which skips a turn rather than wait.
  Map<String, dynamic>? accountsNow() {
    final answer = _answer(_accountsNow()) as Map<String, dynamic>;
    return answer['busy'] == true ? null : _listed(answer);
  }

  /// For tests: the core is busy with a call of its own for [ms]
  /// milliseconds (answers once that call has started).
  void testBusy(int ms) => _answer(_testBusy(ms));

  /// For tests: the core is busy with a call of its own until [testLetGo],
  /// and for [most] at the longest (answers once that call has started).
  void testHold(Duration most) => _answer(_testHold(most.inMilliseconds));

  /// For tests: whether the core is still held ([testHold]).
  bool testHeld() => (_answer(_testHeld()) as Map)['held'] == true;

  /// For tests: lets go of the core ([testHold]), and returns once it's
  /// free, with whether it was still held.
  bool testLetGo() => (_answer(_testLetGo()) as Map)['held'] == true;

  /// For tests: the account shown was last used [seconds] ago, as its wait
  /// to lock by itself counts.
  void testUsedAgo(int seconds) =>
      _with([account], (p) => _answer(_testUsedAgo(p[0], seconds)));

  /// For tests: whether to lock by itself is decided from the app's own use
  /// only, whatever the computer running the tests is doing.
  void testOsQuiet(bool on) => _answer(_testOsQuiet(on));

  /// The screens show this account now; the one they showed stays as it
  /// is. Answers as [accounts].
  Answer switchTo(String id) {
    final answer = Answer(
      _listed(_with([id], (p) => _answer(_switch(p[0]))) as Map<String, dynamic>),
    );
    if (answer.body['active'] is String) {
      account = answer.body['active'] as String;
    }
    return answer;
  }

  /// Names an account ([id], or the one the screens show) and picks its
  /// color: [name] (empty for its email) and [tone], one of [accounts]'
  /// `tones` (null keeps its color). Kept on this device only. Answers as
  /// [accounts], or the words to show.
  Answer setAccountLabel(String name, String? tone, [String? id]) => Answer(
    _listed(
      _with([
            id ?? account,
            jsonEncode({'name': name, 'tone': tone}),
          ], (p) => _answer(_setAccountLabel(p[0], p[1])))
          as Map<String, dynamic>,
    ),
  );

  /// What a search finds in every unlocked account (the "All accounts"
  /// place), by name: each item as [list] has it, with its `account`.
  List<Map<String, dynamic>> listAll(String query) =>
      (_with([query], (p) => _answer(_listAll(p[0]))) as List? ?? const [])
          .cast<Map<String, dynamic>>();

  /// Gives up a sign-in waiting for its second step, and the account being
  /// added. Answers as [accounts].
  Map<String, dynamic> cancelSignIn() =>
      _listed(_answer(_cancelSignIn()) as Map<String, dynamic>);

  /// [cancelSignIn] for a sign-in the person left, without an answer: it
  /// never waits. While the core is busy with a slower call, the sign-in
  /// goes as soon as that's done, before anything asked for after this.
  void leaveSignIn() => _answer(_leaveSignIn());

  /// The folder the vault is kept in, once opened on one: where the app keeps
  /// the little it remembers itself (unlock_offer.dart).
  static String? folder;

  /// What only the phone's own code does (docs/phones.md, "Talking to the OS").
  static const platform = MethodChannel('passbundle/platform');

  /// Phones keep the vault in the app's own folder, which only the OS knows.
  static Future<void> openOnThisDevice() async {
    if (!isPhone) return;
    final dir = await platform.invokeMethod<String>('filesDir');
    Core().openAt(dir!, memorySecrets: false);
    final managed = await platform.invokeMethod<String>('managedServer');
    _managedOnPhone = managed?.trim().replaceAll(RegExp(r'/+$'), '');
  }

  /// Where to sign in: `ours`, PassBundle's own server, and `managed`, the
  /// server an organization set by policy, if any (then it's the one).
  Map<String, dynamic> servers() {
    final servers = _answer(_servers()) as Map<String, dynamic>;
    final phone = _managedOnPhone;
    if (phone != null) servers['managed'] = phone;
    return servers;
  }

  /// On Android, the server an organization's MDM set (its managed
  /// configuration), which only the app's Kotlin can read; read at start.
  static String? _managedOnPhone;

  /// Whether vaults that are only on this device may be made, restored,
  /// and changed here (DESIGN.md in the meta repo, "The managed setting
  /// (piece 6)"): `allowed`, and `why` not: "managed" (the organization
  /// manages the device and doesn't allow them), "off" (an administrator
  /// turned them off), or "notRead" (a phone's Kotlin or Swift hasn't
  /// handed the core its managed configuration yet). The core reads it
  /// again each time; on a phone it has it straight from Kotlin or Swift,
  /// never from Dart. The screens use it from piece 7.
  Map<String, dynamic> localVaultsAllowed() =>
      _answer(_localAllowed()) as Map<String, dynamic>;

  // A local vault (DESIGN.md in the meta repo, "The screens (piece 7)";
  // local_vault.dart): its master password crosses as UTF-8 bytes and a
  // length ([_withBytes]), and the core checks it, in NFC.

  /// Whether [password] can be a new vault's master password, and [again]
  /// is the same: the core's checks for making one, without making one.
  /// ok, or the first problem's words, with `field` ("password" or
  /// "again").
  Answer localCheckPassword(String password, String again) => Answer(
    _withBytes(
          [password, again],
          (b) => _answer(_localCheckPassword(b[0].$1, b[0].$2, b[1].$1, b[1].$2)),
        )
        as Map<String, dynamic>,
  );

  /// Six random words for a new vault's master password, which
  /// [localCheckPassword] takes.
  String localSuggest() =>
      (_answer(_localSuggest()) as Map<String, dynamic>)['password'] as String;

  /// Makes a local vault named [name] ("" for "On this device") with the
  /// master password [password]: `{ok, id}`, and it's open, and the one the
  /// screens show ([account]).
  static Future<Answer> localMake(String name, String password) async {
    final answer = await _background(
      (c, _) => c._with(
        [name],
        (p) => c._withBytes(
          [password],
          (b) => c._answer(c._localMake(p[0], b[0].$1, b[0].$2)),
        ),
      ),
    );
    if (answer.ok && answer.body['id'] is String) {
      account = answer.body['id'] as String;
      locals.add(account);
    }
    return answer;
  }

  /// Opens the local vault shown with its master password: ok, or the
  /// core's words (`tries` wrong ones in a row).
  static Future<Answer> localOpen(String password) => _background(
    (c, a) => c._with(
      [a],
      (p) => c._withBytes(
        [password],
        (b) => c._answer(c._localOpen(p[0], b[0].$1, b[0].$2)),
      ),
    ),
  );

  /// A local vault whose file doesn't open ([localOpen] answered
  /// `notWhole`, with `previous` and its date, `previousAt`): its newest
  /// earlier copy that's whole made the vault, the damaged file kept beside
  /// it. `{ok, at, keptAs}` (the copy's date, milliseconds since 1970); it
  /// then opens with its master password as usual. Or the core's words.
  static Future<Answer> localUsePrevious(String id) => _background(
    (c, _) => c._with([id], (p) => c._answer(c._localUsePrevious(p[0]))),
  );

  /// Deletes the local vault [id] with its master password, for good.
  static Future<Answer> localDelete(String id, String password) =>
      _background(
        (c, _) => c._with(
          [id],
          (p) => c._withBytes(
            [password],
            (b) => c._answer(c._localDelete(p[0], b[0].$1, b[0].$2)),
          ),
        ),
      );

  /// Deletes the local vault [id] without its master password, for someone
  /// who forgot it: only with its [name] and [word] ("delete") typed, which
  /// the core checks.
  static Future<Answer> localDeleteForgotten(
    String id,
    String name,
    String word,
  ) => _background(
    (c, _) => c._with([
      id,
      name,
      word,
    ], (p) => c._answer(c._localDeleteForgotten(p[0], p[1], p[2]))),
  );

  /// When the local vault [id] was last backed up on this device
  /// (`lastBackup`, milliseconds since 1970, or null), and whether the
  /// reminder to make one is due (`remind`, only while it's open).
  Map<String, dynamic> localBackupStatus(String id) =>
      _with([id], (p) => _answer(_localBackupStatus(p[0])))
          as Map<String, dynamic>;

  // A local vault's backups (DESIGN.md in the meta repo, "The screens
  // (piece 7)", "The second half"; local_vault.dart). Saving one asks for no
  // master password; restoring one takes the backup's, as bytes.

  /// Saves a backup of the open local vault [id] at [path]: its own file,
  /// written new, flushed, read back, and opened before it answers `{ok,
  /// recorded, attachmentsLeftOut}`, or the core's words (never over a file
  /// that's there). With [handOn], [path] is in the app's own folder for a
  /// phone's picker ([handOnFile]), and it's the last backup only once
  /// [localBackupHandedOn] says the picker kept it.
  static Future<Answer> localBackup(
    String id,
    String path, {
    bool handOn = false,
  }) => _background(
    (c, _) => c._with([
      id,
      path,
    ], (p) => c._answer(c._localBackup(p[0], p[1], handOn))),
  );

  /// A phone's picker kept the backup [localBackup] wrote to hand on: it's
  /// the last backup of the local vault [id] from now. `{ok, recorded}`.
  Answer localBackupHandedOn(String id) => Answer(
    _with([id], (p) => _answer(_localBackupHandedOn(p[0])))
        as Map<String, dynamic>,
  );

  /// "Not now" to the local vault [id]'s backup reminder: it waits a week.
  Answer localBackupNotNow(String id) => Answer(
    _with([id], (p) => _answer(_localBackupNotNow(p[0])))
        as Map<String, dynamic>,
  );

  /// Whether "Checking it's remembered" asks for the local vault [id]'s
  /// master password now (DESIGN.md in the meta repo, "PIN and biometrics
  /// (piece 8)"): `{ok, due}`. The lock screen asks only where it would
  /// offer a PIN or biometrics.
  Map<String, dynamic> localRemembered(String id) =>
      _with([id], (p) => _answer(_localRemembered(p[0])))
          as Map<String, dynamic>;

  /// "Not now" to it: it asks again in a day.
  Answer localRememberedNotNow(String id) => Answer(
    _with([id], (p) => _answer(_localRememberedNotNow(p[0])))
        as Map<String, dynamic>,
  );

  /// Whether the file at [path] is a whole vault, before its master
  /// password is asked for: ok, or the core's words for why not.
  static Future<Answer> localRestoreCheck(String path) => _background(
    (c, _) =>
        c._with([path], (p) => c._answer(c._localRestoreCheck(p[0]))),
  );

  /// Opens the backup at [path] with its master password, as bytes, and
  /// holds it to restore: `{ok, name, items, attachments, missing,
  /// neverSeen, warning, here}` (`here`: the vault on this device that's a
  /// copy of it, `{id, items, savesApart, mayReplace, why, otherPassword}`),
  /// or the core's words with `tries`.
  static Future<Answer> localRestoreOpen(String path, String password) =>
      _background(
        (c, _) => c._with(
          [path],
          (p) => c._withBytes(
            [password],
            (b) => c._answer(c._localRestoreOpen(p[0], b[0].$1, b[0].$2)),
          ),
        ),
      );

  /// Restores the backup [localRestoreOpen] holds: [replace] empty for a
  /// vault of its own, or the id of the vault here it replaces. `{ok, id}`:
  /// it's open, and the one the screens show ([account]); or the core's
  /// words, and the backup is still held.
  static Future<Answer> localRestore(String replace) async {
    final answer = await _background(
      (c, _) => c._with([replace], (p) => c._answer(c._localRestore(p[0]))),
    );
    if (answer.ok && answer.body['id'] is String) {
      account = answer.body['id'] as String;
      locals.add(account);
    }
    return answer;
  }

  /// Lets go of the backup held to restore, wiping its keys and items.
  void localRestoreCancel() => _answer(_localRestoreCancel());

  /// A new master password for the local vault [id]: [current] typed again
  /// (never a PIN or biometrics), then [password], which the core checks as
  /// it checks a new vault's. Both as bytes. `{ok, oldCopies}` (earlier
  /// copies here that still open with the old one), or the core's words.
  static Future<Answer> localNewPassword(
    String id,
    String current,
    String password,
  ) => _background(
    (c, _) => c._with(
      [id],
      (p) => c._withBytes(
        [current, password],
        (b) => c._answer(
          c._localNewPassword(p[0], b[0].$1, b[0].$2, b[1].$1, b[1].$2),
        ),
      ),
    ),
  );

  /// For tests (the core's test hooks): the managed values read in place
  /// of this computer's (`{ServerUrl, OrgKeyFingerprint, LocalVaults}`, or
  /// `{notRead: true}` for a phone before its own code handed them on), or
  /// null for the computer's own again.
  @visibleForTesting
  void testManaged(Map<String, dynamic>? given) =>
      _with([jsonEncode(given)], (p) => _answer(_testManaged(p[0])));

  /// For tests (the core's test hooks): the network recorder, refusing
  /// every lookup and connection the core's clients would make while it's
  /// [on]; what it wrote down (`contacts`), and off, it stops.
  @visibleForTesting
  List<Map<String, dynamic>> testNetwork(bool on) =>
      (((_answer(_testNetwork(on)) as Map)['contacts'] as List?) ?? const [])
          .cast<Map<String, dynamic>>();

  /// For tests (the core's test hooks): the local vault [id]'s next save is
  /// taken as one the disk didn't confirm, as if its folder's flush failed.
  @visibleForTesting
  void testUnconfirmed(String id) =>
      _with([id], (p) => _answer(_testUnconfirmed(p[0])));

  /// The account's "signedOut", "locked", or "unlocked", with "server" and
  /// "email"; for none, "signedOut" with the server and email last signed
  /// in to or out of.
  Map<String, dynamic> state([String? id]) =>
      _with([id ?? account], (p) => _answer(_state(p[0])))
          as Map<String, dynamic>;

  /// Signs in: to an account here already with the same server and email,
  /// or a new one, which joins the others. Once it's done, the screens show
  /// it ([account]).
  static Future<Answer> signIn(String server, String email, String password) =>
      _signedIn(
        _background(
          (c, _) => c._with([
            server,
            email,
            password,
          ], (p) => c._answer(c._signIn(p[0], p[1], p[2]))),
        ),
      );

  /// Whether a PassBundle server answers at an address, before signing in or
  /// making an account there (docs/core.md, "Checking a server"): ok, or
  /// what's wrong, [Answer.aboutTheServer].
  static Future<Answer> checkServer(String server) => _background(
    (c, _) => c._with([server], (p) => c._answer(c._checkServer(p[0]))),
  );

  /// How strong a new master password is as it's typed (zxcvbn, in the
  /// core): `score` (0 to 4) and `word` ("weak", "good", or "strong"), with
  /// [hints] (the email and name) counting as easy to guess. Nothing is kept
  /// or sent.
  Map<String, dynamic> passwordStrength(String password, List<String> hints) =>
      _with([
            password,
            jsonEncode(hints),
          ], (p) => _answer(_passwordStrength(p[0], p[1])))
          as Map<String, dynamic>;

  /// Whether [password] can be the master password of the account with
  /// [email] and [name] (either may be empty), by the rules
  /// (core/src/password_rules.rs): null, or the first problem's words.
  /// Every rule but the leaked passwords' one, which [signUpPrepare] asks. Nothing
  /// is kept or sent.
  String? masterPasswordProblem(String email, String name, String password) {
    final answer = Answer(
      _with([
            email,
            name,
            whole(password),
          ], (p) => _answer(_masterPasswordCheck(p[0], p[1], p[2])))
          as Map<String, dynamic>,
    );
    return answer.ok ? null : answer.error ?? '';
  }

  /// A password as the core can take it whole: a C string ends at U+0000,
  /// so the core would see only what's before it. U+FFFD in its place is
  /// what the core refuses as broken text, so a master password with one is
  /// refused, never set as only its start.
  static String whole(String password) =>
      password.replaceAll('\u0000', '\uFFFD');

  /// Six random words for the master password of the account with [email]
  /// and [name], which [masterPasswordProblem] takes ("Suggest one"), or the
  /// core's words when it couldn't find any.
  ({String? password, String? error}) masterPasswordSuggestion(
    String email,
    String name,
  ) {
    final answer = Answer(
      _with([
            email,
            name,
          ], (p) => _answer(_masterPasswordSuggest(p[0], p[1])))
          as Map<String, dynamic>,
    );
    return answer.ok
        ? (password: answer.body['password'] as String?, error: null)
        : (password: null, error: answer.error ?? '');
  }

  /// Once the unlock's own sync is done: a master password set here that
  /// couldn't be checked against leaked passwords when it was is asked
  /// about, once per unlock with it, for the account [id]. `leaked`: the
  /// vault says so (master_password.dart) until [masterPasswordLeakedSaid].
  static Future<Answer> masterPasswordCheckAtUnlock(String id) => _background(
    (c, _) => c._with([
      id,
    ], (p) => c._answer(c._masterPasswordCheckAtUnlock(p[0]))),
  );

  /// The vault said [id]'s master password is in a list of leaked
  /// passwords: it isn't said again.
  static Future<Answer> masterPasswordLeakedSaid(String id) => _background(
    (c, _) =>
        c._with([id], (p) => c._answer(c._masterPasswordLeakedSaid(p[0]))),
  );

  /// For tests (the core's test hooks): Have I Been Pwned's Pwned Passwords
  /// at [url] (a stand-in's range API, ending in "/range/") instead of the
  /// service, or the service again with null.
  @visibleForTesting
  void testPwnedPasswords(String? url) =>
      _with([url ?? ''], (p) => _answer(_testPwnedPasswords(p[0])));

  /// A sign-in that's done names the account signed in to: the screens show it.
  static Future<Answer> _signedIn(Future<Answer> signing) async {
    final answer = await signing;
    final signedIn = answer.body['account'];
    if (answer.ok && signedIn is String) account = signedIn;
    return answer;
  }

  /// For tests (the core's test hooks): whether [words], the sheet the
  /// screens showed, are the code sign-up sent ([proof], its proof hash, and
  /// [wrap], as the server got them), and open the signed-in account's user
  /// key.
  @visibleForTesting
  bool testSignupSheet(String words, String proof, String wrap) =>
      _with([account, words, proof, wrap], (p) =>
          _answer(_testSignupSheet(p[0], p[1], p[2], p[3]))['ok'] == true);

  /// "Skip for now" at sign-up's second step: today's date, kept in the
  /// account's folder on this device, for the line shown a week later in
  /// place of the nudge ("A week after skipping").
  static Future<Answer> twoStepSkipped(String account) => _background(
    (c, _) => c._with([account], (p) => c._answer(c._twoStepSkipped(p[0]))),
  );

  /// Making an account, before its step "If you forget your master password"
  /// (DESIGN.md in the meta repo, "Strict: no way back (D54)", "At personal
  /// sign-up, a step of its own"; docs/core.md, "Making an account"): checks
  /// that a PassBundle server answers at `server`, that `email` is an address
  /// and the master password meets the rules for it and `name`
  /// (password_rules.rs), and that it isn't in the leaked passwords' list
  /// (taken when the service can't be reached, and asked again at the
  /// account's first unlock); then makes the account's keys, the slow part,
  /// and keeps them in memory, one sign-up at a time: a newer one, or
  /// [signUpDrop], replaces it, and a slow one that finishes after either
  /// is let go (`canceled`). Nothing is sent to the server. `{ok}`, or the
  /// first problem (a password's with `field: "password"`, a server's with
  /// `field: "server"`).
  static Future<Answer> signUpPrepare(String server, String email, String name, String password) =>
    _background(
      (c, _) => c._with(
        [server, email, name, whole(password)],
        (p) => c._answer(c._signUpPrepare(p[0], p[1], p[2], p[3])),
      ),
    );

  /// The recovery code for the prepared sign-up's "Keep a way back" (DESIGN.md
  /// in the meta repo, "The recovery code (D47.1)", "Making it"): made for its
  /// new user key, and checked on the device, the first time; the same sheet
  /// each time it's asked again (Back, then Continue), until Strict is picked,
  /// [signUpForgetCode], or sign-up is left. `{ok, words}`, the 12 words
  /// in order. Only the code's proof hash and wrap go with the account; the
  /// words never leave the device.
  static Future<Answer> signUpRecoveryCode() =>
    _background(
      (c, _) => c._answer(c._signUpRecoveryCode()),
    );

  /// Strict was picked, or the person went back past the recovery step
  /// ("Going back"): the prepared sheet is forgotten, and nothing of it is
  /// sent; the account's keys stay. `{ok}`, with or without a sign-up
  /// prepared.
  static Future<Answer> signUpForgetCode() =>
    _background(
      (c, _) => c._answer(c._signUpForgetCode()),
    );

  /// Sends the prepared account with its choice (DESIGN.md in the meta repo,
  /// "At personal sign-up, a step of its own"): with `strict`,
  /// `keykeeperStrict` and no code; otherwise the code
  /// [signUpRecoveryCode] made, which must have been made ("Choose what
  /// happens if you forget your master password first."). Then signs in to
  /// it: the same answer as [signIn], and the second step's setup can
  /// follow ([authenticatorStart]). A refusal before the server has the
  /// account keeps the preparation for another try, with the server's
  /// sentence; once it has it, `accountMade`, and the sheet is never sent
  /// again.
  static Future<Answer> signUpFinish(bool strict) =>
    _signedIn(_background(
      (c, _) => c._answer(c._signUpFinish(strict)),
    ));

  /// Leaves sign-up: the prepared account's keys, its master password, and
  /// its sheet are forgotten, and a slow preparation still running is let go
  /// when it finishes. `{ok}`.
  static Future<Answer> signUpDrop() =>
    _background(
      (c, _) => c._answer(c._signUpDrop()),
    );

  /// What a server says about getting back in, before signing in or making an
  /// account there (`GET /api/config`'s `keykeeper`; DESIGN.md in the meta
  /// repo, "A server that sends no email (R5, decided)"): `{ok, sendsEmail,
  /// newDeviceCheck, known}`, for the sign-up step's paths, the confirm on
  /// Skip, and whether "I lost my second step" is offered. A server that
  /// doesn't say (`known` false) is taken as sending email, with the
  /// new-device check on. Nothing is kept. An address that isn't a PassBundle
  /// server's is `failed`, with `field: "server"`.
  static Future<Answer> serverRecoveryConfig(String server) =>
    _background(
      (c, _) => c._with(
        [server],
        (p) => c._answer(c._serverRecoveryConfig(p[0])),
      ),
    );

  /// The user key's signing key (DESIGN.md in the meta repo, "What the server
  /// stores and answers", "The user key's signing key"), which the app asks
  /// once the sync after an unlock or a sign-in with the master password is
  /// done: the key derived from the open vault, compared with the one the
  /// sync carries, and registered with that master password's hash (a fresh
  /// challenge, signed `register`) when the server has none or another. Once
  /// per such unlock; never after a PIN, biometrics, or single sign-on
  /// without the master password, and never without a fresh session. Neither
  /// round trip holds the accounts. `{ok, outcome}`: "nothing", "same",
  /// "registered", or "failed" with `why`, which the screens needn't show:
  /// the next unlock with the master password tries again.
  static Future<Answer> signingKeyCheck(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._signingKeyCheck(p[0])),
      ),
    );

  /// What the account's kept sync says about getting back in, read even while
  /// it's locked: `{ok, mustChangePassword, recoveryCode, strict,
  /// emailStopped, masterPassword, policyLine}`. `mustChangePassword`: "This
  /// wasn't me" was used, and the next unlock asks for a new master password before the
  /// vault opens; `emailStopped`: say once on this device that the server
  /// stopped sending email; `masterPassword`: the account has one (not a
  /// member who signs in only with single sign-on); `policyLine`: null, or
  /// why the master password it was unlocked with here has to be changed
  /// before the vault opens, naming the organizations whose policy it doesn't
  /// meet and what's missing. A flag the sync doesn't have is false. Nothing
  /// is sent.
  static Future<Answer> recoveryFlags(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoveryFlags(p[0])),
      ),
    );

  /// [recoveryFlags], read on the caller's isolate, waiting while the core
  /// is busy: for tests. The screens use [recoveryFlagsIfFree].
  Map<String, dynamic> recoveryFlagsNow(String account) =>
      _with([account], (p) => _answer(_recoveryFlags(p[0])))
          as Map<String, dynamic>;

  /// [recoveryFlags], read on the screens' own isolate as an account
  /// unlocks, before its vault shows; null while the core is busy, and then
  /// main.dart asks [recoveryFlags] instead.
  Map<String, dynamic>? recoveryFlagsIfFree(String account) {
    final answer =
        _with([account], (p) => _answer(_recoveryFlagsIfFree(p[0])))
            as Map<String, dynamic>;
    return answer['busy'] == true ? null : answer;
  }

  /// The account's latest finished recovery, as its latest sign-in's answer
  /// carried it (`KeykeeperRecovered`, kept in its folder), for "Your account
  /// was recovered on `<device>` at `<time>`." with "This wasn't me":
  /// `{ok, notice}`, null when there's none, it was this device's own, or this
  /// device showed it before ([recoveredNoticeSeen]); otherwise `{id,
  /// kind, device, at, mayAnswer}`, where `mayAnswer` false means the
  /// account's sessions have ended since, so "This wasn't me" opens the
  /// sign-in history instead ("Settled in the web build"). Nothing is sent.
  static Future<Answer> recoveredNotice(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoveredNotice(p[0])),
      ),
    );

  /// The notice [recoveredNotice] answered with this `id` was shown: this
  /// device doesn't show it again, whatever later sign-ins carry. Any other id
  /// changes nothing. `{ok}`.
  static Future<Answer> recoveredNoticeSeen(String account, String id) =>
    _background(
      (c, _) => c._with(
        [account, id],
        (p) => c._answer(c._recoveredNoticeSeen(p[0], p[1])),
      ),
    );

  static Future<Answer> _deviceResult(String id, Future<Answer> call) async {
    final answer = await call;
    if (answer.body['thisDeviceSignedOut'] == true) {
      _listed(answer.body);
      if (account == id) account = answer.body['active'] as String? ?? '';
    }
    return answer;
  }

  /// "This wasn't me" for another device's recovery of the account
  /// (`POST /api/keykeeper/recovered/<id>/not-me`; "Settled in the web build"): the
  /// server signs that device out, has every device ask for a new master
  /// password at its next unlock (kept here too, as [recoveryFlags]'s
  /// `mustChangePassword`), and cancels what waits. `{ok, signedOut (the
  /// device, in the server's words), mustChangePassword, newPasswordSet}`.
  /// Where the server says this device's session ended, the account is signed
  /// out here as [signOut] does, and the answer has
  /// `thisDeviceSignedOut`, with `active` and `accounts` as [accounts]
  /// says them.
  static Future<Answer> recoveredNotMe(String account, String id) =>
      _deviceResult(
        account,
        _background(
          (c, _) => c._with(
            [account, id],
            (p) => c._answer(c._recoveredNotMe(p[0], p[1])),
          ),
        ),
      );

  /// Settings, "Getting back in" (DESIGN.md in the meta repo, "In Settings";
  /// `GET /api/keykeeper/recovery`): `{ok, code, waits, strict, sendsEmail,
  /// organizationRecovery, waitingFor, onlyOwnerOf, legacyTakeover}`, checked
  /// to be whole. `code`:
  /// null, or `{createdAt}`; `waits.code` and `waits.secondStep`: each
  /// `{hours, lowered}`, `lowered` null or `{hours, takesEffect}` (a lower
  /// wait takes effect only after the old one); `strict`: `{on, passkeyOnly,
  /// policy, organization, turningOff, passkeyOnlyTurningOff}`, the last two
  /// null or `{id, endsAt, mayCancel}`. The two ways in Strict leaves, for
  /// its switch's lines ("Strict: no way back (D54)"): `organizationRecovery`,
  /// someone in an organization could reset the master password now;
  /// `waitingFor`, null or the organization where someone could once it lets
  /// the person in; `onlyOwnerOf`, the companies whose account recovery
  /// covers everyone but the person, their only owner (false, null, and none
  /// when the server doesn't say); `legacyTakeover`, a legacy contact can take
  /// the account over
  /// (named for Takeover, and confirmed, waiting, or approved; false when the
  /// server doesn't say). Only from a session that signed in with the master
  /// password or single sign-on; otherwise the server's sentence. The changes
  /// below answer without the last four.
  static Future<Answer> recoverySettings(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoverySettings(p[0])),
      ),
    );

  /// Changes the account's waits (DESIGN.md in the meta repo, "Waits"; `PUT
  /// /api/keykeeper/recovery/waits`), in whole hours from 0 to 2160, -1 for
  /// one left as it is, with the master password typed for it: checked
  /// against the open vault first, so a wrong one sends nothing, and sent as
  /// its hash. Raising takes effect at once, lowering only after the old wait,
  /// as the server keeps them. The same answer as [recoverySettings], as
  /// they are now.
  static Future<Answer> recoverySetWaits(String account, String password, int codeHours, int secondStepHours) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._recoverySetWaits(p[0], p[1], codeHours, secondStepHours)),
      ),
    );

  /// "Make a new recovery code" (DESIGN.md in the meta repo, "In Settings"):
  /// with the master password typed for it, checked against the open vault
  /// first, a new code for the vault's user key, checked on the device, kept
  /// in memory with that password's hash until [recoveryNewCodeSave]
  /// sends it, or [recoveryNewCodeDrop], locking, or another one forgets
  /// it. `{ok, words}`, the 12 words in order, before anything is sent: the
  /// sheet is shown, and two of its words typed back, first.
  static Future<Answer> recoveryNewCode(String account, String password) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._recoveryNewCode(p[0], p[1])),
      ),
    );

  /// Sends the code [recoveryNewCode] made (`POST
  /// /api/keykeeper/recovery/code`: its proof hash and wrap, with the master
  /// password's hash), and forgets it whatever the answer. Once it's saved,
  /// the old sheet stops working, and every recovery code request is
  /// canceled. The same answer as [recoverySettings]. Refused,
  /// `notSaved: true` (the screens add "The recovery code you just wrote down
  /// wasn't saved. Your old one still works: keep it."); with no answer, or
  /// one that can't be read, `unknown: true` (the web build's review, RW-R1).
  /// With none made, "Make a new recovery code first."
  static Future<Answer> recoveryNewCodeSave(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoveryNewCodeSave(p[0])),
      ),
    );

  /// The sheet [recoveryNewCode] made was closed without saving: it, and
  /// the master password's hash kept with it, are forgotten, and nothing is
  /// sent. `{ok}`.
  static Future<Answer> recoveryNewCodeDrop(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoveryNewCodeDrop(p[0])),
      ),
    );

  /// "Turn off the recovery code" (`DELETE /api/keykeeper/recovery/code`),
  /// with the master password typed for it, checked against the open vault
  /// first: the server deletes the code's wrap and proof hash, and cancels
  /// every recovery code request. A new sheet waiting to be saved is
  /// forgotten. The same answer as [recoverySettings].
  static Future<Answer> recoveryCodeOff(String account, String password) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._recoveryCodeOff(p[0], p[1])),
      ),
    );

  /// Turns Strict on, at once (D54; `PUT /api/keykeeper/recovery/strict`),
  /// with the master password typed for it, checked against the open vault
  /// first: the server deletes the recovery code and cancels every request. A
  /// new sheet waiting to be saved is forgotten. The same answer as
  /// [recoverySettings].
  static Future<Answer> recoveryStrictOn(String account, String password) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._recoveryStrictOn(p[0], p[1])),
      ),
    );

  /// Starts turning Strict off (`POST /api/keykeeper/recovery/strict/off`),
  /// or with `passkey_only` only its "Only a passkey or security key" tick: a
  /// request that waits 7 days, with the notices and Cancel every wait has.
  /// With the master password typed for it, checked against the open vault
  /// first. The same answer as [recoverySettings], with its `turningOff`
  /// (or `passkeyOnlyTurningOff`).
  static Future<Answer> recoveryStrictOff(String account, String password, bool passkeyOnly) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._recoveryStrictOff(p[0], p[1], passkeyOnly)),
      ),
    );

  /// What's waiting to get into the account, for the prompt over the vault
  /// and the OS's notification (DESIGN.md in the meta repo, "Notices and
  /// Cancel"; `GET /api/keykeeper/recovery/waiting`), unlocked or locked (a
  /// locked one asks with its kept refresh token, as push.rs does): `{ok,
  /// data, recent, waits, notice, locationSource, serverDate,
  /// emailStoppedShown}`, checked to be whole. `data`: each open request,
  /// `{id, kind, stage, startedAt, endsAt, thisDevice, approved,
  /// endsTwoStep, mayCancel, device, deviceType, ipAddress, location,
  /// organization, itsMe}`; `recent`: what ended lately, `{id, kind, what,
  /// at, afterRelease, device, ipAddress, location, canceledBy, mayAnswer,
  /// shown, thisDevice}`; `notice`: the server's line when it stopped
  /// sending email; `serverDate`, to correct this device's clock. `itsMe`,
  /// `shown`, and `emailStoppedShown` say what this device answered already
  /// ([recoverySeen]); a recent item's `thisDevice`, that this device
  /// finished that recovery. The core isn't held while the server is asked.
  /// Where the device keeps no refresh token beside the vault (the Mac), a
  /// locked account answers `signedOut` with nothing sent.
  static Future<Answer> recoveryWaiting(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._recoveryWaiting(p[0])),
      ),
    );

  /// The prompt or a line over the vault was answered on this device, so
  /// it isn't shown here again: [what] is "itsMe" for an open request's
  /// prompt (its [id]), "emailStopped" for the line about email (no [id]),
  /// or an ended one's `what` ("finished", "canceled", "not-deleted",
  /// "wrong-second-step") for its line. Kept in the account's folder,
  /// locked or not. `{ok}`; nothing is sent.
  static Future<Answer> recoverySeen(String account, String id, String what) =>
    _background(
      (c, _) => c._with(
        [account, id, what],
        (p) => c._answer(c._recoverySeen(p[0], p[1], p[2])),
      ),
    );

  /// "Cancel it" (`POST /api/keykeeper/recovery/requests/<id>/cancel`), from
  /// any of the account's sessions: `{ok, canceled, id, kind, device,
  /// afterRelease}`, `afterRelease` meaning the device that asked already had
  /// the vault's key ([recoveryAfterCancel] says what to offer). An id
  /// that isn't one is refused before anything is sent; one the server
  /// doesn't have, or a policy's, is its sentence.
  static Future<Answer> recoveryCancel(String account, String id) =>
    _background(
      (c, _) => c._with(
        [account, id],
        (p) => c._answer(c._recoveryCancel(p[0], p[1])),
      ),
    );

  /// What to say and offer after a Cancel (DESIGN.md in the meta repo, "After
  /// a Cancel, the fix for what it shows"), by the request's `kind` and the
  /// `device` that asked: `{ok, sentence, action}`, `action` being "newCode",
  /// "changePassword", "signOutDevice", "keyChange" (whatever the kind, with
  /// `after_release`), or null. Nothing is sent or kept.
  static Future<Answer> recoveryAfterCancel(String kind, String device, bool afterRelease) =>
    _background(
      (c, _) => c._with(
        [kind, device],
        (p) => c._answer(c._recoveryAfterCancel(p[0], p[1], afterRelease)),
      ),
    );

  /// Sign-in history (DESIGN.md in the meta repo, "Sign-in history and 'This
  /// wasn't me'"; `GET /api/keykeeper/sign-ins`): `{ok, signedIn, data,
  /// keptDays, locationSource}`, checked to be whole. `signedIn`: each device
  /// signed in now, `{deviceIdentifier, device, deviceType, thisDevice,
  /// canSignOut, signedIn, lastUsed}`; `data`: each sign-in in the last
  /// `keptDays`, `{id, date, how, deviceIdentifier, device, deviceType,
  /// thisDevice, canSignOut, ipAddress, location}`.
  static Future<Answer> signIns(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._signIns(p[0])),
      ),
    );

  /// "Sign out this device", from the sign-in history
  /// (`POST /api/keykeeper/sign-ins/<deviceIdentifier>/sign-out`): `{ok, signedOut
  /// (the device, in the server's words), thisDeviceSignedOut}`. When it's
  /// this device, by its identifier (a name isn't unique), or the server says
  /// this session ended, the account is signed out here too, as [signOut]
  /// does, and the answer has `active` and `accounts`, as [accounts] says
  /// them.
  static Future<Answer> signOutDevice(String account, String deviceIdentifier) =>
      _deviceResult(
        account,
        _background(
          (c, _) => c._with(
            [account, deviceIdentifier],
            (p) => c._answer(c._signOutDevice(p[0], p[1])),
          ),
        ),
      );

  /// Whether to show "Check your second step still works" over the vault
  /// (DESIGN.md in the meta repo, "Two-step login at sign-up (D47.2)", "The
  /// check-up, a week later"; `GET /api/keykeeper/two-step-checkup`): `{ok,
  /// due, providers, securityKey, securityKeyWhyNot}`, `due` false for the
  /// rest of the day after "Not now" ([twoStepCheckupNotNow]), `providers`
  /// the methods it can check, and how this device reaches a security key
  /// (or why it can't), as [signIn]'s `twoFactor` says it.
  static Future<Answer> twoStepCheckup(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._twoStepCheckup(p[0])),
      ),
    );

  /// "Not now" on the check-up: it isn't due again on this device until
  /// tomorrow (today's date, kept in the account's folder). `{ok}`.
  static Future<Answer> twoStepCheckupNotNow(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._twoStepCheckupNotNow(p[0])),
      ),
    );

  /// The check-up's "Check it" with a code (`POST
  /// /api/keykeeper/two-step-checkup`, `provider` and `token` as a sign-in
  /// sends them): `{ok, works}`, a wrong code being `works: false`, not a
  /// refusal. A refusal never quotes the code. A security key's check goes
  /// through [twoStepCheckupKeyRequest] and
  /// [twoStepCheckupKeyAnswer].
  static Future<Answer> twoStepCheckupAnswer(String account, int provider, String token) =>
    _background(
      (c, _) => c._with(
        [account, token],
        (p) => c._answer(c._twoStepCheckupAnswer(p[0], provider, p[1])),
      ),
    );

  /// Prepares the check-up's security key check: a challenge of its own from
  /// the server, kept apart from a sign-in's and a recovery's, for
  /// [twoStepCheckupKeyAnswer]. `{ok}`.
  static Future<Answer> twoStepCheckupKeyRequest(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._twoStepCheckupKeyRequest(p[0])),
      ),
    );

  /// Asks the security key for the check [twoStepCheckupKeyRequest]
  /// prepared, without the accounts while the key waits for the person (with
  /// the PIN the person typed after the key asked for one: `pin` empty for
  /// none, and on its last try only with `last_try`), then sends its answer as
  /// provider 7. `{ok, works}`, or `securityKeyPin` (`failed`) when the key
  /// asks for its PIN. A check prepared since in its place is `canceled`.
  static Future<Answer> twoStepCheckupKeyAnswer(String account, String pin, bool lastTry) =>
    _background(
      (c, _) => c._with(
        [account, pin],
        (p) => c._answer(c._twoStepCheckupKeyAnswer(p[0], p[1], lastTry)),
      ),
    );

  /// The second step's setup after sign-up is over (set up, skipped, or
  /// left): the master password's hash it was kept with, and an authenticator
  /// app's verification token, are wiped. `{ok}`.
  static Future<Answer> twoStepSetupDone(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._twoStepSetupDone(p[0])),
      ),
    );

  /// Sets up an authenticator app right after sign-up (R7; `POST
  /// /api/two-factor/get-authenticator`, with the master password's hash kept
  /// from the sign-up's sign-in): `{ok, key, uri}`, its key (32 base32
  /// characters) and its `otpauth://` link with the account's email, for the
  /// QR code ([qr]). Refused once one is set up, or when the setup isn't
  /// open ([twoStepSetupDone]).
  static Future<Answer> authenticatorStart(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._authenticatorStart(p[0])),
      ),
    );

  /// The authenticator app's first code, with the key [authenticatorStart]
  /// gave (`PUT /api/two-factor/authenticator`, with its verification token):
  /// once the server takes it, two-step login is on and the setup is over.
  /// `{ok}`, with `twoStepRecoveryCode` when the server made the two-step
  /// recovery code, to show once. A code it didn't take leaves the setup open
  /// for another.
  static Future<Answer> authenticatorFinish(String account, String key, String code) =>
    _background(
      (c, _) => c._with(
        [account, key, code],
        (p) => c._answer(c._authenticatorFinish(p[0], p[1], p[2])),
      ),
    );

  /// A link's QR code, made on this device (qr.rs: byte mode, level M,
  /// versions 1 to 10), for the authenticator app's key: `{ok, size,
  /// modules}`, `modules` the rows from the top, each module 1 for dark and 0
  /// for light, with no quiet zone. Nothing is sent or kept.
  static Future<Answer> qr(String input) =>
    _background(
      (c, _) => c._with(
        [input],
        (p) => c._answer(c._qr(p[0])),
      ),
    );

  /// Changes the account's master password (DESIGN.md in the meta repo,
  /// "Master password rules (D47.3)"; `POST /api/accounts/password`): the
  /// current one checked against the open vault first; the new one by the
  /// rules for the account's email and name, the organizations' policy in its
  /// sync, and the leaked passwords' check (taken when the service can't be
  /// reached, and asked again at the next unlock); then the same user key
  /// under the new master key, with the account's KDF settings. Once the
  /// server has it, the account locks, its refresh token and PIN go, and it
  /// signs in again with the new one: the same answer as [signIn]
  /// (two-step login may follow). `changed` says whether the server has the
  /// new one: "yes" (also where the sign-in after it failed), "no", or
  /// "unsure" when nobody can tell (the connection dropped, say). The
  /// screens may have moved on by the time it comes, so it doesn't say
  /// which account they show, as a sign-in's does (main.dart).
  static Future<Answer> changeMasterPassword(String account, String current, String newPassword) =>
    _background(
      (c, _) => c._with(
        [account, whole(current), whole(newPassword)],
        (p) => c._answer(c._changeMasterPassword(p[0], p[1], p[2])),
      ),
    );

  // A new master password from a device that still unlocks
  // (core/src/app/unlocked_reset.rs; DESIGN.md in the meta repo, "A device
  // that still unlocks (D47.5)", its first part: every reset on the recovery
  // code's wait), from the account's open vault, after the unlock made for
  // it, and only the reset's own dialog's: its PIN ([resetUnlockWithPin] or
  // [resetConfirmPin]), its biometrics' prompt that says "Set a new master
  // password" ([unlockWithBiometric] or [confirmApprovalWithBiometric] with
  // `forReset`), or Windows Hello's own from that dialog. An ordinary
  // unlock never is.
  // In the core's memory only, until it's saved or left, or the account
  // locks. A refusal has `field` "emailCode", "password", or "secondStep"
  // where it's about one of them.

  /// The PIN typed again while the account is unlocked, as the unlock made
  /// for a reset: `{ok}`, or the PIN's refusal with `pinOn`, as
  /// [unlockWithPin] answers. Wiped once the core has it.
  static Future<Answer> resetConfirmPin(String account, String pin) async {
    await _giveDeviceSeal();
    return _background(
      (c, _) => c._with(
        [account, pin],
        (p) => c._answer(c._resetConfirmPin(p[0], p[1])),
      ),
    );
  }

  /// The reset's challenge (`POST /api/keykeeper/password/without-current/
  /// challenge`): [sendCode] sends another code by email; [provider] 1 sends
  /// the email method's code where it goes to another address. `{ok,
  /// secondStep, providers, email, yubikeyNfc, securityKey,
  /// securityKeyWhyNot, emailTo, emailSent, emailExpiresAt, sendsEmail,
  /// waitHours, unlockedWith}`, `unlockedWith` being "pin", "windowsHello",
  /// or "biometric".
  static Future<Answer> resetChallenge(String account, {bool sendCode = false, int? provider}) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._resetChallenge(p[0], sendCode, provider ?? -1)),
      ),
    );

  /// The code from the reset's email, kept by the core for the save.
  /// `{ok}`. Nothing is sent.
  static Future<Answer> resetEmailCode(String account, String code) =>
    _background(
      (c, _) => c._with(
        [account, code],
        (p) => c._answer(c._resetEmailCode(p[0], p[1])),
      ),
    );

  /// The reset's new master password, checked by the core (our rules, the
  /// organizations' policy, the leaked passwords' check) and kept for the
  /// save. `{ok}`, or the first problem with `field: "password"`.
  static Future<Answer> resetNewPassword(String account, String password) =>
    _background(
      (c, _) => c._with(
        [account, whole(password)],
        (p) => c._answer(c._resetNewPassword(p[0], p[1])),
      ),
    );

  /// The reset's save (`POST /api/keykeeper/password/without-current`) with
  /// a typed second step ([provider] 0, 1, or 3 and its [token]), or none.
  /// `stage` "waiting" with the request (`id`, `kind`, `startedAt`,
  /// `endsAt`, `unlockedWith`), "secondStep" with the offer again, or
  /// "done", saved at once, with the sign-in again as [signIn] answers it.
  /// One that failed says whether the server has the new master password,
  /// as [changeMasterPassword]'s `changed`.
  static Future<Answer> resetSave(String account, {int? provider, String token = ''}) =>
    _background(
      (c, _) => c._with(
        [account, token],
        (p) => c._answer(c._resetSave(p[0], provider ?? -1, p[1])),
      ),
    );

  /// Prepares the reset's security key check, over a fresh challenge whose
  /// WebAuthn request is the reset's own. `{ok}`.
  static Future<Answer> resetKeyRequest(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._resetKeyRequest(p[0])),
      ),
    );

  /// Asks the security key for the check [resetKeyRequest] prepared (with
  /// its PIN where it asked for one), then saves with its answer at once,
  /// as [resetSave] answers; `securityKeyPin` when the key asks for its PIN.
  static Future<Answer> resetKeyAnswer(String account, String pin, bool lastTry) =>
    _background(
      (c, _) => c._with(
        [account, pin],
        (p) => c._answer(c._resetKeyAnswer(p[0], p[1], lastTry)),
      ),
    );

  /// Duo's Universal Prompt address for the reset, for the browser:
  /// `{ok, url}`.
  static Future<Answer> resetDuoAddress(String account) =>
    _background(
      (c, _) => c._with(
        [account],
        (p) => c._answer(c._resetDuoAddress(p[0])),
      ),
    );

  /// The reset's save with Duo's answer, the link the browser handed back,
  /// as [resetSave] answers.
  static Future<Answer> resetDuoFinish(String account, String link) =>
    _background(
      (c, _) => c._with(
        [account, link],
        (p) => c._answer(c._resetDuoFinish(p[0], p[1])),
      ),
    );

  /// The screens left the reset: what the core kept for it goes.
  static Future<Answer> resetLeave(String account) => _background(
    (c, _) => c._with([account], (p) => c._answer(c._resetLeave(p[0]))),
  );

  /// "Do you still remember it" (core/src/remember_check.rs): whether the
  /// lock screen asks for the master password this time where a PIN,
  /// biometrics, or Windows Hello is on, `{ok, due}`. Read from the
  /// account's folder, locked or not.
  Map<String, dynamic> rememberCheck(String account) =>
      _with([account], (p) => _answer(_rememberCheck(p[0])))
          as Map<String, dynamic>;

  /// [rememberCheck], or null while the core is busy with a slower call: the
  /// lock screen then asks for the master password until
  /// [rememberCheckLater] says otherwise.
  Map<String, dynamic>? rememberCheckIfFree(String account) {
    final answer =
        _with([account], (p) => _answer(_rememberCheckIfFree(p[0])))
            as Map<String, dynamic>;
    return answer['busy'] == true ? null : answer;
  }

  /// [rememberCheck], on an isolate of its own.
  static Future<Answer> rememberCheckLater(String account) => _background(
    (c, _) => c._with([account], (p) => c._answer(c._rememberCheck(p[0]))),
  );

  /// "Not now" to it: it asks again in a day.
  Answer rememberCheckNotNow(String account) => Answer(
    _with([account], (p) => _answer(_rememberCheckNotNow(p[0])))
        as Map<String, dynamic>,
  );

  /// "Not now" on the line a week after skipping the second step at
  /// sign-up (`twoStepSkipped` in [sync]'s answer): the skip is let go on
  /// this device, and the usual nudge goes on. Nothing is sent.
  static Future<Answer> twoStepSkippedNotNow(String account) => _background(
    (c, _) => c._with([account], (p) => c._answer(c._twoStepSkippedNotNow(p[0]))),
  );

  // Getting back into an account from this device (core/src/getting_back.rs;
  // DESIGN.md in the meta repo, "The recovery code (D47.1)", "Using it", and
  // "A lost second step (D47.4)"), by server and email, never an account's
  // id: the account may not be on this device. Each step answers a stage,
  // `{ok, stage, ...}`: "secondStep" (as [signIn]'s `twoFactor`, with only
  // providers 0 and 7, and `lostSecondStep`), "email" (`id`, `kind`,
  // `emailTo`, `expiresAt`, `keptHere`), "waiting" (`id`, `kind`,
  // `startedAt`, `endsAt`, `endsTwoStep`, `keptHere`: false when closing
  // PassBundle ends it on this device), or "opened" (the vault opened for the
  // finishing screens). Never the request's token, the proof, or a session.

  /// "Forgot your master password?", "Use my recovery code": the words read
  /// as the sheet has them (each refusal's own sentence, nothing sent until
  /// they check out), then the recovery code's first step for the account at
  /// [server] with [email], from this device; [lostSecondStep] adds "I lost
  /// my second step too" (only where a second step stage offered it, and
  /// [serverRecoveryConfig] says the server sends email). The words are
  /// never kept. Answers the stage it got to: the second step, the email
  /// code, or (on a server that sends no email) the wait.
  static Future<Answer> recoveryStart(
    String server,
    String email,
    String words,
    bool lostSecondStep,
  ) => _background(
    (c, _) => c._with(
      [server, email, words],
      (p) => c._answer(c._recoveryStart(p[0], p[1], p[2], lostSecondStep)),
    ),
  );

  /// The second step at the recovery code's "secondStep" stage: an
  /// authenticator app's [code] ([provider] 0); a security key goes through
  /// [recoveryKeyRequest] and [recoveryKeyAnswer]. Answers the next stage;
  /// a code the server didn't take is an error, and the stage stays.
  static Future<Answer> recoverySecondStep(int provider, String code) =>
      _background(
        (c, _) => c._with(
          [code],
          (p) => c._answer(c._recoverySecondStep(provider, p[0])),
        ),
      );

  /// Prepares the security key's check at the "secondStep" stage, with a
  /// fresh challenge when the last was tried or is a few minutes old: `ok`
  /// once [recoveryKeyAnswer] can ask the key, or the stage the request got
  /// to instead.
  static Future<Answer> recoveryKeyRequest() =>
      _background((c, _) => c._answer(c._recoveryKeyRequest()));

  /// Asks the security key (with the [pin] the person typed when it asked
  /// for one, "" for none; on its last try only with [lastTry]) and sends
  /// its answer as the second step. Answers the next stage, or
  /// `securityKeyPin` when the key asks for its PIN.
  static Future<Answer> recoveryKeyAnswer(String pin, bool lastTry) =>
      _background(
        (c, _) => c._with(
          [pin],
          (p) => c._answer(c._recoveryKeyAnswer(p[0], lastTry)),
        ),
      );

  /// "I lost my second step too", at the "secondStep" stage: the request
  /// then waits at least 7 days and ends with two-step login off. Answers
  /// the next stage, or the server's sentence where it isn't for this
  /// account (no email, a two-step rule), and the stage stays.
  static Future<Answer> recoveryLostSecondStep() =>
      _background((c, _) => c._answer(c._recoveryLostSecondStep()));

  /// The email's [code] at an "email" stage: 8 digits, or "" for another
  /// code. On a lost second step's request it goes with the waiting password
  /// sign-in, which its wait gives up. Answers the next stage (the email
  /// stage again, or the wait).
  static Future<Answer> recoveryEmailCode(String code) => _signedIn(
    _background(
      (c, _) => c._with([code], (p) => c._answer(c._recoveryEmailCode(p[0]))),
    ),
  );

  /// The request this device keeps for the account at [server] with
  /// [email], for the sign-in screen and the waiting page: `kept` null, or
  /// `{id, kind, startedAt, endsAt, endsTwoStep, released, keptHere}`. Asks
  /// no server.
  static Future<Answer> recoveryKept(String server, String email) =>
      _background(
        (c, _) => c._with(
          [server, email],
          (p) => c._answer(c._recoveryKept(p[0], p[1])),
        ),
      );

  /// Every request this device keeps, for the app's first screen: `kept`,
  /// `[{server, email, kind, endsAt, released, keptHere}]`.
  static Future<Answer> recoveryKeptAll() =>
      _background((c, _) => c._answer(c._recoveryKeptAll()));

  /// How the request kept for [server] and [email] stands, as its server
  /// says: `{id, kind, stage, startedAt, endsAt, message, serverDate,
  /// forgotten}`; a canceled or ended one has the server's `message` and is
  /// forgotten here.
  static Future<Answer> recoveryStatus(String server, String email) =>
      _background(
        (c, _) => c._with(
          [server, email],
          (p) => c._answer(c._recoveryStatus(p[0], p[1])),
        ),
      );

  /// Start again: forgets the request kept for [server] and [email], and
  /// its steps in memory. Nothing is sent.
  static Future<Answer> recoveryForget(String server, String email) =>
      _background(
        (c, _) => c._with(
          [server, email],
          (p) => c._answer(c._recoveryForget(p[0], p[1])),
        ),
      );

  /// Coming back after the wait with the [words] typed again: the wait
  /// again before its end; after it, `stage: "opened"`, the vault's user key
  /// opened on this device for the finishing screens ([recoveryNewPassword],
  /// [recoveryNewSheet], [recoveryFinish]), or "Your recovery code didn't
  /// open your vault." with nothing kept.
  static Future<Answer> recoveryRelease(
    String server,
    String email,
    String words,
  ) => _background(
    (c, _) => c._with(
      [server, email, words],
      (p) => c._answer(c._recoveryRelease(p[0], p[1], p[2])),
    ),
  );

  /// The new master password at the end of a recovery: the rules for the
  /// account's email (a refusal has `field: "password"`), its
  /// organizations' policy, then the leaked passwords' check; its values
  /// wait in memory for [recoveryFinish]. `ok`, or the first problem.
  static Future<Answer> recoveryNewPassword(String password) => _background(
    (c, _) => c._with(
      [whole(password)],
      (p) => c._answer(c._recoveryNewPassword(p[0])),
    ),
  );

  /// The new recovery code for the opened vault: `words`, the 12 in order,
  /// for the sheet, shown and two of them typed back before
  /// [recoveryFinish]. Another call replaces it. (Settings' own new code,
  /// for an account signed in, is [recoveryNewCode].)
  static Future<Answer> recoveryNewSheet() =>
      _background((c, _) => c._answer(c._recoveryNewSheet()));

  /// The finish: the new master password and recovery code, signed with
  /// the opened vault's signing key and sent. Saved, this device signs in
  /// (as [signIn] answers, and the screens show the account). Saved but not
  /// signed in: `saved` with the server's sentence and `sso` or
  /// `twoStepRequiredBy`. Refused: `notSaved` (the old sheet still works),
  /// or `unknown` (no answer came: keep both sheets), with `ended` when the
  /// request is over.
  static Future<Answer> recoveryFinish() =>
      _signedIn(_background((c, _) => c._answer(c._recoveryFinish())));

  /// Leaves getting back in: everything of it in memory goes (the opened
  /// user key, the proof, the session, the new values). What's kept stays.
  static Future<Answer> recoveryLeave() =>
      _background((c, _) => c._answer(c._recoveryLeave()));

  /// "I lost my second step", from the two-step screen of the password
  /// sign-in waiting for its second step: the "email" stage (`kind:
  /// "second-step"`, then [recoveryEmailCode] and the wait), or, for an
  /// account without two-step login, the sign-in, as [signIn] answers. A
  /// refusal leaves the sign-in waiting.
  static Future<Answer> lostSecondStepStart() =>
      _signedIn(_background((c, _) => c._answer(c._lostSecondStepStart())));

  /// After a lost second step's wait: signs in to the account at [server]
  /// with [email] and its master password, typed again. The wait again
  /// before its end; after it, the sign-in, as [signIn] answers.
  static Future<Answer> lostSecondStepFinish(
    String server,
    String email,
    String password,
  ) => _signedIn(
    _background(
      (c, _) => c._with(
        [server, email, whole(password)],
        (p) => c._answer(c._lostSecondStepFinish(p[0], p[1], p[2])),
      ),
    ),
  );

  static Future<Answer> finishSignIn(
    int provider,
    String code,
    bool remember,
  ) => _signedIn(
    _background(
      (c, _) => c._with([
        code,
      ], (p) => c._answer(c._finish(provider, p[0], remember))),
    ),
  );

  static Future<Answer> sendEmailCode() =>
      _background((c, _) => c._answer(c._sendEmail()));

  /// How the new-device check holding the sign-in stands now (new_device.dart,
  /// core/src/new_device.rs), asked every 3 seconds while it waits: as
  /// [signIn] answers, `newDevice` with its `check`, or `done` once another
  /// device approved it and the sign-in finished.
  static Future<Answer> newDeviceStatus() =>
      _signedIn(_background((c, _) => c._answer(c._newDeviceStatus())));

  /// "Email me a code" for the sign-in the new-device check holds (or, when
  /// other devices can approve it, the code after a day's wait): as [signIn]
  /// answers, with the check as it stands now.
  static Future<Answer> newDeviceEmail() =>
      _background((c, _) => c._answer(c._newDeviceEmail()));

  /// Finishes the sign-in the new-device check holds with the code from the
  /// email: as [signIn] answers.
  static Future<Answer> newDeviceCode(String code) => _signedIn(
    _background(
      (c, _) => c._with([code], (p) => c._answer(c._newDeviceCode(p[0]))),
    ),
  );

  /// Asks to sign in with another device's approval (device_sign_in.dart,
  /// core/src/device_signin.rs), on a device that has signed in to the
  /// account before: as [signIn] answers, `deviceSignIn` with its `request`
  /// (the phrase to compare, and how it stands). Asked again, it sends a new
  /// request in this one's place ("Resend"). A failure says whether a
  /// request still waits (`asking`).
  static Future<Answer> signInWithDevice(String server, String email) =>
      _signedIn(
        _background(
          (c, _) => c._with([
            server,
            email,
          ], (p) => c._answer(c._signInWithDevice(p[0], p[1]))),
        ),
      );

  /// How the request to sign in with a device stands now, asked every 5
  /// seconds while it waits: as [signIn] answers, `deviceSignIn` with its
  /// `request`, `twoFactor`, or `done` once it's approved and the vault is
  /// open. A failure says whether the request still waits (`asking`).
  static Future<Answer> deviceSignInStatus() =>
      _signedIn(_background((c, _) => c._answer(c._deviceSignInStatus())));

  /// Gives up the request to sign in with a device, and its key with it,
  /// away from the screens: a call asking how it stands may have the core.
  static Future<Answer> giveUpDeviceSignIn() =>
      _background((c, _) => {...c.cancelSignIn(), 'ok': true});

  /// Duo's address for the sign-in waiting for its second step, for the
  /// browser (two_step.dart): `{ok, url}`, or a sign-in that went through
  /// without it, as [signIn] answers.
  static Future<Answer> duoStart() =>
      _signedIn(_background((c, _) => c._answer(c._duoStart())));

  /// The second step with Duo's answer: the link the browser came back with.
  static Future<Answer> duoFinish(String link, bool remember) => _signedIn(
    _background(
      (c, _) =>
          c._with([link], (p) => c._answer(c._duoFinish(p[0], remember))),
    ),
  );

  /// The second step with a security key: the core asks the key (this
  /// device's own dialog on Windows, a key plugged in on Linux and the Mac,
  /// one held to the phone or plugged in on Android), as long as the
  /// server's request says or until [securityKeyCancel].
  static Future<Answer> securityKeySignIn(bool remember) =>
      _signedIn(_background((c, _) => c._answer(c._securityKey(remember))));

  /// [securityKeySignIn] again with the PIN the person typed, after a key
  /// asked for it (the answer's `securityKeyPin`): the core sends it to the
  /// key only if the key asks again, and on its last try only with
  /// [lastTry]. It passes through here once, as the master password does,
  /// and [_with] overwrites the copy made for the core.
  static Future<Answer> securityKeySignInWithPin(
    String pin,
    bool remember,
    bool lastTry,
  ) => _signedIn(
    _background(
      (c, _) => c._with([
        pin,
      ], (p) => c._answer(c._securityKeyWithPin(p[0], remember, lastTry))),
    ),
  );

  /// Stops a security key's wait ([securityKeySignIn]).
  void securityKeyCancel() => _answer(_securityKeyCancel());

  /// Single sign-on (sso.dart; core/src/sso.rs): the SSO identifier of the
  /// organization whose verified domain [email] is at (`identifier`, null
  /// when there's none), as the web vault finds it.
  static Future<Answer> ssoIdentifier(String server, String email) =>
      _background(
        (c, _) => c._with([
          server,
          email,
        ], (p) => c._answer(c._ssoIdentifier(p[0], p[1]))),
      );

  /// Starts a single sign-on with an organization's SSO identifier, for the
  /// account with [email]: `url`, the address to open in the browser, and
  /// `listens`, whether the answer comes back to this computer ([ssoWait])
  /// or as a phone's link ([ssoFinish]).
  static Future<Answer> ssoStart(
    String server,
    String email,
    String identifier,
  ) => _background(
    (c, _) => c._with([
      server,
      email,
      identifier,
    ], (p) => c._answer(c._ssoStart(p[0], p[1], p[2]))),
  );

  /// On a computer, waits for the browser's answer at the core's listener,
  /// without holding up the other calls, until it comes, [ssoCancel], or ten
  /// minutes: as [signIn] answers (`masterPassword` next, or two-step login).
  static Future<Answer> ssoWait() =>
      _signedIn(_background((c, _) => c._answer(c._ssoWait())));

  /// Stops [ssoWait]: it answers that single sign-on wasn't finished.
  void ssoCancel() => _answer(_ssoCancel());

  /// On a phone, the link the browser came back with, or '' when it was
  /// closed without one: as [signIn] answers.
  static Future<Answer> ssoFinish(String link) => _signedIn(
    _background(
      (c, _) => c._with([link], (p) => c._answer(c._ssoFinish(p[0]))),
    ),
  );

  /// The master password after single sign-on: it unlocks, and the vault
  /// syncs and opens. As [signIn] answers; a wrong one can be tried again.
  static Future<Answer> ssoUnlock(String password) => _signedIn(
    _background(
      (c, _) => c._with([password], (p) => c._answer(c._ssoUnlock(p[0]))),
    ),
  );

  /// A second copy of the app that the OS opened with Duo's link (Windows
  /// and Linux) leaves it for the copy that's signing in: whether it was one.
  bool handOverLink(String link) =>
      (_with([link], (p) => _answer(_handOverLink(p[0]))) as Map)['ok'] == true;

  /// The link a second copy left ([handOverLink]), once, or null.
  String? handedOverLink() => _answer(_handedOverLink()) as String?;

  /// Unlocks the active account with its master password: `{ok, ms}`, or the
  /// words to show. `wrongPassword` when it doesn't open the vault kept here,
  /// with `signedOutByServer` when the server is known to have ended the
  /// session since that vault came down (sign_in.dart, refusedAtUnlock).
  static Future<Answer> unlock(String password) => _background(
    (c, a) => c._with([a, password], (p) => c._answer(c._unlock(p[0], p[1]))),
  );

  /// Downloads one of an item's attachments, opens it, and saves it to the
  /// Downloads folder (docs/core.md, "Attachments"): `{ok, path}`. On a
  /// phone, the phone's own Downloads (Android) or Files (iPhone), through
  /// its native piece, where the core writes the file itself.
  static Future<Answer> saveAttachment(
    String id,
    String attachmentId,
    String name,
  ) async => isPhone
      ? Answer(
          await _onPhone('saveAttachment', {
            'account': account,
            'id': id,
            'attachmentId': attachmentId,
            'name': name,
          }),
        )
      : _background(
          (c, a) => c._with([
            a,
            id,
            attachmentId,
          ], (p) => c._answer(c._saveAttachment(p[0], p[1], p[2]))),
        );

  /// Attaches the file at [path] to an item, named [name] (docs/core.md,
  /// "Attachments"), with the keys of the account the screens show now:
  /// `{ok, id, synced}`, or the words to show (`canceled` when the person
  /// stopped it). One file at a time; [uploadProgress] says how far it is,
  /// [cancelUpload] stops it. Not under [whileBusy]: the file travels with
  /// the screens reading from the core, and attaching.dart raises the busy
  /// flag for the moments the upload has the app.
  static Future<Answer> attachFile(String id, String path, String name) =>
      _background(
        (c, a) => c._with([
          a,
          id,
          path,
          name,
        ], (p) => c._answer(c._attachFile(p[0], p[1], p[2], p[3]))),
      );

  /// How far the upload under way is: `{phase, done, total, wantsApp}`
  /// (core/src/ffi.rs, `pb_upload_progress`). Never waits for the core.
  Map<String, dynamic> uploadProgress() => _map(_uploadProgress());

  /// The screens have stopped reading from the core for the upload's step
  /// numbered [step] (`wantsApp`): it may go on.
  void uploadGo(int step) => _uploadGo(step);

  /// Stops the upload under way; the server keeps nothing of it, unless it
  /// already has the whole file, which is then attached.
  void cancelUpload() => _uploadCancel();

  /// The largest file the app attaches on this device: `{bytes, refusal}`,
  /// the words for a larger one.
  Map<String, dynamic> attachLimit() => _map(_attachLimit());

  /// Deletes one of an item's attachments, then syncs: `{ok, synced}`.
  static Future<Answer> deleteAttachment(String id, String attachmentId) =>
      _background(
        (c, a) => c._with([
          a,
          id,
          attachmentId,
        ], (p) => c._answer(c._deleteAttachment(p[0], p[1], p[2]))),
      );

  /// Asks the person for a file to attach (or, with [send], to send in a
  /// file Send; with [import], to import; with [restore], a local vault's
  /// backup to restore; with [picture], a picture for a login's icon), with
  /// the device's own picker: `{path, name}`,
  /// `{tooLarge: true}` for one larger than [limit] bytes, or null when they
  /// chose none. A phone copies the file into the app's cache (docs/phones.md,
  /// "Attachments"), for [forgetPicked] to delete once it's uploaded; a
  /// computer answers the file where it is, and its picker says which it's
  /// for.
  static Future<Map<String, dynamic>?> pickFile(
    int limit, {
    bool send = false,
    bool import = false,
    bool restore = false,
    bool picture = false,
  }) async {
    final picked = await platform.invokeMethod<Map>('pickFile', {
      'limit': limit,
      if (send) 'send': true,
      if (import) 'import': true,
      if (restore) 'restore': true,
      if (picture) 'picture': true,
    });
    return picked == null ? null : Map<String, dynamic>.from(picked);
  }

  /// Deletes the copies a phone's picker made in the app's cache.
  static Future<void> forgetPicked() async {
    if (isPhone) await platform.invokeMethod<void>('forgetPicked');
  }

  /// The account's Sends (DESIGN.md, "Send in the apps"), newest change
  /// first, and the organizations' Send policies: `{sends, policy:
  /// {disabled, noHidingEmail}}`, or null while it's locked.
  Map<String, dynamic>? sends() =>
      _with([account], (p) => _answer(_sends(p[0]))) as Map<String, dynamic>?;

  /// One Send, for its editor (its text and note too), or null.
  Map<String, dynamic>? send(String id) =>
      _with([account, id], (p) => _answer(_send(p[0], p[1])))
          as Map<String, dynamic>?;

  /// Makes a text Send ([id] null) or edits one, then syncs: `{ok, id,
  /// synced}`. [password] is a new password, empty to leave it as it is: the
  /// core hashes it for the server and wipes its copy.
  static Future<Answer> saveSend(
    String? id,
    Map<String, dynamic> draft,
    String password,
  ) => _background(
    (c, a) => c._with([
      a,
      id ?? '',
      jsonEncode(draft),
      password,
    ], (p) => c._answer(c._saveSend(p[0], p[1], p[2], p[3]))),
  );

  /// Makes a file Send of the file at [path], named [name], with the
  /// options in [draft] (DESIGN.md, "Send in the apps"), with the keys of
  /// the account the screens show now: `{ok, id, synced}`, or the words to
  /// show (`canceled` when the person stopped it). [password], empty for
  /// none, is hashed by the core for the server and wiped. As
  /// [attachFile]: one file at a time, [uploadProgress] says how far it is,
  /// [cancelUpload] stops it, and attaching.dart raises the busy flag for
  /// the moments the upload has the core.
  static Future<Answer> sendFile(
    Map<String, dynamic> draft,
    String path,
    String name,
    String password,
  ) => _background(
    (c, a) => c._with([
      a,
      jsonEncode(draft),
      path,
      name,
      password,
    ], (p) => c._answer(c._sendFile(p[0], p[1], p[2], p[3], p[4]))),
  );

  /// The largest file a file Send takes from this device: `{bytes,
  /// refusal}`, the words for a larger one.
  Map<String, dynamic> sendFileLimit() => _map(_sendFileLimit());

  /// Takes a Send's password away, then syncs: `{ok, synced}`.
  static Future<Answer> removeSendPassword(String id) => _background(
    (c, a) => c._with([
      a,
      id,
    ], (p) => c._answer(c._removeSendPassword(p[0], p[1]))),
  );

  /// Deletes a Send, then syncs: `{ok, synced}`.
  static Future<Answer> deleteSend(String id) => _background(
    (c, a) =>
        c._with([a, id], (p) => c._answer(c._deleteSend(p[0], p[1]))),
  );

  /// The master password, for an item that asks for it again (docs/core.md,
  /// "Asking for the master password again"): then its secrets may be used.
  static Future<Answer> confirmMasterPassword(String id, String password) =>
      isLocal()
      ? _background(
          (c, a) => c._with(
            [a, id],
            (p) => c._withBytes(
              [password],
              (b) => c._answer(
                c._localConfirmMasterPassword(p[0], p[1], b[0].$1, b[0].$2),
              ),
            ),
          ),
        )
      : _background(
          (c, a) => c._with([
            a,
            id,
            password,
          ], (p) => c._answer(c._confirmMasterPassword(p[0], p[1], p[2]))),
        );

  /// Brings the account up to date from its server: with `twoStepNudge`,
  /// which nudge about two-step login its vault shows ("setUp",
  /// "stronger", or null; two_step_nudge.dart), or in its place, for the
  /// second week after skipping the second step at sign-up here,
  /// `twoStepSkipped`, the skip's line in its server's form ("withEmail",
  /// "checkOff", "noEmail"); `twoStepCheckup`, the second step's check-up
  /// while it's due, as [twoStepCheckup] answers it, or null;
  /// `twoStepNeeded`, the organizations that can't let the person in until
  /// they turn on two-step login, by name; offline, `keptSecondsAgo`; and
  /// signed out, `sharedGone`, whether what organizations shared left this
  /// device with the session.
  static Future<Answer> sync() =>
      _background((c, a) => c._with([a], (p) => c._answer(c._sync(p[0]))));

  /// [sync], the one the vault starts as it opens after an unlock, which
  /// nobody asked for: it gives up sooner on a slow connection, and leaves
  /// the session as it is for the next sync.
  static Future<Answer> syncOpening() => _background(
    (c, a) => c._with([a], (p) => c._answer(c._syncOpening(p[0]))),
  );

  /// Account recovery at unlock (DESIGN.md in the meta repo, "Enrolling at
  /// unlock", "Our apps"): once the unlock's own sync is done, the core
  /// enrolls [id]'s account where an organization enrolls everyone, once
  /// per unlock, silently, and only to the organization key an
  /// administrator pinned. On a phone that's the MDM's managed
  /// configuration (`org_key_fingerprint`), which only the app's Kotlin or
  /// Swift can read, handed on as it is; on a computer the core reads its
  /// own and ignores this. Nothing is shown.
  static Future<void> recoveryAtUnlock(String id) async {
    // A local vault has no organization to enroll in.
    if (isLocal(id)) return;
    await _recoveryAtUnlockWith(id, await _managedOrgKey());
  }

  /// On a phone, the organization key fingerprint the MDM set, as it is;
  /// '' for none, and on a computer.
  static Future<String> _managedOrgKey() async {
    if (!Platform.isAndroid && !Platform.isIOS) return '';
    try {
      return await platform.invokeMethod<String>('managedOrgKey') ?? '';
    } on PlatformException {
      return '';
    } on MissingPluginException {
      return '';
    }
  }

  static Future<void> _recoveryAtUnlockWith(String id, String pin) =>
      Isolate.run(() {
        final c = Core();
        c._with(
          [id, pin],
          (p) => c._answer(c._recoveryAtUnlock(p[0], p[1])),
        );
      });

  /// "Not now", to either nudge about two-step login: the server hides both
  /// for 90 days, on every device.
  /// Whether a sign-in with the account's passkeys asks the person first
  /// (meta DESIGN.md, "Asking again before a passkey sign-in (D38)"), from
  /// its last sync, while it's unlocked: `{ok, mode, sites, organizations}`,
  /// the person's own setting ("off", "everySite", or "chosenSites" with its
  /// sites) and a sentence for each organization that asks. Not for a local
  /// vault.
  Answer passkeyAskAgain([String? id]) => Answer(
    _with([id ?? account], (p) => _answer(_passkeyAskAgain(p[0])))
        as Map<String, dynamic>,
  );

  /// Changes the person's own setting, with their master password, which
  /// the core checks, then sends as the server's hash: `{ok}` once a sync has
  /// brought it back, or the core's words (a line in [sites] that isn't a
  /// site says which).
  static Future<Answer> setPasskeyAskAgain(
    String mode,
    String sites,
    String masterPassword,
  ) => _background(
    (c, a) => c._with(
      [a, mode, sites, masterPassword],
      (p) => c._answer(c._setPasskeyAskAgain(p[0], p[1], p[2], p[3])),
    ),
  );

  static Future<Answer> dismissTwoStepNudge() => _background(
    (c, a) => c._with([a], (p) => c._answer(c._dismissTwoStepNudge(p[0]))),
  );

  /// Sign-ins waiting for an account's answer (docs/core.md, "Approving a
  /// sign-in"), from the server: `requests`, each `{id, device, ip,
  /// fingerprint, ageSeconds, secondsLeft}`, newest first; `checks`, sign-ins
  /// on new devices waiting for their number, each `{id, device, deviceType,
  /// ip, location, ageSeconds, secondsLeft, emailAfter}`; and
  /// `locationSource` (`{name, url}`, or null), who the locations are from.
  /// The account the screens show, or [id].
  static Future<Answer> signInRequests([String? id]) {
    final asked = id;
    return _background(
      (c, a) =>
          c._with([asked ?? a], (p) => c._answer(c._signInRequests(p[0]))),
    );
  }

  /// Approves or denies one, for the account it was listed for ([id], or
  /// the one the screens show). Approving takes the phrase the person was
  /// shown, and may answer `confirmFirst`: confirm it's them, then again.
  static Future<Answer> answerSignInRequest(
    String requestId,
    String fingerprint,
    bool approve, [
    String? id,
  ]) {
    final asked = id;
    return _background(
      (c, a) => c._with([
        asked ?? a,
        requestId,
        fingerprint,
        approve ? 'true' : 'false',
      ], (p) => c._answer(c._answerSignInRequest(p[0], p[1], p[2], p[3]))),
    );
  }

  /// Approves another device's sign-in that the new-device check holds,
  /// with the [number] the person typed (two digits), or denies it (null),
  /// for the account it was listed for ([id], or the one the screens show):
  /// `answered` is "approved", "denied", or "wrongNumber" (it wasn't the new
  /// device's number, so the server denied it). Sends no key, so it asks
  /// for no confirmation.
  static Future<Answer> answerNewDeviceCheck(
    String checkId,
    String? number, [
    String? id,
  ]) {
    final asked = id;
    return _background(
      (c, a) => c._with([
        asked ?? a,
        checkId,
        number ?? '',
        number == null ? 'false' : 'true',
      ], (p) => c._answer(c._answerNewDeviceCheck(p[0], p[1], p[2], p[3]))),
    );
  }

  /// The master password, as the person confirming it's them to approve a
  /// sign-in to an account ([id], or the one the screens show).
  static Future<Answer> confirmWithMasterPassword(
    String password, [
    String? id,
  ]) {
    final asked = id;
    return _background(
      (c, a) => c._with([
        asked ?? a,
        password,
      ], (p) => c._answer(c._confirmWithMasterPassword(p[0], p[1]))),
    );
  }

  /// Whether approving a sign-in asks for biometrics or the master password
  /// first, for an account on this device ([id], or the one the screens
  /// show).
  bool confirmApprovals([String? id]) =>
      (_with([id ?? account], (p) => _answer(_approvals(p[0]))) as Map?)?['confirm'] !=
      false;

  Answer setConfirmApprovals(bool on, [String? id]) => Answer(
    _with([
          id ?? account,
          on ? 'true' : 'false',
        ], (p) => _answer(_setApprovals(p[0], p[1])))
        as Map<String, dynamic>,
  );

  /// Saves the generator's settings to the server, so they're the same on
  /// the person's other devices (core/src/synced_settings.rs).
  static Future<Answer> syncSettings() async {
    // A local vault's choices are its own, kept with it: there's no server
    // to save them to.
    if (isLocal()) return Answer({'ok': true});
    return _background(
      (c, a) => c._with([a], (p) => c._answer(c._syncSettings(p[0]))),
    );
  }

  /// Saves an item from the editor: `id` (the new one's, for a new item),
  /// and `synced`, false when the sync after saving didn't come through
  /// (it's saved all the same, and shows here; core/src/app.rs, `save`).
  static Future<Answer> save(String? id, Map<String, dynamic> draft) =>
      _background(
        (c, a) => c._with([
          a,
          id ?? '',
          jsonEncode(draft),
        ], (p) => c._answer(c._save(p[0], p[1], p[2]))),
      );

  /// Unlocking with Windows Hello through the desktop agent, or with the
  /// phone's own biometrics or the Mac's Touch ID, through the app's Kotlin or
  /// Swift: `status` is setUp, notSetUp, unavailable, noAgent, or unsupported
  /// (not offered here), and `method` its name.
  static Future<Map<String, dynamic>> biometricStatus([String? id]) async {
    final asked = id ?? account;
    if (ownBiometrics) return _onPhone('biometricStatus', {'account': asked});
    return Map<String, dynamic>.from(
      await Isolate.run(() {
        final core = Core();
        return core._with([asked], (p) => core._answer(core._bioStatus(p[0])))
            as Map;
      }),
    );
  }

  /// Unlocking with a PIN (pin.dart; DESIGN.md in the meta repo, "Unlock
  /// with a PIN"), for an account ([id], or the one the screens show):
  /// `status` is "on", "off", "unsupported" where this device can't keep
  /// one (the screens don't offer it), or "policy" when an organization
  /// doesn't allow it; `openedWithPin`, that a PIN opened the vault open
  /// now; `turnedOff`, that a change to the account turned this device's
  /// PIN off since the vault last said so ([pinTurnedOffSaid]), and
  /// `turnedOffWhy` why where the core knows it ("masterPassword", a new one
  /// set from this device; else null); `minCharacters` and
  /// `maxCharacters`, a PIN's length.
  static Future<Map<String, dynamic>> pinStatus([String? id]) async {
    final asked = id ?? account;
    await _giveDeviceSeal();
    return Map<String, dynamic>.from(
      await Isolate.run(() {
        final core = Core();
        return core._with([asked], (p) => core._answer(core._pinStatus(p[0])))
            as Map;
      }),
    );
  }

  /// Counts the PINs set here, so what shows about the last one going (the
  /// vault's line) goes at once (vault.dart).
  static final pinChanged = ValueNotifier<int>(0);

  /// Sets the account's PIN, while it's unlocked: the core checks the
  /// master password first, as unlocking does. Both are wiped once the core
  /// has them. A local vault's master password goes as bytes
  /// (`pb_local_pin_set`); its PIN as text, as an account's.
  static Future<Answer> setPin(String masterPassword, String pin) async {
    final answer = await _setPin(masterPassword, pin);
    if (answer.ok) pinChanged.value++;
    return answer;
  }

  static Future<Answer> _setPin(String masterPassword, String pin) async {
    await _giveDeviceSeal();
    if (isLocal()) {
      return _background(
        (c, a) => c._with(
          [a, pin],
          (p) => c._withBytes(
            [masterPassword],
            (b) => c._answer(c._localPinSet(p[0], b[0].$1, b[0].$2, p[1])),
          ),
        ),
      );
    }
    return _background(
      (c, a) => c._with([
        a,
        masterPassword,
        pin,
      ], (p) => c._answer(c._pinSet(p[0], p[1], p[2]))),
    );
  }

  /// Unlocks the account with its PIN: ok, or the words to show, with
  /// `pinOn` false once there's no PIN to try any more (the fifth wrong
  /// try in a row turned it off, or it was out of date).
  static Future<Answer> unlockWithPin(String pin) async {
    await _giveDeviceSeal();
    return _background(
      (c, a) => c._with([a, pin], (p) => c._answer(c._pinUnlock(p[0], p[1]))),
    );
  }

  /// [unlockWithPin], typed in the reset's own dialog on the lock screen
  /// (unlocked_reset.dart): the unlock made for setting a new master
  /// password on this device, which an ordinary unlock isn't. Answers as
  /// [unlockWithPin].
  static Future<Answer> resetUnlockWithPin(String pin) async {
    await _giveDeviceSeal();
    return _background(
      (c, a) =>
          c._with([a, pin], (p) => c._answer(c._resetUnlockPin(p[0], p[1]))),
    );
  }

  /// The vault said a new master password turned this device's PIN off
  /// ([pinStatus]'s `turnedOff`): it isn't said again. Answers as
  /// [pinStatus].
  static Future<Answer> pinTurnedOffSaid(String id) => _background(
    (c, _) => c._with([id], (p) => c._answer(c._pinTurnedOffSaid(p[0]))),
  );

  /// What the person can no longer reach in their organizations, since a
  /// sync found it and until [accessLostSaid] (core/src/app/access.rs):
  /// `lines`, one for each organization; `twoStep`, a line about two-step
  /// login where having none may be why, or null; and `withoutSession`,
  /// whether the open vault has no session now.
  Map<String, dynamic> accessLost() =>
      _with([account], (p) => _answer(_accessLost(p[0])))
          as Map<String, dynamic>;

  /// How many `lines` [accessLost] has for this account, asked on an isolate
  /// of its own: for a sync whose vault isn't shown anymore.
  static Future<int> accessLostLines(String id) async {
    final lost = await _background(
      (c, _) => c._with([id], (p) => c._answer(c._accessLost(p[0]))),
    );
    return (lost.body['lines'] as List? ?? const []).length;
  }

  /// The person closed those lines.
  Answer accessLostSaid() => Answer(
    _with([account], (p) => _answer(_accessLostSaid(p[0])))
        as Map<String, dynamic>,
  );

  /// Phones: a secret copied from PassBundle leaves the clipboard now, if
  /// it's still there, instead of when its 30 seconds are up: what it was
  /// copied from is gone. A computer's core does it itself (clipboard.rs).
  static Future<void> forgetCopied() async {
    if (!isPhone) return;
    try {
      await platform.invokeMethod<void>('forgetCopied');
    } on Exception {
      // Its 30 seconds still end it.
    }
  }

  /// Turns the account's PIN off. Answers as [pinStatus].
  static Future<Answer> removePin() =>
      _background((c, a) => c._with([a], (p) => c._answer(c._pinRemove(p[0]))));

  /// The Mac's and the iPhone's seal for what a PIN keeps is the app's own
  /// Swift (DeviceSeal.swift): it's given to the core once, before the core
  /// is first asked about a PIN. The iPhone gives it at start; the Mac when
  /// asked. Elsewhere the core has its own (Windows, Android) or none. Once
  /// it's given, nothing waits on the asking any more (a test's next zone
  /// never would see it finish).
  static Future<void>? _asking;
  static bool _sealGiven = false;
  static Future<void> _giveDeviceSeal() async {
    if (_sealGiven || (!isMac && !Platform.isIOS)) return;
    await (_asking ??= () async {
      try {
        await platform.invokeMethod<bool>('deviceSeal');
      } on Object {
        // No seal: the core offers no PIN.
      }
      _sealGiven = true;
    }());
  }

  /// For tests (the core's test-hooks feature): whether the core opened
  /// next can keep a PIN, standing in for a device's seal. Off until a test
  /// turns it on, as Linux and a Mac without a Secure Enclave are.
  void useDeviceSeal(bool seals) => _answer(_testDeviceSeal(seals));

  /// A call to the phone's own code (MainActivity.kt, AppDelegate.swift),
  /// answered as the core would.
  /// Browsers the person trusted for Android's autofill (`{package, name}`),
  /// and stopping: elsewhere there are none.
  static Future<List<Map<String, String>>> trustedBrowsers() async {
    if (!Platform.isAndroid) return const [];
    final list = await platform.invokeMethod<List>('trustedBrowsers') ?? [];
    return [for (final b in list) Map<String, String>.from(b as Map)];
  }

  static Future<void> untrustBrowser(String package) async {
    if (Platform.isAndroid) {
      await platform.invokeMethod<bool>('untrustBrowser', {'package': package});
    }
  }

  /// Whether PassBundle is Android's autofill service and, on Android 14 and
  /// later, a passkey provider (AutofillSetup.kt): `apiLevel`,
  /// `autofillSupported`, `autofillOn`, `passkeysAvailable`, `passkeysOn`.
  /// On an iPhone, whether PassBundle is on for AutoFill (AppDelegate.swift,
  /// AutoFillSetup): `platform` "ios", `autofillSupported`, `autofillOn`.
  /// Null elsewhere.
  static Future<Map<String, dynamic>?> autofillStatus() async {
    if (!isAndroid && !isIPhone) return null;
    final status = await platform.invokeMethod<Map>('autofillStatus');
    return status == null ? null : Map<String, dynamic>.from(status);
  }

  /// Android's own prompt to use PassBundle for autofill, or where it's
  /// missing, the settings it's chosen in; on an iPhone, Settings' page for
  /// AutoFill: which opened (`prompt`, `providers`, `settings`), or null if
  /// none did.
  static Future<String?> turnOnAutofill() async => isAndroid || isIPhone
      ? await platform.invokeMethod<String>('turnOnAutofill')
      : null;

  /// Android 14 and later's list of passkey providers: true if it opened.
  static Future<bool> openPasskeySettings() async =>
      isAndroid &&
      (await platform.invokeMethod<bool>('openPasskeySettings') ?? false);

  /// The Chrome on this phone that doesn't fill from PassBundle yet, by its
  /// own switch (AutofillSetup.kt): its `package` and `name`, and its `state`
  /// ("off", "unknown" if it didn't say, "old" if it has no switch). Null
  /// when there's none. Android may have to start Chrome to ask it, so this
  /// can take up to three seconds.
  static Future<Map<String, dynamic>?> chromeAutofill() async {
    if (!isAndroid) return null;
    final chrome = await platform.invokeMethod<Map>('chromeAutofill');
    return chrome == null ? null : Map<String, dynamic>.from(chrome);
  }

  /// Chrome's page for its switch: true if it opened.
  static Future<bool> openChromeSettings(String package) async =>
      isAndroid &&
      (await platform.invokeMethod<bool>('openChromeSettings', {
            'package': package,
          }) ??
          false);

  /// For the phone tests: debug builds record what turning on autofill and
  /// passkeys would open, instead of opening Android's prompt
  /// (AutofillSetup.kt). False in a release build.
  static Future<bool> useAutofillSetupStandIn(bool on) async =>
      await platform.invokeMethod<bool>('autofillSetupStandIn', {'on': on}) ??
      false;

  /// What the stand-in recorded, in order: `for` (autofill or passkeys),
  /// then an intent's `action`, `data`, and `forResult`, or a pending
  /// intent's `creator` and `activity`.
  static Future<List<Map<String, dynamic>>> autofillSetupOpened() async => [
    for (final o
        in await platform.invokeMethod<List>('autofillSetupOpened') ?? [])
      Map<String, dynamic>.from(o as Map),
  ];

  static Future<Map<String, dynamic>> _onPhone(
    String method, [
    Map<String, dynamic>? arguments,
  ]) async => Map<String, dynamic>.from(
    (await platform.invokeMethod<Map>(method, arguments)) ?? {'ok': false},
  );

  /// Starts the desktop agent installed next to the app if it isn't running
  /// (its tray, and Windows Hello). Windows and macOS, where the tray is.
  static Future<Answer> startAgent() =>
      _background((c, _) => c._answer(c._startAgent()));

  /// Turns it on for the account the screens show (the agent asks, or the
  /// phone or the Mac); `on` says whether the person agreed.
  static Future<Answer> enrollBiometric() async => ownBiometrics
      ? Answer(await _onPhone('biometricEnroll', {'account': account}))
      : _background(
          (c, a) => c._with([a], (p) => c._answer(c._bioEnroll(p[0]))),
        );

  /// Unlocks that account with it; `unlocked` is false if the person cancelled.
  /// [forReset]: the unlock made for setting a new master password on this
  /// device (unlocked_reset.dart), whose prompt says so where the OS shows
  /// the app's words (Windows Hello's prompt has its own).
  static Future<Answer> unlockWithBiometric({bool forReset = false}) async =>
      ownBiometrics
      ? Answer(
          await _onPhone('biometricUnlock', {
            'account': account,
            if (forReset) 'for': 'reset',
          }),
        )
      : _background(
          (c, a) => c._with(
            [a],
            (p) => c._answer(
              forReset ? c._resetUnlockBiometric(p[0]) : c._bioUnlock(p[0]),
            ),
          ),
        );

  /// The same biometrics, as the person confirming it's them to approve a
  /// sign-in to an account ([id], or the one the screens show), or to turn
  /// off asking for that: its prompt says "Approve sign-in" where the OS
  /// shows the app's words, and the core only compares the key with that
  /// account's open vault's. `confirmed` is false if the person cancelled.
  ///
  /// [forReset]: the same prompt, as the unlock made for setting a new
  /// master password from this open vault (unlocked_reset.dart): it says
  /// "Set a new master password" instead (Windows Hello's has its own
  /// words), and confirms no sign-in's approval.
  static Future<Answer> confirmApprovalWithBiometric([
    String? id,
    bool forReset = false,
  ]) async {
    final asked = id;
    return ownBiometrics
        ? Answer(
            await _onPhone('biometricConfirmApproval', {
              'account': asked ?? account,
              if (forReset) 'for': 'reset',
            }),
          )
        : _background(
            (c, a) => c._with(
              [asked ?? a],
              (p) => c._answer(
                forReset
                    ? c._resetConfirmBiometric(p[0])
                    : c._bioConfirmApproval(p[0]),
              ),
            ),
          );
  }

  /// Turns it off for the account the screens show, for the browser
  /// extension too (through the desktop agent).
  static Future<Answer> removeBiometric() async => ownBiometrics
      ? Answer(await _onPhone('biometricRemove', {'account': account}))
      : _background(
          (c, a) => c._with([a], (p) => c._answer(c._bioRemove(p[0]))),
        );

  /// A sign-in Android's autofill offered to save (name, username, password,
  /// uri), or a card or an address (`kind`, its name and parts, and the
  /// accounts it may go in, `mayAdd`; or `already`, the name of the one the
  /// person has), once; null if there's none. The editor opens with it.
  static Future<Map<String, dynamic>?> pendingSave() async {
    if (!Platform.isAndroid) return null;
    final save = await platform.invokeMethod<Map>('pendingSave');
    return save == null ? null : Map<String, dynamic>.from(save);
  }

  /// iOS: gives iOS what it may suggest above the keyboard from every
  /// unlocked account, usernames and the domains they're for, never
  /// passwords, in place of what it had (AppDelegate.swift, "Suggestions"):
  /// `count`, and whether iOS `stored` them (not while PassBundle is off for
  /// AutoFill in Settings). After each sync, once AutoFill is turned on, and
  /// once an account is signed out of, so iOS forgets its logins.
  static Future<Map<String, dynamic>> suggest() async => isIPhone
      ? Map<String, dynamic>.from(
          await platform.invokeMethod<Map>('suggest') ?? const {},
        )
      : const {'count': 0, 'stored': false};

  /// For the phone tests: debug builds' stand-in for the phone's biometric
  /// prompt, which says yes (Biometric.kt, AppDelegate.swift). False in a
  /// release build.
  static Future<bool> useBiometricStandIn(bool on) async =>
      await platform.invokeMethod<bool>('biometricStandIn', {'on': on}) ??
      false;

  /// For tests: the agent with this home folder and program, instead of the installed one.
  void useAgentHome(String home, String program) =>
      _with([home, program], (p) => _answer(_useAgentHome(p[0], p[1])));

  static Future<Answer> trash(String id) => _background(
    (c, a) => c._with([a, id], (p) => c._answer(c._trash(p[0], p[1]))),
  );

  /// What [bulk] would do with several items, from the vault kept here with
  /// nothing sent: `go`, the ids it would be done for, and `skipped`, each
  /// item it would leave as it is, with `why`. [action] is what to do:
  /// `{do: 'favorite', favorite}`, `{do: 'archive', archived}`, `{do:
  /// 'trash'}`, `{do: 'restore'}`, `{do: 'deleteForever'}`, `{do: 'folder',
  /// folderId}`, or `{do: 'sharedFolder', to, from}`. For the account the
  /// screens show, or [id] ("All accounts" acts on each item in its own).
  Answer bulkPlan(
    List<String> ids,
    Map<String, dynamic> action, [
    String? id,
  ]) => Answer(
    _with([
          id ?? account,
          jsonEncode(ids),
          jsonEncode(action),
        ], (p) => _answer(_bulkPlan(p[0], p[1], p[2])))
        as Map<String, dynamic>,
  );

  /// Does one thing to several items, then syncs once. [password] is the
  /// master password, for the items that ask for it; without it they're
  /// left as they are, and a wrong one does nothing. Answers `done`,
  /// `skipped` (as [bulkPlan]), and `failed`, with the words to show. For
  /// the account the screens show, or [forAccount].
  static Future<Answer> bulk(
    List<String> ids,
    Map<String, dynamic> action, {
    String password = '',
    String? forAccount,
  }) {
    final asked = forAccount;
    // A local vault's master password goes as bytes, with the action.
    if (password.isNotEmpty && isLocal(asked)) {
      return _background(
        (c, a) => c._with(
          [asked ?? a, jsonEncode(ids), jsonEncode(action)],
          (p) => c._withBytes(
            [password],
            (b) => c._answer(c._localBulk(p[0], p[1], p[2], b[0].$1, b[0].$2)),
          ),
        ),
      );
    }
    return _background(
      (c, a) => c._with([
        asked ?? a,
        jsonEncode(ids),
        jsonEncode(action),
        password,
      ], (p) => c._answer(c._bulk(p[0], p[1], p[2], p[3]))),
    );
  }

  /// Makes a folder, renames one, or deletes one (its items stay, in no
  /// folder); each syncs after.
  static Future<Answer> createFolder(String name) => _background(
    (c, a) =>
        c._with([a, name], (p) => c._answer(c._createFolder(p[0], p[1]))),
  );

  /// Makes a shared folder in an organization where the person may
  /// (`canMakeFolders` in [places]), then syncs: `id`, or the words to show.
  static Future<Answer> createCollection(String organizationId, String name) =>
      _background(
        (c, a) => c._with([
          a,
          organizationId,
          name,
        ], (p) => c._answer(c._createCollection(p[0], p[1], p[2]))),
      );

  /// "Change password" for a login with something to fix: the site's own
  /// change-password page (`url`), found as the web vault finds it
  /// (core/src/change_password.rs), or the words to show.
  static Future<Answer> changePasswordPage(String id) => _background(
    (c, a) => c._with([
      a,
      id,
    ], (p) => c._answer(c._changePasswordPage(p[0], p[1]))),
  );

  static Future<Answer> renameFolder(String id, String name) => _background(
    (c, a) => c._with([
      a,
      id,
      name,
    ], (p) => c._answer(c._renameFolder(p[0], p[1], p[2]))),
  );

  static Future<Answer> deleteFolder(String id) => _background(
    (c, a) => c._with([a, id], (p) => c._answer(c._deleteFolder(p[0], p[1]))),
  );

  /// Locks an account ([id], or the one the screens show); the others stay
  /// as they are. Answers its state; while the core is busy with a slower
  /// call, `pending`: it's locked as soon as that call is done, before
  /// anything can read it, and the screens show it locked from now on.
  Map<String, dynamic> lock([String? id]) =>
      _with([id ?? account], (p) => _answer(_lock(p[0])))
          as Map<String, dynamic>;

  /// Signs out of an account ([id], or the one the screens show): its
  /// vault, session, and biometric unlock are forgotten, and the others stay
  /// as they are. Answers as [accounts]; the screens show the first of the
  /// others, if any.
  Map<String, dynamic> signOut([String? id]) {
    final answer = _listed(
      _with([id ?? account], (p) => _answer(_signOut(p[0])))
          as Map<String, dynamic>,
    );
    account = answer['active'] as String? ?? '';
    return answer;
  }

  /// [signOut], on an isolate of its own: it may wait for the core, and for
  /// the server (what waits for the organizations' event logs goes
  /// first). The screens use this one.
  static Future<Answer> signOutInBackground([String? id]) async {
    final answer = await _background(
      (c, a) => c._with([id ?? a], (p) => c._answer(c._signOut(p[0]))),
    );
    // Not signed out: the account shown stays.
    if (!answer.ok) return answer;
    _listed(answer.body);
    account = answer.body['active'] as String? ?? '';
    return answer;
  }

  /// Deletes the account the screens show on its server, with its master
  /// password typed for it, then signs out of it and removes everything of
  /// it on this device (core/src/ffi.rs, `pb_delete_account`). Once it's
  /// gone, answers as [signOut]. Otherwise nothing changed, and the words to
  /// show come with `onlyOwner` (and `owns`) or `noMasterPassword`, each
  /// with the web vault's address (`webVault`).
  static Future<Answer> deleteAccount(String password) async {
    final answer = await _background(
      (c, a) => c._with([
        a,
        password,
      ], (p) => c._answer(c._deleteAccount(p[0], p[1]))),
    );
    if (answer.ok) {
      _listed(answer.body);
      account = answer.body['active'] as String? ?? '';
    }
    return answer;
  }

  /// When to lock by itself: `lockAfterMinutes` (null: only when the app
  /// closes) and `lockOnSleep` (when the screen locks or the computer sleeps).
  Map<String, dynamic> preferences() =>
      _with([account], (p) => _answer(_preferences(p[0])))
          as Map<String, dynamic>;

  /// The organizations' "Vault lock" policy, which Settings keeps to:
  /// `maxMinutes` (the longest wait, or null), `immediately`, `onSystemLock`,
  /// and `signOut`; and `removeUnlockWithPin`, their "Remove Unlock with
  /// PIN" policy, under which the app doesn't offer biometric unlock itself.
  Map<String, dynamic> lockPolicy() =>
      _with([account], (p) => _answer(_lockPolicy(p[0])))
          as Map<String, dynamic>;

  Answer setPreferences(Map<String, dynamic> preferences) => Answer(
    _with([
          account,
          jsonEncode(preferences),
        ], (p) => _answer(_setPreferences(p[0], p[1])))
        as Map<String, dynamic>,
  );

  /// The person used the app just now, in the account the screens show.
  void used() => _with([account], (p) => _answer(_used(p[0])));

  /// Locks each account whose time is up (the core decides, from what the
  /// OS says, by each account's choices and policy): `locked` says whether
  /// one locked just now, and `unlocked` whether any still is; with the
  /// accounts as they are now, as [accounts] (`busy` while a slow call has
  /// the core).
  Map<String, dynamic> tick() =>
      _listed(_answer(_tick()) as Map<String, dynamic>);

  /// The app left the screen: each account locks if its person chose
  /// "Immediately" (phones), or its policy says so. `locked` says whether one did.
  Map<String, dynamic> left() => _answer(_left()) as Map<String, dynamic>;

  /// The app is about to end: a password copied from it leaves the clipboard
  /// now, not after 30 seconds, as what clears it then ends with the app. A
  /// second at most, and it never throws: whatever goes wrong with the
  /// clipboard, the app still closes.
  void ending() {
    try {
      debugEnding?.call();
      _answer(_ending());
    } catch (_) {}
  }

  /// Told of each [ending] (tests).
  @visibleForTesting
  static void Function()? debugEnding;

  /// The OS says the computer is about to sleep: each account locks if its
  /// person chose that, or its policy says so. `locked` says whether one did.
  Map<String, dynamic> sleeping() =>
      _answer(_sleeping()) as Map<String, dynamic>;

  /// Where items live (core/src/places.rs): `folders`, the person's own,
  /// and `organizations`, each with its shared folders (`collections`), each
  /// `{id, name, label, depth, parentId}`, nested by name, and a shared
  /// folder with what the person can do in it (`grid`, `canCreate`). For
  /// the account the screens show, or [id].
  Map<String, dynamic> places([String? id]) =>
      _with([id ?? account], (p) => _answer(_places(p[0])))
          as Map<String, dynamic>;

  /// A website's icon for a login's tile (core/src/icons.rs): the image,
  /// or null where there's none, icons are off, or the vault is locked. The
  /// core keeps it in memory while the vault is open; it waits on the
  /// server the first time, on a background isolate. Asked of the login's
  /// own account's server ([id], or the one the screens show), never
  /// another's. For a local vault, only what it keeps, while its own icon
  /// setting is on: nothing is asked of anyone here ([localIconsRefresh]
  /// asks each site itself).
  static Future<Uint8List?> icon(String host, [String? id]) async {
    final asked = id;
    final answer = await _background(
      (c, a) => c._with([
        asked ?? a,
        host,
      ], (p) => c._answer(c._icon(p[0], p[1]))),
    );
    final icon = answer.ok ? answer.body['icon'] as String? : null;
    return icon == null ? null : base64Decode(icon);
  }

  /// Websites' icons the core answers [icon] with, without a server: for
  /// tests, with a core built with its test hooks.
  @visibleForTesting
  void testIcons(Map<String, List<int>> icons) => _with([
    jsonEncode({for (final e in icons.entries) e.key: base64Encode(e.value)}),
  ], (p) => _answer(_testIcons(p[0])));

  // A local vault's website icons (the meta repo's DESIGN.md, "Website
  // icons for a local vault, and icons people pick (D44)"; icons.dart).

  /// A local vault's own website icon setting, [id] or the one shown:
  /// `{ok, setting, device, on}`: its own ("device", "on", or "off"), the
  /// device's (true for on), and whether icons are on for it.
  Map<String, dynamic> localIcons([String? id]) =>
      _with([id ?? account], (p) => _answer(_localIcons(p[0])))
          as Map<String, dynamic>;

  /// Chooses a local vault's own setting: "device", "on", or "off".
  /// `{ok, on}`, or the core's words.
  Answer setLocalIcons(String setting, [String? id]) => Answer(
    _with([
          id ?? account,
          setting,
        ], (p) => _answer(_setLocalIcons(p[0], p[1])))
        as Map<String, dynamic>,
  );

  /// The device's website icon setting, for the local vaults that use it:
  /// off until the person turns it on.
  bool localIconsDevice() =>
      (_answer(_localIconsDevice()) as Map<String, dynamic>)['on'] == true;

  Answer setLocalIconsDevice(bool on) => Answer(
    _with([
          jsonEncode({'on': on}),
        ], (p) => _answer(_setLocalIconsDevice(p[0])))
        as Map<String, dynamic>,
  );

  /// Asks each site in the local vault [id] that's due for its own icon,
  /// while its setting is on, and keeps the answers in the vault in one
  /// save: `{ok, asked, kept}`. On a background isolate: sites take time.
  static Future<Answer> localIconsRefresh(String id) => _background(
    (c, _) => c._with([id], (p) => c._answer(c._localIconsRefresh(p[0]))),
  );

  /// A picture from the person's files, at [path], made by the core into a
  /// login's picked icon: `{ok, png}` (base64, a small square PNG), or the
  /// words to show.
  static Future<Answer> iconPicture(String path) => _background(
    (c, _) => c._with([path], (p) => c._answer(c._iconPicture(p[0]))),
  );

  /// Website icons for tests, with a core built with its test hooks:
  /// `{"here": true}` lets local vaults ask stand-in sites on this
  /// computer, and `{"laterDays": n}` makes the icons' clock n days later.
  @visibleForTesting
  void testSiteIcons(Map<String, dynamic> given) =>
      _with([jsonEncode(given)], (p) => _answer(_testSiteIcons(p[0])));

  /// Items given an expiration date (`expires`, "YYYY-MM-DD") and reminder
  /// days (`remind`, as `keykeeper.remind` holds them), by id, whenever a
  /// vault opens: for tests, with a core built with its test hooks, since
  /// the sample vault is encrypted. Unlock after giving them.
  @visibleForTesting
  void testExpiration(Map<String, Map<String, String>> items) =>
      _with([jsonEncode(items)], (p) => _answer(_testExpiration(p[0])));

  /// Items given more fields (`{name, value, type}`, upstream's type: 0
  /// text, 1 hidden, 2 yes or no), by id, after their own, whenever a vault
  /// opens: for tests, with a core built with its test hooks, as the web
  /// vault would leave a template or an item from one. Unlock after giving
  /// them.
  @visibleForTesting
  void testFields(Map<String, List<Map<String, dynamic>>> items) =>
      _with([jsonEncode(items)], (p) => _answer(_testFields(p[0])));

  // Importing from this computer's browsers (browser_import.dart; the
  // core's browser_import.rs). Computers only.

  /// The browser profiles here, chosen by the rules for the account shown
  /// (`profiles`, `guided`, `ask`, `keepsItemsOut`). Reads no passwords.
  /// Away from the screens, since a sync may have the core.
  static Future<Answer> browserProfiles() => _background(
    (c, a) => c._with([a], (p) => c._answer(c._browserProfiles(p[0]))),
  );

  /// Whether to offer importing from the browsers by itself now: once per
  /// account on this device, when there's a profile to import from. Saying
  /// yes counts as offered.
  static Future<bool> browserImportOffer() async =>
      (await _background(
        (c, a) =>
            c._with([a], (p) => c._answer(c._browserImportOffer(p[0]))),
      )).body['offer'] ==
      true;

  /// Imports from the profiles the person chose just now ([ids]), with the
  /// Firefox Primary Passwords they typed for this import, by profile id.
  /// The bridge's copies are wiped after the call; the request's Dart string
  /// can't be, as with the master password (docs/core.md, "Memory").
  static Future<Answer> browserImport(
    List<String> ids, [
    Map<String, String> primaryPasswords = const {},
  ]) {
    final request = jsonEncode({
      'profiles': ids,
      'primaryPasswords': primaryPasswords,
    });
    return _background(
      (c, a) => c._with([
        a,
        request,
      ], (p) => c._answer(c._browserImport(p[0], p[1]))),
    );
  }

  /// Turns off the chosen profiles' own password saving: `profiles`, each
  /// with its `result`.
  static Future<Answer> browserTurnOff(List<String> ids) {
    final list = jsonEncode(ids);
    return _background(
      (c, a) => c._with([
        a,
        list,
      ], (p) => c._answer(c._browserTurnOff(p[0], p[1]))),
    );
  }

  /// Made-up browsers for [email] in [root], laid out for [platform]
  /// ('windows', 'mac', 'linux', or '' for this computer's), which the core
  /// then looks at instead of none: for tests, with a core built with its
  /// test hooks (which never looks at the real ones). An empty [root] takes
  /// them away. Answers the made-up Firefox profile's Primary Password.
  @visibleForTesting
  String testBrowsers(String root, {String platform = '', String email = ''}) =>
      (_with([root, platform, email], (p) => _answer(_testBrowsers(p[0], p[1], p[2])))
              as Map<String, dynamic>)['primaryPassword']
          as String;

  /// The browser profiles read since this was last asked, by id: tests.
  @visibleForTesting
  List<String> testBrowsersRead() =>
      ((_answer(_testBrowsersRead()) as Map<String, dynamic>)['read'] as List)
          .cast<String>();

  /// Copies what the generator shows: the core takes it as the generator's
  /// last value, then copies that as it copies any secret, which clears in
  /// 30 seconds (on a phone, through the phone's own code).
  Future<Answer> copyGenerated(String shown) async {
    final kept = Answer(
      _with([account, shown], (p) => _answer(_keepGenerated(p[0], p[1])))
          as Map<String, dynamic>,
    );
    if (!kept.ok) return kept;
    return copy('', 'generated');
  }

  /// [copyGenerated], or null while the core is busy with a slower call,
  /// instead of waiting ([copyIfFree]).
  Future<Answer?> copyGeneratedIfFree(
    String shown, {
    bool settled = true,
  }) async {
    final kept = ifFree(
      () =>
          _with([account, shown], (p) => _answer(_keepGenerated(p[0], p[1])))
              as Map<String, dynamic>,
    );
    if (kept == null) return null;
    if (kept['ok'] != true) return Answer(kept);
    return copyIfFree('', 'generated', settled: settled);
  }

  /// Copies what the person selected in a secret field they showed
  /// (secret_copy.dart) as a secret, which clears in 30 seconds: the core
  /// copies it and wipes it, and never puts it in the generator's history.
  /// On a phone the core keeps it for the phone's own code, which takes it
  /// from the core once, as [copyGenerated] has the generator's copied.
  Future<Answer> copyTyped(String selected) async {
    if (!isPhone) {
      return Answer(
        _with([account, selected], (p) => _answer(_copyTyped(p[0], p[1])))
            as Map<String, dynamic>,
      );
    }
    final kept = Answer(
      _with([account, selected], (p) => _answer(_keepTyped(p[0], p[1])))
          as Map<String, dynamic>,
    );
    if (!kept.ok) return kept;
    return copy('', 'typed');
  }

  /// [rememberGenerated], on an isolate of its own, which waits for the
  /// core while it's busy with a slower call (a sync).
  static Future<Answer> rememberGeneratedInBackground(String used) =>
      _background(
        (c, a) => c._with([a, used], (p) => c._answer(c._keepGenerated(p[0], p[1]))),
      );

  /// A password or passphrase from the generator that the person used in
  /// an item: it goes in the generator's history ([generatorHistory]), as a
  /// copied one does.
  Answer rememberGenerated(String used) => Answer(
    _with([account, used], (p) => _answer(_keepGenerated(p[0], p[1])))
        as Map<String, dynamic>,
  );

  /// The generator's history: what it made that the person copied or used
  /// since the vault was unlocked, newest first, each `{value, at}` (`at` in
  /// seconds since 1970). The core keeps it in memory only, and forgets it
  /// when the vault locks.
  List<Map<String, dynamic>> generatorHistory() {
    final answer =
        _with([account], (p) => _answer(_generatorHistory(p[0])))
            as Map<String, dynamic>;
    return ((answer['history'] as List?) ?? const [])
        .cast<Map<String, dynamic>>();
  }

  void clearGeneratorHistory() =>
      _with([account], (p) => _answer(_clearGeneratorHistory(p[0])));

  /// How the app looks on this device: `showIcons`.
  Map<String, dynamic> appearance() =>
      _answer(_appearance()) as Map<String, dynamic>;

  Answer setAppearance(Map<String, dynamic> appearance) => Answer(
    _with([jsonEncode(appearance)], (p) => _answer(_setAppearance(p[0])))
        as Map<String, dynamic>,
  );

  /// Whether PassBundle's windows may be in screenshots, screen recordings,
  /// and screen sharing on this computer (window_chrome.dart): false until
  /// the person allows them.
  bool screenshotsAllowed() =>
      (_answer(_screenshots()) as Map<String, dynamic>)['allow'] == true;

  Answer setScreenshotsAllowed(bool allow) => Answer(
    _with([
          jsonEncode({'allow': allow}),
        ], (p) => _answer(_setScreenshots(p[0])))
        as Map<String, dynamic>,
  );

  /// The logins with something to fix (core/src/health.rs): `items`, each
  /// `{id, weak, reused, unsecured}`. Judged on a background isolate.
  static Future<Answer> health() =>
      _background((c, a) => c._with([a], (p) => c._answer(c._health(p[0]))));

  /// The organizations whose owners and admins see how many of the
  /// person's own passwords are weak, reused, or exposed, never which ones,
  /// by name: what the server's `seen-by` last said this unlock, which the
  /// core asks before it sends those numbers (meta DESIGN.md, "Members' own
  /// passwords"). Empty when none does.
  List<String> ownHealthSeenBy() {
    final names = _with([account], (p) => _answer(_ownHealthSeenBy(p[0])));
    return names is List ? names.cast<String>() : const [];
  }

  /// Names [ownHealthSeenBy] answers with instead of the server's, for
  /// tests, with a core built with its test hooks; null for the core's own.
  @visibleForTesting
  void testOwnHealthSeenBy(List<String>? names) => _with([
    jsonEncode(names),
  ], (p) => _answer(_testOwnHealthSeenBy(p[0])));

  /// The expiration reminders due now (core/src/expiration.rs), each said
  /// once: `title` ("2 items expire soon", or null when nothing is due),
  /// `due` and `standing` (`{soon, expired}`). On a computer the core also
  /// tells the desktop agent's tray `standing`: how many items, never which.
  /// On a phone, [delivered] is the days ("YYYY-MM-DD") whose reminder the
  /// phone said while PassBundle was closed (closed_reminders.dart): what
  /// they covered counts as said already.
  static Future<Answer> reminders([List<String> delivered = const []]) =>
      _background(
        (c, a) => c._with([
          a,
          jsonEncode(delivered),
        ], (p) => c._answer(c._reminders(p[0], p[1]))),
      );

  /// What a phone says while PassBundle is closed, for every account on it
  /// (closed_reminders.dart): `days`, each `{date, soon, expired}`, from
  /// today, soonest first, at most 30. Each unlocked account's are worked
  /// out again first. How many items, never which.
  static Future<Answer> reminderPlan() =>
      _background((c, _) => c._answer(c._reminderPlan()));

  /// An item's past versions (core/src/history.rs), from the server:
  /// `{hidePasswords, canRestore, canClear, unreadable, versions: [{id,
  /// revisionDate, savedBy, opens, restorable, changes, rows}]}`.
  static Future<Answer> history(String id) => _background(
    (c, a) => c._with([a, id], (p) => c._answer(c._history(p[0], p[1]))),
  );

  /// One version beside the item now (`rows`, each `{label, version,
  /// current, secret, changed}`), its secrets shown when [reveal].
  Answer itemVersion(String id, String versionId, {bool reveal = false}) =>
      Answer(
        _with(
          [account, id, versionId, '$reveal'],
          (p) => _answer(_itemVersion(p[0], p[1], p[2], p[3])),
        ) as Map<String, dynamic>,
      );

  /// Restores a version, as a normal edit, then syncs.
  static Future<Answer> restoreVersion(String id, String versionId) =>
      _background(
        (c, a) => c._with([
          a,
          id,
          versionId,
        ], (p) => c._answer(c._restoreVersion(p[0], p[1], p[2]))),
      );

  /// Clears an item's history (no version), or deletes one version.
  static Future<Answer> deleteHistory(String id, [String? versionId]) =>
      _background(
        (c, a) => c._with([
          a,
          id,
          versionId ?? '',
        ], (p) => c._answer(c._deleteHistory(p[0], p[1], p[2]))),
      );

  /// Favorites an item or not, then syncs.
  static Future<Answer> setFavorite(String id, bool favorite) => _background(
    (c, a) => c._with([
      a,
      id,
      '$favorite',
    ], (p) => c._answer(c._setFavorite(p[0], p[1], p[2]))),
  );

  /// The account's archived items that a search finds (not those in the
  /// trash), as [list] lists the ones in use: the Archive view.
  List<Map<String, dynamic>> archived(String query) =>
      ((_with([account, query], (p) => _answer(_archived(p[0], p[1]))) as List?) ??
              const [])
          .cast<Map<String, dynamic>>();

  /// The account's items in the trash that a search finds (archived ones
  /// too), as [list] lists the ones in use: the Trash view.
  List<Map<String, dynamic>> trashed(String query) =>
      ((_with([account, query], (p) => _answer(_trashed(p[0], p[1]))) as List?) ??
              const [])
          .cast<Map<String, dynamic>>();

  /// Archives an item, or takes it out of the archive, then syncs: `{ok,
  /// synced}`. The person's own mark, so an item they can't edit takes it.
  static Future<Answer> setArchived(String id, bool archived) => _background(
    (c, a) => c._with([
      a,
      id,
      '$archived',
    ], (p) => c._answer(c._setArchived(p[0], p[1], p[2]))),
  );

  /// What exporting offers (DESIGN.md in the meta repo, "Archive, export,
  /// and import in the apps"): `{ok, forbiddenBy, items, csvItems,
  /// inOrganization}`.
  Answer exportInfo() => Answer(
    Map<String, dynamic>.from(
      _with([account], (p) => _answer(_exportInfo(p[0]))) as Map,
    ),
  );

  /// The master password, to export: good for one export within ten
  /// minutes. Never a PIN or biometrics.
  static Future<Answer> confirmExport(String password) => isLocal()
      ? _background(
          (c, a) => c._with(
            [a],
            (p) => c._withBytes(
              [password],
              (b) => c._answer(c._localConfirmExport(p[0], b[0].$1, b[0].$2)),
            ),
          ),
        )
      : _background(
          (c, a) => c._with([
            a,
            password,
          ], (p) => c._answer(c._confirmExport(p[0], p[1]))),
        );

  /// Writes the export, [format] "json", "csv", or "encrypted_json" (with
  /// [filePassword]), at [path], once [confirmExport] took the master
  /// password: `{ok, items, leftOut}`. The core writes the file itself.
  static Future<Answer> export(
    String format,
    String path,
    String filePassword,
  ) => _background(
    (c, a) => c._with([
      a,
      format,
      path,
      filePassword,
    ], (p) => c._answer(c._export(p[0], p[1], p[2], p[3]))),
  );

  /// Reads a file to import, in [format] (transfer.dart's formats), with a
  /// password-protected file's [password] once it's asked for: `{ok, read:
  /// "needsPassword" | "wrongPassword"}`, or what the file holds and where
  /// it may go (core/src/ffi.rs, `import_summary`). Nothing is sent.
  static Future<Answer> importRead(
    String format,
    String path, [
    String password = '',
  ]) => _background(
    (c, a) => c._with([
      a,
      format,
      path,
      password,
    ], (p) => c._answer(c._importRead(p[0], p[1], p[2], p[3]))),
  );

  /// Saves the file read last, [to] "personal" or "folder:" and a shared
  /// folder's id, then syncs: `{ok, added, synced}`, or the words to show
  /// with how many the server has (`saved`), how many are left (`left`: 0
  /// once the core has given the import up), and whether only a sync can
  /// say which (`unsure`).
  static Future<Answer> importSave(String to) => _background(
    (c, a) => c._with([a, to], (p) => c._answer(c._importSave(p[0], p[1]))),
  );

  /// Forgets the file read last, wiping what it held.
  void importCancel() => _with([account], (p) => _answer(_importCancel(p[0])));

  /// Where to save a file on a computer, with its own save dialog (the
  /// Mac's NSSavePanel, Windows' common file dialog, GTK's on Linux),
  /// suggesting [name]: its path, or null when the person gave up. The
  /// dialog says it's for an export, or with [backup], a local vault's
  /// backup, or with [sheet], the sheet to fill in by hand.
  static Future<String?> chooseSaveLocation(
    String name, {
    bool backup = false,
    bool sheet = false,
  }) => platform.invokeMethod<String>('saveFile', {
    'name': name,
    if (backup) 'backup': true,
    if (sheet) 'sheet': true,
  });

  /// On a phone, the app's own folder for a file it's about to hand on
  /// ([handOnFile]); anything left there from before is deleted first.
  static Future<String?> exportFolder() =>
      platform.invokeMethod<String>('exportFolder');

  /// On a phone, hands the file at [path] to the system's own picker for
  /// where to keep it (Android's "create document", iOS's document picker),
  /// as [name], then deletes it, whatever the person chose: `{saved}`.
  static Future<bool> handOnFile(String path, String name) async =>
      (await _onPhone('exportFile', {'path': path, 'name': name}))['saved'] ==
      true;

  /// Opens a website in the browser: only http and https. Phones and the
  /// Mac through their own code, Windows and Linux through the OS's opener.
  static Future<bool> openWebsite(String address) async {
    final text = address.trim();
    final uri = Uri.tryParse(text.contains('://') ? text : 'https://$text');
    if (uri == null || (uri.scheme != 'https' && uri.scheme != 'http')) {
      return false;
    }
    final url = uri.toString();
    if (debugOpenWebsite case final open?) return open(url);
    if (isPhone || Platform.isMacOS) {
      return await platform.invokeMethod<bool>('openUrl', {'url': url}) ??
          false;
    }
    try {
      final opened = Platform.isWindows
          ? await Process.run('rundll32', ['url.dll,FileProtocolHandler', url])
          : await Process.run('xdg-open', [url]);
      return opened.exitCode == 0;
    } on ProcessException {
      return false;
    }
  }

  /// Tests only: what opening a website does instead of opening the browser
  /// ([openWebsite]), given the address, saying whether it opened. Null is
  /// the browser.
  @visibleForTesting
  static Future<bool> Function(String url)? debugOpenWebsite;

  /// Templates for New item, grouped as the web vault groups them
  /// (core/src/templates.rs): `[{name, templates: [{id, name, base,
  /// category, fields: [{label, kind, value, expires}]}]}]`. A field's
  /// `kind` is text, hidden, boolean, or a template's own (date, url,
  /// email, phone, number, totp); `expires` marks the date that's a new
  /// item's expiration date.
  List<Map<String, dynamic>> templates() =>
      (_with([account], (p) => _answer(_templates(p[0]))) as List)
          .cast<Map<String, dynamic>>();

  /// "Save as template": a new template's start from a login or a note,
  /// `{base, name, fields: [{label, kind, expires}]}`, its custom fields by
  /// label and kind, never their values (core/src/templates.rs,
  /// `from_item`); null for a template, or a kind templates don't cover.
  Map<String, dynamic>? templateFromItem(String id) =>
      _with([account, id], (p) => _answer(_templateFromItem(p[0], p[1])))
          as Map<String, dynamic>?;

  /// The kinds of item New doesn't offer (`card`, as [list] names kinds):
  /// those an organization's "Remove card item type" policy removes
  /// (core/src/restricted_types.rs). None while locked.
  Set<String> restrictedKinds() =>
      ((_with([account], (p) => _answer(_restrictedKinds(p[0]))) as List?) ??
              const [])
          .cast<String>()
          .toSet();

  List<Map<String, dynamic>> list(String query) =>
      (_with([account, query], (p) => _answer(_list(p[0], p[1]))) as List)
          .cast<Map<String, dynamic>>();

  Map<String, dynamic>? item(String id) =>
      _with([account, id], (p) => _answer(_item(p[0], p[1])))
          as Map<String, dynamic>?;

  /// A secret, while the person reveals it or edits: `password`, `notes`, `totp`, or `field:<index>`.
  String? reveal(String id, String what) =>
      _with([account, id, what], (p) => _answer(_reveal(p[0], p[1], p[2])))
          as String?;

  /// Tells the item's organization's event log what the person did with it
  /// (meta DESIGN.md, "Activity from the apps"), as upstream's apps tell
  /// theirs: `viewed` (its details shown), `shown:<what>` (one of its
  /// secrets, as [reveal] names it), or `shownInEditor` (the editor's Show).
  /// The core notes it only for an organization's item, and notes copying
  /// itself, as it copies. Nothing for a local vault.
  void activity(String id, String what) {
    if (isLocal()) return;
    _with([account, id, what], (p) => _answer(_activity(p[0], p[1], p[2])));
  }

  /// The account's organizations that see what the person does with their
  /// items here, by name (settings.dart, [activityLine]). None while
  /// locked, and for a local vault.
  List<String> activitySeenBy() {
    if (isLocal()) return const [];
    final answer = _with([account], (p) => _answer(_activitySeen(p[0])));
    return answer is Map && answer['seenBy'] is List
        ? (answer['seenBy'] as List).cast<String>()
        : const [];
  }

  /// Copies without the value passing through Dart; secrets clear after 30
  /// seconds. On phones the app's own code (Kotlin, Swift) takes it from the
  /// core to the clipboard.
  Future<Answer> copy(String id, String what) async {
    if (isPhone) {
      final copied = await platform.invokeMethod<bool>('copy', {
        'account': account,
        'id': id,
        'what': what,
      });
      return Answer({
        'ok': copied == true,
        if (copied != true) 'error': 'Couldn\'t copy that. Try again.',
      });
    }
    return Answer(
      _with([account, id, what], (p) => _answer(_copy(p[0], p[1], p[2])))
          as Map<String, dynamic>,
    );
  }

  Map<String, dynamic>? totp(String id) =>
      _with([account, id], (p) => _answer(_totp(p[0], p[1])))
          as Map<String, dynamic>?;

  /// A template's one-time code field's current code, as [totp] gives a
  /// login's: [index] is the field's place among the item's fields. Null
  /// where codes don't show (core/src/codes.rs).
  Map<String, dynamic>? fieldCode(String id, int index) =>
      _with([
            account,
            id,
            '$index',
          ], (p) => _answer(_fieldCode(p[0], p[1], p[2])))
          as Map<String, dynamic>?;

  /// The generator's last choices on this device (core/src/generator.rs):
  /// `kind` (`password` or `passphrase`), `length`, `uppercase`,
  /// `lowercase`, `digits`, `symbols`, `avoidAmbiguous`, `words`,
  /// `separator`, `capitalize`, and `includeNumber`.
  Map<String, dynamic> generatorOptions() =>
      _with([account], (p) => _answer(_generatorOptions(p[0])))
          as Map<String, dynamic>;

  /// The organizations' "Password generator" policy: `kind` (the only kind
  /// allowed, or null), `minLength`, `uppercase`, `lowercase`, `digits`,
  /// `symbols`, `minDigits`, `minSymbols`, `minWords`, `capitalize`, and
  /// `includeNumber`.
  Map<String, dynamic> generatorPolicy() =>
      _with([account], (p) => _answer(_generatorPolicy(p[0])))
          as Map<String, dynamic>;

  /// The person's plans as the last sync said them (core/src/plans.rs):
  /// `enforced`, and where it's true, `own`, `premiumFromOrganization`, and
  /// `organizations` (`id`, `name`, `role`, `plan`) for Settings (plan.dart).
  Map<String, dynamic> plans() => Map<String, dynamic>.from(
    _with([account], (p) => _answer(_plans(p[0]))) as Map? ?? const {},
  );

  /// A new password or passphrase for the editor's field: `{ok, password,
  /// options}`, with the choices held to the organizations' policy, or the
  /// words to show. Without options, the last choices; the choices become
  /// the next ones.
  Answer generate([Map<String, dynamic>? options]) => Answer(
    _with([
      account,
      options == null ? 'null' : jsonEncode(options),
    ], (p) => _answer(_generate(p[0], p[1]))) as Map<String, dynamic>,
  );
}
