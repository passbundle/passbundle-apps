// Signing in (with two-step login, and the new-device check on a device the
// account has never used, or with another device's approval instead of the
// master password: device_sign_in.dart), making an account, and unlocking
// the vault kept on this device, with the master password, biometrics, or a
// PIN (pin.dart).
// The master password or PIN goes to the core and the
// field is cleared at once (docs/core.md, "Memory"). People sign in to
// PassBundle's own server without being asked; a server an organization set
// by policy is used and shown; and someone hosting their own types it in,
// behind "Self-hosted?". Their server is checked as they leave its field, and
// before anything is sent to it (docs/core.md, "Checking a server"): what's
// wrong with it is said under that field, not under the master password.
// A server that says it takes no new accounts isn't offered the form for
// making one: the screen says so where "Create account" would be, in the web
// vault's words, and on PassBundle's server links to the website's contact
// page. "Use single sign-on" signs in with the organization's single sign-on
// instead (sso.dart), as does a password sign-in an organization requires it
// for; the master password unlocks after it. Making an account takes an
// optional invite or referral code, behind a link until it's asked for: the
// server says what it gives, or why not, under its field, and the account
// can always be made without it.
import 'package:flutter/material.dart';

import 'accounts.dart';
import 'core.dart';
import 'device_sign_in.dart';
import 'new_device.dart';
import 'secret_copy.dart';
import 'sso.dart';
import 'theme.dart';
import 'two_step.dart';
import 'widgets.dart';

final _measuring = testSetting('PB_MEASURE') == '1';

// What's said where "Create account" would be on a server that takes no new
// accounts, and under an email the server turned down: the web vault's
// sentences, word for word (passbundle-clients, brand/messages.en.json, the
// keys starting keykeeperNewAccounts).
const _notOpenYet = 'New accounts aren\'t open yet.';
const _askForOne = 'Ask for one';
const _ownServer =
    'This server isn\'t taking new accounts. Ask the person who runs it.';
const _notThatAddress = 'New accounts aren\'t open for that address.';
const _notThatAddressOwnServer =
    'New accounts aren\'t open for that address. Ask the person who runs this server.';

// The invite or referral code, and what's said of it under its field (the
// meta repo's DESIGN.md, "Perks, referral codes and the price lock", "Words
// on each screen"). A refusal is the server's own sentence.
const _haveACode = 'Have an invite or referral code?';
const _codeLabel = 'Invite or referral code';
const _givesPremium = 'This code gives you Premium, free for life.';
const _givesFamilies = 'This code gives you Families, free for life.';
const _locksPrice = 'This code locks your price for life.';
const _referred = 'We\'ll note who referred you.';
const _codeNotUsed = 'Your account is ready, but the code couldn\'t be used: ';

/// Tests only: where to sign in, in place of the core's answer
/// ([Core.servers]), so a stand-in on this computer can be PassBundle's own
/// server. Null is what the core says.
@visibleForTesting
Map<String, dynamic>? debugServers;

/// Under flutter test, the screen asks a server whether it takes new accounts
/// as it opens only where the test names the servers ([debugServers]): no
/// test asks PassBundle's. A product build never takes FLUTTER_TEST from its
/// environment.
final _underTest = testSetting('FLUTTER_TEST') != null;

/// A server's address as it's compared with another: the host in lower case,
/// without a slash at the end.
String _sameServer(String address) {
  final typed = address.trim();
  return (Uri.tryParse(typed)?.toString() ?? typed).replaceAll(
    RegExp(r'/+$'),
    '',
  );
}

/// A server address as someone typed it, with https:// added when they left
/// the scheme off ("vault.example.com"). An address that names http:// stays
/// as typed, so the core can say why it won't use it.
String serverAddress(String typed) {
  final address = typed.trim();
  if (address.isEmpty) return address;
  final scheme = RegExp(r'^([A-Za-z][A-Za-z0-9+.-]*)://').firstMatch(address);
  if (scheme == null) return 'https://$address';
  return scheme.group(1)!.toLowerCase() +
      address.substring(scheme.group(1)!.length);
}

class SignInScreen extends StatefulWidget {
  const SignInScreen({
    super.key,
    this.server,
    this.email,
    required this.onSignedIn,
    this.onCancel,
    this.adding = false,
    this.creating = false,
    this.backLabel,
  });

  final String? server;
  final String? email;
  final VoidCallback onSignedIn;

  /// Back to the vault kept on this device, when there is one, or to the
  /// first screen ([backLabel]).
  final VoidCallback? onCancel;

  /// Adding another account beside the ones signed in (accounts.dart).
  final bool adding;

  /// Opens on the form for making an account: "Create account" was picked
  /// on the first screen (local_vault.dart).
  final bool creating;

  /// What [onCancel] says, where it isn't "Cancel" (adding) or "Back to my
  /// vault": "Back", to the first screen.
  final String? backLabel;

  @override
  State<SignInScreen> createState() => _SignInScreenState();
}

class _SignInScreenState extends State<SignInScreen> {
  final servers = debugServers ?? Core().servers();
  late final ours = servers['ours'] as String;
  late final managed = servers['managed'] as String?;

  /// The website's page for asking for an account. Only an https address is
  /// opened, as in the web vault; without one there's no link.
  late final String? contactPage = switch (servers['contactPage']) {
    final String page when page.startsWith('https://') => page,
    _ => null,
  };

  /// Someone's own server: shown when they ask, or when they signed in to one before.
  late bool selfHosted =
      managed == null && widget.server != null && widget.server != ours;
  late final server = TextEditingController(
    text: selfHosted ? widget.server : '',
  );

  String get signInTo =>
      managed ?? (selfHosted ? serverAddress(server.text) : ours);

  /// What's wrong with the server typed in, under its field: it can't be
  /// reached, or it isn't a PassBundle server.
  String? serverError;

  /// The server field: leaving it checks the server.
  late final FocusNode serverFocus = FocusNode()
    ..addListener(() {
      if (!serverFocus.hasFocus && mounted) checkServer();
    });

  /// Counts the checks, so only the newest one's answer is shown.
  int checks = 0;

  /// Checks the server typed in, as the person leaves its field. Nothing is
  /// said about an empty field until they sign in.
  Future<void> checkServer() async {
    if (!selfHosted || managed != null || server.text.trim().isEmpty) return;
    final asked = ++checks;
    final typed = server.text;
    final answer = await Core.checkServer(serverAddress(typed));
    if (!mounted || asked != checks || typed != server.text) return;
    setState(() {
      serverError = answer.ok ? null : answer.error;
      heard(serverAddress(typed), answer);
    });
  }

  /// The servers that said they take no new accounts, with their answer to
  /// the check (docs/core.md, "Checking a server"). One that doesn't say, or
  /// can't be asked, isn't here: the form is offered, and the server answers
  /// it.
  final closed = <String>{};

  /// The server signed in to takes no new accounts.
  bool get closedHere => closed.contains(_sameServer(signInTo));

  /// PassBundle's own server, not one someone else runs.
  bool get onOurs => _sameServer(signInTo) == _sameServer(ours);

  /// Why the server turned down the email at the form's first step, when it
  /// said: "closed" or "address". Said under the email until it changes.
  String? refused;

  /// The browser didn't open the contact page.
  bool couldntOpen = false;

  /// Takes what a server said about new accounts with its answer to the
  /// check. Inside setState.
  void heard(String server, Answer answer) {
    if (!answer.ok) return;
    if (answer.body['newAccounts'] == 'closed') {
      closed.add(_sameServer(server));
    } else {
      closed.remove(_sameServer(server));
    }
    leaveFormIfClosed();
  }

  /// Asks the server signed in to whether it takes new accounts: as the
  /// screen opens, and when the person turns to the other server. Nothing is
  /// said if it can't be asked.
  Future<void> askAboutNewAccounts() async {
    if (_underTest && debugServers == null) return;
    final server = signInTo;
    if (server.isEmpty) return;
    final answer = await Core.checkServer(server);
    if (mounted) setState(() => heard(server, answer));
  }

  /// The form for making an account goes once its server is known to take
  /// none: back to signing in, which says so. Inside setState.
  void leaveFormIfClosed() {
    if (!creating || !closedHere) return;
    creating = false;
    error = null;
    refused = null;
    password.clear();
    confirm.clear();
  }

  /// PassBundle's server or the person's own: the other one.
  void switchServer() {
    setState(() {
      selfHosted = !selfHosted;
      serverError = null;
      refused = null;
      leaveFormIfClosed();
    });
    askAboutNewAccounts();
  }

  /// Opens the website's contact page in the browser.
  Future<void> askForOne(String page) async {
    final opened = await Core.openWebsite(page);
    if (mounted) setState(() => couldntOpen = !opened);
  }

  @override
  void initState() {
    super.initState();
    askAboutNewAccounts();
  }

  /// An answer about the server rather than the email or master password,
  /// when the person typed the server: said under its field. True if it was.
  bool aboutTheServer(Answer answer) {
    if (answer.ok || !answer.aboutTheServer || !selfHosted) return false;
    setState(() {
      working = false;
      error = null;
      serverError = answer.error;
    });
    return true;
  }

  @override
  void dispose() {
    serverFocus.dispose();
    codeFocus.dispose();
    super.dispose();
  }

  late final email = TextEditingController(text: widget.email ?? '');
  final password = TextEditingController();
  String? error;
  bool working = false;
  bool hidden = true;

  /// What's wrong with the email, under it: asking for a hint without one.
  String? emailError;

  /// Asking the server for the hint: its link spins meanwhile.
  bool gettingHint = false;

  /// How strong the new master password is, as it's typed (making an
  /// account): the core's `score` and `word`, or null with nothing typed.
  Map<String, dynamic>? strength;

  void judge() {
    final typed = password.text;
    setState(() {
      strength = typed.isEmpty
          ? null
          : Core().passwordStrength(typed, [email.text.trim(), name.text.trim()]);
    });
  }

  /// "Get your master password hint", before signing in, as the web vault
  /// has it: for the email typed, on the server shown. The server emails it,
  /// or shows it where it's set to, as the lock screen's does.
  Future<void> getHint() async {
    final address = email.text.trim();
    if (address.isEmpty) {
      setState(() => emailError = 'Type your email first, then ask for your hint.');
      return;
    }
    setState(() {
      gettingHint = true;
      emailError = null;
      serverError = null;
    });
    final answer = await whileBusy(() => Core.passwordHintAt(signInTo, address));
    if (!mounted) return;
    setState(() => gettingHint = false);
    if (aboutTheServer(answer)) return;
    final hint = answer.body['hint'] as String?;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          answer.ok ? 'Master password hint' : 'Couldn\'t get your hint',
        ),
        content: Text(
          !answer.ok
              ? answer.error ?? 'Try again in a moment.'
              : hint != null
              ? 'Your hint: $hint'
              : 'If $address has an account with a hint, its server emailed the hint there.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  /// Making an account instead (docs/core.md, "Making an account").
  late bool creating = widget.creating;
  final name = TextEditingController();
  final confirm = TextEditingController();
  final hint = TextEditingController();

  /// What's wrong in the form for making an account, each said under its
  /// own field: `email` (with what the server said about the account),
  /// `password`, `confirm` (the master password again), and `hint`.
  Map<String, String> formErrors = const {};

  /// The invite or referral code's field, folded behind its link until the
  /// person opens it.
  bool codeOpen = false;
  final code = TextEditingController();

  /// Leaving the code's field checks the code; not as the form is sent,
  /// which turns the field off, nor as the screen goes.
  late final FocusNode codeFocus = FocusNode()
    ..addListener(() {
      if (!codeFocus.hasFocus && mounted && !working) checkCode();
    });

  /// What the server last said of a code, with the server and code it was
  /// asked about: said under the field while both are still what's typed.
  ({String server, String code, Answer answer})? codeHeard;

  /// The check out now, for the server and code it asks about.
  ({String server, String code})? codeAsking;

  /// Asks the server what the code typed gives (`Core.checkCode`), once for
  /// each code and server: as the person leaves its field, or presses Enter
  /// in it. Asked again only after an answer that wasn't one (offline, say).
  Future<void> checkCode() async {
    final typed = code.text.trim();
    final server = signInTo;
    if (!codeOpen || typed.isEmpty || server.isEmpty) return;
    final asking = (server: server, code: typed);
    final heard = codeHeard;
    if (codeAsking == asking ||
        (heard != null &&
            heard.server == server &&
            heard.code == typed &&
            heard.answer.ok)) {
      return;
    }
    codeAsking = asking;
    final answer = await Core.checkCode(server, typed);
    if (codeAsking == asking) codeAsking = null;
    if (!mounted || typed != code.text.trim() || server != signInTo) return;
    setState(() => codeHeard = (server: server, code: typed, answer: answer));
  }

  /// What the server said of the code typed now, on the server shown: what
  /// it gives, or why it won't take it, each for under the field.
  ({String? gives, String? refused}) get codeSaid {
    final heard = codeHeard;
    if (heard == null ||
        heard.server != signInTo ||
        heard.code != code.text.trim()) {
      return (gives: null, refused: null);
    }
    final answer = heard.answer;
    if (!answer.ok) {
      // A server that can't be reached is said when the account is made.
      return (
        gives: null,
        refused: answer.aboutTheServer ? null : answer.error,
      );
    }
    final message = answer.body['message'];
    return switch ((answer.body['kind'], answer.body['perk'])) {
      ('perk', 'premium') => (gives: _givesPremium, refused: null),
      ('perk', 'families') => (gives: _givesFamilies, refused: null),
      ('perk', 'priceLock') => (gives: _locksPrice, refused: null),
      ('referral', _) => (gives: _referred, refused: null),
      ('refused', _) => (
        gives: null,
        refused: message is String ? message : null,
      ),
      // A server without codes says nothing of them.
      _ => (gives: null, refused: null),
    };
  }

  /// The code to send with the new account: what's in its field, unless
  /// this server already refused it, and then the account is made without
  /// it.
  String get codeToSend {
    final typed = code.text.trim();
    final heard = codeHeard;
    if (!codeOpen || typed.isEmpty) return '';
    final refused =
        heard != null &&
        heard.server == signInTo &&
        heard.code == typed &&
        heard.answer.ok &&
        heard.answer.body['kind'] == 'refused';
    return refused ? '' : typed;
  }

  /// The second step, once the server asks for one: what it offers (two_step.dart).
  Map<String, dynamic>? twoStep;

  /// This device is new to the account: the check holding the sign-in
  /// (new_device.dart).
  Map<String, dynamic>? newDevice;

  /// Single sign-on, chosen (sso.dart): its screen, with the SSO identifier
  /// when a password sign-in's answer gave it (`mustUse`: an organization
  /// requires single sign-on of this account).
  ({String? identifier, bool mustUse})? sso;

  /// Single sign-on signed in: the master password unlocks, for this email.
  String? ssoUnlock;

  /// "Use single sign-on": for the email typed, whose domain may find the
  /// organization.
  void useSso() {
    if (email.text.trim().isEmpty) {
      setState(
        () => emailError =
            'Enter your email first, then choose Use single sign-on.',
      );
      return;
    }
    password.clear();
    setState(() {
      error = null;
      emailError = null;
      serverError = null;
      sso = (identifier: null, mustUse: false);
    });
  }

  /// Signing in with a device: the core's answer with the request
  /// (device_sign_in.dart), and the server it went to.
  Map<String, dynamic>? deviceRequest;
  String deviceServer = '';

  /// Asking to sign in with a device: its button spins meanwhile.
  bool startingDevice = false;

  /// "Sign in with a device": the request, with the email and server typed
  /// above. The master password field doesn't keep anything typed in it.
  Future<void> signInWithDevice() async {
    final address = email.text.trim();
    if (address.isEmpty) {
      setState(
        () => emailError = 'Type your email first, then sign in with a device.',
      );
      return;
    }
    password.clear();
    final server = signInTo;
    setState(() {
      working = true;
      startingDevice = true;
      error = null;
      emailError = null;
      serverError = null;
    });
    final answer = await whileBusy(
      () => deviceSignInCalls.start(server, address),
    );
    if (!mounted) return;
    setState(() => startingDevice = false);
    if (aboutTheServer(answer)) return;
    if (answer.ok && answer.body['step'] == 'deviceSignIn') {
      setState(() {
        working = false;
        deviceRequest = answer.body;
        deviceServer = server;
      });
    } else {
      signedIn(answer);
    }
  }

  /// Back from signing in with a device to the master password, with what
  /// to say under it.
  void backToPassword(String? said) {
    setState(() {
      deviceRequest = null;
      working = false;
      error = said;
    });
  }

  Future<void> signIn() async {
    final typed = password.text;
    // The core has it now; the field doesn't keep it.
    password.clear();
    setState(() {
      working = true;
      error = null;
      serverError = null;
    });
    final answer = await whileBusy(
      () => Core.signIn(signInTo, email.text.trim(), typed),
    );
    if (!mounted || aboutTheServer(answer)) return;
    signedIn(answer);
  }

  /// Where signing in got to: the vault, two-step login, the new-device
  /// check, single sign-on's master password, or why not.
  void signedIn(Answer answer) {
    if (answer.ok && answer.body['step'] == 'twoFactor') {
      setState(() {
        working = false;
        twoStep = answer.body;
        newDevice = null;
        sso = null;
        error = null;
      });
    } else if (answer.ok && answer.body['step'] == 'newDevice') {
      setState(() {
        working = false;
        newDevice = answer.body;
        twoStep = null;
        error = null;
      });
    } else if (answer.ok && answer.body['step'] == 'masterPassword') {
      setState(() {
        working = false;
        ssoUnlock = answer.body['email'] as String? ?? email.text.trim();
        sso = null;
        twoStep = null;
        newDevice = null;
        error = null;
      });
    } else if (answer.ok) {
      widget.onSignedIn();
    } else if (answer.body['sso'] case final String identifier) {
      // The password checked out, and an organization requires its single
      // sign-on: that sign-in, with its identifier filled in.
      setState(() {
        working = false;
        error = null;
        sso = (identifier: identifier, mustUse: true);
      });
    } else {
      setState(() {
        working = false;
        error = answer.error;
      });
    }
  }

  /// Makes the account, then signs in to it, as signing in does. The
  /// passwords are checked here first, then go to the core, and the fields
  /// don't keep them.
  Future<void> createAccount() async {
    if (working) return;
    final typed = password.text;
    final again = confirm.text;
    final hinted = hint.text.trim().toLowerCase();
    final wrong = {
      if (email.text.trim().isEmpty) 'email': 'Enter your email address.',
      if (typed.characters.length < 12)
        'password': 'Use at least 12 characters.'
      else if (typed != again)
        'confirm': 'The two master passwords don\'t match.',
      if (typed.trim().isNotEmpty &&
          hinted.isNotEmpty &&
          hinted.contains(typed.trim().toLowerCase()))
        'hint': 'The hint can\'t give away your master password.',
    };
    if (wrong.isNotEmpty) {
      setState(() {
        error = null;
        formErrors = wrong;
      });
      return;
    }
    password.clear();
    confirm.clear();
    final sending = codeToSend;
    setState(() {
      working = true;
      error = null;
      formErrors = const {};
      serverError = null;
      refused = null;
    });
    final answer = await whileBusy(
      () => Core.signUp(
        signInTo,
        email.text.trim(),
        name.text.trim(),
        typed,
        hint.text.trim(),
        code: sending,
      ),
    );
    if (!mounted || aboutTheServer(answer)) return;
    final why = answer.body['newAccounts'];
    if (!answer.ok && (why == 'closed' || why == 'address')) {
      // The server turned the email down, and said why: the web vault's
      // sentence for it, under the email.
      setState(() {
        working = false;
        error = null;
        refused = why as String;
      });
      return;
    }
    if (answer.body['accountMade'] == true) {
      // The account is there: signing in is what's left, with the same email.
      setState(() {
        creating = false;
        working = false;
        error = answer.error;
      });
      return;
    }
    if (!answer.ok) {
      // What the server or the core said about the new account, such as
      // an email it has already: under the email.
      setState(() {
        working = false;
        formErrors = {
          'email': answer.error ?? 'Couldn\'t make the account. Try again.',
        };
      });
      return;
    }
    // The account is made. A code the server took at the check, then
    // couldn't use (used up while the form was open, say), is said first.
    final used = answer.body['codeUsed'];
    if (used is Map && used['applied'] == false) {
      final why = used['message'];
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          key: const ValueKey('code-not-used'),
          content: Text(
            why is String && why.isNotEmpty
                ? '$_codeNotUsed$why'
                : 'Your account is ready, but the code couldn\'t be used.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('OK'),
            ),
          ],
        ),
      );
      if (!mounted) return;
    }
    signedIn(answer);
  }

  /// Gives up single sign-on's master password step: the core forgets the
  /// session it holds for it, and the screen is back to signing in.
  void startOverAfterSso() {
    Core().cancelSignIn();
    setState(() {
      ssoUnlock = null;
      error = null;
    });
  }

  /// Android's Back goes back a step: from two-step login, the new-device
  /// check, single sign-on, or making an account to signing in, and from
  /// adding an account to the one shown, before it leaves the app. Not while
  /// a call is out.
  @override
  Widget build(BuildContext context) => PopScope(
    canPop:
        twoStep == null &&
        newDevice == null &&
        deviceRequest == null &&
        sso == null &&
        ssoUnlock == null &&
        !creating &&
        widget.onCancel == null,
    onPopInvokedWithResult: (popped, _) {
      if (popped || working) return;
      if (deviceRequest != null) {
        // The request is given up, and its key with it.
        deviceSignInCalls.giveUp();
        backToPassword(null);
      } else if (ssoUnlock != null) {
        startOverAfterSso();
      } else if (sso != null) {
        // The single sign-on screen stops a browser it was waiting on.
        setState(() => sso = null);
      } else if (newDevice != null) {
        setState(() {
          newDevice = null;
          error = null;
        });
      } else if (twoStep != null) {
        // The two-step screen stops a security key or Duo it was waiting on.
        setState(() {
          twoStep = null;
          error = null;
        });
      } else if (creating) {
        setState(() {
          creating = false;
          error = null;
          formErrors = const {};
          password.clear();
          confirm.clear();
        });
      } else {
        widget.onCancel?.call();
      }
    },
    child: _screen(context),
  );

  Widget _screen(BuildContext context) {
    final asked = deviceRequest;
    if (asked != null) {
      return DeviceSignInScreen(
        // Each request's screen starts afresh.
        key: ObjectKey(asked),
        server: deviceServer,
        answer: asked,
        onSignedIn: widget.onSignedIn,
        onTwoStep: (offer) => setState(() {
          deviceRequest = null;
          twoStep = offer;
        }),
        onPassword: backToPassword,
      );
    }
    if (ssoUnlock case final account?) {
      return SsoUnlockScreen(
        key: ValueKey(account),
        email: account,
        server: signInTo,
        onSignedIn: widget.onSignedIn,
        onStartOver: startOverAfterSso,
      );
    }
    final held = newDevice;
    if (held != null) {
      return NewDeviceScreen(
        // Each sign-in's check starts afresh.
        key: ObjectKey(held),
        answer: held,
        onSignedIn: widget.onSignedIn,
        onTwoStep: (offer) => setState(() {
          newDevice = null;
          twoStep = offer;
        }),
        onStartOver: () => setState(() => newDevice = null),
      );
    }
    final step = twoStep;
    if (step != null) {
      return TwoStepScreen(
        // Each sign-in's second step starts afresh.
        key: ObjectKey(step),
        offer: step,
        onSignedIn: widget.onSignedIn,
        onNewDevice: (held) => setState(() {
          twoStep = null;
          newDevice = held;
        }),
        onMasterPassword: (answer) => setState(() {
          twoStep = null;
          ssoUnlock = answer['email'] as String? ?? email.text.trim();
        }),
        onStartOver: () => setState(() => twoStep = null),
      );
    }
    if (sso case final chosen?) {
      return SsoScreen(
        // Each choice starts afresh.
        key: ObjectKey(chosen),
        server: signInTo,
        email: email.text.trim(),
        identifier: chosen.identifier,
        mustUse: chosen.mustUse,
        onAnswer: signedIn,
        onBack: () => setState(() => sso = null),
      );
    }
    if (creating) return _createAccount(context);
    return Centered(
      children: [
        heading(
          context,
          widget.adding ? 'Add an account' : 'Sign in to PassBundle',
          managed == null
              ? null
              : 'Your organization\'s server: ${Uri.tryParse(managed!)?.host ?? managed}',
        ),
        if (selfHosted) _serverField(),
        TextField(
          controller: email,
          enabled: !working,
          keyboardType: TextInputType.emailAddress,
          autofillHints: const [AutofillHints.email],
          onChanged: (_) {
            if (emailError != null) setState(() => emailError = null);
          },
          decoration: InputDecoration(
            labelText: 'Email',
            errorText: emailError,
          ),
        ),
        const SizedBox(height: 12),
        SecretCopy(
          child: TextField(
            controller: password,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => signIn(),
            decoration: InputDecoration(
              labelText: 'Master password',
              errorText: error,
              // Room for the longest: a role that needs two-step login set
              // up in the web vault first, with its address.
              errorMaxLines: 6,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        ),
        const SizedBox(height: 16),
        WorkingButton(
          label: 'Sign in',
          // Asking to sign in with a device spins its own button.
          working: working && !startingDevice,
          onPressed: startingDevice ? null : signIn,
        ),
        const SizedBox(height: 4),
        // Instead of the master password: approved on another device where
        // the person is signed in.
        TextButton.icon(
          key: const ValueKey('sign-in-with-device'),
          onPressed: working || gettingHint ? null : signInWithDevice,
          icon: startingDevice
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    semanticsLabel: 'Asking to sign in with a device',
                  ),
                )
              : const Icon(Icons.devices_outlined, size: 20),
          label: const Text('Sign in with a device'),
        ),
        // The organization's sign-in instead (sso.dart).
        TextButton(
          key: const ValueKey('use-sso'),
          onPressed: working ? null : useSso,
          child: const Text('Use single sign-on'),
        ),
        TextButton(
          key: const ValueKey('sign-in-hint'),
          onPressed: working || gettingHint ? null : getHint,
          child: gettingHint
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    semanticsLabel: 'Getting your master password hint',
                  ),
                )
              : const Text('Get your master password hint'),
        ),
        const SizedBox(height: 8),
        if (closedHere)
          // The server takes no new accounts: who to ask, not a form that
          // can only fail. With the link, as tall as "Create account", so
          // nothing moves as the answer comes.
          Padding(
            padding: EdgeInsets.symmetric(
              vertical: onOurs && contactPage != null ? 0 : 12,
            ),
            child: _noNewAccounts('closed'),
          )
        else
          // The other way in, a step quieter than Sign in.
          OutlinedButton(
            onPressed: working
                ? null
                : () => setState(() {
                    creating = true;
                    error = null;
                    emailError = null;
                    refused = null;
                    password.clear();
                    strength = null;
                  }),
            child: const Text('Create account'),
          ),
        // Then the server, and the way back: quieter still.
        if (managed == null) ...[
          const SizedBox(height: 8),
          _quiet(
            selfHosted ? 'Use PassBundle\'s server' : 'Self-hosted?',
            working ? null : switchServer,
          ),
        ],
        if (widget.onCancel != null)
          _quiet(
            widget.backLabel ?? (widget.adding ? 'Cancel' : 'Back to my vault'),
            working ? null : widget.onCancel,
          ),
      ],
    );
  }

  /// A link that isn't the screen's main way on: in the muted color.
  Widget _quiet(String label, VoidCallback? onPressed) => TextButton(
    style: TextButton.styleFrom(foregroundColor: context.colors.muted),
    onPressed: onPressed,
    child: Text(label),
  );

  /// The server someone hosts themselves, with what's wrong with it.
  Widget _serverField() => Column(
    children: [
      TextField(
        key: const ValueKey('server'),
        controller: server,
        focusNode: serverFocus,
        enabled: !working,
        keyboardType: TextInputType.url,
        autocorrect: false,
        // Another address is another server: what was said about the last
        // one goes, and what's known about this one shows.
        onChanged: (_) => setState(() {
          serverError = null;
          refused = null;
          leaveFormIfClosed();
        }),
        decoration: InputDecoration(
          labelText: 'Server',
          hintText: 'vault.example.com',
          errorText: serverError,
          errorMaxLines: 4,
        ),
      ),
      const SizedBox(height: 12),
    ],
  );

  Widget _hideButton() => IconButton(
    tooltip: hidden ? 'Show' : 'Hide',
    icon: Icon(
      hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
    ),
    onPressed: () => setState(() => hidden = !hidden),
  );

  /// Making an account: the email (any address the server takes), a name,
  /// the master password twice, and a hint, on the same server choice as
  /// signing in.
  Widget _createAccount(BuildContext context) => Centered(
    children: [
      heading(
        context,
        'Create a PassBundle account',
        managed == null
            ? null
            : 'Your organization\'s server: ${Uri.tryParse(managed!)?.host ?? managed}',
      ),
      if (selfHosted) _serverField(),
      TextField(
        controller: email,
        enabled: !working,
        keyboardType: TextInputType.emailAddress,
        autofillHints: const [AutofillHints.email],
        onChanged: (_) {
          if (refused != null) setState(() => refused = null);
        },
        decoration: InputDecoration(
          labelText: 'Email',
          errorText: formErrors['email'],
          errorMaxLines: 4,
        ),
      ),
      if (refused case final why?)
        Padding(
          padding: const EdgeInsets.only(left: 14, top: 4),
          child: _noNewAccounts(why, underEmail: true),
        ),
      const SizedBox(height: 12),
      TextField(
        controller: name,
        enabled: !working,
        textCapitalization: TextCapitalization.words,
        autofillHints: const [AutofillHints.name],
        decoration: const InputDecoration(labelText: 'Name (optional)'),
      ),
      const SizedBox(height: 12),
      SecretCopy(
        child: TextField(
          controller: password,
          obscureText: hidden,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          onChanged: (_) => judge(),
          decoration: InputDecoration(
            labelText: 'Master password',
            helperText: 'At least 12 characters',
            errorText: formErrors['password'],
            suffixIcon: _hideButton(),
          ),
        ),
      ),
      if (strength case final judged?)
        PasswordStrength(
          score: (judged['score'] as num?)?.toInt() ?? 0,
          word: judged['word'] as String? ?? 'weak',
        ),
      const SizedBox(height: 12),
      SecretCopy(
        child: TextField(
          controller: confirm,
          obscureText: hidden,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          decoration: InputDecoration(
            labelText: 'Master password again',
            errorText: formErrors['confirm'],
          ),
        ),
      ),
      const SizedBox(height: 12),
      TextField(
        controller: hint,
        enabled: !working,
        onSubmitted: (_) => createAccount(),
        decoration: InputDecoration(
          labelText: 'Hint (optional)',
          helperText: 'Something that reminds you, never the password',
          errorText: formErrors['hint'],
          errorMaxLines: 3,
        ),
      ),
      const SizedBox(height: 12),
      // An invite or referral code, once its link below is picked.
      if (codeOpen) ...[_codeField(), const SizedBox(height: 12)],
      Text(
        'Your master password opens your vault, and only you know it: PassBundle can\'t see it or reset it if you forget it.',
        style: TextStyle(color: context.colors.muted, fontSize: 13),
      ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Create account',
        working: working,
        onPressed: createAccount,
      ),
      const SizedBox(height: 8),
      TextButton(
        onPressed: working
            ? null
            : () => setState(() {
                creating = false;
                error = null;
                formErrors = const {};
                password.clear();
                confirm.clear();
                strength = null;
              }),
        child: const Text('I have an account: sign in'),
      ),
      // An invite or referral code: optional, so a quiet link that opens its
      // field in the form above, as a server of one's own is.
      if (!codeOpen)
        _quiet(
          _haveACode,
          working ? null : () => setState(() => codeOpen = true),
        ),
      if (managed == null)
        _quiet(
          selfHosted ? 'Use PassBundle\'s server' : 'Self-hosted?',
          working ? null : switchServer,
        ),
      // Back to the first screen, which "Create account" was picked on.
      if (widget.backLabel case final back? when widget.onCancel != null)
        _quiet(back, working ? null : widget.onCancel),
    ],
  );

  /// The invite or referral code's field, with what the server said of the
  /// code under it.
  Widget _codeField() {
    final said = codeSaid;
    return TextField(
      key: const ValueKey('sign-up-code'),
      controller: code,
      focusNode: codeFocus,
      enabled: !working,
      autofocus: true,
      autocorrect: false,
      enableSuggestions: false,
      textCapitalization: TextCapitalization.characters,
      // What was said was about what was typed before.
      onChanged: (_) => setState(() {}),
      onSubmitted: (_) => checkCode(),
      decoration: InputDecoration(
        labelText: _codeLabel,
        helperText: said.gives,
        helperMaxLines: 2,
        errorText: said.refused,
        errorMaxLines: 3,
      ),
    );
  }

  /// A server that takes no new accounts ([why] "closed"), or none for the
  /// email just tried ("address"): the web vault's sentence for it. On
  /// PassBundle's server, with its link to the website's contact page; on
  /// anyone else's, the person who runs it is who to ask.
  Widget _noNewAccounts(String why, {bool underEmail = false}) {
    final words = switch ((onOurs, why)) {
      (true, 'address') => _notThatAddress,
      (true, _) => _notOpenYet,
      (false, 'address') => _notThatAddressOwnServer,
      (false, _) => _ownServer,
    };
    final page = onOurs ? contactPage : null;
    final theme = Theme.of(context);
    final small = theme.textTheme.bodySmall;
    return Column(
      key: const ValueKey('no-new-accounts'),
      crossAxisAlignment: underEmail
          ? CrossAxisAlignment.start
          : CrossAxisAlignment.center,
      children: [
        Wrap(
          alignment: underEmail ? WrapAlignment.start : WrapAlignment.center,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              words,
              textAlign: underEmail ? TextAlign.start : TextAlign.center,
              style: underEmail
                  ? small?.copyWith(color: theme.colorScheme.error)
                  : null,
            ),
            if (page != null)
              // Next to the sentence, as a link in it; under the email, at
              // the sentence's size.
              TextButton(
                key: const ValueKey('ask-for-account'),
                onPressed: working ? null : () => askForOne(page),
                style: underEmail
                    ? TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                        minimumSize: const Size(0, 32),
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                        textStyle: small?.copyWith(fontWeight: FontWeight.w600),
                      )
                    : TextButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                      ),
                child: const Text(_askForOne),
              ),
          ],
        ),
        if (page != null && couldntOpen)
          Text(
            'Couldn\'t open $page.',
            textAlign: underEmail ? TextAlign.start : TextAlign.center,
            style: TextStyle(color: context.colors.muted, fontSize: 13),
          ),
      ],
    );
  }
}

/// How strong a new master password is, as it's typed: four bars and a
/// word, by zxcvbn in the core (the measure the web vault's and Health's
/// is): weak in red, good in amber, strong in green, as an item's password
/// line says it.
class PasswordStrength extends StatelessWidget {
  const PasswordStrength({super.key, required this.score, required this.word});

  /// zxcvbn's score, 0 to 4.
  final int score;

  /// "weak", "good", or "strong".
  final String word;

  @override
  Widget build(BuildContext context) {
    final c = context.colors;
    final scheme = Theme.of(context).colorScheme;
    final tone = switch (word) {
      'strong' => scheme.primary,
      'good' => ItemKind.note.color(Theme.of(context).brightness),
      _ => scheme.error,
    };
    final bars = score.clamp(1, 4);
    final said = '${word[0].toUpperCase()}${word.substring(1)}';
    return Semantics(
      label: 'Master password strength: $word',
      excludeSemantics: true,
      child: Padding(
        key: const ValueKey('password-strength'),
        padding: const EdgeInsets.fromLTRB(4, 8, 4, 0),
        child: Row(
          children: [
            for (var i = 0; i < 4; i++) ...[
              if (i > 0) const SizedBox(width: 4),
              Expanded(
                child: Container(
                  height: 4,
                  decoration: BoxDecoration(
                    color: i < bars ? tone : c.line,
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
              ),
            ],
            const SizedBox(width: 10),
            Text(
              said,
              style: TextStyle(
                color: tone,
                fontSize: 12,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class UnlockScreen extends StatefulWidget {
  const UnlockScreen({
    super.key,
    required this.email,
    required this.server,
    required this.onUnlocked,
    required this.onSignOut,
    this.menu,
    this.promptBiometric = false,
    this.onPrompted,
  });

  final String email;
  final String server;

  /// On a phone, as the app opens or comes back to the front locked: ask
  /// for the biometric by itself, once ([onPrompted] says it was), rather
  /// than bringing up the keyboard. Not after the person pressed Lock.
  final bool promptBiometric;
  final VoidCallback? onPrompted;

  /// The accounts signed in here: with more than one, switching to another
  /// (it stays as it is; this one stays locked).
  final AccountsMenu? menu;

  /// How long the master password took to unlock, in milliseconds, or null
  /// when biometrics unlocked it.
  final ValueChanged<int?> onUnlocked;
  final VoidCallback onSignOut;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final password = TextEditingController(
    text: _measuring ? (testSetting('PB_MEASURE_PASSWORD') ?? '') : '',
  );
  final passwordFocus = FocusNode();
  final pin = TextEditingController();
  final pinFocus = FocusNode();
  String? error;
  bool working = false;
  bool hidden = true;

  /// "Windows Hello" or "Touch ID" when this account can unlock with it here.
  String? method;

  /// Whether biometrics' status is known yet ([method] is set if they're on).
  bool biometricKnown = false;

  /// The account has a PIN here, and the screen shows its field rather than
  /// the master password's ([usingPin]), until the person asks for that.
  bool pinOn = false;
  bool usingPin = false;

  /// The prompt asked for by itself is up ([promptIfAsked]).
  bool prompting = false;

  /// Asking the server for the hint: its link spins meanwhile.
  bool gettingHint = false;

  @override
  void initState() {
    super.initState();
    if (_measuring) {
      WidgetsBinding.instance.addPostFrameCallback((_) => unlock());
    } else {
      Core.biometricStatus().then((status) {
        if (!mounted) return;
        final setUp = status['status'] == 'setUp';
        biometricKnown = true;
        if (setUp) setState(() => method = status['method'] as String);
        // On a phone the field waited for this, so the keyboard doesn't come
        // up under the biometric prompt.
        if (setUp) {
          promptIfAsked();
        } else if (isPhone) {
          focusField();
        }
      });
      Core.pinStatus().then((status) {
        if (!mounted || status['status'] != 'on') return;
        // The PIN's field, unless the person is already typing their
        // master password (or unlocking): then only the way to it.
        final switching = !working && password.text.isEmpty;
        setState(() {
          pinOn = true;
          if (switching) usingPin = true;
        });
        // On a phone, not under a biometric prompt to come.
        if (switching && (!isPhone || (biometricKnown && method == null))) {
          focusField();
        }
      });
    }
  }

  /// The field shown, once it's drawn: the PIN's or the master password's.
  void focusField() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) (usingPin ? pinFocus : passwordFocus).requestFocus();
    });
  }

  /// The PIN's field, or the master password's.
  void usePin(bool on) {
    setState(() {
      usingPin = on;
      error = null;
      pin.clear();
    });
    focusField();
  }

  @override
  void didUpdateWidget(UnlockScreen old) {
    super.didUpdateWidget(old);
    // Back to the front, locked, with this screen already showing: once
    // it's drawn again.
    if (widget.promptBiometric && !old.promptBiometric) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) promptIfAsked();
      });
    }
  }

  @override
  void dispose() {
    passwordFocus.dispose();
    pin.clear();
    pinFocus.dispose();
    super.dispose();
  }

  /// The phone's own prompt, or the Mac's Touch ID, by itself, when the app
  /// asks for it (it opened or came back locked): once. Cancelling it leaves
  /// the master password.
  void promptIfAsked() {
    if (!ownBiometrics ||
        !widget.promptBiometric ||
        method == null ||
        working ||
        prompting) {
      return;
    }
    prompting = true;
    widget.onPrompted?.call();
    unlockWithBiometric(byItself: true).whenComplete(() => prompting = false);
  }

  /// The master password hint, from the account's server: emailed to the
  /// account's email, or shown here when the server is set to show it.
  Future<void> getHint() async {
    setState(() => gettingHint = true);
    final answer = await whileBusy(Core.passwordHint);
    if (!mounted) return;
    setState(() => gettingHint = false);
    final hint = answer.body['hint'] as String?;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          answer.ok ? 'Master password hint' : 'Couldn\'t get your hint',
        ),
        content: Text(
          !answer.ok
              ? answer.error ?? 'Try again in a moment.'
              : hint != null
              ? 'Your hint: $hint'
              : 'If your account has a hint, your server emailed it to ${widget.email}.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  /// Unlocks with the phone's biometrics, the Mac's Touch ID, or the
  /// desktop agent's Windows Hello. Asked
  /// for [byItself] (the app opened or came back locked), the field stays
  /// as it is meanwhile, and a cancel brings up the keyboard for the master
  /// password instead.
  Future<void> unlockWithBiometric({bool byItself = false}) async {
    setState(() {
      if (!byItself) working = true;
      error = null;
    });
    final answer = await whileBusy(Core.unlockWithBiometric);
    if (!mounted) return;
    if (answer.ok && answer.body['unlocked'] == true) {
      widget.onUnlocked(null);
      return;
    }
    setState(() {
      working = false;
      error = answer.ok ? null : answer.error;
      // An out-of-date setup was turned off: the master password, then turn it on again.
      if (!answer.ok) method = null;
    });
    if (byItself) focusField();
  }

  /// Unlocks with the account's PIN. A wrong one says how many tries are
  /// left; once there's no PIN to try (the fifth wrong try turned it off,
  /// or it was out of date), the master password's field shows, with why.
  Future<void> unlockWithPin() async {
    final typed = pin.text;
    pin.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.unlockWithPin(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked(null);
      return;
    }
    setState(() {
      working = false;
      error = answer.error;
      if (answer.body['pinOn'] == false) pinOn = usingPin = false;
    });
    focusField();
  }

  Future<void> unlock() async {
    final typed = password.text;
    password.clear();
    setState(() {
      working = true;
      error = null;
    });
    final answer = await whileBusy(() => Core.unlock(typed));
    if (!mounted) return;
    if (answer.ok) {
      widget.onUnlocked((answer.body['ms'] as num).toInt());
    } else {
      setState(() {
        working = false;
        error = answer.error;
      });
    }
  }

  @override
  Widget build(BuildContext context) => Centered(
    children: [
      // The account, and under it the server it's on.
      heading(
        context,
        'Unlock PassBundle',
        widget.email,
        detail: Uri.tryParse(widget.server)?.host ?? widget.server,
      ),
      if (usingPin)
        SecretCopy(
          child: TextField(
            key: const ValueKey('unlock-pin'),
            controller: pin,
            focusNode: pinFocus,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            autofocus: !isPhone,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => unlockWithPin(),
            decoration: InputDecoration(
              labelText: 'PIN',
              errorText: error,
              errorMaxLines: 3,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        )
      else
        SecretCopy(
          child: TextField(
            controller: password,
            focusNode: passwordFocus,
            obscureText: hidden,
            contextMenuBuilder: SecretCopy.menu,
            // On a phone, once it's known there's no biometric prompt to come.
            autofocus: !isPhone,
            enabled: !working,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            onSubmitted: (_) => unlock(),
            decoration: InputDecoration(
              labelText: 'Master password',
              errorText: error,
              // Room for why a PIN was turned off, and what to do, in full.
              errorMaxLines: 3,
              suffixIcon: IconButton(
                tooltip: hidden ? 'Show' : 'Hide',
                icon: Icon(
                  hidden
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => hidden = !hidden),
              ),
            ),
          ),
        ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Unlock',
        working: working,
        onPressed: usingPin ? unlockWithPin : unlock,
      ),
      if (pinOn)
        TextButton(
          key: const ValueKey('pin-or-password'),
          onPressed: working ? null : () => usePin(!usingPin),
          child: Text(
            usingPin
                ? 'Use your master password instead'
                : 'Use your PIN instead',
          ),
        ),
      if (method != null) ...[
        const SizedBox(height: 10),
        OutlinedButton.icon(
          // As tall as Unlock above it.
          style: OutlinedButton.styleFrom(minimumSize: const Size(64, 48)),
          onPressed: working ? null : unlockWithBiometric,
          // Face ID (or a phone's face unlock) by its face, as the offer
          // to turn it on shows it; a fingerprint otherwise.
          icon: Icon(
            method!.toLowerCase().contains('face')
                ? Icons.face_unlock_outlined
                : Icons.fingerprint_rounded,
          ),
          label: Text('Unlock with $method'),
        ),
      ],
      // First run, or a while away: the hint the account was made with.
      if (!usingPin)
        TextButton(
          key: const ValueKey('password-hint'),
          onPressed: working || gettingHint ? null : getHint,
          child: gettingHint
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    semanticsLabel: 'Getting your master password hint',
                  ),
                )
              : const Text('Get your master password hint'),
        ),
      // The others: a phone's sheet, or a dialog over a computer's screen,
      // without Sign out (the screen's own is below).
      if (widget.menu case final menu? when menu.several)
        TextButton(
          onPressed: working
              ? null
              : () => isPhone
                    ? showAccounts(context, menu, signOut: false)
                    : showAccountsDialog(context, menu),
          child: const Text('Switch account'),
        ),
      TextButton(
        onPressed: working
            ? null
            : () async {
                final sure = await askToSignOut(
                  context,
                  method: method,
                  email: widget.email,
                  others: widget.menu?.several ?? false,
                );
                if (sure) widget.onSignOut();
              },
        child: const Text('Sign out'),
      ),
    ],
  );
}
