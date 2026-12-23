// Getting back into a personal account from this device, by its server and
// email (DESIGN.md in the meta repo, "Getting back into a personal
// account": "The recovery code (D47.1)", "Using it", steps 1 to 8, "Waits",
// "Notices and Cancel", "A lost second step (D47.4)", "A server that sends
// no email (R5, decided)", and "Settled in the web build"; the core's side is
// core/src/getting_back.rs). Only the design's first part: "Forgot your
// master password?" offers only "Use my recovery code", and the wait offers
// no helper. The path, a page at a time: the email and the server, the 12
// words (read by the core, each refusal its own sentence, nothing sent until
// they check out; the field never keeps them), the second step where the
// account has one that counts (two_step.dart's screen, with "I lost my
// second step too" where the server allows it), the email's code (none on a
// server that sends no email), and the wait, which says when the vault opens
// in this device's time and asks how the request stands every minute while
// it's on screen. Once it's over, the words again open the vault, then a new
// master password (the rules, the organization's policy, and the leaked
// passwords' check, in the core's words) and a new recovery code
// (recovery_sheet.dart), and the finish signs this device in; a new sheet
// the server never took says so (the web build's review, RW-R1). A lost
// second step's request (lost_second_step.dart) shares the email's code and
// the wait, and ends with the master password typed again. Leaving with
// steps or the opened vault in memory drops them (`recoveryLeave`, RW-R5);
// what the core keeps on this device stays, for coming back ("Go to it").
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core.dart';
import 'master_password.dart';
import 'recovery_sheet.dart';
import 'secret_copy.dart';
import 'sign_in.dart' show PasswordStrength;
import 'theme.dart';
import 'two_step.dart';
import 'widgets.dart';

/// What the core does for getting back in (core.dart). Tests stand in for
/// some of it.
class GettingBackCalls {
  const GettingBackCalls();

  /// What the server says about getting back in: `sendsEmail` and
  /// `newDeviceCheck`.
  Future<Answer> config(String server) => Core.serverRecoveryConfig(server);

  /// The words and the first step: the stage it got to.
  Future<Answer> start(String server, String email, String words) =>
      Core.recoveryStart(server, email, words, false);

  /// The second step, with an authenticator app's code.
  Future<Answer> secondStep(int provider, String code) =>
      Core.recoverySecondStep(provider, code);

  /// The security key's check, prepared: `ok`, or the stage instead.
  Future<Answer> keyRequest() => Core.recoveryKeyRequest();

  /// The security key asked, and its answer sent: the next stage.
  Future<Answer> keyAnswer(String pin, bool lastTry) =>
      Core.recoveryKeyAnswer(pin, lastTry);

  /// "I lost my second step too": the next stage.
  Future<Answer> lostSecondStepToo() => Core.recoveryLostSecondStep();

  /// The email's code, or "" for another: the next stage, or a sign-in.
  Future<Answer> emailCode(String code) => Core.recoveryEmailCode(code);

  /// The request kept here for this server and email (`kept`, or null).
  Future<Answer> kept(String server, String email) =>
      Core.recoveryKept(server, email);

  /// Every request kept here (`kept`, a list).
  Future<Answer> keptAll() => Core.recoveryKeptAll();

  /// How the kept request stands, as its server says.
  Future<Answer> status(String server, String email) =>
      Core.recoveryStatus(server, email);

  /// Start again: the kept request forgotten here.
  Future<Answer> forget(String server, String email) =>
      Core.recoveryForget(server, email);

  /// The words again after the wait: the wait, or `opened`.
  Future<Answer> release(String server, String email, String words) =>
      Core.recoveryRelease(server, email, words);

  /// The new master password, checked and kept for the finish.
  Future<Answer> newPassword(String password) =>
      Core.recoveryNewPassword(password);

  /// The new recovery code's words.
  Future<Answer> newSheet() => Core.recoveryNewSheet();

  /// The finish: a sign-in, or what the screens say.
  Future<Answer> finish() => Core.recoveryFinish();

  /// Everything of getting back in that's in memory, dropped.
  Future<Answer> leave() => Core.recoveryLeave();

  /// "I lost my second step", on the password sign-in's second step.
  Future<Answer> lostStart() => Core.lostSecondStepStart();

  /// A lost second step's sign-in after its wait.
  Future<Answer> lostFinish(String server, String email, String password) =>
      Core.lostSecondStepFinish(server, email, password);
}

/// Tests only: getting back in's calls, in place of the core's. Null is the
/// core's.
@visibleForTesting
GettingBackCalls? debugGettingBack;

/// The calls the screens use.
GettingBackCalls get gettingBackCalls =>
    debugGettingBack ?? const GettingBackCalls();

/// The recovery code's second step on [TwoStepScreen]: an authenticator
/// app's code, or a security key's answer (its check prepared afresh where
/// the last was tried or is old), and "I lost my second step too". Nothing
/// is remembered.
class RecoverySecondStepCalls extends TwoStepCalls {
  const RecoverySecondStepCalls();

  @override
  Future<Answer> finish(Method method, String code, bool remember) =>
      gettingBackCalls.secondStep(method.provider, code);

  @override
  Future<Answer> securityKey(bool remember) => _key('', false);

  @override
  Future<Answer> securityKeyWithPin(String pin, bool remember, bool lastTry) =>
      _key(pin, lastTry);

  @override
  Future<Answer> lostSecondStepToo() => gettingBackCalls.lostSecondStepToo();

  static Future<Answer> _key(String pin, bool lastTry) async {
    final asked = await gettingBackCalls.keyRequest();
    if (!asked.ok || asked.body['stage'] is String) return asked;
    return gettingBackCalls.keyAnswer(pin, lastTry);
  }
}

// The screens' sentences, word for word: the design's, and the web build's
// where it gives none (passbundle-clients, brand/messages.en.json, the keys
// starting keykeeperRecovery and keykeeperForgot).
const forgotTitle = 'Forgot your master password?';
const useMyCode = 'Use my recovery code';
const wordsLabel = 'Your 12-word recovery code';
const emailCodeSent = 'Enter the code we sent to your email.';
const emailCodeLabel = 'Code from the email';
const sentAnotherLine = 'We sent another code.';
const endsTwoStepLine =
    'When it opens, two-step login is turned off. Set it up again after.';
const notKeptLine =
    "This device can't keep your request if PassBundle closes. Keep PassBundle open until then.";
const waitOver = 'Your wait is over.';
const wordsAgain =
    "Enter your 12 words again to open your vault. This device didn't keep them.";
const passwordAgain = 'Enter your master password to sign in.';
const newSheetNotSaved =
    "The recovery code you just wrote down wasn't saved. Your old one still works: keep it.";

/// After a finish refused because it was canceled: a new recovery code, or
/// turning the code off, on another device cancels too, and then the old
/// sheet is gone as well (the review, RA-R2).
const newSheetNotSavedCanceled =
    "The recovery code you just wrote down wasn't saved. If a new recovery code was made or the code was turned off on another device, your old one doesn't work either.";

/// After a refusal because Strict is on now, which deleted the old code
/// too (the review, RA-R2).
const neitherCodeWorks =
    "Neither recovery code works now: not the one you just wrote down, and not your old one.";
const newSheetMaybeSaved =
    "PassBundle couldn't tell whether your new recovery code was saved. Keep both sheets until you can sign in.";
const passwordSet = 'Your new master password is set. Sign in with it.';
const _emailFirst = "Type your account's email first.";
const _ended = 'This request has ended. Start again.';

/// The waiting page's sentence, with when the vault opens ([waitEnds]). On a
/// server that sends no email only the devices were told, so that's all it
/// says ("A server that sends no email (R5)").
String vaultOpens(String when, {bool sendsEmail = true}) => sendsEmail
    ? "Your vault opens on this device on $when. We've told your email and your devices; if this wasn't you, any of them can cancel it."
    : "Your vault opens on this device on $when. We've told your devices; if this wasn't you, any of them can cancel it.";

/// The sign-in screen's line for a request kept here, with when it ends.
String gettingBackIn(String when) =>
    "You're getting back into this account. Your vault opens on $when.";

const _months = [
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

/// A day as the screens say it: "December 18", in this device's time zone,
/// with the year only when it isn't this one. When a recovery code was made,
/// and when a lower wait takes effect (getting_back_in.dart); [waitEnds]
/// adds the time.
String recoveryDate(DateTime at) {
  final local = at.toLocal();
  final year = local.year == DateTime.now().year ? '' : ', ${local.year}';
  return '${_months[local.month - 1]} ${local.day}$year';
}

/// When a request's wait ends, as the screens say it: "December 18 at
/// 10:41", in this device's time zone, the time in its 12- or 24-hour form
/// (MediaQuery's `alwaysUse24HourFormat`), without seconds, and the year
/// only when it isn't this one.
String waitEnds(BuildContext context, DateTime at) {
  final time = TimeOfDay.fromDateTime(at.toLocal()).format(context);
  return '${recoveryDate(at)} at $time';
}

/// A date the core or the server gave, or null.
DateTime? _date(Object? iso) => iso is String ? DateTime.tryParse(iso) : null;

/// A request this device keeps, offered on the sign-in screen and the
/// first screen so nobody starts again ("Using it", step 5): "You're
/// getting back into this account. Your vault opens on December 18 at
/// 10:41.", or once the wait is over, "Your wait is over.", with "Go to it".
/// [account] names it where the screen doesn't (its email, and its server
/// where that isn't the one shown). One with no end yet (still at its
/// email's code) isn't offered: going on from there takes the steps the
/// core keeps in memory only, which don't outlive the app.
class KeptRequestLine extends StatelessWidget {
  const KeptRequestLine({
    super.key,
    required this.kept,
    required this.onGo,
    this.account,
  });

  /// The request as the core keeps it (`endsAt`, `kind`, ...).
  final Map<String, dynamic> kept;
  final String? account;
  final VoidCallback onGo;

  /// Whether a kept request is one to offer: its wait has an end.
  static bool offered(Map<String, dynamic>? kept) =>
      kept != null && _date(kept['endsAt']) != null;

  @override
  Widget build(BuildContext context) {
    final ends = _date(kept['endsAt']);
    if (ends == null) return const SizedBox.shrink();
    final c = context.colors;
    final over = !DateTime.now().isBefore(ends);
    // A Material of its own, so Go to it's ink shows on its color.
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Material(
        color: c.well,
        shape: RoundedRectangleBorder(
          side: BorderSide(color: c.wellEdge),
          borderRadius: BorderRadius.circular(10),
        ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 12, 8, 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (account case final who?)
                Text(who, style: const TextStyle(fontWeight: FontWeight.w600)),
              Text(over ? waitOver : gettingBackIn(waitEnds(context, ends))),
              Align(
                alignment: Alignment.centerRight,
                child: TextButton(
                  onPressed: onGo,
                  child: const Text('Go to it'),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The pages of getting back in, by what they're for
/// ([GettingBackScreenState.page]).
enum GettingBackPage {
  /// "Forgot your master password?": the email, the server, and "Use my
  /// recovery code".
  forgot,

  /// The 12 words, the first time.
  words,

  /// The second step that counts here (two_step.dart).
  secondStep,

  /// The email's code.
  email,

  /// The wait, and once it's over, Continue.
  waiting,

  /// The words again, after the wait, to open the vault.
  wordsAgain,

  /// A new master password.
  newPassword,

  /// A new recovery code's sheet and its two words (recovery_sheet.dart).
  sheet,

  /// The finish refused: what wasn't saved, and Try again.
  refused,

  /// Saved, but this device isn't signed in: how to sign in next.
  saved,

  /// The request is over (canceled, or ended): Start again.
  ended,

  /// A lost second step's end: the master password again.
  password,
}

/// Getting back into the account at [server] with [email], on this device:
/// from "Forgot your master password?" to a sign-in ([onSignedIn]), or the
/// way back ([onLeave]).
class GettingBackScreen extends StatefulWidget {
  const GettingBackScreen({
    super.key,
    required this.server,
    required this.email,
    required this.onSignedIn,
    required this.onLeave,
    this.fixed = false,
    this.resume = false,
    this.stage,
  });

  /// The server, as the sign-in screen is set to it, or the locked
  /// account's.
  final String server;

  /// The email, as typed on the sign-in screen (the first page can change
  /// it), or the locked account's ([fixed]).
  final String email;

  /// For the account on this device's lock screen: its email stays as it
  /// is, and nothing of it is signed out.
  final bool fixed;

  /// "Go to it": opens on the wait of the request this device keeps.
  final bool resume;

  /// Opens on this stage of a request: a lost second step's email code
  /// (lost_second_step.dart).
  final Map<String, dynamic>? stage;

  /// Signed in at the end, as a sign-in answers (`Core.signIn`), with
  /// whether the request turned two-step login off and what the server
  /// says about getting back in (for setting up a second step again).
  final void Function(
    Answer answer, {
    required bool endsTwoStep,
    Map<String, dynamic>? config,
  })
  onSignedIn;

  /// Back to where it came from, with the email as it is now.
  final ValueChanged<String> onLeave;

  @override
  State<GettingBackScreen> createState() => GettingBackScreenState();
}

class GettingBackScreenState extends State<GettingBackScreen> {
  GettingBackCalls get calls => gettingBackCalls;

  late final email = TextEditingController(text: widget.email);
  String get account => email.text.trim();

  /// The words, as they're typed: emptied as the core gets them.
  final words = TextEditingController();
  final code = TextEditingController();
  final password = TextEditingController();
  final confirm = TextEditingController();
  final sheetPage = GlobalKey<RecoverySheetPageState>();

  late GettingBackPage page = widget.stage != null
      ? GettingBackPage.email
      : widget.resume
      ? GettingBackPage.waiting
      : GettingBackPage.forgot;

  bool working = false;
  bool hidden = true;
  String? error;

  /// Under the email, the new master password, and its second field.
  String? emailError, passwordError, confirmError;

  /// How strong the new master password is, as it's typed.
  Map<String, dynamic>? strength;

  /// The core holds this screen's steps or its opened vault in memory (the
  /// proof, the second step's offer, the finishing screens' keys): leaving
  /// lets go of them.
  bool held = false;

  /// What the server says about getting back in (`sendsEmail`,
  /// `newDeviceCheck`), once it's said.
  Map<String, dynamic>? config;

  /// The request kept here for this server and email, on the first page.
  Map<String, dynamic>? kept;
  int keptAsks = 0;

  /// The second step's offer: the core's `secondStep` stage.
  Map<String, dynamic>? offer;

  /// The email's code: where it went, and whether another was sent.
  String? emailTo;
  bool sentAnother = false;

  /// The request: its kind ("code" or "second-step"), its end, whether it
  /// ends with two-step login off, and whether this device keeps it if
  /// PassBundle closes.
  String kind = 'code';
  DateTime? endsAt;
  bool endsTwoStep = false, keptHere = true;

  /// Past its end, by the server's clock.
  bool over = false;

  /// The server's clock less this device's, from its last answer.
  Duration skew = Duration.zero;

  /// The minute's poll and the end's own timer, while the wait is on screen
  /// and the app is in front.
  Timer? poller, ender;
  late final AppLifecycleListener lifecycle;

  /// The new recovery code's words, from the core's sheet, while the
  /// finishing screens are open: Back to the master password and Continue
  /// shows the same sheet.
  List<String>? newWords;

  /// What the last page says: a refusal, a save, an end.
  String? said;

  /// The finish was refused and the request is over.
  bool finishEnded = false;

  /// A finish got no answer: the server may have saved the new sheet, so a
  /// later refusal can't say it wasn't saved.
  bool maybeSaved = false;

  @override
  void initState() {
    super.initState();
    lifecycle = AppLifecycleListener(
      onHide: stopPolling,
      onShow: () {
        if (page == GettingBackPage.waiting) startPolling();
      },
    );
    askConfig();
    if (widget.stage case final stage?) {
      // A lost second step's: its steps are in memory. Its page once the
      // first frame is up.
      held = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) took(stage);
      });
    } else if (widget.resume) {
      resume();
    } else {
      askKept();
    }
  }

  @override
  void dispose() {
    stopPolling();
    lifecycle.dispose();
    words.clear();
    code.clear();
    password.clear();
    confirm.clear();
    newWords = null;
    if (held) calls.leave();
    email.dispose();
    words.dispose();
    code.dispose();
    password.dispose();
    confirm.dispose();
    super.dispose();
  }

  /// What the server says about getting back in; on the first page, why
  /// it can't be asked.
  Future<void> askConfig() async {
    final answer = await calls.config(widget.server);
    if (!mounted) return;
    setState(() {
      if (answer.ok) config = answer.body;
      if (!answer.ok && page == GettingBackPage.forgot) error = answer.error;
    });
  }

  /// The request kept for the email typed, for its line on the first page.
  Future<void> askKept() async {
    final asked = ++keptAsks;
    final address = account;
    if (!address.contains('@')) {
      if (kept != null) setState(() => kept = null);
      return;
    }
    final answer = await calls.kept(widget.server, address);
    if (!mounted || asked != keptAsks) return;
    setState(
      () => kept = answer.ok
          ? answer.body['kept'] as Map<String, dynamic>?
          : null,
    );
  }

  /// "Go to it": the kept request's wait, as this device keeps it.
  Future<void> resume() async {
    final answer = await calls.kept(widget.server, account);
    if (!mounted) return;
    final found = answer.ok
        ? answer.body['kept'] as Map<String, dynamic>?
        : null;
    if (KeptRequestLine.offered(found)) {
      enterWaiting(found!);
    } else {
      // Nothing kept here: the core says so.
      final asked = await calls.status(widget.server, account);
      if (mounted) end(asked.error ?? _ended);
    }
  }

  /// Runs one of the page's calls, with its button spinning and what was
  /// said before gone.
  Future<void> run(Future<void> Function() call) async {
    if (working) return;
    setState(() {
      working = true;
      error = null;
      passwordError = null;
      confirmError = null;
    });
    try {
      await call();
    } finally {
      if (mounted) setState(() => working = false);
    }
  }

  /// Where a step got to: the core's stage, as its page shows it.
  void took(Map<String, dynamic> stage) {
    switch (stage['stage']) {
      case 'secondStep':
        setState(() {
          held = true;
          offer = stage;
          page = GettingBackPage.secondStep;
        });
      case 'email':
        setState(() {
          held = true;
          kind = stage['kind'] as String? ?? kind;
          emailTo = stage['emailTo'] as String? ?? emailTo;
          if (stage['keptHere'] is bool) keptHere = stage['keptHere'] as bool;
          error = null;
          page = GettingBackPage.email;
        });
      case 'waiting':
        // The core lets go of the steps once the wait starts.
        held = false;
        enterWaiting(stage);
      case 'opened':
        setState(() {
          held = true;
          page = GettingBackPage.newPassword;
        });
    }
  }

  /// The wait of [request], a waiting stage or what's kept here.
  void enterWaiting(Map<String, dynamic> request) {
    kind = request['kind'] as String? ?? kind;
    endsAt = _date(request['endsAt']) ?? endsAt;
    endsTwoStep = request['endsTwoStep'] == true;
    if (request['keptHere'] is bool) keptHere = request['keptHere'] as bool;
    showWaiting();
  }

  /// The waiting page, as the request was last heard of.
  void showWaiting() {
    setState(() {
      page = GettingBackPage.waiting;
      over = false;
      error = null;
    });
    checkWait();
    startPolling();
  }

  /// How the request stands, now and every 60 seconds, while the wait is on
  /// screen; the app in the background asks nothing, and asks at once when
  /// it's back.
  void startPolling() {
    stopPolling();
    poller = Timer.periodic(const Duration(seconds: 60), (_) => poll());
    poll();
  }

  /// No more asking, until the wait is on screen again.
  void stopPolling() {
    poller?.cancel();
    poller = null;
    ender?.cancel();
    ender = null;
  }

  /// How the request stands, as its server says: canceled or ended ends
  /// it here; its end, by the server's clock, says whether the wait is over.
  Future<void> poll() async {
    if (page != GettingBackPage.waiting) return;
    final answer = await calls.status(widget.server, account);
    if (!mounted || page != GettingBackPage.waiting) return;
    if (answer.ok) {
      if (_date(answer.body['serverDate']) case final now?) {
        skew = now.difference(DateTime.now());
      }
      if (answer.body['message'] case final String message) {
        // Canceled or ended: the core has forgotten it.
        end(message);
        return;
      }
      // The server's end is the one that counts: it moves later only for
      // time the server was down ("Waits").
      if (_date(answer.body['endsAt']) case final ends?) endsAt = ends;
      checkWait();
      return;
    }
    // One the server no longer has is forgotten here: it's over. Anything
    // else (offline, too many asks) is asked again next time.
    if (await isOver() && page == GettingBackPage.waiting) {
      end(answer.error ?? _ended);
    }
  }

  /// Whether the request is gone from this device: the core forgot it
  /// because it's over.
  Future<bool> isOver() async {
    final still = await calls.kept(widget.server, account);
    return mounted && still.ok && still.body['kept'] == null;
  }

  /// Once the end has passed, by the server's clock, the wait is over; till
  /// then, a timer for it.
  void checkWait() {
    final ends = endsAt;
    if (!mounted || page != GettingBackPage.waiting || ends == null) return;
    final left = ends.difference(DateTime.now().add(skew));
    if (left <= Duration.zero) {
      ender?.cancel();
      ender = null;
      if (!over) setState(() => over = true);
    } else {
      if (over) setState(() => over = false);
      ender?.cancel();
      ender = Timer(left, checkWait);
    }
  }

  /// The request is over: the server's sentence, with Start again.
  void end(String message) {
    stopPolling();
    setState(() {
      held = false;
      newWords = null;
      said = message;
      page = GettingBackPage.ended;
    });
  }

  /// Start again: the request forgotten here; the recovery code's from its
  /// first page, a lost second step's from signing in.
  Future<void> startAgain() async {
    await calls.forget(widget.server, account);
    if (!mounted) return;
    if (kind == 'second-step') {
      widget.onLeave(account);
      return;
    }
    setState(() {
      kind = 'code';
      endsAt = null;
      maybeSaved = false;
      said = null;
      error = null;
      page = GettingBackPage.forgot;
    });
    askKept();
  }

  /// Out of getting back in: what's in memory goes first.
  Future<void> leave() async {
    stopPolling();
    if (held) {
      held = false;
      await calls.leave();
    }
    newWords = null;
    if (mounted) widget.onLeave(account);
  }

  /// Drops what's in memory and shows [to]: Back from the steps, and from
  /// the finishing screens (RW-R5).
  void dropTo(GettingBackPage to) {
    if (held) {
      held = false;
      calls.leave();
    }
    newWords = null;
    password.clear();
    confirm.clear();
    words.clear();
    code.clear();
    if (to == GettingBackPage.waiting) {
      showWaiting();
    } else {
      setState(() {
        error = null;
        page = to;
      });
    }
  }

  /// Back, as a page's own or Android's: a page back, or out.
  void back() {
    if (working) return;
    switch (page) {
      case GettingBackPage.forgot ||
          GettingBackPage.waiting ||
          GettingBackPage.saved ||
          GettingBackPage.ended:
        leave();
      case GettingBackPage.words:
        dropTo(GettingBackPage.forgot);
      case GettingBackPage.secondStep:
        dropTo(GettingBackPage.words);
      case GettingBackPage.email:
        if (kind == 'second-step') {
          leave();
        } else {
          dropTo(GettingBackPage.words);
        }
      case GettingBackPage.wordsAgain || GettingBackPage.password:
        words.clear();
        password.clear();
        showWaiting();
      case GettingBackPage.newPassword:
        dropTo(GettingBackPage.waiting);
      case GettingBackPage.refused:
        if (finishEnded) {
          leave();
        } else {
          dropTo(GettingBackPage.waiting);
        }
      case GettingBackPage.sheet:
        sheetPage.currentState?.back();
    }
  }

  /// "Use my recovery code": the words next, for the email typed.
  void useCode() {
    if (account.isEmpty) {
      setState(() => emailError = _emailFirst);
      return;
    }
    setState(() {
      emailError = null;
      error = null;
      page = GettingBackPage.words;
    });
  }

  /// The words, to the core: it reads them, then sends the first step.
  Future<void> startWithWords() => run(() async {
    final typed = words.text;
    words.clear();
    final answer = await whileBusy(
      () => calls.start(widget.server, account, typed),
    );
    if (!mounted) return;
    if (answer.ok) {
      took(answer.body);
    } else {
      error = answer.error;
    }
  });

  /// The email's code, or "" for another.
  Future<void> sendCode({bool another = false}) => run(() async {
    final typed = another ? '' : code.text;
    code.clear();
    sentAnother = false;
    final answer = await whileBusy(() => calls.emailCode(typed));
    if (!mounted) return;
    if (!answer.ok) {
      error = answer.error;
      return;
    }
    if (answer.body['stage'] is String) {
      took(answer.body);
      if (another && answer.body['stage'] == 'email') sentAnother = true;
    } else {
      // A lost second step on an account without two-step login: signed in.
      held = false;
      widget.onSignedIn(answer, endsTwoStep: false, config: config);
    }
  });

  /// Continue, once the wait is over: the words again, or for a lost second
  /// step, the master password.
  void continueAfterWait() {
    stopPolling();
    setState(() {
      error = null;
      page = kind == 'second-step'
          ? GettingBackPage.password
          : GettingBackPage.wordsAgain;
    });
  }

  /// A refusal after the wait: one that ended the request ends it here.
  Future<void> refusedAfterWait(Answer answer) async {
    if (await isOver()) {
      end(answer.error ?? _ended);
    } else if (mounted) {
      setState(() => error = answer.error);
    }
  }

  /// The words again: the vault opens, or the wait isn't over yet.
  Future<void> release() => run(() async {
    final typed = words.text;
    words.clear();
    final answer = await whileBusy(
      () => calls.release(widget.server, account, typed),
    );
    if (!mounted) return;
    if (answer.ok) {
      took(answer.body);
    } else {
      await refusedAfterWait(answer);
    }
  });

  /// A lost second step's sign-in after its wait, with the master password
  /// typed again.
  Future<void> signInAfterWait() => run(() async {
    final typed = password.text;
    password.clear();
    final answer = await whileBusy(
      () => calls.lostFinish(widget.server, account, typed),
    );
    if (!mounted) return;
    if (answer.ok && answer.body['stage'] == 'waiting') {
      enterWaiting(answer.body);
    } else if (answer.ok || answer.body['sso'] is String) {
      widget.onSignedIn(answer, endsTwoStep: true, config: config);
    } else {
      await refusedAfterWait(answer);
    }
  });

  /// How strong the new master password is, as it's typed.
  void judge() {
    final typed = password.text;
    setState(() {
      strength = typed.isEmpty
          ? null
          : Core().passwordStrength(typed, [account]);
    });
  }

  /// "Suggest one": six words the rules take for this email, in both
  /// fields, shown so they can be written down.
  void suggest() {
    final suggested = Core().masterPasswordSuggestion(account, '');
    if (suggested.password case final words?) {
      password.text = words;
      confirm.text = words;
      setState(() {
        hidden = false;
        passwordError = null;
        confirmError = null;
      });
      judge();
    } else {
      setState(() => passwordError = suggested.error ?? '');
    }
  }

  /// The new master password: the rules here first, then the core's
  /// (the organization's policy, the leaked passwords' check); the fields
  /// let go of it as the core gets it.
  Future<void> choosePassword() async {
    if (working) return;
    final typed = password.text;
    final again = confirm.text;
    final problem = Core().masterPasswordProblem(account, '', typed);
    if (problem != null || typed != again) {
      setState(() {
        passwordError = problem;
        confirmError = problem == null
            ? 'The two master passwords don\'t match.'
            : null;
      });
      return;
    }
    password.clear();
    confirm.clear();
    await run(() async {
      final answer = await whileBusy(() => calls.newPassword(typed));
      if (!mounted) return;
      if (answer.ok) {
        strength = null;
        hidden = true;
        page = GettingBackPage.sheet;
      } else {
        passwordError = answer.error;
      }
    });
  }

  /// The new sheet's words: made once by the core while the finishing
  /// screens are open.
  Future<Answer> sheetWords() async {
    if (newWords case final made?) return Answer({'ok': true, 'words': made});
    final answer = await calls.newSheet();
    if (answer.ok) newWords = (answer.body['words'] as List).cast<String>();
    return answer;
  }

  /// The finish, once the new sheet's two words checked out.
  Future<void> finish() async {
    final answer = await whileBusy(calls.finish);
    if (!mounted) return;
    if (answer.ok) {
      held = false;
      newWords = null;
      widget.onSignedIn(answer, endsTwoStep: endsTwoStep, config: config);
      return;
    }
    if (answer.body['saved'] == true) {
      setState(() {
        held = false;
        newWords = null;
        said = answer.error;
        page = GettingBackPage.saved;
      });
      return;
    }
    // A new sheet the server never took is said (RW-R1); after a finish
    // that got no answer, it may have, whatever a try since says. Strict on
    // now deleted both; a cancel may have come from a new code made or the
    // code turned off elsewhere (RA-R2).
    if (answer.body['unknown'] == true) maybeSaved = true;
    final sheet = answer.body['codeGone'] == true
        ? neitherCodeWorks
        : maybeSaved
        ? newSheetMaybeSaved
        : answer.body['notSaved'] != true
        ? null
        : answer.body['canceled'] == true
        ? newSheetNotSavedCanceled
        : newSheetNotSaved;
    setState(() {
      finishEnded = answer.body['ended'] == true;
      if (finishEnded) {
        held = false;
        newWords = null;
      }
      said = [
        if (answer.error case final e? when e.isNotEmpty) e,
        ?sheet,
      ].join(' ');
      page = GettingBackPage.refused;
    });
  }

  @override
  Widget build(BuildContext context) => switch (page) {
    GettingBackPage.forgot => _forgot(context),
    GettingBackPage.words => _words(context, again: false),
    GettingBackPage.secondStep => TwoStepScreen(
      // Each offer starts afresh.
      key: ObjectKey(offer),
      offer: offer!,
      recovery: true,
      calls: const RecoverySecondStepCalls(),
      onSignedIn: () {},
      onStage: took,
      onStartOver: () => dropTo(GettingBackPage.words),
    ),
    GettingBackPage.email => _email(context),
    GettingBackPage.waiting => _waiting(context),
    GettingBackPage.wordsAgain => _words(context, again: true),
    GettingBackPage.newPassword => _newPassword(context),
    GettingBackPage.sheet => RecoverySheetPage(
      key: sheetPage,
      words: sheetWords,
      email: account,
      server: widget.server,
      sendsEmail: config?['sendsEmail'] != false,
      onChecked: finish,
      onBack: () => setState(() => page = GettingBackPage.newPassword),
      onCancel: leave,
    ),
    GettingBackPage.refused => _said(
      context,
      finishEnded ? 'Start again' : 'Try again',
      finishEnded ? startAgain : finish,
    ),
    GettingBackPage.saved => _said(
      context,
      'Sign in',
      () async => widget.onLeave(account),
      after: passwordSet,
    ),
    GettingBackPage.ended => _said(context, 'Start again', startAgain),
    GettingBackPage.password => _password(context),
  };

  /// The server, as its pages name it.
  String get _host =>
      Uri.tryParse(widget.server)?.host.nonEmpty ?? widget.server;

  /// A link that isn't the page's main way on: in the muted color.
  Widget _quiet(String label, VoidCallback? onPressed) => TextButton(
    style: TextButton.styleFrom(foregroundColor: context.colors.muted),
    onPressed: onPressed,
    child: Text(label),
  );

  Widget _said(
    BuildContext context,
    String action,
    Future<void> Function() onPressed, {
    String? after,
  }) => Centered(
    children: [
      heading(context, 'Getting back in', account, detail: _host),
      if (said case final text? when text.isNotEmpty)
        Semantics(
          liveRegion: true,
          child: Text(
            text,
            key: const ValueKey('getting-back-said'),
            style: page == GettingBackPage.saved
                ? null
                : TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ),
      if (after != null) ...[const SizedBox(height: 12), Text(after)],
      const SizedBox(height: 16),
      WorkingButton(
        label: action,
        working: working,
        onPressed: () => run(onPressed),
      ),
      if (page == GettingBackPage.refused && !finishEnded)
        _quiet('Cancel', working ? null : leave),
    ],
  );

  Widget _forgot(BuildContext context) => Centered(
    children: [
      heading(
        context,
        forgotTitle,
        widget.fixed ? account : null,
        detail: _host,
      ),
      if (!widget.fixed) ...[
        TextField(
          controller: email,
          enabled: !working,
          keyboardType: TextInputType.emailAddress,
          autofillHints: const [AutofillHints.email],
          onChanged: (_) {
            if (emailError != null) setState(() => emailError = null);
            askKept();
          },
          onSubmitted: (_) => useCode(),
          decoration: InputDecoration(
            labelText: 'Email',
            errorText: emailError,
          ),
        ),
        const SizedBox(height: 16),
      ],
      if (kept case final request? when KeptRequestLine.offered(request))
        KeptRequestLine(kept: request, onGo: () => enterWaiting(request)),
      if (error case final text?) ...[
        Text(
          text,
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
        const SizedBox(height: 12),
      ],
      FilledButton(
        key: const ValueKey('use-my-recovery-code'),
        onPressed: working ? null : useCode,
        child: const Text(useMyCode),
      ),
      const SizedBox(height: 8),
      _quiet('Back', working ? null : leave),
    ],
  );

  /// The 12 words: the first time, or after the wait ([again]).
  Widget _words(BuildContext context, {required bool again}) => Centered(
    children: [
      heading(context, 'Enter your recovery code', account, detail: _host),
      if (again) ...[const Text(wordsAgain), const SizedBox(height: 12)],
      SecretCopy(
        child: TextField(
          key: const ValueKey('recovery-words'),
          controller: words,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          autofocus: !isPhone,
          minLines: 3,
          maxLines: 5,
          keyboardType: TextInputType.visiblePassword,
          textInputAction: TextInputAction.done,
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
          textCapitalization: TextCapitalization.none,
          onSubmitted: (_) => again ? release() : startWithWords(),
          decoration: InputDecoration(
            labelText: wordsLabel,
            alignLabelWithHint: true,
            errorText: error,
            errorMaxLines: 4,
          ),
        ),
      ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Continue',
        working: working,
        onPressed: again ? release : startWithWords,
      ),
      const SizedBox(height: 8),
      _quiet('Back', working ? null : back),
    ],
  );

  Widget _email(BuildContext context) => Centered(
    children: [
      heading(context, 'Check your email', null),
      const Text(emailCodeSent),
      if (emailTo case final to? when to.isNotEmpty)
        Text(to, style: const TextStyle(fontWeight: FontWeight.w600)),
      const SizedBox(height: 16),
      SecretCopy(
        child: TextField(
          key: const ValueKey('recovery-email-code'),
          controller: code,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          autofocus: true,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          autofillHints: const [AutofillHints.oneTimeCode],
          inputFormatters: [LengthLimitingTextInputFormatter(12)],
          onSubmitted: (_) => sendCode(),
          decoration: InputDecoration(
            labelText: emailCodeLabel,
            errorText: error,
            errorMaxLines: 4,
          ),
        ),
      ),
      if (sentAnother)
        Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Semantics(
            liveRegion: true,
            child: Text(
              sentAnotherLine,
              style: TextStyle(color: context.colors.muted),
            ),
          ),
        ),
      const SizedBox(height: 16),
      WorkingButton(label: 'Continue', working: working, onPressed: sendCode),
      const SizedBox(height: 4),
      TextButton(
        onPressed: working ? null : () => sendCode(another: true),
        child: const Text('Send another code'),
      ),
      _quiet('Back', working ? null : back),
    ],
  );

  Widget _waiting(BuildContext context) {
    final ends = endsAt;
    final lines = [
      if (over)
        waitOver
      else if (ends != null)
        vaultOpens(
          waitEnds(context, ends),
          sendsEmail: config?['sendsEmail'] != false,
        ),
      if (endsTwoStep) endsTwoStepLine,
    ];
    return Centered(
      children: [
        heading(context, 'Your request is waiting', account, detail: _host),
        // Read out when it changes: the wait being over, say.
        for (final line in lines) ...[
          Semantics(liveRegion: true, child: Text(line)),
          const SizedBox(height: 12),
        ],
        if (!keptHere) ...[
          Text(
            notKeptLine,
            style: TextStyle(
              color: Theme.of(context).colorScheme.error,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 12),
        ],
        if (error case final text?) ...[
          Text(
            text,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
          const SizedBox(height: 12),
        ],
        if (over)
          FilledButton(
            key: const ValueKey('wait-over-continue'),
            onPressed: working ? null : continueAfterWait,
            child: const Text('Continue'),
          ),
        const SizedBox(height: 8),
        _quiet('Back', working ? null : leave),
      ],
    );
  }

  Widget _hideButton() => IconButton(
    tooltip: hidden ? 'Show' : 'Hide',
    icon: Icon(
      hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined,
    ),
    onPressed: () => setState(() => hidden = !hidden),
  );

  Widget _newPassword(BuildContext context) => Centered(
    children: [
      heading(context, 'Set a new master password', account, detail: _host),
      ...newMasterPasswordFields(
        context,
        password: password,
        confirm: confirm,
        hidden: hidden,
        working: working,
        autofocus: !isPhone,
        passwordError: passwordError,
        confirmError: confirmError,
        strength: strength,
        hideButton: _hideButton(),
        judge: judge,
        suggest: suggest,
        choosePassword: choosePassword,
      ),
      WorkingButton(
        label: 'Continue',
        working: working,
        onPressed: choosePassword,
      ),
      const SizedBox(height: 8),
      _quiet('Cancel', working ? null : leave),
    ],
  );

  /// A lost second step's end: the master password, typed again.
  Widget _password(BuildContext context) => Centered(
    children: [
      heading(context, 'Getting back in', account, detail: _host),
      const Text(passwordAgain),
      const SizedBox(height: 12),
      SecretCopy(
        child: TextField(
          key: const ValueKey('lost-master-password'),
          controller: password,
          obscureText: hidden,
          contextMenuBuilder: SecretCopy.menu,
          enabled: !working,
          autofocus: !isPhone,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          onSubmitted: (_) => signInAfterWait(),
          decoration: InputDecoration(
            labelText: 'Master password',
            errorText: error,
            errorMaxLines: 6,
            suffixIcon: _hideButton(),
          ),
        ),
      ),
      const SizedBox(height: 16),
      WorkingButton(
        label: 'Sign in',
        working: working,
        onPressed: signInAfterWait,
      ),
      const SizedBox(height: 8),
      _quiet('Back', working ? null : back),
    ],
  );
}

extension on String {
  /// Itself, or null when it's empty.
  String? get nonEmpty => isEmpty ? null : this;
}

/// A new master password's fields, for a column: the guide (D64's, as the
/// change screens show it), "New master password" with how strong it is,
/// "Suggest one" under it, and "New master password again", which submits
/// with [choosePassword]. The end of getting back in shows them, and
/// Settings' "Change master password" for an account
/// (account_password.dart). [judge] runs as the first is typed; the caller
/// clears both as it gives them to the core.
List<Widget> newMasterPasswordFields(
  BuildContext context, {
  required TextEditingController password,
  required TextEditingController confirm,
  required bool hidden,
  required bool working,
  required bool autofocus,
  required String? passwordError,
  required String? confirmError,
  required Map<String, dynamic>? strength,
  required Widget hideButton,
  required VoidCallback judge,
  required VoidCallback suggest,
  required VoidCallback choosePassword,
}) => [
  Text(
    masterPasswordGuide,
    key: const ValueKey('master-password-guide'),
    style: TextStyle(color: context.colors.muted, fontSize: 13),
  ),
  const SizedBox(height: 12),
  SecretCopy(
    child: TextField(
      key: const ValueKey('new-master-password'),
      controller: password,
      obscureText: hidden,
      contextMenuBuilder: SecretCopy.menu,
      enabled: !working,
      autofocus: autofocus,
      enableSuggestions: false,
      autocorrect: false,
      enableIMEPersonalizedLearning: false,
      onChanged: (_) => judge(),
      decoration: InputDecoration(
        labelText: 'New master password',
        helperText: 'At least 15 characters',
        errorText: passwordError,
        errorMaxLines: 4,
        suffixIcon: hideButton,
      ),
    ),
  ),
  if (strength case final judged?)
    PasswordStrength(
      score: (judged['score'] as num?)?.toInt() ?? 0,
      word: judged['word'] as String? ?? 'weak',
    ),
  // A small link, never a value already in the field.
  Align(
    alignment: Alignment.centerLeft,
    child: TextButton(
      key: const ValueKey('master-password-suggest'),
      style: TextButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 4),
        minimumSize: const Size(0, 32),
        textStyle: const TextStyle(fontSize: 13),
      ),
      onPressed: working ? null : suggest,
      child: const Text('Suggest one'),
    ),
  ),
  const SizedBox(height: 12),
  SecretCopy(
    child: TextField(
      key: const ValueKey('new-master-password-again'),
      controller: confirm,
      obscureText: hidden,
      contextMenuBuilder: SecretCopy.menu,
      enabled: !working,
      enableSuggestions: false,
      autocorrect: false,
      enableIMEPersonalizedLearning: false,
      onSubmitted: (_) => choosePassword(),
      decoration: InputDecoration(
        labelText: 'New master password again',
        errorText: confirmError,
      ),
    ),
  ),
  const SizedBox(height: 16),
];
