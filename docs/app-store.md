# PassBundle for iPhone: TestFlight and the App Store

How the iPhone app gets to invited customers through TestFlight, what the owner does once Apple approves the developer account, and drafts of everything App Store Connect asks for. The workflow is `.github/workflows/ios-release.yml` (the README's "iPhone releases" says what it does).

Apple's enrollment for DFCE Holdings LLC (enrollment R29ZAA3F9Y, D-U-N-S 147352688) is still waiting on Apple. Until it's approved there's no Team ID, no App Store Connect, and no signing, so nothing below can be done yet except trying the Simulator build ("Trying the app in the Simulator").

## The owner's steps, in order

Once Apple's approval email arrives at accounts@passbundle.com:

1. **Team ID.** Sign in at [developer.apple.com/account](https://developer.apple.com/account) as the account holder. Under Membership details, copy the Team ID (10 letters and digits).
2. **The App Group.** Certificates, Identifiers & Profiles, Identifiers, the "+" button, App Groups, Continue. Description `PassBundle`, identifier `group.com.passbundle.app`. Continue, Register.
3. **The app's ID.** Identifiers, "+", App IDs, App, Continue. Description `PassBundle`, Bundle ID Explicit, `com.passbundle.app`. Under Capabilities, tick **App Groups** and **AutoFill Credential Provider**. Continue, Register. Open it again, click Configure next to App Groups, tick `group.com.passbundle.app`, Continue, Save.
4. **The AutoFill extension's ID.** The same as step 3, with description `PassBundle AutoFill` and Bundle ID `com.passbundle.app.autofill`, the same two capabilities, and the same App Group.
5. **The app in App Store Connect.** At [appstoreconnect.apple.com](https://appstoreconnect.apple.com), Apps, "+", New App. Platform iOS, Name `PassBundle`, Primary Language English (U.S.), Bundle ID `com.passbundle.app`, SKU `passbundle-ios`, User Access Full Access. If the name is taken, App Store Connect says so; tell the lead.
6. **The API key.** Users and Access, Integrations, App Store Connect API. The first time, the account holder clicks Request Access and accepts the terms. Then Team Keys, Generate API Key: name `GitHub iOS release`, Access **Admin** (see "Why the key is Admin"). Download the `.p8` file (Apple lets you download it only once), and note the **Key ID** (next to the key) and the **Issuer ID** (above the list).
7. **The GitHub secrets.** In github.com/passbundle/passbundle-apps, Settings, Environments, New environment, name `ios-release`. Under Deployment branches and tags, choose Selected branches and tags and add `main`. Optionally add yourself under Required reviewers, so each upload waits for your click. Then add four environment secrets (the table below). Save the `.p8` file's text in your own PassBundle vault, then delete the file from Downloads.
8. **The first upload.** Once the pull request with the workflow is merged: Actions, iOS release, Run workflow, branch `main`, "Upload to TestFlight" ticked, Run. It takes about half an hour. The run's summary says when the build is uploaded; Apple then processes it (often 10 to 30 minutes) and emails accounts@ if something's wrong.
9. **Encryption.** In App Store Connect, TestFlight, the build may say Missing Compliance. Click Manage and answer as "Export compliance" below recommends. This repeats for every build until the app's Info.plist answers it (also below).
10. **Try it yourself first.** TestFlight, Internal Testing, "+", a group named `DFCE` with yourself in it, and add the build. Install Apple's TestFlight app on your iPhone and accept the invitation.
11. **Test Information.** TestFlight, Test Information: paste the beta app description, the feedback email, the marketing and privacy URLs, and the Beta App Review details (all below). App Review needs a **demo account** that signs in and doesn't expire: make a PassBundle account on passbundle.com for Apple, with a few sample logins, never your own.
12. **The customers' group.** TestFlight, External Testing, "+", a group named `Customers`. Add the build, paste "What to Test", and Submit for Review. The first build of each version goes through Beta App Review (usually a day or so); later builds of the same version might not.
13. **The invite link.** Once approved, open the Customers group, Public Link, Enable, and set a limit on how many people can join. Send the link only to customers you invite. Each person installs TestFlight, then PassBundle from the link.
14. **Each new build after that:** run the workflow again (step 8), then add the new build to the Customers group with its "What to Test".

TestFlight builds stop working 90 days after upload, so customers need a new build at least that often.

## The secrets

| Secret | What it is | Where it comes from |
|---|---|---|
| `PASSBUNDLE_ASC_KEY_ID` | The API key's ID, 10 letters and digits | Step 6, next to the key |
| `PASSBUNDLE_ASC_ISSUER_ID` | The team's issuer ID, a UUID (lowercase, with dashes) | Step 6, above the list of keys |
| `PASSBUNDLE_ASC_KEY_P8` | The whole text of the `.p8` file, from `-----BEGIN PRIVATE KEY-----` to `-----END PRIVATE KEY-----` (its base64 works too) | Step 6, the download |
| `PASSBUNDLE_APPLE_TEAM_ID` | The Team ID, 10 letters and digits | Step 1 |

Only the workflow's upload job reads them, in the `ios-release` environment. Limiting that environment to `main` means a branch or pull request can't read them, even one that changes the workflow. The Team ID isn't secret (it's in every app the team signs), but it sits with the rest so they're all in one place.

## What the workflow does

- **On a pull request** (and when started by hand on another branch, or with "Upload to TestFlight" unticked), it builds the iPhone app's release archive unsigned and checks it: the version, both bundle IDs, iOS 17 and later, Face ID's sentence, the icons and launch screen, the privacy manifests against the APIs each part uses, the core without its test hooks, and that the workflow's entitlements are the project's. It also rehearses the upload job's ad hoc signing and its check with a made-up team, and builds the app for the iOS Simulator. Nothing is signed for Apple and nothing leaves GitHub.
- **Started by hand on main**, it does all that, then the upload job takes the API key, signs the archive for the App Store, checks the signed app, has App Store Connect validate it, and uploads it.
- **The version** is `app/pubspec.yaml`'s (0.1.0 now), and the build number is the workflow's run number. Keeping one version means only its first build needs Beta App Review. Change the version in `app/pubspec.yaml` for a release that should go through review again (and before the App Store).
- **The key never meets the build's own code**, as with the other releases: the build job, which runs Flutter, Xcode's build phases, and the Rust crates' build scripts, has no secrets. The upload job runs no code from the repository, only Apple's tools and the workflow's own shell.
- **Xcode 26.6**, on GitHub's macOS 26 runners. App Store Connect takes iOS apps built with Xcode 26 or later since April 28, 2026 ([upcoming requirements](https://developer.apple.com/news/upcoming-requirements/)); CI's macOS 15 runners default to Xcode 16.4. Apple usually raises this each spring: when it asks for Xcode 27, change `DEVELOPER_DIR` and `MIN_IOS_SDK` at the top of the workflow.

### How it signs

The build job makes the archive unsigned, so no signing identity or key is ever on its runner. Xcode's App Store signing keeps only the entitlements the archive's own signature has (developers on Apple's forums found that an archive built with signing off uploads without them: [one](https://developer.apple.com/forums/thread/686345), [two](https://developer.apple.com/forums/thread/671800)), so the upload job first signs the archive ad hoc with the app's and the extension's entitlements, written out in the workflow, with the team's ID in them. Then `xcodebuild -exportArchive` with automatic signing, `-allowProvisioningUpdates`, and the API key (`-authenticationKeyPath`, `-authenticationKeyID`, `-authenticationKeyIssuerID`) signs it for App Store Connect with Apple's cloud-managed distribution certificate and makes or renews the two App Store profiles. The job then checks the IPA: the app and the extension signed by the team with an App Store profile, with exactly the entitlements they should have (and TestFlight's `beta-reports-active`), at this version. Last, `xcrun altool --validate-app` and `--upload-app` with the same key, as [App Store Connect's help](https://developer.apple.com/help/app-store-connect/manage-builds/upload-builds) describes uploading from a command line. App Store Connect's API also has build uploads now (`POST /v1/buildUploads`); altool is simpler for one IPA and is still listed.

The first real upload is the first time the App Store half runs: CI can't try it without the account. If it fails, the run's log says at which step.

### Why the key is Admin

Developers report on Apple's forums that cloud signing gives a distribution certificate only to an Admin API key: an App Manager key gets "Cloud signing permission error", and App Store Connect has no switch to allow it for a key ([forum thread](https://developer.apple.com/forums/thread/698117)). Apple's documentation doesn't say either way. The alternative is an App Manager key plus a distribution certificate made by hand and kept as two more secrets (its `.p12` and password), which means making a certificate signing request on a Mac and renewing the certificate yearly. Admin is fewer steps; the `ios-release` environment limited to `main` is what keeps it safe.

## Capabilities and entitlements

| What | App | AutoFill extension | Registered by |
|---|---|---|---|
| AutoFill Credential Provider | yes (the app sets iOS's suggestions and opens Settings' AutoFill page) | yes | The owner, steps 3 and 4 |
| App Groups, `group.com.passbundle.app` (the vault the two share) | yes | yes | The owner, steps 2 to 4 |
| Keychain group `<Team ID>.com.passbundle.app.shared` (the session and Face ID items the two share) | yes | yes | Nothing to register: every profile allows the team's own keychain groups |
| Face ID | `NSFaceIDUsageDescription` in both Info.plists, already there | | No capability |
| Notifications (expiration reminders) | local notifications only | | No capability |

Not needed now: **Associated Domains** (`webcredentials`), since the app doesn't sign in with passkeys of its own and the extension provides passkeys for every site without it; **Push Notifications**, which a sign-in request's notice while the app is closed will need (APNs); and **NFC** with Associated Domains, for security keys at sign-in. Each would be a new capability on the app's ID, then a new build.

Automatic signing with `-allowProvisioningUpdates` might enable the capabilities by itself, but Apple doesn't document that for an export, and the App Store Connect record needs the bundle ID registered first anyway, so the steps above do it by hand.

## The App Store Connect listing (draft)

For TestFlight only the beta description and test information are needed. The rest is for an App Store listing later.

- **Name:** PassBundle
- **Subtitle** (30 characters): Password manager with AutoFill
- **Category:** Productivity; secondary Business
- **Keywords** (100 characters): `password manager,passkeys,autofill,two-step,authenticator,vault,business,MSP,Entra,encrypted,2FA`
- **Support URL:** https://passbundle.com/contact/ (email hello@passbundle.com)
- **Marketing URL:** https://passbundle.com/
- **Privacy Policy URL:** https://passbundle.com/privacy/
- **Copyright:** 2026 DFCE Holdings LLC
- **Age rating:** none of the content questions apply (no user-generated content shown to others, no messaging between people, no web browsing beyond sign-in pages), which gives the lowest rating.

**Description:**

> PassBundle keeps your logins in an encrypted vault on your iPhone and fills them in Safari and in other apps.
>
> Your vault is encrypted on your device before anything is sent. The key comes from your master password, which never leaves your devices, so PassBundle's servers can't read your items.
>
> On iPhone and iPad:
> - Fill passwords and passkeys with iOS AutoFill, in Safari and in apps. Turn PassBundle on in Settings, General, AutoFill & Passwords.
> - Unlock with Face ID, Touch ID, or a PIN.
> - Keep a work account and a personal one side by side, each unlocked on its own.
> - Get one-time codes for two-step login (Premium).
> - Approve a sign-in on another device from your iPhone.
> - Use the shared folders your company or family gives you, with the access they set.
> - Send text or a file with a link that stops working when you say.
> - Get a reminder before an item you track expires.
> - Import from 1Password, LastPass, Chrome, Firefox, Safari, and other apps, and export your vault at any time.
>
> At work, sign in with Microsoft Entra ID if your company uses it. Administrators set policies, shared folders, and account recovery in the web vault.
>
> PassBundle works with the hosted service at passbundle.com or with a server your organization runs. The apps and the server are open source.
>
> You need a PassBundle account to use the app.

**Review notes** (App Review and Beta App Review):

> PassBundle is a free companion app for the PassBundle service (passbundle.com). The app has no purchases, no prices, and no links to buy anything; plans are managed outside the app. Sign in with the demo account below; it has sample logins. To try AutoFill: Settings, General, AutoFill & Passwords, turn on PassBundle, then open a sign-in page in Safari. The app asks for Face ID only when you turn on Face ID unlock, and for notifications only for expiration reminders.

### TestFlight

- **Beta App Description:**

  > PassBundle is a password manager. This beta is for invited customers: sign in with your PassBundle account, fill passwords and passkeys with iOS AutoFill, and unlock with Face ID.

- **Feedback Email:** hello@passbundle.com
- **What to Test:**

  > Thanks for trying PassBundle on iPhone. Please try:
  > 1. Sign in with your PassBundle account, or the server your company gave you.
  > 2. Turn on Face ID unlock when PassBundle offers it, lock the app, and unlock it.
  > 3. Turn on AutoFill (Settings, General, AutoFill & Passwords, PassBundle), then sign in to a website in Safari by picking your login above the keyboard.
  > 4. If you use passkeys, sign in with one, or make one on a site that offers it.
  > 5. Copy a password and paste it. It's cleared from the clipboard after 30 seconds.
  >
  > To tell us what went wrong, take a screenshot and send it from TestFlight, or email hello@passbundle.com. Never send a password or anything from your vault.

- **Beta App Review contact:** the owner's name, hello@passbundle.com, and the business number in international form (+1 509 ...).

## App privacy (the "nutrition label")

Derived from what the iPhone app sends (`core/src/net.rs` lists every kind of request the core makes; on iPhone that's the account's server and the file storage it points attachments to, plus Duo's or a company's sign-in page in Apple's sign-in sheet) and what the hosted service keeps ([the privacy policy](https://passbundle.com/privacy/)). Apple counts data as collected when it leaves the device and is kept in a readable form longer than the request takes ([App privacy details](https://developer.apple.com/app-store/app-privacy-details/)). The answers are for the hosted service; a company's own server collects for that company, not for us.

**Tracking:** No. No data is used for tracking, and nothing is shared with data brokers or advertisers.

| Data type (Apple's name) | Collected | Linked to the person | Purpose | What it is |
|---|---|---|---|---|
| Contact Info, Email Address | Yes | Yes | App Functionality | The account's email, for signing in and the service's emails |
| Identifiers, User ID | Yes | Yes | App Functionality | The account's ID on the server |
| Identifiers, Device ID | Yes | Yes | App Functionality | A random ID the app makes once per install, sent at sign-in with "PassBundle on iOS", for the device list, sign-in approvals, and the new-device check |
| Location, Coarse Location | Yes | Yes | App Functionality | Sign-ins and security events are kept with their IP address, and the service shows roughly where a sign-in came from (country, city when known) |
| Usage Data, Product Interaction | Yes | Yes | App Functionality | Where an organization turns on event logs: that the person viewed, copied, or filled one of its items, and when |
| User Content, Other User Content | Yes | Yes | App Functionality | The master password hint, if the person gives one at sign-up: it's kept as typed |
| Other Data Types | Yes | Yes | App Functionality | Where an organization turns on Members' own passwords: four counts of the person's weak, reused, and exposed passwords, never which ones |

Not collected: the vault's contents (items, their names, usernames, websites, notes, files), which leave the device only encrypted with a key the service never has, so they're never readable to us; financial info (the app sells nothing, and cards in the vault are encrypted); contacts, photos, health, browsing or search history, diagnostics (the app has no crash reporting or analytics), and precise location.

Judgment calls for the owner: whether to list Coarse Location (the location is worked out when it's shown, from IP addresses that are kept), and the hint under Other User Content. Listing both is the cautious answer.

## Privacy manifests

Both the app and the AutoFill extension have a `PrivacyInfo.xcprivacy` (`app/ios/Runner/`, `app/ios/AutoFill/`): no tracking, no tracking domains, and the reasons for the [required reason APIs](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api) each uses:

- **File timestamps** (`C617.1`, files in the app's container or App Group): the core reads the details of the vault's own files (`stat` and related calls). Both.
- **User defaults** (`CA92.1`, the app's own; `AC6B.1`, an MDM's managed configuration, `com.apple.configuration.managed`): the app keeps which reminder days were shown, and reads the server and settings an organization's MDM sets. App only.

The workflow's build job checks what each program and library in the app imports by name against its bundle's manifest, and fails on a category that isn't declared, which is what App Store Connect refuses uploads for (ITMS-91053). Flutter's own framework has its own manifest. The manifests don't list collected data types: the label above is entered in App Store Connect, and the manifests can take the same answers once the owner settles them.

## Export compliance

**What the app does:** it encrypts with standard algorithms of its own, not only the OS's: AES-256 (CBC with HMAC, and GCM), Argon2id and PBKDF2 for the master password, RSA-OAEP, ML-KEM-1024 with P-384 (HPKE), P-256 signatures for passkeys, and TLS through rustls with aws-lc-rs (X25519MLKEM768). All are published standards (FIPS 197, 203, and 186-5, RFC 9106, RFC 8017, RFC 9180, RFC 8446). Nothing is proprietary.

**What Apple asks**, for each build until Info.plist answers it ([Complying with encryption export regulations](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations), [Export compliance documentation](https://developer.apple.com/help/app-store-connect/reference/export-compliance-documentation-for-encryption)):

- Standard encryption algorithms instead of, or in addition to, Apple's OS: **Yes**.
- Proprietary or non-standard algorithms: **No**.
- Available on the App Store in France: this decides the rest. Apple asks for a French encryption declaration (ANSSI) only for the App Store in France, and France's controls name secure storage apps first. For TestFlight invitations, which aren't the App Store, the answer is No.

With France No, App Store Connect needs no documents, and the app counts as exempt for its purposes (its API's `exempt` flag is "based on your use of encryption and the app's availability"). With France Yes, the French declaration is uploaded first, Apple reviews it (about two business days), and gives a code for Info.plist.

**US rules, for the record** (not legal advice): a password manager sold to anyone is mass-market encryption software (Note 3 to Category 5, Part 2), self-classified as 5D992.c under License Exception ENC, [15 CFR 740.17(b)(1)](https://www.law.cornell.edu/cfr/text/15/740.17). Since BIS's March 2021 rule, the yearly self-classification report covers only mass-market components and "executable software" and items that aren't mass market (740.17(e)(3)), so not this app, and no CCATS is needed for standard algorithms. The app's source code is public, and published encryption source code using standard cryptography isn't subject to the EAR and needs no notice ([15 CFR 742.15(b)](https://www.law.cornell.edu/cfr/text/15/742.15)). A short check with counsel before the App Store launch is worth it.

**Recommendation:** for TestFlight, answer Yes, No, No for each build. Once the owner agrees, add `ITSAppUsesNonExemptEncryption` = NO to both Info.plists, so builds go to testers without the question. Before listing on the App Store in France, file the French declaration and switch to YES with Apple's code.

## App Review: what could get in the way

- **TestFlight and paying customers.** Guideline 2.2 says TestFlight builds can't be given to testers in exchange for compensation of any kind, and that a TestFlight app should be meant for public release. Giving the app through TestFlight to invited customers who pay for PassBundle's service is a gray area. Alternatives: the App Store as a free app (see "Paid plans" next), with [unlisted app distribution](https://developer.apple.com/support/unlisted-app-distribution/) if it should stay invite-only (found only through a direct link; requested after the app is submitted to App Review), which also reaches companies through Apple Business Manager.
- **Deleting an account.** The app can make an account (guideline 5.1.1(v)), so App Review expects a way to delete it from the app, and the privacy policy says "delete your account in the app's settings". It's there: Settings, Accounts, Delete account, which takes the master password and deletes the account on the server, then removes it from the phone. For App Review's notes: an organization's only owner is told to make someone else an owner first, and an account without a master password (single sign-on only) is sent to the web vault's emailed link, with a button that opens that page.
- **Paid plans.** The apps show a plan's state but no prices, purchases, or links to pay (`app/lib/plan.dart`). That may not be enough for the App Store: Premium, bought on the website, turns on one-time codes in the app, and [guideline 3.1.3(b)](https://developer.apple.com/app-store/review/guidelines/#multiplatform-services) lets an app use what was bought elsewhere only if it's also sold in the app as an in-app purchase. 3.1.3(c) excepts apps sold directly to organizations for their people, but not personal or family plans. 3.1.3(f) excepts free companions to paid web tools, but names only VoIP, cloud storage, email, and web hosting. So before an App Store listing, the owner chooses: offer Premium as an in-app purchase, list the app for organizations only, or ask App Review first. Until then, keep prices out of the iPhone app (a perk code's locked price, for one).
- **iPad.** The app is built for iPhone and iPad, so an App Store listing needs iPad screenshots too, and Apple reviews it on an iPad. iPhone-only is a one-line change if the owner prefers.
- **Launch screen.** It's Flutter's default: a plain white screen for a moment, also in dark mode. Allowed, but a launch screen in the app's own background color would look better.

## Trying the app in the Simulator

Every run of the workflow also makes a Simulator build, the `passbundle-ios-simulator.zip` artifact on the run's page (kept 7 days). It needs a Mac with Apple silicon and Xcode, whose Simulator app runs it; nothing is compiled on the Mac. It's built with Xcode 26.3 (the iOS 26.2 SDK), the newest Xcode that runs on macOS 15, for simulators with iOS 17 or later. Each run opens it on an iPhone simulator with iOS 26.2 and keeps a screenshot (`passbundle-ios-simulator.png`).

1. Open Xcode once and let it install the iOS platform it offers (the Simulator's iPhones), then open Simulator (in Xcode, the Open Developer Tool menu, or Spotlight).
2. In Simulator, File, Open Simulator, and pick an iPhone.
3. Download and unzip `passbundle-ios-simulator.zip`, then drag `PassBundle.app` onto the iPhone's screen. Or in Terminal: `xcrun simctl install booted PassBundle.app && xcrun simctl launch booted com.passbundle.app`.
4. For Face ID, use Simulator's Features, Face ID, Enrolled, then Matching Face when PassBundle asks.

It's a debug build (Flutter builds for the Simulator only that way), so it's slower than the real app. AutoFill in Safari doesn't work there: iOS offers a provider only from a build signed with the developer account.
