// Website icons for vaults on this device, and icons people pick (the meta
// repo's DESIGN.md, "Website icons for a local vault, and icons people pick
// (D44)"), against the real core (PB_CORE_LIB, built with its test hooks):
// a vault asks a stand-in site on this computer for its own icon, with no
// cookie, referrer, or anything about anyone else, keeps it for a month,
// and asks again after; its own setting over the device's, which is off at
// first; an SVG made into a small PNG with no script run and nothing
// loaded; a picked icon saved in the login, shown on its tile, and in the
// login's export; and the editor's "Icon".
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:passbundle/core.dart';
import 'package:passbundle/folder_looks.dart';
import 'package:passbundle/picked_icons.dart';
import 'package:passbundle/theme.dart';
import 'package:passbundle/widgets.dart';

import 'support.dart';

/// A strong master password for the vaults here.
const password = 'Zr4#péLq8-vWm2!xKt9sñb';

/// A 1 by 1 PNG.
final onePixel = base64Decode(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
);

/// What a PNG's header says its sides are.
(int, int) sides(Uint8List png) {
  expect(png.sublist(0, 8), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  final header = ByteData.sublistView(png, 16, 24);
  return (header.getUint32(0), header.getUint32(4));
}

/// A vault on this device, made, open, and the one shown: its id.
Future<String> madeVault() async {
  openEmpty();
  final made = await Core.localMake('Icons', password);
  expect(made.ok, isTrue, reason: made.error);
  return made.body['id'] as String;
}

/// One request a stand-in site was sent.
typedef Asked = ({
  String path,
  String? cookie,
  String? referer,
  String? authorization,
  String? userAgent,
});

/// A site on this computer whose home page sets a cookie and declares its
/// icon, `/brand.png`; what it was asked, in order.
Future<(HttpServer, List<Asked>)> standInSite() async {
  final asked = <Asked>[];
  final server = await HttpServer.bind('127.0.0.1', 0);
  addTearDown(() => server.close(force: true));
  server.listen((request) async {
    final headers = request.headers;
    asked.add((
      path: request.uri.path,
      cookie: headers.value('cookie'),
      referer: headers.value('referer'),
      authorization: headers.value('authorization'),
      userAgent: headers.value('user-agent'),
    ));
    final response = request.response;
    switch (request.uri.path) {
      case '/':
        response.headers.contentType = ContentType.html;
        response.headers.add('set-cookie', 'session=secret; Path=/');
        response.write(
          '<!doctype html><html><head><title>Site</title>'
          '<link rel="icon" href="/brand.png"></head><body>Hi</body></html>',
        );
      case '/brand.png':
        response.headers.contentType = ContentType('image', 'png');
        response.add(onePixel);
      default:
        response.statusCode = 404;
    }
    await response.close();
  });
  return (server, asked);
}

/// Taps what may be scrolled out of a dialog's sight.
Future<void> tapIn(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(loadFonts);
  tearDown(() => Core().testSiteIcons({'here': false, 'laterDays': 0}));

  test(
    'a vault asks each site itself for its icon, with nothing about anyone, keeps it a month, and asks again after',
    () async {
      final (server, asked) = await standInSite();
      Core().testSiteIcons({'here': true});
      final id = await madeVault();
      final saved = await Core.save(null, {
        'name': 'Site',
        'password': 'pw-site',
        'uris': ['http://127.0.0.1:${server.port}/login'],
      });
      expect(saved.ok, isTrue, reason: saved.error);

      // Off at first: nothing is asked of anyone, and the tile has its letter.
      var refreshed = await Core.localIconsRefresh(id);
      expect(refreshed.ok, isTrue, reason: refreshed.error);
      expect(refreshed.body['asked'], 0);
      expect(asked, isEmpty);
      expect(await Core.icon('127.0.0.1', id), isNull);

      // On for this vault: the site's home page, then the icon it declares.
      expect(Core().setLocalIcons('on', id).ok, isTrue);
      refreshed = await Core.localIconsRefresh(id);
      expect(refreshed.body['asked'], 1);
      expect(refreshed.body['kept'], 1);
      expect(asked.map((a) => a.path).toList(), ['/', '/brand.png']);
      for (final a in asked) {
        expect(a.cookie, isNull, reason: 'the site\'s cookie never goes back');
        expect(a.referer, isNull);
        expect(a.authorization, isNull);
        expect(a.userAgent, 'Mozilla/5.0 (compatible)');
      }
      // Kept in the vault: a PNG the core drew, 64 pixels a side or less.
      final icon = await Core.icon('127.0.0.1', id);
      expect(icon, isNotNull);
      final (w, h) = sides(icon!);
      expect(w, inInclusiveRange(1, 64));
      expect(h, inInclusiveRange(1, 64));

      // Not asked again at the next refresh, only once a month has gone by.
      refreshed = await Core.localIconsRefresh(id);
      expect(refreshed.body['asked'], 0);
      expect(asked, hasLength(2));
      Core().testSiteIcons({'laterDays': 31});
      refreshed = await Core.localIconsRefresh(id);
      expect(refreshed.body['asked'], 1);
      expect(asked, hasLength(4));

      // Off again: nothing more is asked, and its tile has its letter.
      expect(Core().setLocalIcons('off', id).ok, isTrue);
      Core().testSiteIcons({'laterDays': 62});
      refreshed = await Core.localIconsRefresh(id);
      expect(refreshed.body['asked'], 0);
      expect(asked, hasLength(4));
      expect(await Core.icon('127.0.0.1', id), isNull);
    },
  );

  test('a vault\'s own setting wins over the device\'s, which is off at first', () async {
    final id = await madeVault();
    final core = Core();
    expect(core.localIconsDevice(), isFalse);
    expect(core.localIcons(id), {
      'ok': true,
      'setting': 'device',
      'device': false,
      'on': false,
    });
    expect(core.setLocalIconsDevice(true).ok, isTrue);
    expect(core.localIcons(id)['on'], isTrue);
    expect(core.setLocalIcons('off', id).ok, isTrue);
    expect(core.localIcons(id), {
      'ok': true,
      'setting': 'off',
      'device': true,
      'on': false,
    });
    expect(core.setLocalIconsDevice(false).ok, isTrue);
    expect(core.setLocalIcons('on', id).ok, isTrue);
    expect(core.localIcons(id)['on'], isTrue);
    expect(core.setLocalIcons('device', id).ok, isTrue);
    expect(core.localIcons(id)['on'], isFalse);
    expect(core.setLocalIcons('sometimes', id).ok, isFalse);
  });

  test(
    'an SVG is made into a small PNG on the spot, with no script run and nothing loaded',
    () async {
      final asked = <String>[];
      final server = await HttpServer.bind('127.0.0.1', 0);
      addTearDown(() => server.close(force: true));
      server.listen((request) {
        asked.add(request.uri.path);
        request.response.close();
      });
      final web = 'http://127.0.0.1:${server.port}';
      final dir = Directory.systemTemp.createTempSync('pb-icon-test-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final svg = File('${dir.path}/logo.svg')
        ..writeAsStringSync(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
          '<script>fetch("$web/script")</script>'
          '<image href="$web/image.png" width="10" height="10"/>'
          '<rect width="10" height="10" fill="#0e7a47"/></svg>',
        );
      final made = await Core.iconPicture(svg.path);
      expect(made.ok, isTrue, reason: made.error);
      final png = base64Decode(made.body['png'] as String);
      expect(sides(png), (64, 64));
      expect(png.length, lessThanOrEqualTo(PickedIcons.mostPng));
      // Real time for anything that would be asked: nothing is.
      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(asked, isEmpty);

      // Text that isn't a picture, whatever it's called.
      final words = File('${dir.path}/words.svg')
        ..writeAsStringSync('just words');
      final refused = await Core.iconPicture(words.path);
      expect(refused.ok, isFalse);
      expect(
        refused.error,
        'PassBundle couldn\'t read that picture. Use a PNG, JPEG, GIF, WebP, ICO, BMP, or SVG file.',
      );
    },
  );

  test(
    'a picked icon is saved in the login, goes with it in an export, and one over its limit is refused',
    () async {
      await madeVault();
      const bank = {'symbol': 'bank', 'tone': 'emerald'};
      final saved = await Core.save(null, {
        'name': 'Bank',
        'password': 'pw-bank',
        'uris': ['https://bank.example.test'],
        'icon': bank,
      });
      expect(saved.ok, isTrue, reason: saved.error);
      final id = saved.body['id'] as String;
      final listed = Core().list('').singleWhere((i) => i['id'] == id);
      expect(listed['picked'], bank);
      expect(Core().item(id)!['picked'], bank);
      // Never shown as one of its fields.
      final fields = (Core().item(id)!['fields'] as List).cast<Map>();
      expect(fields.where((f) => f['editable'] == true), isEmpty);

      // A picture instead.
      final picture = {'png': base64Encode(onePixel)};
      var edited = await Core.save(id, {
        'name': 'Bank',
        'password': 'pw-bank',
        'uris': ['https://bank.example.test'],
        'icon': picture,
      });
      expect(edited.ok, isTrue, reason: edited.error);
      expect(Core().item(id)!['picked'], picture);

      // One over its limit isn't kept, and the item stays as it was.
      final large = Uint8List(2701)..setAll(0, base64Decode(picture['png']!));
      edited = await Core.save(id, {
        'name': 'Bank',
        'password': 'pw-bank',
        'uris': ['https://bank.example.test'],
        'icon': {'png': base64Encode(large)},
      });
      expect(edited.ok, isFalse);
      expect(Core().item(id)!['picked'], picture);

      // An edit that doesn't name it keeps it.
      edited = await Core.save(id, {
        'name': 'Bank of Examples',
        'password': 'pw-bank',
        'uris': ['https://bank.example.test'],
      });
      expect(edited.ok, isTrue, reason: edited.error);
      expect(Core().item(id)!['picked'], picture);

      // The export has it, hidden, in its own form: moving the vault into
      // an account by export and import takes it along.
      final dir = Directory.systemTemp.createTempSync('pb-icon-export-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final path = '${dir.path}/export.json';
      expect((await Core.confirmExport(password)).ok, isTrue);
      final exported = await Core.export('json', path, '');
      expect(exported.ok, isTrue, reason: exported.error);
      final file = jsonDecode(File(path).readAsStringSync()) as Map;
      final item = (file['items'] as List).cast<Map>().single;
      final field = (item['fields'] as List).cast<Map>().singleWhere(
        (f) => f['name'] == 'keykeeper.icon',
      );
      expect(field['type'], 1);
      expect(jsonDecode(field['value'] as String), {'v': 1, ...picture});

      // Taken away.
      edited = await Core.save(id, {
        'name': 'Bank of Examples',
        'password': 'pw-bank',
        'uris': ['https://bank.example.test'],
        'icon': null,
      });
      expect(edited.ok, isTrue, reason: edited.error);
      expect(Core().item(id)!['picked'], isNull);
    },
  );

  testWidgets(
    'a picked icon shows on the login\'s tile, a symbol or a picture, over its website\'s icon',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: passBundleTheme(Brightness.light),
          home: Scaffold(
            body: Column(
              children: [
                Avatar.of({
                  'name': 'Bank',
                  'kind': 'login',
                  'iconHost': 'bank.example.test',
                  'picked': {'symbol': 'bank', 'tone': 'emerald'},
                }),
                Avatar.of({
                  'name': 'Mail',
                  'kind': 'login',
                  'picked': {'png': base64Encode(onePixel)},
                }),
                // A note keeps its category's tile, whatever it holds.
                Avatar.of({
                  'name': 'Note',
                  'kind': 'note',
                  'picked': {'symbol': 'bank', 'tone': 'emerald'},
                }),
                Avatar.of({'name': 'Plain', 'kind': 'login'}),
              ],
            ),
          ),
        ),
      );
      final symbol = tester.widget<JewelTile>(
        find.byKey(const ValueKey('picked-symbol')),
      );
      expect(symbol.jewel.glyph, FolderLooks.icons['bank']);
      expect(symbol.jewel.light, const Color(0xFF0E7A47));
      // The picture, once it's drawn; the letter until then.
      await pumpUntil(tester, find.byKey(const ValueKey('picked-picture')));
      expect(find.text('M'), findsNothing);
      expect(find.text('P'), findsOneWidget);
      expect(find.byKey(const ValueKey('picked-symbol')), findsOneWidget);
    },
  );

  testWidgets(
    'the editor\'s Icon: Change, a symbol and a color, Use this icon, Cancel, and back to the letter',
    (tester) async {
      Map<String, dynamic>? icon;
      var changed = 0;
      await tester.pumpWidget(
        MaterialApp(
          theme: passBundleTheme(Brightness.light),
          home: Scaffold(
            body: StatefulBuilder(
              builder: (context, setState) => IconRow(
                name: 'Bank',
                icon: icon,
                onChanged: (chosen) => setState(() {
                  icon = chosen;
                  changed++;
                }),
              ),
            ),
          ),
        ),
      );
      expect(find.text('Website icon or letter'), findsOneWidget);

      await tapIn(tester, find.byKey(const ValueKey('editor-icon-change')));
      expect(find.text('Choose an icon'), findsOneWidget);
      await tapIn(tester, find.byKey(const ValueKey('icon-symbol')));
      await tapIn(tester, find.byKey(const ValueKey('icon-symbol-bank')));
      await tapIn(tester, find.byKey(const ValueKey('icon-tone-emerald')));
      await tapIn(tester, find.byKey(const ValueKey('icon-use')));
      expect(icon, {'symbol': 'bank', 'tone': 'emerald'});
      expect(changed, 1);
      expect(find.text('Symbol'), findsOneWidget);
      expect(find.byKey(const ValueKey('picked-symbol')), findsOneWidget);

      // Cancel changes nothing.
      await tapIn(tester, find.byKey(const ValueKey('editor-icon-change')));
      await tapIn(tester, find.text('Cancel'));
      expect(changed, 1);
      expect(icon, {'symbol': 'bank', 'tone': 'emerald'});

      // A picture needs one picked before it can be used.
      await tapIn(tester, find.byKey(const ValueKey('editor-icon-change')));
      await tapIn(tester, find.byKey(const ValueKey('icon-picture')));
      expect(
        tester
            .widget<FilledButton>(find.byKey(const ValueKey('icon-use')))
            .onPressed,
        isNull,
      );

      // Back to the website's icon or letter.
      await tapIn(tester, find.byKey(const ValueKey('icon-letter')));
      await tapIn(tester, find.byKey(const ValueKey('icon-use')));
      expect(icon, isNull);
      expect(changed, 2);
      expect(find.text('Website icon or letter'), findsOneWidget);
    },
  );
}
