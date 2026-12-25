import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passbundle/recovery_pdf.dart';

void main() {
  for (final letter in [true, false]) {
    test('one ${letter ? 'Letter' : 'A4'} page, exact xref and RGB image', () {
      final pixels = Uint8List.fromList(List.generate(180, (i) => i));
      final pdf = imagePdf(pixels, 10, 6, letter: letter);
      final text = latin1.decode(pdf);
      expect(text, startsWith('%PDF-1.4\n%'));
      expect(text, endsWith('%%EOF\n'));
      expect(text, contains('/Count 1'));
      expect(
        text,
        contains(
          letter
              ? '/MediaBox [0 0 612 792]'
              : '/MediaBox [0 0 595.276 841.890]',
        ),
      );
      final xref = int.parse(text.split('startxref\n').last.split('\n').first);
      final entries = text.substring(xref).split('\n');
      expect(entries.take(3), ['xref', '0 6', '0000000000 65535 f ']);
      for (var i = 1; i <= 5; i++) {
        final offset = int.parse(entries[2 + i].split(' ').first);
        expect(text.substring(offset), startsWith('$i 0 obj\n'));
      }
      expect(
        text,
        contains(
          '/Width 10 /Height 6 /ColorSpace /DeviceRGB /BitsPerComponent 8',
        ),
      );
      final image = RegExp(r'/FlateDecode /Length (\d+) >>\nstream\n')
          .firstMatch(text)!;
      final end = image.end + int.parse(image[1]!);
      expect(text.substring(end), startsWith('\nendstream\nendobj'));
      expect(zlib.decode(pdf.sublist(image.end, end)), pixels);
    });
  }
}
