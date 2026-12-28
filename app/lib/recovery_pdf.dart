// The recovery code's sheet as a page to save or print (DESIGN.md in the
// meta repo, "The recovery code (D47.1)", "The sheet"; "The screens, client
// by client": "PDF through the OS's print and save"): drawn on Flutter's
// own canvas in the app's bundled font, so any email or server address
// prints, at 300 pixels an inch on US Letter or A4, and written as a
// one-page PDF around that image here, since the app takes no PDF package.
// Nothing on it comes from the vault. The bytes stay in memory, and the
// callers wipe them once they've been handed on.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import 'theme.dart';

Uint8List imagePdf(
  Uint8List rgb,
  int width,
  int height, {
  required bool letter,
}) {
  if (rgb.length != width * height * 3 || width <= 0 || height <= 0) {
    throw ArgumentError('Invalid page dimensions.');
  }
  final page = letter ? '612 792' : '595.276 841.890';
  final out = BytesBuilder(copy: false);
  void write(String text) => out.add(ascii.encode(text));
  final offsets = <int>[];
  void object(String body, [List<int>? stream]) {
    offsets.add(out.length);
    write('${offsets.length} 0 obj\n<< $body');
    if (stream == null) {
      write(' >>\n');
    } else {
      write(' /Length ${stream.length} >>\nstream\n');
      out.add(stream);
      write('\nendstream\n');
    }
    write('endobj\n');
  }

  write('%PDF-1.4\n');
  out.add([37, 226, 227, 207, 211, 10]);
  object('/Type /Catalog /Pages 2 0 R');
  object('/Type /Pages /Kids [3 0 R] /Count 1');
  object(
    '/Type /Page /Parent 2 0 R /MediaBox [0 0 $page] '
    '/Resources << /XObject << /Sheet 4 0 R >> >> /Contents 5 0 R',
  );
  object(
    '/Type /XObject /Subtype /Image /Width $width /Height $height '
    '/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode',
    zlib.encode(rgb),
  );
  final points = page.split(' ');
  object(
    '',
    ascii.encode('q\n${points.first} 0 0 ${points.last} 0 0 cm\n/Sheet Do\nQ'),
  );
  final xref = out.length;
  write('xref\n0 6\n0000000000 65535 f \n');
  for (final offset in offsets) {
    write('${offset.toString().padLeft(10, '0')} 00000 n \n');
  }
  write('trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n');
  return out.takeBytes();
}

const sheetTitle = 'PassBundle recovery code';

class RecoverySheet {
  const RecoverySheet(
    this.words,
    this.email,
    this.server,
    this.date,
    this.sendsEmail,
  );
  final List<String> words;
  final String email, server, date;
  final bool sendsEmail;

  String get instructions =>
      "${sendsEmail ? 'With your email, this sheet' : 'This sheet'} can open your vault. "
      "Your devices are told when it's used, and can cancel it until your recovery code wait ends "
      "(3 days unless you change it). Keep it somewhere safe, like with your passport, "
      "not on this device. A new sheet replaces this one.";
  List<String> get details => [
    'Account: $email',
    'Server: $server',
    'Date: $date',
  ];
  String numbered(int i) => '${i + 1}. ${words[i]}';

  Future<({Uint8List pixels, int width, int height})> render(
    bool letter,
  ) async {
    final width = letter ? 2550 : 2480;
    final height = letter ? 3300 : 3508;
    const scale = 300 / 72;
    final recorder = ui.PictureRecorder();
    final canvas = Canvas(recorder)
      ..drawColor(Colors.white, BlendMode.src)
      ..scale(scale)
      ..translate(44, 48);
    final space = width / scale - 88;
    double y = 0;
    TextPainter text(
      String value,
      double size,
      double max, {
      bool bold = false,
    }) => TextPainter(
      textDirection: TextDirection.ltr,
      text: TextSpan(
        text: value,
        style: TextStyle(
          fontFamily: passBundleFontFamily,
          fontSize: size,
          height: 1.4,
          fontWeight: bold ? FontWeight.w700 : FontWeight.w400,
          color: Colors.black,
        ),
      ),
    )..layout(maxWidth: max);
    void paragraph(String value, double size, {bool bold = false}) {
      final p = text(value, size, space, bold: bold);
      p.paint(canvas, Offset(0, y));
      y += p.height + 6;
      p.dispose();
    }

    paragraph(sheetTitle, 25, bold: true);
    y += 12;
    for (final detail in details) {
      paragraph(detail, 13);
    }
    y += 18;
    canvas.drawRRect(
      RRect.fromRectAndRadius(
        Rect.fromLTWH(0, y, space, 264),
        const Radius.circular(10),
      ),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.5,
    );
    for (var i = 0; i < 12; i++) {
      final p = text(numbered(i), 19, space / 2 - 24, bold: true);
      p.paint(canvas, Offset(16 + (i ~/ 6) * space / 2, y + 18 + (i % 6) * 40));
      p.dispose();
    }
    y += 288;
    paragraph(instructions, 14);
    final picture = recorder.endRecording();
    // Very long server addresses still have to fit on one page.
    final fitted = ui.PictureRecorder();
    final page = Canvas(fitted)..drawColor(Colors.white, BlendMode.src);
    if (y + 96 > height / scale) page.scale(height / scale / (y + 96));
    page.drawPicture(picture);
    final drawing = fitted.endRecording();
    final image = await drawing.toImage(width, height);
    drawing.dispose();
    picture.dispose();
    try {
      final data = await image.toByteData(format: ui.ImageByteFormat.rawRgba);
      return (pixels: data!.buffer.asUint8List(), width: width, height: height);
    } finally {
      image.dispose();
    }
  }
}

// Convert the opaque RGBA page in place, then discard the spare bytes.
Uint8List pagePdf(Uint8List pixels, int width, int height, bool letter) {
  var target = 0;
  for (var i = 0; i < pixels.length; i += 4) {
    pixels[target++] = pixels[i];
    pixels[target++] = pixels[i + 1];
    pixels[target++] = pixels[i + 2];
  }
  return imagePdf(
    Uint8List.sublistView(pixels, 0, target),
    width,
    height,
    letter: letter,
  );
}
