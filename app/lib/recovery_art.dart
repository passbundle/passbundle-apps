// The drawings of the sign-up step "If you forget your master password"
// (recovery_choice.dart), shape for shape from the SVGs in the mockup the
// owner approved (the meta repo's docs/mockups/signup-strict-step.html),
// with its colors, drawn on Flutter's canvas since the app has no SVG
// package: each card's illustration, the chips' icons, the facts' marks,
// and Strict's warning triangle. Same coordinates as the SVGs' viewBoxes.
import 'dart:math' as math;

import 'package:flutter/material.dart';

const recoveryRed = Color(0xffb3361d);
const recoveryBlue = Color(0xff1f5fbf);
const recoveryGreen = Color(0xff1f7a4d);

enum RecoveryArt {
  keep,
  strict,
  code,
  mail,
  clock,
  yes,
  no,
  info,
  warning;

  Widget draw() {
    final size = switch (this) {
      RecoveryArt.keep || RecoveryArt.strict => const Size(230, 120),
      RecoveryArt.code ||
      RecoveryArt.mail ||
      RecoveryArt.clock => const Size.square(16),
      RecoveryArt.warning => const Size.square(34),
      _ => const Size.square(18),
    };
    return CustomPaint(size: size, painter: _Art(this));
  }
}

class _Art extends CustomPainter {
  const _Art(this.art);
  final RecoveryArt art;

  @override
  void paint(Canvas c, Size size) {
    const red = recoveryRed, blue = recoveryBlue, green = recoveryGreen;
    const white = Colors.white, pale = Color(0xff9fbbe6);
    const gray = Color(0xff5a6676);
    Paint fill(Color color) => Paint()..color = color;
    Paint pen(Color color, double width, {bool round = true}) => fill(color)
      ..style = PaintingStyle.stroke
      ..strokeWidth = width
      ..strokeJoin = round ? StrokeJoin.round : StrokeJoin.miter
      ..strokeCap = round ? StrokeCap.round : StrokeCap.butt;
    void box(double x, double y, double w, double h, double r, Paint p) =>
        c.drawRRect(
          RRect.fromRectAndRadius(
            Rect.fromLTWH(x, y, w, h),
            Radius.circular(r),
          ),
          p,
        );
    void line(double x, double y, double u, double v, Paint p) =>
        c.drawLine(Offset(x, y), Offset(u, v), p);
    void dot(double x, double y, double r, Paint p) =>
        c.drawCircle(Offset(x, y), r, p);
    final thin = pen(blue, 1.5, round: false);
    switch (art) {
      case RecoveryArt.keep:
      case RecoveryArt.strict:
        final strict = art == RecoveryArt.strict;
        final x = strict ? 115.0 : 166.0;
        final color = strict ? red : blue;
        final rim = pen(color, 3);
        box(x - 46, 14, 92, 92, 14, fill(white));
        box(
          x - 46,
          14,
          92,
          92,
          14,
          pen(strict ? const Color(0xffe7a998) : pale, 3),
        );
        dot(
          x,
          60,
          24,
          fill(strict ? const Color(0xfffcece7) : const Color(0xffeaf1fc)),
        );
        dot(x, 60, 24, rim);
        dot(x, 60, 6, fill(color));
        line(x, 36, x, 44, rim);
        line(x, 76, x, 84, rim);
        line(x - 24, 60, x - 16, 60, rim);
        line(x + 16, 60, x + 24, 60, rim);
        if (strict) {
          box(14, 44, 44, 30, 7, fill(white));
          box(14, 44, 44, 30, 7, pen(red, 2.5));
          for (final dx in [25.0, 36.0, 47.0]) {
            dot(dx, 59, 3, fill(red));
          }
          final card = Path()
            ..addRRect(
              RRect.fromRectAndRadius(
                const Rect.fromLTWH(176, 40, 42, 34),
                const Radius.circular(6),
              ),
            );
          c.drawPath(card, fill(white));
          final edge = card.computeMetrics().first;
          for (double d = 0; d < edge.length; d += 7) {
            c.drawPath(
              edge.extractPath(d, d + 4),
              pen(const Color(0xffc9ced6), 2, round: false),
            );
          }
          line(180, 44, 214, 70, rim);
          line(214, 44, 180, 70, rim);
        } else {
          c.save();
          c.translate(16, 30);
          c.rotate(-math.pi / 30);
          box(0, 0, 84, 58, 8, fill(white));
          box(0, 0, 84, 58, 8, pen(blue, 2.5));
          for (final (dx, y, w) in const [
            (10, 12, 26),
            (42, 12, 30),
            (10, 24, 32),
            (48, 24, 24),
            (10, 36, 22),
            (38, 36, 34),
          ]) {
            box(dx.toDouble(), y.toDouble(), w.toDouble(), 5, 2.5, fill(pale));
          }
          c.restore();
          c.drawPath(
            Path()
              ..moveTo(98, 66)
              ..cubicTo(108, 66, 110, 60, 118, 60)
              ..moveTo(112, 54)
              ..lineTo(119, 60)
              ..lineTo(112, 66),
            pen(green, 3),
          );
        }
      case RecoveryArt.code:
        box(1.5, 3, 13, 10, 2, thin);
        line(4, 7, 12, 7, thin);
        line(4, 10, 9, 10, thin);
      case RecoveryArt.mail:
        box(1.5, 3.5, 13, 9, 1.5, thin);
        c.drawPath(
          Path()
            ..moveTo(2, 4.5)
            ..lineTo(8, 9)
            ..lineTo(14, 4.5),
          thin,
        );
      case RecoveryArt.clock:
        dot(8, 8, 6.2, thin);
        c.drawPath(
          Path()
            ..moveTo(8, 4.5)
            ..lineTo(8, 8)
            ..lineTo(10.5, 9.5),
          thin..strokeCap = StrokeCap.round,
        );
      case RecoveryArt.yes:
        dot(9, 9, 8, fill(const Color(0xffe6f5ed)));
        c.drawPath(
          Path()
            ..moveTo(5, 9.3)
            ..lineTo(7.8, 12)
            ..lineTo(13, 6.5),
          pen(green, 2),
        );
      case RecoveryArt.no:
        dot(9, 9, 8, fill(const Color(0xfffdecea)));
        line(6, 6, 12, 12, pen(red, 2));
        line(12, 6, 6, 12, pen(red, 2));
      case RecoveryArt.info:
        dot(9, 9, 8, fill(const Color(0xffeef1f5)));
        line(9, 5, 9, 9.5, pen(gray, 2));
        dot(9, 12.6, 1.2, fill(gray));
      case RecoveryArt.warning:
        final triangle = Path()
          ..moveTo(17, 3)
          ..lineTo(32, 30)
          ..lineTo(2, 30)
          ..close();
        c.drawPath(triangle, fill(white));
        c.drawPath(triangle, pen(red, 2.5));
        box(15.6, 12, 2.8, 10, 1.4, fill(red));
        dot(17, 25.5, 1.7, fill(red));
    }
  }

  @override
  bool shouldRepaint(_Art oldDelegate) => art != oldDelegate.art;
}
