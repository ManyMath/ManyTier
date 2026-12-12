import 'package:flutter/widgets.dart';
import 'package:manyui/manyui.dart';

/// The ManyTier mark (brand/marks/manytier.svg): an N on a rounded square,
/// drawn in the theme's primary colours as the other apps draw theirs.
class ManyTierMark extends StatelessWidget {
  const ManyTierMark({this.size = 32, super.key});

  final double size;

  @override
  Widget build(BuildContext context) {
    final colors = MTheme.of(context).colors;
    return Semantics(
      image: true,
      label: 'ManyTier',
      child: SizedBox.square(
        dimension: size,
        child: CustomPaint(
          painter: _MarkPainter(
            background: colors.primary,
            foreground: colors.primaryForeground,
          ),
        ),
      ),
    );
  }
}

class _MarkPainter extends CustomPainter {
  _MarkPainter({required this.background, required this.foreground});

  final Color background;
  final Color foreground;

  // The N glyph from the SVG, in its own units, and the transform that
  // places it in the 64-unit square: translate(15.575 44.533)
  // scale(0.03654 -0.03654).
  static const String _glyph =
      'M860 639V686C822 683 765 683 726 683C684 683 632 683 591 686V639H616'
      'C634 639 651 638 669 636C698 633 699 632 699 610V205L301 673'
      'C290 685 289 686 268 686H39V639H147V76C147 54 146 53 118 50'
      'C94 47 92 47 64 47H39V0C77 3 134 3 173 3C215 3 267 3 308 0V47H283'
      'C265 47 248 48 230 50C201 53 200 54 200 76V599L698 13'
      'C708 1 709 0 725 0C752 0 752 9 752 32V610C752 632 753 633 781 636'
      'C805 639 807 639 835 639Z';

  static final Path _glyphPath = _parse(_glyph);

  /// Parses the absolute M, L, H, V, C and Z commands the glyph uses.
  static Path _parse(String data) {
    final Path path = Path();
    final Iterable<RegExpMatch> tokens = RegExp(
      r'[MLHVCZ]|-?\d+(?:\.\d+)?',
    ).allMatches(data);
    final List<String> t = tokens.map((RegExpMatch m) => m.group(0)!).toList();
    double x = 0, y = 0;
    int i = 0;
    double next() => double.parse(t[i++]);
    while (i < t.length) {
      switch (t[i++]) {
        case 'M':
          path.moveTo(x = next(), y = next());
        case 'L':
          path.lineTo(x = next(), y = next());
        case 'H':
          path.lineTo(x = next(), y);
        case 'V':
          path.lineTo(x, y = next());
        case 'C':
          final double x1 = next(), y1 = next(), x2 = next(), y2 = next();
          path.cubicTo(x1, y1, x2, y2, x = next(), y = next());
        case 'Z':
          path.close();
      }
    }
    return path;
  }

  @override
  void paint(Canvas canvas, Size size) {
    final double unit = size.width / 64;
    canvas.drawRRect(
      RRect.fromRectAndRadius(Offset.zero & size, Radius.circular(14 * unit)),
      Paint()..color = background,
    );
    canvas
      ..save()
      ..scale(unit)
      ..translate(15.575, 44.533)
      ..scale(0.03654, -0.03654)
      ..drawPath(_glyphPath, Paint()..color = foreground)
      ..restore();
  }

  @override
  bool shouldRepaint(_MarkPainter old) =>
      old.background != background || old.foreground != foreground;
}
