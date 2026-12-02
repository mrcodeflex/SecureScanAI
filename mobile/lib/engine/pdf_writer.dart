/// Minimal PDF 1.4 writer (pure Dart): text with the standard Helvetica/Courier fonts, rectangles and paths.
/// The output is plain ASCII (non-ASCII text is written as octal escapes), so byte offsets are exact.
import 'dart:convert';
import 'dart:typed_data';

import 'pdf_metrics.dart';

const double pageWidth = 595.28;
const double pageHeight = 841.89;

enum PdfFont { regular, bold, mono }

class PdfColor {
  const PdfColor(this.r, this.g, this.b);
  final double r;
  final double g;
  final double b;
  factory PdfColor.hex(int rgb) => PdfColor(
    ((rgb >> 16) & 255) / 255,
    ((rgb >> 8) & 255) / 255,
    (rgb & 255) / 255,
  );
  String get fill =>
      '${r.toStringAsFixed(3)} ${g.toStringAsFixed(3)} ${b.toStringAsFixed(3)} rg';
  String get stroke =>
      '${r.toStringAsFixed(3)} ${g.toStringAsFixed(3)} ${b.toStringAsFixed(3)} RG';
}

const Map<int, int> _cp1252Extra = {
  0x20AC: 0x80,
  0x201A: 0x82,
  0x0192: 0x83,
  0x201E: 0x84,
  0x2026: 0x85,
  0x2020: 0x86,
  0x2021: 0x87,
  0x02C6: 0x88,
  0x2030: 0x89,
  0x0160: 0x8A,
  0x2039: 0x8B,
  0x0152: 0x8C,
  0x017D: 0x8E,
  0x2018: 0x91,
  0x2019: 0x92,
  0x201C: 0x93,
  0x201D: 0x94,
  0x2022: 0x95,
  0x2013: 0x96,
  0x2014: 0x97,
  0x02DC: 0x98,
  0x2122: 0x99,
  0x0161: 0x9A,
  0x203A: 0x9B,
  0x0153: 0x9C,
  0x017E: 0x9E,
  0x0178: 0x9F,
};

/// Maps text to WinAnsi bytes; unsupported characters become '?', control characters are dropped.
List<int> toWinAnsi(String s) {
  final out = <int>[];
  for (final r in s.runes) {
    if (r == 9) {
      out.addAll([32, 32]);
    } else if (r < 32 || r == 127) {
      continue;
    } else if (r < 128 || (r >= 0xA0 && r <= 0xFF)) {
      out.add(r);
    } else {
      out.add(_cp1252Extra[r] ?? 63);
    }
  }
  return out;
}

String _escape(List<int> bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    if (b == 0x28 || b == 0x29 || b == 0x5C) {
      sb
        ..write('\\')
        ..writeCharCode(b);
    } else if (b < 32 || b > 126) {
      sb.write('\\${b.toRadixString(8).padLeft(3, '0')}');
    } else {
      sb.writeCharCode(b);
    }
  }
  return sb.toString();
}

double textWidth(String s, PdfFont font, double size) {
  if (font == PdfFont.mono) return toWinAnsi(s).length * 600 * size / 1000;
  final table = font == PdfFont.bold ? helveticaBoldWidths : helveticaWidths;
  var w = 0;
  for (final b in toWinAnsi(s)) {
    final i = b - 32;
    w += (i >= 0 && i < table.length) ? table[i] : 500;
  }
  return w * size / 1000;
}

/// Splits [text] into lines no wider than [maxWidth] (breaking long words when necessary).
List<String> wrapText(String text, PdfFont font, double size, double maxWidth) {
  final lines = <String>[];
  for (final paragraph in text.replaceAll('\r', '').split('\n')) {
    var line = '';
    for (var word in paragraph.split(' ')) {
      while (textWidth(word, font, size) > maxWidth) {
        // break an over-long word at the last character that fits
        var cut = word.length;
        while (cut > 1 &&
            textWidth(word.substring(0, cut), font, size) > maxWidth) {
          cut--;
        }
        if (line.isNotEmpty) {
          lines.add(line);
          line = '';
        }
        lines.add(word.substring(0, cut));
        word = word.substring(cut);
      }
      final candidate = line.isEmpty ? word : '$line $word';
      if (line.isNotEmpty && textWidth(candidate, font, size) > maxWidth) {
        lines.add(line);
        line = word;
      } else {
        line = candidate;
      }
    }
    lines.add(line);
  }
  return lines;
}

class PdfDocument {
  final List<StringBuffer> _pages = [];

  int get pageCount => _pages.length;

  void newPage() => _pages.add(StringBuffer());

  StringBuffer get _cur => _pages.last;

  static String _f(double v) => v.toStringAsFixed(2);

  /// [x], [yTop] are measured from the top-left corner of the page.
  void rect(double x, double yTop, double w, double h, PdfColor color) {
    _cur.writeln(
      '${color.fill} ${_f(x)} ${_f(pageHeight - yTop - h)} ${_f(w)} ${_f(h)} re f',
    );
  }

  void line(
    double x1,
    double y1,
    double x2,
    double y2,
    PdfColor color, {
    double width = 1,
  }) {
    _cur.writeln(
      '${color.stroke} ${_f(width)} w ${_f(x1)} ${_f(pageHeight - y1)} m ${_f(x2)} ${_f(pageHeight - y2)} l S',
    );
  }

  /// Draws one line of text whose baseline is at [baselineTop].
  void text(
    String s,
    double x,
    double baselineTop, {
    PdfFont font = PdfFont.regular,
    double size = 10,
    PdfColor color = const PdfColor(0, 0, 0),
  }) {
    final name = font == PdfFont.bold
        ? 'F2'
        : (font == PdfFont.mono ? 'F3' : 'F1');
    _cur.writeln(
      'BT ${color.fill} /$name ${_f(size)} Tf ${_f(x)} ${_f(pageHeight - baselineTop)} Td (${_escape(toWinAnsi(s))}) Tj ET',
    );
  }

  /// Filled polygon / curve path in top-left coordinates; [ops] uses 'm', 'l', 'c' with flat numbers.
  void path(List<Object> ops, PdfColor color) {
    final sb = StringBuffer();
    var i = 0;
    while (i < ops.length) {
      final op = ops[i++] as String;
      final n = op == 'c' ? 6 : (op == 'h' ? 0 : 2);
      final nums = <String>[];
      for (var k = 0; k < n; k += 2) {
        nums
          ..add(_f((ops[i + k] as num).toDouble()))
          ..add(_f(pageHeight - (ops[i + k + 1] as num).toDouble()));
      }
      i += n;
      sb.write('${nums.join(' ')} $op ');
    }
    _cur.writeln('${color.fill} ${sb}f');
  }

  Uint8List build({String title = 'Report'}) {
    final objects = <String>[];
    // 1 catalog, 2 pages, 3-5 fonts, then (page, content) pairs
    final kids = <String>[];
    final pageObjs = <String>[];
    for (var i = 0; i < _pages.length; i++) {
      final pageNo = 6 + i * 2;
      kids.add('$pageNo 0 R');
      final content = _pages[i].toString();
      pageObjs
        ..add(
          '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${_f(pageWidth)} ${_f(pageHeight)}] '
          '/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${pageNo + 1} 0 R >>',
        )
        ..add('<< /Length ${content.length} >>\nstream\n${content}endstream');
    }
    objects
      ..add('<< /Type /Catalog /Pages 2 0 R >>')
      ..add(
        '<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${_pages.length} >>',
      )
      ..add(
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
      )
      ..add(
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>',
      )
      ..add(
        '<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>',
      )
      ..addAll(pageObjs);
    final info = objects.length + 1;
    objects.add(
      '<< /Title (${_escape(toWinAnsi(title))}) /Producer (SecureScan AI) >>',
    );
    final sb = StringBuffer('%PDF-1.4\n');
    final offsets = <int>[];
    for (var i = 0; i < objects.length; i++) {
      offsets.add(sb.length);
      sb.write('${i + 1} 0 obj\n${objects[i]}\nendobj\n');
    }
    final xref = sb.length;
    sb.write('xref\n0 ${objects.length + 1}\n0000000000 65535 f \n');
    for (final o in offsets) {
      sb.write('${o.toString().padLeft(10, '0')} 00000 n \n');
    }
    sb.write(
      'trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info $info 0 R >>\nstartxref\n$xref\n%%EOF\n',
    );
    return Uint8List.fromList(latin1.encode(sb.toString()));
  }
}
