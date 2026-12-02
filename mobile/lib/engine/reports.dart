/// JSON, CSV and PDF reports built from a stored scan record (pure Dart).
import 'dart:convert';
import 'dart:typed_data';

import 'findings.dart';
import 'knowledge.dart';
import 'pdf_writer.dart';

const String appName = 'SecureScan AI';
const String appVersion = '1.1.0';

const String disclaimer =
    'This report was generated automatically by SecureScan AI. Automated scanning finds only a subset of '
    'possible weaknesses and may report false positives or miss real issues. It is not a penetration test or '
    'a guarantee of security. Use it only for systems you own or are explicitly authorized to assess, and '
    'have findings reviewed by a qualified person before acting on them.';

const Map<String, List<String>> limitations = {
  'website': [
    'Only the checks listed in the scan configuration were run; the application was not crawled in depth.',
    'Missing security headers and similar controls are reported as hardening gaps, not as proof of an exploitable vulnerability.',
    'Authenticated areas, business logic and client-side code were not tested.',
    'TLS checks cover the certificate only; they are not a full cipher-suite audit.',
  ],
  'source': [
    'Built-in rules are pattern-based heuristics and are reported as potential issues that need human review.',
    'Uploaded code was never executed and dependencies were never installed; only text and manifest files were read.',
    'Vendor, build and binary files were skipped; see the scan notes for counts.',
    'Dependency vulnerability databases (Trivy, OSV) are not available in standalone mode.',
  ],
};

const Map<String, String> typeLabel = {
  'vulnerability': 'Verified vulnerability',
  'misconfiguration': 'Misconfiguration',
  'missing_control': 'Missing security control',
  'potential': 'Potential issue (needs review)',
  'observation': 'Observation',
};
const Map<String, String> riskLabel = {
  'critical': 'Critical',
  'high': 'High',
  'medium': 'Medium',
  'low': 'Low',
  'minimal': 'Minimal',
};
const Map<String, String> sevLabel = {
  'critical': 'Critical',
  'high': 'High',
  'medium': 'Medium',
  'low': 'Low',
  'info': 'Informational',
};

List<Json> _findings(Json scan) => ((scan['findings'] as List?) ?? const [])
    .whereType<Map<String, dynamic>>()
    .toList();

Json buildReportMap(Json scan) {
  const keys = [
    'id',
    'scan_type',
    'mode',
    'target',
    'status',
    'created_at',
    'started_at',
    'finished_at',
    'owner',
    'active_checks',
    'config',
  ];
  return {
    'report': {
      'id': scan['report_id'],
      'generated_at': DateTime.now().toUtc().toIso8601String(),
      'generator': '$appName $appVersion',
    },
    'scan': {for (final k in keys) k: scan[k]},
    'score': {
      'value': scan['score'],
      'risk_level': scan['risk_level'],
      'methodology': scoreMethodology,
    },
    'summary': scan['summary'] ?? const {},
    'engines': scan['engines'] ?? const [],
    'notes': scan['notes'] ?? const [],
    'findings': _findings(scan),
    'limitations': limitations[scan['scan_type']] ?? const <String>[],
    'disclaimer': disclaimer,
  };
}

Uint8List buildReportJson(Json scan) => Uint8List.fromList(
  utf8.encode(const JsonEncoder.withIndent('  ').convert(buildReportMap(scan))),
);

const List<String> csvColumns = [
  'report_id',
  'scan_id',
  'target',
  'severity',
  'title',
  'category',
  'finding_type',
  'confidence',
  'engine',
  'rule_id',
  'cwe',
  'cvss_score',
  'url',
  'file_path',
  'line',
  'http_status',
  'evidence',
  'remediation',
];

/// Neutralises spreadsheet formula injection.
String csvSafe(Object? value) {
  var s = value == null ? '' : value.toString();
  if (s.isNotEmpty && '=+-@\t\r'.contains(s[0])) s = "'$s";
  return s;
}

String _csvCell(String s) =>
    (s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r'))
    ? '"${s.replaceAll('"', '""')}"'
    : s;

Uint8List buildReportCsv(Json scan) {
  final sb = StringBuffer('\uFEFF')..write('${csvColumns.join(',')}\r\n');
  for (final f in _findings(scan)) {
    final row = {
      'report_id': scan['report_id'],
      'scan_id': scan['id'],
      'target': scan['target'],
      'severity': f['severity'],
      'title': f['title'],
      'category': f['category'],
      'finding_type': f['finding_type'],
      'confidence': f['confidence'],
      'engine': f['engine'],
      'rule_id': f['rule_id'],
      'cwe': f['cwe'],
      'cvss_score': f['cvss_score'],
      'url': f['url'],
      'file_path': f['file_path'],
      'line': f['line'],
      'http_status': f['http_status'],
      'evidence': (f['evidence'] ?? '').toString().replaceAll('\r', ' '),
      'remediation': f['remediation'],
    };
    sb.write(
      '${csvColumns.map((c) => _csvCell(csvSafe(row[c]))).join(',')}\r\n',
    );
  }
  return Uint8List.fromList(utf8.encode(sb.toString()));
}

// ---------------------------------------------------------------------- PDF
const PdfColor _navy = PdfColor(0.043, 0.106, 0.227);
const PdfColor _blue = PdfColor(0.184, 0.435, 0.929);
const PdfColor _ink = PdfColor(0.09, 0.137, 0.231);
const PdfColor _muted = PdfColor(0.357, 0.42, 0.541);
const PdfColor _lineC = PdfColor(0.835, 0.863, 0.918);
const PdfColor _bg = PdfColor(0.965, 0.973, 0.988);
const PdfColor _codeBg = PdfColor(0.945, 0.957, 0.98);
const PdfColor _white = PdfColor(1, 1, 1);
const Map<String, PdfColor> _sev = {
  'critical': PdfColor(0.776, 0.157, 0.157),
  'high': PdfColor(0.902, 0.318, 0),
  'medium': PdfColor(0.71, 0.506, 0),
  'low': PdfColor(0.082, 0.396, 0.753),
  'info': PdfColor(0.329, 0.431, 0.478),
};

const int _maxPdfFindings = 300;

class _Flow {
  _Flow(this.doc, this.reportId) {
    startPage();
  }
  final PdfDocument doc;
  final String reportId;
  static const double left = 51;
  static const double top = 48;
  static const double bottom = 58;
  double y = top;
  double get width => pageWidth - left * 2;

  void startPage() {
    doc.newPage();
    y = top;
    doc.line(
      left,
      pageHeight - 40,
      pageWidth - left,
      pageHeight - 40,
      _lineC,
      width: 0.6,
    );
    doc.text(
      '$appName - Report $reportId - Confidential',
      left,
      pageHeight - 28,
      size: 7.5,
      color: _muted,
    );
    final label = 'Page ${doc.pageCount}';
    doc.text(
      label,
      pageWidth - left - textWidth(label, PdfFont.regular, 7.5),
      pageHeight - 28,
      size: 7.5,
      color: _muted,
    );
  }

  void ensure(double h) {
    if (y + h > pageHeight - bottom) startPage();
  }

  void gap(double h) => y += h;

  /// Wrapped paragraph; returns after the last line. Breaks across pages line by line.
  void paragraph(
    String text, {
    PdfFont font = PdfFont.regular,
    double size = 9.2,
    PdfColor color = _ink,
    double indent = 0,
    double? leading,
    double after = 0,
  }) {
    final lead = leading ?? size * 1.42;
    for (final line in wrapText(text, font, size, width - indent)) {
      ensure(lead);
      doc.text(
        line,
        left + indent,
        y + size,
        font: font,
        size: size,
        color: color,
      );
      y += lead;
    }
    y += after;
  }

  void heading(String text) {
    ensure(34);
    y += 10;
    doc.text(text, left, y + 13, font: PdfFont.bold, size: 13, color: _navy);
    y += 22;
  }

  void circle(double cx, double cy, double r, PdfColor color) {
    const k = 0.5523;
    doc.path([
      'm',
      cx + r,
      cy,
      'c',
      cx + r,
      cy + k * r,
      cx + k * r,
      cy + r,
      cx,
      cy + r,
      'c',
      cx - k * r,
      cy + r,
      cx - r,
      cy + k * r,
      cx - r,
      cy,
      'c',
      cx - r,
      cy - k * r,
      cx - k * r,
      cy - r,
      cx,
      cy - r,
      'c',
      cx + k * r,
      cy - r,
      cx + r,
      cy - k * r,
      cx + r,
      cy,
    ], color);
  }

  void monoBox(String evidence) {
    final lines = wrapText(
      evidence.length > 1200 ? '${evidence.substring(0, 1200)}...' : evidence,
      PdfFont.mono,
      7.8,
      width - 12,
    );
    var i = 0;
    while (i < lines.length) {
      var room = ((pageHeight - bottom - y - 8) / 10).floor();
      if (room < 2) {
        startPage();
        room = ((pageHeight - bottom - y - 8) / 10).floor();
      }
      final n = lines.length - i < room ? lines.length - i : room;
      doc.rect(left, y, width, n * 10 + 8, _codeBg);
      for (var k = 0; k < n; k++) {
        doc.text(
          lines[i + k],
          left + 6,
          y + 4 + 7.8 + k * 10,
          font: PdfFont.mono,
          size: 7.8,
          color: _ink,
        );
      }
      y += n * 10 + 8;
      i += n;
    }
    y += 4;
  }
}

String _fmtDate(Object? iso) {
  final d = DateTime.tryParse('${iso ?? ''}');
  if (d == null) return '-';
  final u = d.toUtc();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${u.year}-${two(u.month)}-${two(u.day)} ${two(u.hour)}:${two(u.minute)} UTC';
}

Uint8List buildReportPdf(Json scan) {
  final doc = PdfDocument();
  final reportId = '${scan['report_id']}';
  final f = _Flow(doc, reportId);
  final findings = _findings(scan);
  final summary = ((scan['summary'] as Map?) ?? const {})
      .cast<String, dynamic>();

  // header
  doc.path([
    'm',
    68,
    45,
    'l',
    85,
    51.4,
    'l',
    85,
    63.7,
    'c',
    85,
    74,
    78,
    82,
    68,
    87,
    'c',
    58,
    82,
    51,
    74,
    51,
    63.7,
    'l',
    51,
    51.4,
    'h',
  ], _blue);
  f.circle(68, 65, 8.5, _white);
  f.circle(68, 65, 6, _blue);
  doc.line(68, 65, 74, 59, const PdfColor(0.133, 0.827, 0.933), width: 2.2);
  f.circle(68, 65, 2, _white);
  doc.text(appName, 98, 64, font: PdfFont.bold, size: 20, color: _navy);
  doc.text('Vulnerability Assessment Report', 98, 80, size: 10, color: _ink);
  doc.line(_Flow.left, 94, pageWidth - _Flow.left, 94, _blue, width: 1.2);
  f.y = 106;

  // meta
  final engines = ((scan['engines'] as List?) ?? const [])
      .whereType<Map>()
      .map((e) => '${e['name']} (${e['status']})')
      .join(', ');
  final target = '${scan['target']}';
  final rows = <List<String>>[
    ['Report ID', reportId],
    ['Target', target.length > 200 ? target.substring(0, 200) : target],
    [
      'Scan type',
      scan['scan_type'] == 'website' ? 'Website' : 'Source code (ZIP)',
    ],
    [
      'Scan mode',
      '${scan['mode']}'.isEmpty
          ? '-'
          : '${scan['mode']}'[0].toUpperCase() + '${scan['mode']}'.substring(1),
    ],
    [
      'Status',
      '${scan['status']}'.isEmpty
          ? '-'
          : '${scan['status']}'[0].toUpperCase() +
                '${scan['status']}'.substring(1),
    ],
    ['Started', _fmtDate(scan['started_at'])],
    ['Finished', _fmtDate(scan['finished_at'])],
    ['Run on', 'This phone (standalone mode)'],
    [
      'Active checks',
      scan['active_checks'] == true
          ? 'Yes (confirmed by the user)'
          : 'No (passive only)',
    ],
    ['Engines', engines.isEmpty ? '-' : engines],
  ];
  for (var i = 0; i < rows.length; i++) {
    final lines = wrapText(rows[i][1], PdfFont.regular, 9.2, f.width - 120);
    final h = lines.length * 13.0 + 6;
    f.ensure(h);
    if (i.isEven) doc.rect(_Flow.left, f.y, f.width, h, _bg);
    doc.text(
      rows[i][0],
      _Flow.left + 6,
      f.y + 12,
      font: PdfFont.bold,
      size: 8,
      color: _muted,
    );
    for (var k = 0; k < lines.length; k++) {
      doc.text(
        lines[k],
        _Flow.left + 118,
        f.y + 12 + k * 13,
        size: 9.2,
        color: _ink,
      );
    }
    f.y += h;
  }

  // summary
  f.heading('Executive summary');
  final score = scan['score'] is num ? (scan['score'] as num).toInt() : 0;
  final scoreColor = score >= 80
      ? const PdfColor(0.18, 0.49, 0.2)
      : (score >= 50 ? _sev['medium']! : _sev['critical']!);
  f.ensure(70);
  doc.rect(_Flow.left, f.y, f.width, 56, _lineC);
  doc.rect(_Flow.left + 0.8, f.y + 0.8, f.width - 1.6, 54.4, _bg);
  doc.text(
    '$score',
    _Flow.left + 16,
    f.y + 38,
    font: PdfFont.bold,
    size: 30,
    color: scoreColor,
  );
  doc.text(
    '/ 100',
    _Flow.left + 16 + textWidth('$score', PdfFont.bold, 30) + 4,
    f.y + 38,
    size: 11,
    color: _muted,
  );
  doc.text(
    'Overall risk: ${riskLabel[scan['risk_level']] ?? '-'}',
    _Flow.left + 170,
    f.y + 24,
    font: PdfFont.bold,
    size: 11,
    color: _ink,
  );
  doc.text(
    '${summary['total'] ?? 0} finding(s) recorded.',
    _Flow.left + 170,
    f.y + 40,
    size: 10,
    color: _ink,
  );
  f.y += 66;
  f.paragraph(
    'How the score is calculated. $scoreMethodology',
    size: 8,
    color: _muted,
    after: 8,
  );
  final maxCount = severities.fold<int>(
    1,
    (m, s) => (summary[s] as int? ?? 0) > m ? (summary[s] as int? ?? 0) : m,
  );
  f.ensure(7 * 18);
  for (final s in severities) {
    final n = (summary[s] as int?) ?? 0;
    doc.text(sevLabel[s]!, _Flow.left, f.y + 9, size: 8.5, color: _ink);
    doc.rect(
      _Flow.left + 80,
      f.y,
      300,
      10,
      const PdfColor(0.906, 0.925, 0.961),
    );
    if (n > 0)
      doc.rect(
        _Flow.left + 80,
        f.y,
        (300 * n / maxCount).clamp(4, 300).toDouble(),
        10,
        _sev[s]!,
      );
    doc.text(
      '$n',
      _Flow.left + 392,
      f.y + 9,
      font: PdfFont.bold,
      size: 9,
      color: _ink,
    );
    f.y += 18;
  }

  // engines
  final engineRows = ((scan['engines'] as List?) ?? const [])
      .whereType<Map>()
      .toList();
  if (engineRows.isNotEmpty) {
    f.heading('Scan engines');
    f.ensure(22);
    doc.rect(_Flow.left, f.y, f.width, 17, _navy);
    for (final h in [
      ['Engine', 6.0],
      ['Status', 170.0],
      ['Findings', 240.0],
      ['Detail', 296.0],
    ]) {
      doc.text(
        h[0] as String,
        _Flow.left + (h[1] as double),
        f.y + 12,
        font: PdfFont.bold,
        size: 8.5,
        color: _white,
      );
    }
    f.y += 17;
    for (final e in engineRows) {
      final nameLines = wrapText('${e['name']}', PdfFont.regular, 8.5, 156);
      final detailLines = wrapText(
        '${e['detail'] ?? ''}',
        PdfFont.regular,
        8,
        f.width - 304,
      );
      final n = nameLines.length > detailLines.length
          ? nameLines.length
          : detailLines.length;
      final h = n * 11.0 + 8;
      f.ensure(h);
      doc.line(
        _Flow.left,
        f.y + h,
        pageWidth - _Flow.left,
        f.y + h,
        _lineC,
        width: 0.4,
      );
      for (var k = 0; k < nameLines.length; k++) {
        doc.text(
          nameLines[k],
          _Flow.left + 6,
          f.y + 12 + k * 11,
          size: 8.5,
          color: _ink,
        );
      }
      doc.text(
        '${e['status']}',
        _Flow.left + 170,
        f.y + 12,
        size: 8.5,
        color: _ink,
      );
      doc.text(
        '${e['findings'] ?? 0}',
        _Flow.left + 240,
        f.y + 12,
        size: 8.5,
        color: _ink,
      );
      for (var k = 0; k < detailLines.length; k++) {
        doc.text(
          detailLines[k],
          _Flow.left + 296,
          f.y + 12 + k * 11,
          size: 8,
          color: _muted,
        );
      }
      f.y += h;
    }
  }

  // findings
  f.heading('Detailed findings');
  if (findings.isEmpty)
    f.paragraph('No findings were recorded for the checks that were run.');
  for (var i = 0; i < findings.length && i < _maxPdfFindings; i++) {
    final x = findings[i];
    final sev = '${x['severity']}';
    f.ensure(70);
    final tag = '[${(sevLabel[sev] ?? sev).toUpperCase()}]';
    final title = '${x['title']}'.length > 220
        ? '${x['title']}'.substring(0, 220)
        : '${x['title']}';
    final lines = wrapText(
      '$tag ${i + 1}. $title',
      PdfFont.bold,
      10.5,
      f.width,
    );
    for (var k = 0; k < lines.length; k++) {
      f.ensure(15);
      if (k == 0 && lines[k].startsWith(tag)) {
        doc.text(
          tag,
          _Flow.left,
          f.y + 10.5,
          font: PdfFont.bold,
          size: 10.5,
          color: _sev[sev] ?? _muted,
        );
        doc.text(
          lines[k].substring(tag.length),
          _Flow.left + textWidth(tag, PdfFont.bold, 10.5),
          f.y + 10.5,
          font: PdfFont.bold,
          size: 10.5,
          color: _ink,
        );
      } else {
        doc.text(
          lines[k],
          _Flow.left,
          f.y + 10.5,
          font: PdfFont.bold,
          size: 10.5,
          color: _ink,
        );
      }
      f.y += 15;
    }
    final meta = [
      'Category: ${x['category']}',
      typeLabel[x['finding_type']] ?? '${x['finding_type']}',
      'Confidence: ${x['confidence']}',
      'Engine: ${x['engine']}',
    ];
    if (x['cwe'] != null && '${x['cwe']}'.isNotEmpty) meta.add('${x['cwe']}');
    if (x['cvss_score'] != null) meta.add('CVSS ${x['cvss_score']}');
    f.paragraph(meta.join(' | '), size: 8, color: _muted);
    final loc = (x['url'] != null && '${x['url']}'.isNotEmpty)
        ? '${x['url']}'
        : ('${x['file_path'] ?? ''}${x['line'] != null ? ':${x['line']}' : ''}');
    if (loc.isNotEmpty)
      f.paragraph(
        'Location: ${loc.length > 300 ? loc.substring(0, 300) : loc}',
      );
    if (x['http_status'] != null)
      f.paragraph('HTTP status: ${x['http_status']}');
    final desc = '${x['description'] ?? ''}'.isEmpty
        ? '${x['simple_explanation'] ?? ''}'
        : '${x['description']}';
    f.paragraph(desc.length > 900 ? '${desc.substring(0, 900)}...' : desc);
    final ev = '${x['evidence'] ?? ''}';
    if (ev.isNotEmpty) {
      f.ensure(40);
      f.paragraph(
        'Evidence',
        font: PdfFont.bold,
        size: 8.5,
        color: _muted,
        after: 3,
      );
      f.monoBox(ev);
    }
    final fix = '${x['remediation'] ?? ''}';
    if (fix.isNotEmpty) {
      f.ensure(32);
      f.paragraph(
        'Recommended fix',
        font: PdfFont.bold,
        size: 8.5,
        color: _muted,
        after: 3,
      );
      f.paragraph(fix.length > 700 ? '${fix.substring(0, 700)}...' : fix);
    }
    f.gap(9);
  }
  if (findings.length > _maxPdfFindings) {
    f.paragraph(
      'Only the first $_maxPdfFindings of ${findings.length} findings are shown in this PDF. Export the JSON or CSV report for the complete list.',
    );
  }

  f.heading('Scan limitations');
  for (final n in [
    ...((scan['notes'] as List?) ?? const []).map((e) => '$e'),
    ...(limitations[scan['scan_type']] ?? const <String>[]),
  ]) {
    f.paragraph('- $n');
  }
  f.heading('Disclaimer');
  f.paragraph(disclaimer, size: 8, color: _muted);
  return doc.build(title: '$appName report $reportId');
}
