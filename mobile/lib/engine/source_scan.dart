/// Built-in source-code rules for the on-device scanner (pure Dart).
///
/// Pattern matches are heuristics. They are always reported as "potential" findings with a confidence level
/// and secret values are redacted before they reach storage or a report.
import 'dart:math' as math;
import 'dart:typed_data';

import 'findings.dart';
import 'knowledge.dart';
import 'zip_reader.dart';

class _Compiled {
  _Compiled(this.rule, this.regexes);
  final SourceRule rule;
  final List<RegExp> regexes;
}

final List<_Compiled> _compiled = [
  for (final r in sourceRules)
    _Compiled(r, [
      for (var i = 0; i < r.patterns.length; i++)
        RegExp(r.patterns[i], caseSensitive: !r.caseInsensitive[i]),
    ]),
];

final RegExp _placeholder = RegExp(
  r'(changeme|change_me|your[_-]|example|placeholder|dummy|sample|xxxx|\*{3,}|<[^>]+>|\$\{|\{\{|%\(|process\.env|os\.environ|getenv|env\[|^password$|^secret$|^test|^todo|^none$|^null$|^true$|^false$)',
  caseSensitive: false,
);
final RegExp _testPath = RegExp(
  r'(^|/)(tests?|spec|__tests__|examples?|samples?|mocks?|fixtures?|docs?)(/|$)|\.(test|spec)\.',
  caseSensitive: false,
);

double _entropy(String s) {
  if (s.isEmpty) return 0;
  final counts = <int, int>{};
  for (final c in s.codeUnits) {
    counts[c] = (counts[c] ?? 0) + 1;
  }
  var h = 0.0;
  for (final n in counts.values) {
    final p = n / s.length;
    h -= p * (math.log(p) / math.ln2);
  }
  return h;
}

/// Scans [files]; returns findings and notes.
({List<Json> findings, List<String> notes}) scanFiles(
  List<ExtractedFile> files, {
  int maxFindings = 400,
}) {
  final findings = <Json>[];
  final notes = <String>[];
  final perRuleFile = <String, int>{};
  final sorted = List<ExtractedFile>.from(files)
    ..sort((a, b) => a.path.compareTo(b.path));
  for (final file in sorted) {
    final rel = file.path;
    final dot = rel.lastIndexOf('.');
    final ext = dot < 0 ? '' : rel.substring(dot).toLowerCase();
    final inTest = _testPath.hasMatch(rel);
    final lines = file.text.split('\n');
    for (var n = 0; n < lines.length; n++) {
      var line = lines[n].replaceAll('\r', '');
      if (line.length > 2000) line = line.substring(0, 2000);
      final stripped = line.trim();
      if (stripped.isEmpty) continue;
      final isComment =
          stripped.startsWith('#') ||
          stripped.startsWith('//') ||
          stripped.startsWith('*') ||
          stripped.startsWith('/*') ||
          stripped.startsWith('--');
      for (final c in _compiled) {
        final rule = c.rule;
        if (rule.ext != null && !rule.ext!.contains(ext)) continue;
        if (isComment && rule.category != 'Secrets') continue;
        for (final rx in c.regexes) {
          final m = rx.firstMatch(line);
          if (m == null) continue;
          final secret = (m.groupCount >= 1 && m.group(1) != null)
              ? m.group(1)!
              : m.group(0)!;
          if (rule.category == 'Secrets') {
            if (_placeholder.hasMatch(secret) &&
                (rule.id == 'SRC-SEC-005' || rule.id == 'SRC-SEC-006'))
              continue;
            if (rule.id == 'SRC-SEC-005' && _entropy(secret) < 3.0) continue;
          }
          final key = '${rule.id}|$rel';
          final count = (perRuleFile[key] ?? 0) + 1;
          perRuleFile[key] = count;
          if (count > 5) break;
          var snippet = stripped;
          if (rule.mask) {
            final keep = secret.length < 4 ? secret.length : 4;
            snippet = snippet.replaceAll(
              secret,
              '${secret.substring(0, keep)}...[redacted]',
            );
          }
          final confidence = inTest ? 'low' : rule.confidence;
          if (inTest) snippet += '   (test/example path, lower confidence)';
          findings.add({
            'rule_id': rule.id,
            'title': rule.title,
            'severity': rule.severity,
            'category': rule.category,
            'finding_type': 'potential',
            'confidence': confidence,
            'engine': 'builtin-source',
            'cwe': rule.cwe,
            'file_path': rel,
            'line': n + 1,
            'evidence': snippet.length > 400
                ? snippet.substring(0, 400)
                : snippet,
            'description': rule.simple,
            'simple_explanation': rule.simple,
            'why_it_matters': rule.why,
            'remediation': rule.fix,
            'url': null,
            'http_status': null,
            'cvss_score': null,
            'cvss_vector': null,
            'references': <String>[],
          });
          break;
        }
        if (findings.length >= maxFindings) {
          notes.add(
            'Built-in scanner stopped after $maxFindings findings; review and rescan.',
          );
          return (findings: findings, notes: notes);
        }
      }
    }
  }
  return (findings: findings, notes: notes);
}

Json? manifestFinding(List<String> manifests) {
  if (manifests.isEmpty) return null;
  return {
    'rule_id': 'SRC-DEP-001',
    'title': 'Dependency manifests detected',
    'severity': 'info',
    'category': 'Dependencies',
    'finding_type': 'observation',
    'confidence': 'high',
    'engine': 'builtin-source',
    'cwe': null,
    'file_path': manifests.first,
    'line': null,
    'evidence': manifests.take(30).join('\n'),
    'description':
        'Files that list the third-party packages this project depends on.',
    'simple_explanation':
        'The project uses third-party packages. Old versions of packages often contain known vulnerabilities.',
    'why_it_matters':
        'Most real-world breaches use known flaws in outdated dependencies.',
    'remediation':
        'Run a dependency vulnerability scan (for example Trivy or OSV through a SecureScan AI server) and keep packages updated.',
    'url': null,
    'http_status': null,
    'cvss_score': null,
    'cvss_vector': null,
    'references': <String>[],
  };
}

class SourceOutcome {
  SourceOutcome(this.findings, this.notes, this.detail);
  final List<Json> findings;
  final List<String> notes;
  final String detail;
}

/// Complete source scan of a ZIP held in memory. Throws [ZipException] for unsafe archives.
SourceOutcome scanArchive(
  Uint8List zip, {
  ZipLimits limits = const ZipLimits(),
}) {
  final archive = readArchive(zip, limits: limits);
  final s = archive.stats;
  final notes = <String>[
    'Extracted ${s.extracted} file(s) (${s.bytes ~/ 1024} KB). Skipped: ${s.skippedVendor} vendor/build, ${s.skippedBinary} binary/other, '
        '${s.skippedLarge} oversize, ${s.skippedLinks} symlink(s).',
  ];
  final result = scanFiles(archive.files);
  notes.addAll(result.notes);
  final findings = List<Json>.from(result.findings);
  final mf = manifestFinding(s.manifests);
  if (mf != null) {
    findings.add(mf);
    notes.add(
      'Dependency vulnerability check was NOT performed (no dependency database is available on the phone).',
    );
  }
  return SourceOutcome(
    findings,
    notes,
    'Pattern rules; findings are potential issues that need review.',
  );
}
