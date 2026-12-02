/// Finding construction, summary and scoring shared by the website and source scanners.
import 'knowledge.dart';

typedef Json = Map<String, dynamic>;

const List<String> severities = ['critical', 'high', 'medium', 'low', 'info'];

/// Fatal problem that makes the scan fail with a readable message.
class ScanFailure implements Exception {
  ScanFailure(this.message);
  final String message;
  @override
  String toString() => message;
}

Json makeWebFinding(
  String ruleId,
  String evidence, {
  String? url,
  int? httpStatus,
  String? severity,
  String? confidence,
  String? findingType,
  String? title,
}) {
  final r = webRules[ruleId]!;
  return {
    'rule_id': ruleId,
    'title': title ?? r.title,
    'severity': severity ?? r.severity,
    'category': r.category,
    'finding_type': findingType ?? r.type,
    'confidence': confidence ?? 'high',
    'engine': 'builtin-web',
    'cwe': r.cwe,
    'description': r.simple,
    'simple_explanation': r.simple,
    'why_it_matters': r.why,
    'remediation': r.fix,
    'evidence': evidence.length > 4000 ? evidence.substring(0, 4000) : evidence,
    'url': url,
    'http_status': httpStatus,
    'file_path': null,
    'line': null,
    'cvss_score': null,
    'cvss_vector': null,
    'references': <String>[],
  };
}

List<Json> sortFindings(List<Json> findings) {
  int rank(Json f) {
    final i = severities.indexOf(f['severity'] as String);
    return i < 0 ? 9 : i;
  }

  final copy = List<Json>.from(findings);
  copy.sort((a, b) {
    final c = rank(a).compareTo(rank(b));
    return c != 0 ? c : (a['title'] as String).compareTo(b['title'] as String);
  });
  return copy;
}

Map<String, int> summarize(List<Json> findings) {
  final counts = {for (final s in severities) s: 0};
  for (final f in findings) {
    final s = f['severity'] as String;
    counts[s] = (counts[s] ?? 0) + 1;
  }
  counts['total'] = findings.length;
  return counts;
}

/// Python-style rounding (half to even) so scores match the server implementation exactly.
int _roundHalfEven(double x) {
  final floor = x.floorToDouble();
  final diff = x - floor;
  if (diff < 0.5) return floor.toInt();
  if (diff > 0.5) return floor.toInt() + 1;
  return floor.toInt().isEven ? floor.toInt() : floor.toInt() + 1;
}

({int score, String risk}) computeScore(List<Json> findings) {
  final seen = <String, double>{};
  for (final f in findings) {
    if (f['finding_type'] == 'observation' || f['severity'] == 'info') continue;
    final key = ((f['rule_id'] as String?)?.isNotEmpty ?? false)
        ? f['rule_id'] as String
        : f['title'] as String;
    final points =
        (scoreDeduction[f['severity']] ?? 0) *
        (confidenceWeight[f['confidence']] ?? 0.75);
    final prev = seen[key] ?? 0;
    seen[key] = points > prev ? points : prev;
  }
  final total = seen.values.fold<double>(0, (a, b) => a + b);
  final raw = _roundHalfEven(100 - total);
  final score = raw < 0 ? 0 : raw;
  final effective = <String>{};
  for (final f in findings) {
    if (f['finding_type'] == 'observation') continue;
    final sev = f['severity'] as String;
    effective.add(
      f['confidence'] == 'low' && (sev == 'critical' || sev == 'high')
          ? 'medium'
          : sev,
    );
  }
  String risk;
  if (effective.contains('critical')) {
    risk = 'critical';
  } else if (effective.contains('high') || score < 50) {
    risk = 'high';
  } else if (effective.contains('medium') || score < 80) {
    risk = 'medium';
  } else if (effective.contains('low')) {
    risk = 'low';
  } else {
    risk = 'minimal';
  }
  return (score: score, risk: risk);
}
