/// Runs scans entirely on the device and keeps their results in a [LocalStore].
/// This is the "standalone" engine: no server, no account, no cloud.
import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'findings.dart';
import 'local_store.dart';
import 'netsafe.dart';
import 'reports.dart';
import 'source_scan.dart';
import 'web_checks.dart';
import 'zip_reader.dart';

/// A problem the user can fix (bad URL, wrong file type, ...).
class LocalScanException implements Exception {
  LocalScanException(this.message);
  final String message;
  @override
  String toString() => message;
}

String _iso() => DateTime.now().toUtc().toIso8601String().replaceFirst(
  RegExp(r'\.\d+Z$'),
  'Z',
);

String _newId() {
  final r = Random.secure();
  return List.generate(
    16,
    (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
}

Json _copy(Json j) => jsonDecode(jsonEncode(j)) as Json;

Json _lite(Json s) => {...s, 'findings': <Json>[]};

class LocalScanner {
  LocalScanner(
    this.store, {
    this.allowPrivateTargets = false,
    this.requestTimeout = const Duration(seconds: 10),
    this.maxRequests = 120,
    this.requestDelay = const Duration(milliseconds: 150),
    this.maxUploadBytes = 50 * 1024 * 1024,
    this.scanTimeout = const Duration(minutes: 15),
    this.ownerName = 'This phone',
  });

  final LocalStore store;
  final bool allowPrivateTargets;
  final Duration requestTimeout;
  final int maxRequests;
  final Duration requestDelay;
  final int maxUploadBytes;
  final Duration scanTimeout;
  final String ownerName;

  final Map<String, Json> _live = {};
  final Set<String> _cancelled = {};
  final Map<String, Future<void>> _tasks = {};

  Json _newScan(
    String type,
    String mode,
    String target, {
    bool active = false,
    Json config = const {},
  }) {
    final id = _newId();
    final day = DateTime.now().toUtc();
    String two(int n) => n.toString().padLeft(2, '0');
    return {
      'id': id,
      'report_id':
          'SSAI-${day.year}${two(day.month)}${two(day.day)}-${id.substring(0, 8).toUpperCase()}',
      'scan_type': type,
      'mode': mode,
      'target': target,
      'status': 'queued',
      'progress': 0,
      'progress_message': 'Queued',
      'created_at': _iso(),
      'started_at': null,
      'finished_at': null,
      'owner': ownerName,
      'user_id': 0,
      'score': null,
      'risk_level': null,
      'summary': <String, int>{},
      'engines': <Json>[],
      'notes': <String>[],
      'error': null,
      'active_checks': active,
      'config': config,
      'findings': <Json>[],
    };
  }

  /// Completes when the scan [id] has finished (used by tests and by the app on shutdown).
  Future<void> whenDone(String id) => _tasks[id] ?? Future<void>.value();

  // ------------------------------------------------------------------ website
  Future<Json> startWebsite({
    required String url,
    required String mode,
    List<String>? checks,
    bool activeChecks = false,
  }) async {
    if (mode != 'beginner' && mode != 'advanced')
      throw LocalScanException('Mode must be beginner or advanced.');
    final Target target;
    try {
      target = await resolveTarget(url, allowPrivate: allowPrivateTargets);
    } on UnsafeTargetException catch (e) {
      throw LocalScanException(e.message);
    }
    var chosen = List<String>.from(passiveCheckIds);
    var active = false;
    if (mode == 'advanced') {
      final valid = webCheckCatalog.map((c) => c.id).toSet();
      final unknown = (checks ?? const <String>[]).where(
        (c) => !valid.contains(c),
      );
      if (unknown.isNotEmpty)
        throw LocalScanException('Unknown check(s): ${unknown.join(', ')}');
      chosen = (checks == null || checks.isEmpty)
          ? List<String>.from(passiveCheckIds)
          : List<String>.from(checks);
      if (activeChecks) {
        active = true;
        if (!chosen.any(activeCheckIds.contains)) chosen.addAll(activeCheckIds);
      } else {
        chosen = chosen.where(passiveCheckIds.contains).toList();
        if (chosen.isEmpty) chosen = List<String>.from(passiveCheckIds);
      }
    }
    final scan = _newScan(
      'website',
      mode,
      url.trim(),
      active: active,
      config: {'checks': chosen, 'engines': <String>[], 'standalone': true},
    );
    final id = scan['id'] as String;
    _live[id] = scan;
    await store.save(scan);
    _tasks[id] = _runWebsite(scan, target.url, chosen.toSet(), active)
        .whenComplete(() {
          _tasks.remove(
            id,
          ); // block body: returning the removed future would make it wait for itself
        });
    return _copy(_lite(scan));
  }

  bool _stopRequested(String id, DateTime deadline) =>
      _cancelled.contains(id) || DateTime.now().isAfter(deadline);

  Future<void> _runWebsite(
    Json scan,
    String url,
    Set<String> checks,
    bool active,
  ) async {
    final id = scan['id'] as String;
    final deadline = DateTime.now().add(scanTimeout);
    scan['status'] = 'running';
    scan['started_at'] = _iso();
    scan['progress'] = 2;
    scan['progress_message'] = 'Starting';
    final http = SafeHttp(
      allowPrivate: allowPrivateTargets,
      timeout: requestTimeout,
      maxRequests: maxRequests,
      delay: requestDelay,
      shouldCancel: () => _stopRequested(id, deadline),
    );
    final ctx = WebCtx(
      http: http,
      targetUrl: url,
      selected: checks,
      activeAllowed: active,
      allowPrivate: allowPrivateTargets,
      progress: (p, m) {
        scan['progress'] = p.clamp(2, 98);
        scan['progress_message'] = m;
      },
    );
    try {
      await runWebChecks(ctx);
    } on ScanCancelledException {
      await _finishStopped(scan, deadline);
      return;
    } on ScanFailure catch (e) {
      await _fail(scan, e.message);
      return;
    } on UnsafeTargetException catch (e) {
      await _fail(scan, e.message);
      return;
    } on ScanLimitException catch (e) {
      await _fail(scan, e.message);
      return;
    } catch (_) {
      await _fail(scan, 'An unexpected error occurred while scanning.');
      return;
    }
    if (_cancelled.contains(id)) {
      await _finishStopped(scan, deadline);
      return;
    }
    final notes = List<String>.from(ctx.notes);
    final tech = ctx.info['technologies'];
    if (tech is List && tech.isNotEmpty)
      notes.add('Detected technologies: ${tech.take(8).join('; ')}');
    await _complete(scan, ctx.findings, notes, [
      {
        'id': 'builtin-web',
        'name': 'SecureScan built-in website checks',
        'status': 'completed',
        'detail':
            '${http.requestCount} HTTP request(s); checks: ${(checks.toList()..sort()).join(', ')}.',
        'findings': ctx.findings.length,
      },
    ]);
  }

  // ------------------------------------------------------------------- source
  Future<Json> startSource({
    required String fileName,
    required Uint8List bytes,
    required String mode,
  }) async {
    if (mode != 'beginner' && mode != 'advanced')
      throw LocalScanException('Mode must be beginner or advanced.');
    final name = fileName.replaceAll(RegExp(r'[^A-Za-z0-9._ -]'), '_');
    if (!name.toLowerCase().endsWith('.zip'))
      throw LocalScanException('Choose a .zip file.');
    if (bytes.length < 4 || bytes[0] != 0x50 || bytes[1] != 0x4b)
      throw LocalScanException('The file is not a ZIP archive.');
    if (bytes.length > maxUploadBytes)
      throw LocalScanException(
        'The archive is larger than ${maxUploadBytes ~/ (1024 * 1024)} MB.',
      );
    final scan = _newScan(
      'source',
      mode,
      name.length > 120 ? name.substring(name.length - 120) : name,
      config: {
        'engines': <String>[],
        'standalone': true,
        'size_bytes': bytes.length,
      },
    );
    final id = scan['id'] as String;
    _live[id] = scan;
    await store.save(scan);
    _tasks[id] = _runSource(scan, bytes).whenComplete(() {
      _tasks.remove(
        id,
      ); // block body: returning the removed future would make it wait for itself
    });
    return _copy(_lite(scan));
  }

  Future<void> _runSource(Json scan, Uint8List bytes) async {
    final id = scan['id'] as String;
    final deadline = DateTime.now().add(scanTimeout);
    scan['status'] = 'running';
    scan['started_at'] = _iso();
    scan['progress'] = 5;
    scan['progress_message'] = 'Validating and scanning the archive';
    Json result;
    try {
      // CPU-bound work runs in a separate isolate so the screen stays smooth.
      result = await Isolate.run(() {
        try {
          final out = scanArchive(bytes);
          return <String, dynamic>{
            'findings': out.findings,
            'notes': out.notes,
            'detail': out.detail,
          };
        } on ZipException catch (e) {
          return <String, dynamic>{'error': e.message};
        }
      });
    } catch (_) {
      await _fail(
        scan,
        'An unexpected error occurred while scanning the archive.',
      );
      return;
    }
    if (_stopRequested(id, deadline)) {
      await _finishStopped(scan, deadline);
      return;
    }
    if (result['error'] != null) {
      await _fail(scan, result['error'] as String);
      return;
    }
    final findings = (result['findings'] as List).cast<Json>();
    await _complete(scan, findings, (result['notes'] as List).cast<String>(), [
      {
        'id': 'builtin-source',
        'name': 'SecureScan built-in source rules',
        'status': 'completed',
        'detail': result['detail'],
        'findings': findings.length,
      },
      {
        'id': 'semgrep',
        'name': 'Semgrep / Trivy / OSV',
        'status': 'not_installed',
        'detail':
            'Not available in standalone mode on the phone; scan not performed. Connect to a SecureScan AI server to use them.',
        'findings': 0,
      },
    ]);
  }

  // ---------------------------------------------------------------- lifecycle
  Future<void> _complete(
    Json scan,
    List<Json> findings,
    List<String> notes,
    List<Json> engines,
  ) async {
    final sorted = sortFindings(findings);
    final score = computeScore(sorted);
    scan
      ..['findings'] = sorted
      ..['summary'] = summarize(sorted)
      ..['score'] = score.score
      ..['risk_level'] = score.risk
      ..['engines'] = engines
      ..['notes'] = notes
      ..['status'] = 'completed'
      ..['progress'] = 100
      ..['progress_message'] = 'Completed'
      ..['finished_at'] = _iso();
    await _persist(scan);
  }

  Future<void> _fail(Json scan, String message) async {
    scan
      ..['status'] = 'failed'
      ..['error'] = message
      ..['finished_at'] = _iso();
    await _persist(scan);
  }

  Future<void> _finishStopped(Json scan, DateTime deadline) async {
    if (DateTime.now().isAfter(deadline) && !_cancelled.contains(scan['id'])) {
      await _fail(scan, 'The scan exceeded its time limit.');
      return;
    }
    scan
      ..['status'] = 'cancelled'
      ..['progress_message'] = 'Cancelled'
      ..['finished_at'] = _iso();
    await _persist(scan);
  }

  Future<void> _persist(Json scan) async {
    final id = scan['id'] as String;
    await store.save(scan);
    _live.remove(id);
    _cancelled.remove(id);
  }

  Future<void> recoverInterrupted() async {
    for (final s in await store.loadAll()) {
      final st = s['status'];
      if ((st == 'queued' || st == 'running') && !_live.containsKey(s['id'])) {
        s
          ..['status'] = 'failed'
          ..['error'] = 'Interrupted when the app was closed.'
          ..['finished_at'] = _iso();
        await store.save(s);
      }
    }
  }

  // ------------------------------------------------------------------ queries
  Future<Json?> get(String id) async {
    final live = _live[id];
    if (live != null) return _copy(live);
    return store.load(id);
  }

  Future<Json> getOrThrow(String id) async {
    final s = await get(id);
    if (s == null) throw LocalScanException('Scan not found.');
    return s;
  }

  Future<List<Json>> _all() async {
    final stored = await store.loadAll();
    final ids = stored.map((s) => s['id']).toSet();
    final merged = <Json>[for (final s in stored) _live[s['id']] ?? s];
    for (final l in _live.values) {
      if (!ids.contains(l['id'])) merged.add(l);
    }
    merged.sort((a, b) => '${b['created_at']}'.compareTo('${a['created_at']}'));
    return merged;
  }

  Future<({int total, List<Json> items})> list({
    String? status,
    String? query,
    int offset = 0,
    int limit = 20,
  }) async {
    var items = await _all();
    if (status != null && status.isNotEmpty) {
      items = items
          .where(
            (s) => status == 'running'
                ? (s['status'] == 'running' || s['status'] == 'queued')
                : s['status'] == status,
          )
          .toList();
    }
    if (query != null && query.trim().isNotEmpty) {
      final q = query.trim().toLowerCase();
      items = items
          .where((s) => '${s['target']}'.toLowerCase().contains(q))
          .toList();
    }
    final page = items
        .skip(offset)
        .take(limit)
        .map((s) => _copy(_lite(s)))
        .toList();
    return (total: items.length, items: page);
  }

  Future<Json> dashboard() async {
    final all = await _all();
    final sev = {for (final s in severities) s: 0};
    final cats = <String, int>{};
    var scoreSum = 0;
    var scored = 0;
    var completed = 0;
    var failed = 0;
    var running = 0;
    for (final s in all) {
      switch (s['status']) {
        case 'completed':
          completed++;
          if (s['score'] is int) {
            scoreSum += s['score'] as int;
            scored++;
          }
          for (final f
              in (s['findings'] as List).whereType<Map<String, dynamic>>()) {
            sev[f['severity'] as String] = (sev[f['severity']] ?? 0) + 1;
            if (f['finding_type'] != 'observation')
              cats[f['category'] as String] = (cats[f['category']] ?? 0) + 1;
          }
        case 'failed':
          failed++;
        case 'running' || 'queued':
          running++;
      }
    }
    final topCats = cats.entries.toList()
      ..sort((a, b) => b.value.compareTo(a.value));
    return {
      'totals': {
        'scans': all.length,
        'completed': completed,
        'failed': failed,
        'running': running,
        'average_score': scored == 0 ? null : (scoreSum / scored).round(),
      },
      'severity': sev,
      'categories': [
        for (final e in topCats.take(8)) {'name': e.key, 'count': e.value},
      ],
      'recent_scans': [for (final s in all.take(8)) _copy(_lite(s))],
      'scope': 'own',
    };
  }

  // ------------------------------------------------------------------ actions
  Future<void> cancel(String id) async {
    final s = _live[id];
    if (s == null) throw LocalScanException('This scan is not running.');
    _cancelled.add(id);
  }

  Future<void> delete(String id) async {
    if (_live.containsKey(id))
      throw LocalScanException('Cancel the scan before deleting it.');
    await store.delete(id);
  }

  Future<void> deleteAll() async {
    for (final id in _live.keys.toList()) {
      _cancelled.add(id);
    }
    await Future.wait(_tasks.values.toList());
    await store.deleteAll();
  }

  /// Report bytes for a completed scan (format: pdf | json | csv).
  Future<Uint8List> report(String id, String format) async {
    final s = await getOrThrow(id);
    if (s['status'] != 'completed')
      throw LocalScanException(
        'Reports are available once a scan has completed.',
      );
    switch (format) {
      case 'pdf':
        return buildReportPdf(s);
      case 'json':
        return buildReportJson(s);
      case 'csv':
        return buildReportCsv(s);
      default:
        throw LocalScanException('Unknown report format.');
    }
  }
}
