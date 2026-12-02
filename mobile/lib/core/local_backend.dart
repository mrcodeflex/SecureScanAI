import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:path_provider/path_provider.dart';

import '../engine/local_scanner.dart';
import '../engine/local_store.dart';
import '../engine/web_checks.dart';
import 'api_client.dart' show ApiException;
import 'backend.dart';
import 'models.dart';

/// Standalone mode: every scan runs on this phone and every result is stored on this phone.
class LocalBackend implements Backend {
  LocalBackend._(this._scanner, this._reportsDir, this._root);

  final LocalScanner _scanner;
  final Directory _reportsDir;
  final Directory _root;

  static Future<LocalBackend> open() async {
    final docs = await getApplicationDocumentsDirectory();
    final root = Directory('${docs.path}${Platform.pathSeparator}securescan');
    final scanner = LocalScanner(
      LocalStore(Directory('${root.path}${Platform.pathSeparator}scans')),
    );
    await scanner.recoverInterrupted();
    return LocalBackend._(
      scanner,
      Directory('${root.path}${Platform.pathSeparator}reports'),
      root,
    );
  }

  /// Turns engine errors into the [ApiException] the screens already know how to show.
  Future<T> _guard<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on LocalScanException catch (e) {
      throw ApiException(e.message);
    } on FileSystemException {
      throw ApiException(
        'The phone could not read or write the scan data. Check that there is free storage space.',
      );
    }
  }

  @override
  Future<Dashboard> dashboard() =>
      _guard(() async => Dashboard.fromJson(await _scanner.dashboard()));

  @override
  Future<({int total, List<Scan> items})> listScans({
    String? status,
    String? query,
    int offset = 0,
    int limit = 20,
  }) => _guard(() async {
    final r = await _scanner.list(
      status: status,
      query: query,
      offset: offset,
      limit: limit,
    );
    return (total: r.total, items: r.items.map(Scan.fromJson).toList());
  });

  @override
  Future<Scan> getScan(String id) =>
      _guard(() async => Scan.fromJson(await _scanner.getOrThrow(id)));

  @override
  Future<Scan> startWebsiteScan({
    required String url,
    required String mode,
    List<String>? checks,
    bool activeChecks = false,
  }) => _guard(
    () async => Scan.fromJson(
      await _scanner.startWebsite(
        url: url,
        mode: mode,
        checks: checks,
        activeChecks: activeChecks,
      ),
    ),
  );

  @override
  Future<Scan> startSourceScan({
    required XFile file,
    required String mode,
    List<String> engines = const [],
  }) => _guard(() async {
    if (await file.length() > _scanner.maxUploadBytes) {
      throw LocalScanException(
        'The archive is larger than ${_scanner.maxUploadBytes ~/ (1024 * 1024)} MB.',
      );
    }
    return Scan.fromJson(
      await _scanner.startSource(
        fileName: file.name,
        bytes: await file.readAsBytes(),
        mode: mode,
      ),
    );
  });

  @override
  Future<void> cancelScan(String id) => _guard(() => _scanner.cancel(id));

  @override
  Future<void> deleteScan(String id) => _guard(() => _scanner.delete(id));

  @override
  Future<List<CheckOption>> checks() async => [
    for (final c in webCheckCatalog)
      CheckOption(c.id, c.label, c.description, c.kind),
  ];

  @override
  Future<List<EngineInfo>> engines() async => [
    EngineInfo(
      'builtin-web',
      'SecureScan built-in website checks',
      'installed',
      'Runs on this phone.',
    ),
    EngineInfo(
      'builtin-source',
      'SecureScan built-in source rules',
      'installed',
      'Runs on this phone; findings need review.',
    ),
    EngineInfo(
      'semgrep',
      'Semgrep',
      'not_installed',
      'Not available in standalone mode.',
    ),
    EngineInfo(
      'trivy',
      'Trivy',
      'not_installed',
      'Not available in standalone mode.',
    ),
    EngineInfo(
      'osv',
      'OSV.dev dependency lookup',
      'not_installed',
      'Not available in standalone mode.',
    ),
  ];

  @override
  Future<File> downloadReport(
    String scanId,
    String format,
    String reportId,
  ) => _guard(() async {
    final bytes = await _scanner.report(scanId, format);
    await _reportsDir.create(recursive: true);
    final safe = reportId.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final file = File(
      '${_reportsDir.path}${Platform.pathSeparator}SecureScanAI-$safe.$format',
    );
    await file.writeAsBytes(bytes, flush: true);
    return file;
  });

  /// Deletes every stored scan and report on this phone.
  Future<void> deleteAllData() => _guard(() async {
    await _scanner.deleteAll();
    if (await _reportsDir.exists()) await _reportsDir.delete(recursive: true);
    if (await _root.exists() && (await _root.list().isEmpty))
      await _root.delete();
  });
}
