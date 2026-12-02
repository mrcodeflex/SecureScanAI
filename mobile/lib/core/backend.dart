import 'dart:io';

import 'package:file_selector/file_selector.dart';

import 'models.dart';

/// What the screens need from "somewhere that can scan": either a SecureScan AI server ([ApiClient])
/// or the scanner built into the app ([LocalBackend], standalone mode).
abstract class Backend {
  Future<Dashboard> dashboard();

  Future<({int total, List<Scan> items})> listScans({
    String? status,
    String? query,
    int offset = 0,
    int limit = 20,
  });

  Future<Scan> getScan(String id);

  Future<Scan> startWebsiteScan({
    required String url,
    required String mode,
    List<String>? checks,
    bool activeChecks = false,
  });

  Future<Scan> startSourceScan({
    required XFile file,
    required String mode,
    List<String> engines = const [],
  });

  Future<void> cancelScan(String id);

  Future<void> deleteScan(String id);

  Future<List<CheckOption>> checks();

  Future<List<EngineInfo>> engines();

  Future<File> downloadReport(String scanId, String format, String reportId);
}
