/// Stores scan records as JSON files in a private folder (pure Dart + dart:io).
import 'dart:convert';
import 'dart:io';

import 'findings.dart';

class LocalStore {
  LocalStore(this.dir);

  final Directory dir;
  static final RegExp _idPattern = RegExp(r'^[a-f0-9]{32}$');

  File _file(String id) {
    if (!_idPattern.hasMatch(id)) throw ArgumentError('Invalid scan id');
    return File('${dir.path}${Platform.pathSeparator}$id.json');
  }

  Future<void> save(Json scan) async {
    await dir.create(recursive: true);
    final target = _file(scan['id'] as String);
    final tmp = File('${target.path}.tmp');
    await tmp.writeAsString(jsonEncode(scan), flush: true);
    await tmp.rename(target.path);
  }

  Future<Json?> load(String id) async {
    if (!_idPattern.hasMatch(id)) return null;
    final f = _file(id);
    if (!await f.exists()) return null;
    try {
      final data = jsonDecode(await f.readAsString());
      return data is Map<String, dynamic> ? data : null;
    } on FormatException {
      return null; // a damaged record must never break the app
    }
  }

  /// All records, newest first.
  Future<List<Json>> loadAll() async {
    if (!await dir.exists()) return [];
    final out = <Json>[];
    await for (final e in dir.list()) {
      if (e is! File || !e.path.endsWith('.json')) continue;
      try {
        final data = jsonDecode(await e.readAsString());
        if (data is Map<String, dynamic> && data['id'] is String) out.add(data);
      } on FormatException {
        continue;
      }
    }
    out.sort((a, b) => '${b['created_at']}'.compareTo('${a['created_at']}'));
    return out;
  }

  Future<void> delete(String id) async {
    if (!_idPattern.hasMatch(id)) return;
    final f = _file(id);
    if (await f.exists()) await f.delete();
  }

  Future<void> deleteAll() async {
    if (!await dir.exists()) return;
    await for (final e in dir.list()) {
      if (e is File) await e.delete();
    }
  }
}
