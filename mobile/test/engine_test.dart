import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:securescan_ai/engine/findings.dart';
import 'package:securescan_ai/engine/local_scanner.dart';
import 'package:securescan_ai/engine/local_store.dart';
import 'package:securescan_ai/engine/netsafe.dart';
import 'package:securescan_ai/engine/source_scan.dart';
import 'package:securescan_ai/engine/web_checks.dart';
import 'package:securescan_ai/engine/zip_reader.dart';

// ---------------------------------------------------------------- helpers
int _crc(List<int> data) {
  var c = 0xFFFFFFFF;
  for (final b in data) {
    c ^= b;
    for (var k = 0; k < 8; k++) {
      c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1);
    }
  }
  return (c ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

/// Builds a ZIP archive in memory (raw DEFLATE), optionally with a symlink entry.
Uint8List makeZip(Map<String, List<int>> files, {String? symlink}) {
  final out = BytesBuilder();
  final central = BytesBuilder();
  var count = 0;
  void add(String name, List<int> data, int externalAttr) {
    final raw = ZLibEncoder(raw: true).convert(data);
    final nameBytes = utf8.encode(name);
    final offset = out.length;
    final lh = ByteData(30)
      ..setUint32(0, 0x04034b50, Endian.little)
      ..setUint16(4, 20, Endian.little)
      ..setUint16(8, 8, Endian.little)
      ..setUint32(14, _crc(data), Endian.little)
      ..setUint32(18, raw.length, Endian.little)
      ..setUint32(22, data.length, Endian.little)
      ..setUint16(26, nameBytes.length, Endian.little);
    out
      ..add(lh.buffer.asUint8List())
      ..add(nameBytes)
      ..add(raw);
    final ch = ByteData(46)
      ..setUint32(0, 0x02014b50, Endian.little)
      ..setUint16(4, 20, Endian.little)
      ..setUint16(6, 20, Endian.little)
      ..setUint16(10, 8, Endian.little)
      ..setUint32(16, _crc(data), Endian.little)
      ..setUint32(20, raw.length, Endian.little)
      ..setUint32(24, data.length, Endian.little)
      ..setUint16(28, nameBytes.length, Endian.little)
      ..setUint32(38, externalAttr, Endian.little)
      ..setUint32(42, offset, Endian.little);
    central
      ..add(ch.buffer.asUint8List())
      ..add(nameBytes);
    count++;
  }

  files.forEach((n, d) => add(n, d, 0));
  if (symlink != null) add(symlink, utf8.encode('/etc/passwd'), 0xA1FF0000);
  final cdOffset = out.length;
  final cd = central.toBytes();
  out.add(cd);
  final eocd = ByteData(22)
    ..setUint32(0, 0x06054b50, Endian.little)
    ..setUint16(8, count, Endian.little)
    ..setUint16(10, count, Endian.little)
    ..setUint32(12, cd.length, Endian.little)
    ..setUint32(16, cdOffset, Endian.little);
  out.add(eocd.buffer.asUint8List());
  return out.toBytes();
}

Future<void> expectZipError(
  Uint8List zip,
  String part, {
  ZipLimits limits = const ZipLimits(),
}) async {
  try {
    scanArchive(zip, limits: limits);
  } on ZipException catch (e) {
    expect(e.message, contains(part));
    return;
  }
  throw StateError('The archive should have been rejected ($part)');
}

/// A deliberately weak local web site used as a scan target.
Future<HttpServer> weakSite() async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((req) async {
    final r = req.response;
    final path = req.uri.toString();
    final origin = req.headers.value('origin');
    r.headers.set('server', 'Apache/2.4.41 (Ubuntu)');
    r.headers.set('x-powered-by', 'PHP/7.4.3');
    void send(
      int code,
      String body, {
      String type = 'text/html; charset=utf-8',
    }) {
      r.statusCode = code;
      r.headers.set('content-type', type);
      r.write(body);
    }

    if (req.method == 'OPTIONS') {
      r.headers.set('allow', 'GET, HEAD, PUT, DELETE');
      send(200, '');
    } else if (req.method == 'TRACE') {
      send(
        200,
        'TRACE / HTTP/1.1\r\nX-SSAI-Probe: ${req.headers.value('x-ssai-probe')}\r\n',
        type: 'message/http',
      );
    } else if (path.startsWith('/ssai-not-found')) {
      send(
        404,
        '<pre>Traceback (most recent call last):\n  File app.py, line 3</pre>',
      );
    } else if (path == '/.env') {
      send(
        200,
        'DB_PASSWORD=hunter2hunter2\nSECRET_KEY=abcdef\n',
        type: 'text/plain',
      );
    } else if (path.startsWith('/.') ||
        path == '/backup.sql' ||
        path == '/database.sql' ||
        path == '/phpinfo.php' ||
        path == '/server-status') {
      send(404, 'nope');
    } else {
      r.headers.add('set-cookie', 'PHPSESSID=abc123; Path=/');
      if (origin != null) {
        r.headers.set('access-control-allow-origin', origin);
        r.headers.set('access-control-allow-credentials', 'true');
      }
      final echoed = path.contains('ssai_probe')
          ? path
                .split('ssai_probe=')
                .last
                .replaceAll('%22', '"')
                .replaceAll('%27', "'")
                .replaceAll('%3C', '<')
                .replaceAll('%3E', '>')
          : 'hi';
      send(
        200,
        '<html><body><form method="post" action="/login"><input type="password" name="p"></form><p>$echoed</p></body></html>',
      );
    }
    await r.close();
  });
  return server;
}

Future<WebCtx> scanSite(String url, {bool active = false}) async {
  final http = SafeHttp(allowPrivate: true);
  final ctx = WebCtx(
    http: http,
    targetUrl: url,
    selected: {...passiveCheckIds, ...activeCheckIds},
    activeAllowed: active,
    allowPrivate: true,
    progress: (p, m) {},
  );
  await runWebChecks(ctx);
  return ctx;
}

Set<String> ruleIds(Iterable<Json> findings) => {
  for (final f in findings) f['rule_id'] as String,
};

Json f(
  String severity,
  String rule, {
  String confidence = 'high',
  String type = 'misconfiguration',
}) => {
  'severity': severity,
  'rule_id': rule,
  'confidence': confidence,
  'finding_type': type,
  'title': rule,
};

void main() {
  late HttpServer site;
  late String siteUrl;
  late Directory tmp;

  setUpAll(() async {
    site = await weakSite();
    siteUrl = 'http://127.0.0.1:${site.port}/';
    tmp = Directory.systemTemp.createTempSync('ssai_engine_');
  });

  tearDownAll(() async {
    await site.close(force: true);
    if (tmp.existsSync()) tmp.deleteSync(recursive: true);
  });

  group('address safety', () {
    test('private, loopback and reserved addresses are not public', () {
      for (final ip in [
        '127.0.0.1',
        '10.1.2.3',
        '172.16.0.9',
        '192.168.1.1',
        '169.254.169.254',
        '224.0.0.1',
        '100.64.0.1',
        '0.0.0.0',
        '::1',
        '::ffff:127.0.0.1',
        'fe80::1',
        'fd00::1',
      ]) {
        expect(isPublicIp(ip), isFalse);
      }
      for (final ip in ['8.8.8.8', '93.184.216.34', '2001:4860:4860::8888']) {
        expect(isPublicIp(ip), isTrue);
      }
    });

    test('hostile URLs are rejected', () async {
      final bad = [
        'http://localhost/',
        'http://127.0.0.1/',
        'http://[::1]/',
        'http://0.0.0.0/',
        'http://10.1.2.3/',
        'http://172.16.0.9/',
        'http://192.168.1.1/',
        'http://169.254.169.254/latest/meta-data/',
        'http://2130706433/',
        'http://[::ffff:127.0.0.1]/',
        'http://100.64.0.1/',
        'http://printer.local/',
        'http://db.internal/',
        'file:///etc/passwd',
        'ftp://example.com/',
        'javascript:alert(1)',
        'http://user:pass@example.com/',
        'http://exa mple.com/',
        '',
        'http://',
      ];
      for (final url in bad) {
        var blocked = false;
        try {
          await resolveTarget(url);
        } on UnsafeTargetException {
          blocked = true;
        }
        expect(blocked, isTrue);
      }
    });
  });

  group('website checks', () {
    test(
      'passive scan finds the weaknesses of the fixture site and never runs active probes',
      () async {
        final ctx = await scanSite(siteUrl);
        final ids = ruleIds(ctx.findings);
        for (final rule in [
          'WEB-HTTPS-001',
          'WEB-HDR-001',
          'WEB-COOKIE-002',
          'WEB-FORM-001',
          'WEB-ERR-001',
          'WEB-DISC-001',
          'WEB-DISC-002',
        ]) {
          expect(ids.contains(rule), isTrue);
        }
        expect(ids.any((id) => id.startsWith('WEB-ACT')), isFalse);
        final cookie =
            ctx.findings.firstWhere(
                  (x) => x['rule_id'] == 'WEB-COOKIE-002',
                )['evidence']
                as String;
        expect(cookie, contains('<redacted>'));
        expect(
          cookie.contains('abc123'),
          isFalse,
        ); // cookie values are never stored
      },
    );

    test(
      'active checks find exposure, risky methods, CORS and reflection without storing secrets',
      () async {
        final ctx = await scanSite(siteUrl, active: true);
        final ids = ruleIds(ctx.findings);
        for (final rule in [
          'WEB-ACT-001',
          'WEB-ACT-002',
          'WEB-ACT-003',
          'WEB-ACT-004',
        ]) {
          expect(ids.contains(rule), isTrue);
        }
        expect(jsonEncode(ctx.findings).contains('hunter2'), isFalse);
      },
    );

    test('request budget and cancellation stop a scan', () async {
      var stopped = false;
      try {
        await SafeHttp(allowPrivate: true, maxRequests: 0).request(siteUrl);
      } on ScanLimitException {
        stopped = true;
      }
      expect(stopped, isTrue);
      var cancelled = false;
      try {
        await SafeHttp(
          allowPrivate: true,
          shouldCancel: () => true,
        ).request(siteUrl);
      } on ScanCancelledException {
        cancelled = true;
      }
      expect(cancelled, isTrue);
    });
  });

  group('real TLS', () {
    test(
      'self-signed certificates are rejected, never bypassed; a trusted certificate is inspected',
      () async {
        final key = '${tmp.path}/k.pem';
        final crt = '${tmp.path}/c.pem';
        ProcessResult made;
        try {
          made = await Process.run('openssl', [
            'req',
            '-x509',
            '-newkey',
            'rsa:2048',
            '-nodes',
            '-keyout',
            key,
            '-out',
            crt,
            '-days',
            '2',
            '-subj',
            '/CN=127.0.0.1',
            '-addext',
            'subjectAltName=IP:127.0.0.1',
          ]);
        } on ProcessException {
          return; // openssl not installed: skip
        }
        if (made.exitCode != 0) return;
        final context = SecurityContext()
          ..useCertificateChain(crt)
          ..usePrivateKey(key);
        final server = await HttpServer.bindSecure(
          InternetAddress.loopbackIPv4,
          0,
          context,
        );
        server.listen((req) {
          req.response.headers.set(
            'strict-transport-security',
            'max-age=63072000; includeSubDomains',
          );
          req.response.headers.contentType = ContentType.html;
          req.response.write('<html><body>secure</body></html>');
          req.response.close();
        });
        try {
          final url = 'https://127.0.0.1:${server.port}/';
          final untrusted = await scanSite(url);
          expect(ruleIds(untrusted.findings).contains('WEB-TLS-001'), isTrue);
          expect(
            untrusted.findings.firstWhere(
              (x) => x['rule_id'] == 'WEB-TLS-001',
            )['severity'],
            equals('high'),
          );

          SecurityContext.defaultContext.setTrustedCertificates(
            crt,
          ); // trust ONLY the test certificate
          final trusted = await scanSite(url);
          final ids = ruleIds(trusted.findings);
          expect(ids.contains('WEB-TLS-010'), isTrue);
          expect(ids.contains('WEB-TLS-002'), isTrue); // expires in 2 days
          expect(ids.contains('WEB-HDR-003'), isFalse); // good HSTS recognised
          expect(ids.contains('WEB-HDR-001'), isTrue); // CSP still missing
        } finally {
          await server.close(force: true);
        }
      },
    );
  });

  group('ZIP safety and source scanning', () {
    test('path traversal, bombs, limits and bad files are rejected', () async {
      for (final name in [
        '../evil.py',
        'a/../../evil.py',
        '/abs/evil.py',
        'C:/evil.py',
        '..\\evil.py',
      ]) {
        await expectZipError(makeZip({name: utf8.encode('x')}), 'unsafe path');
      }
      await expectZipError(
        makeZip({'big.txt': Uint8List(30 * 1024 * 1024)}),
        'compression ratio',
      );
      await expectZipError(
        makeZip({for (var i = 0; i < 150; i++) 'f$i.py': utf8.encode('x=1')}),
        'more than 100',
        limits: const ZipLimits(maxFiles: 100),
      );
      await expectZipError(
        Uint8List.fromList(
          utf8.encode('PK this is not really a zip file at all.....'),
        ),
        'not a valid ZIP',
      );
    });

    test(
      'safe extraction filters files and the rules flag risky code with redaction',
      () {
        final zip = makeZip({
          'app/main.py': utf8.encode(
            'import os, hashlib\nAPI_KEY = "AKIAIOSFODNN7EXAMPLE"\ndef run(name):\n    os.system("ping " + name)\n    return hashlib.md5(b"x")\nDEBUG = True\ncur.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
          ),
          'requirements.txt': utf8.encode('flask==1.0\n'),
          'node_modules/x/index.js': utf8.encode('eval(x)'),
          'logo.png': [0x89, 0x50, 0x4e, 0x47],
          'big.txt': Uint8List(2 * 1024 * 1024),
        }, symlink: 'link.py');
        final out = scanArchive(zip);
        final ids = ruleIds(out.findings);
        for (final rule in [
          'SRC-SEC-001',
          'SRC-CMD-001',
          'SRC-CRY-001',
          'SRC-CFG-001',
          'SRC-SQL-001',
          'SRC-DEP-001',
        ]) {
          expect(ids.contains(rule), isTrue);
        }
        final cmd = out.findings.firstWhere(
          (x) => x['rule_id'] == 'SRC-CMD-001',
        );
        expect(cmd['file_path'], equals('app/main.py'));
        expect(cmd['line'], equals(4));
        expect(
          cmd['finding_type'],
          equals('potential'),
        ); // pattern matches are never "confirmed"
        expect(
          jsonEncode(out.findings).contains('AKIAIOSFODNN7EXAMPLE'),
          isFalse,
        );
        expect(out.notes.join(' '), contains('1 vendor/build'));
        expect(out.notes.join(' '), contains('1 symlink'));
      },
    );
  });

  group('scoring', () {
    test('score and risk are deterministic', () {
      expect(computeScore([]).score, equals(100));
      expect(computeScore([]).risk, equals('minimal'));
      final twice = computeScore([f('high', 'A'), f('high', 'A')]);
      expect(twice.score, equals(88)); // a repeated rule counts once
      expect(twice.risk, equals('high'));
      expect(computeScore([f('medium', 'B'), f('low', 'C')]).score, equals(93));
      expect(
        computeScore([f('info', 'D', type: 'observation')]).score,
        equals(100),
      );
      expect(computeScore([f('critical', 'E')]).risk, equals('critical'));
      final soft = computeScore([
        f('high', 'F', confidence: 'low', type: 'potential'),
      ]);
      expect(soft.score, equals(95));
      expect(soft.risk, equals('medium'));
    });
  });

  group('standalone scanner (on the phone)', () {
    test(
      'website scan end to end: progress, results, history, dashboard, reports, delete',
      () async {
        final scanner = LocalScanner(
          LocalStore(Directory('${tmp.path}/a')),
          allowPrivateTargets: true,
          requestDelay: Duration.zero,
        );
        final started = await scanner.startWebsite(
          url: siteUrl,
          mode: 'beginner',
        );
        expect(
          ['queued', 'running'].contains(started['status']),
          isTrue,
        ); // the scan starts immediately
        final id = started['id'] as String;
        await scanner.whenDone(id);
        final scan = await scanner.getOrThrow(id);
        expect(scan['status'], equals('completed'));
        expect((scan['findings'] as List).length, greaterThan(5));
        expect(scan['score'], isNotNull);
        expect(
          (scan['summary'] as Map)['total'],
          equals((scan['findings'] as List).length),
        );

        final list = await scanner.list();
        expect(list.total, equals(1));
        expect(
          (list.items.single['findings'] as List),
          isEmpty,
        ); // list items are lightweight
        final dash = await scanner.dashboard();
        expect((dash['totals'] as Map)['completed'], equals(1));
        expect((dash['categories'] as List), isNotEmpty);

        final pdf = await scanner.report(id, 'pdf');
        expect(String.fromCharCodes(pdf.sublist(0, 5)), equals('%PDF-'));
        final jsonReport =
            jsonDecode(utf8.decode(await scanner.report(id, 'json'))) as Map;
        expect((jsonReport['report'] as Map)['id'], equals(scan['report_id']));
        expect(
          utf8.decode(await scanner.report(id, 'csv')),
          contains('report_id,scan_id,target,severity'),
        );

        await scanner.delete(id);
        expect(await scanner.get(id), isNull);
      },
    );

    test(
      'active checks are only used when requested in advanced mode; unknown checks are refused',
      () async {
        final scanner = LocalScanner(
          LocalStore(Directory('${tmp.path}/b')),
          allowPrivateTargets: true,
          requestDelay: Duration.zero,
        );
        final beginner = await scanner.startWebsite(
          url: siteUrl,
          mode: 'beginner',
          activeChecks: true,
        );
        expect(beginner['active_checks'], isFalse);
        await scanner.whenDone(beginner['id'] as String);
        final advanced = await scanner.startWebsite(
          url: siteUrl,
          mode: 'advanced',
          checks: ['headers', 'exposure'],
          activeChecks: true,
        );
        expect(advanced['active_checks'], isTrue);
        await scanner.whenDone(advanced['id'] as String);
        final done = await scanner.getOrThrow(advanced['id'] as String);
        expect(
          ruleIds(
            (done['findings'] as List).cast<Json>(),
          ).contains('WEB-ACT-001'),
          isTrue,
        );
        var refused = false;
        try {
          await scanner.startWebsite(
            url: siteUrl,
            mode: 'advanced',
            checks: ['headers', 'rm-rf'],
          );
        } on LocalScanException {
          refused = true;
        }
        expect(refused, isTrue);
      },
    );

    test(
      'private targets are refused by default and unreachable hosts fail cleanly',
      () async {
        final scanner = LocalScanner(LocalStore(Directory('${tmp.path}/c')));
        var blocked = false;
        try {
          await scanner.startWebsite(
            url: 'http://127.0.0.1:8000/',
            mode: 'beginner',
          );
        } on LocalScanException catch (e) {
          blocked = true;
          expect(e.message, contains('private'));
        }
        expect(blocked, isTrue);
        final lax = LocalScanner(
          LocalStore(Directory('${tmp.path}/c2')),
          allowPrivateTargets: true,
          requestDelay: Duration.zero,
        );
        final dead = await lax.startWebsite(
          url: 'http://127.0.0.1:1/',
          mode: 'beginner',
        );
        await lax.whenDone(dead['id'] as String);
        final failed = await lax.getOrThrow(dead['id'] as String);
        expect(failed['status'], equals('failed'));
        expect(failed['error'], contains('Could not reach'));
      },
    );

    test(
      'source scan runs in an isolate; unsafe archives fail the scan',
      () async {
        final scanner = LocalScanner(LocalStore(Directory('${tmp.path}/d')));
        final good = await scanner.startSource(
          fileName: 'project.zip',
          mode: 'beginner',
          bytes: makeZip({
            'app/main.py': utf8.encode(
              'import os\nos.system("ping " + host)\nDEBUG = True\n',
            ),
            'requirements.txt': utf8.encode('flask==1.0\n'),
          }),
        );
        await scanner.whenDone(good['id'] as String);
        final done = await scanner.getOrThrow(good['id'] as String);
        expect(done['status'], equals('completed'));
        expect(
          ruleIds(
            (done['findings'] as List).cast<Json>(),
          ).contains('SRC-CMD-001'),
          isTrue,
        );
        final engines = (done['engines'] as List).cast<Json>();
        expect(
          engines.last['status'],
          equals('not_installed'),
        ); // honest labelling of unavailable engines

        final evil = await scanner.startSource(
          fileName: 'evil.zip',
          mode: 'beginner',
          bytes: makeZip({'../../evil.py': utf8.encode('x')}),
        );
        await scanner.whenDone(evil['id'] as String);
        final failed = await scanner.getOrThrow(evil['id'] as String);
        expect(failed['status'], equals('failed'));
        expect(failed['error'], contains('path traversal'));

        var refused = false;
        try {
          await scanner.startSource(
            fileName: 'code.txt',
            mode: 'beginner',
            bytes: Uint8List.fromList([0x50, 0x4b, 3, 4]),
          );
        } on LocalScanException {
          refused = true;
        }
        expect(refused, isTrue);
      },
    );

    test(
      'interrupted scans are recovered and all data can be deleted',
      () async {
        final store = LocalStore(Directory('${tmp.path}/e'));
        await store.save({
          'id': 'a' * 32,
          'status': 'running',
          'created_at': '2026-01-01T00:00:00Z',
          'target': 'x',
          'findings': <Json>[],
        });
        final scanner = LocalScanner(store);
        await scanner.recoverInterrupted();
        final s = await scanner.getOrThrow('a' * 32);
        expect(s['status'], equals('failed'));
        expect(s['error'], contains('Interrupted'));
        await scanner.deleteAll();
        expect((await scanner.list()).total, equals(0));
      },
    );
  });
}
