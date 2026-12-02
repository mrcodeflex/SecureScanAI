/// SSRF-aware HTTP client for the on-device scanner (pure Dart, no Flutter imports).
///
///  * the host name is resolved once and every address must be globally routable;
///  * the TCP connection is made to that validated address (no second DNS lookup);
///  * redirects are followed manually and each hop is validated again;
///  * size, time, redirect and request-count limits apply;
///  * TLS certificate validation is never disabled.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

const String userAgent = 'SecureScanAI/1.0 (authorized security assessment)';
const int maxUrlLength = 2048;
const List<String> _blockedSuffixes = [
  '.localhost',
  '.local',
  '.internal',
  '.lan',
  '.home.arpa',
  '.intranet',
  '.corp',
];

class UnsafeTargetException implements Exception {
  UnsafeTargetException(this.message);
  final String message;
  @override
  String toString() => message;
}

class FetchException implements Exception {
  FetchException(this.kind, this.message);

  /// dns | connect | timeout | tls | protocol
  final String kind;
  final String message;
  @override
  String toString() => message;
}

class ScanLimitException implements Exception {
  ScanLimitException(this.message);
  final String message;
  @override
  String toString() => message;
}

class ScanCancelledException implements Exception {}

// ------------------------------------------------------------------ addresses
bool _inV4(List<int> b, int a0, int a1, int a2, int a3, int prefix) {
  final addr = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  final net = (a0 << 24) | (a1 << 16) | (a2 << 8) | a3;
  final mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
  return (addr & mask) == (net & mask);
}

bool _publicV4(List<int> b) {
  const blocked = <List<int>>[
    [0, 0, 0, 0, 8],
    [10, 0, 0, 0, 8],
    [100, 64, 0, 0, 10],
    [127, 0, 0, 0, 8],
    [169, 254, 0, 0, 16],
    [172, 16, 0, 0, 12],
    [192, 0, 0, 0, 24],
    [192, 0, 2, 0, 24],
    [192, 88, 99, 0, 24],
    [192, 168, 0, 0, 16],
    [198, 18, 0, 0, 15],
    [198, 51, 100, 0, 24],
    [203, 0, 113, 0, 24],
    [224, 0, 0, 0, 4],
    [240, 0, 0, 0, 4],
  ];
  for (final n in blocked) {
    if (_inV4(b, n[0], n[1], n[2], n[3], n[4])) return false;
  }
  return true;
}

/// True only for globally routable addresses.
bool isPublicIp(String text) {
  final addr = InternetAddress.tryParse(text);
  if (addr == null) return false;
  final raw = addr.rawAddress;
  if (addr.type == InternetAddressType.IPv4) return _publicV4(raw);
  if (raw.length != 16) return false;
  final allZeroPrefix = raw.take(10).every((x) => x == 0);
  if (allZeroPrefix && raw[10] == 0xff && raw[11] == 0xff)
    return _publicV4(raw.sublist(12)); // ::ffff:a.b.c.d
  if (raw.every((x) => x == 0)) return false; // ::
  if (raw.take(15).every((x) => x == 0) && raw[15] == 1) return false; // ::1
  if (allZeroPrefix) return false; // IPv4-compatible / reserved
  if ((raw[0] & 0xfe) == 0xfc) return false; // fc00::/7 unique local
  if (raw[0] == 0xfe && (raw[1] & 0xc0) == 0x80)
    return false; // fe80::/10 link local
  if (raw[0] == 0xff) return false; // multicast
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0x0d && raw[3] == 0xb8)
    return false; // documentation
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0 && raw[3] == 0)
    return false; // Teredo
  if (raw[0] == 0x20 && raw[1] == 0x02)
    return _publicV4(raw.sublist(2, 6)); // 6to4
  if (raw[0] == 0x00 && raw[1] == 0x64 && raw[2] == 0xff && raw[3] == 0x9b)
    return _publicV4(raw.sublist(12)); // NAT64
  return true;
}

class Target {
  Target({
    required this.url,
    required this.scheme,
    required this.host,
    required this.port,
    required this.path,
    this.ips = const [],
    this.addresses = const [],
  });
  final String url;
  final String scheme;
  final String host;
  final int port;
  final String path;
  final List<String> ips;

  /// The validated addresses, each carrying the original host name so TLS can verify it while the connection stays pinned.
  final List<InternetAddress> addresses;
}

/// Parses and validates [url]; resolves DNS when [resolve] is true.
Future<Target> resolveTarget(
  String url, {
  bool allowPrivate = false,
  bool resolve = true,
}) async {
  final text = url.trim();
  if (text.isEmpty) throw UnsafeTargetException('Enter a website address.');
  if (text.length > maxUrlLength)
    throw UnsafeTargetException('The URL is too long.');
  if (text.codeUnits.any((c) => c < 33 || c == 127)) {
    throw UnsafeTargetException(
      'The URL contains spaces or control characters.',
    );
  }
  Uri uri;
  try {
    uri = Uri.parse(text);
  } on FormatException {
    throw UnsafeTargetException('The URL is not valid.');
  }
  final scheme = uri.scheme.toLowerCase();
  if (scheme != 'http' && scheme != 'https') {
    throw UnsafeTargetException(
      'Only http:// and https:// addresses can be scanned.',
    );
  }
  if (uri.userInfo.isNotEmpty)
    throw UnsafeTargetException(
      'URLs with embedded credentials are not allowed.',
    );
  var host = uri.host.toLowerCase();
  while (host.endsWith('.')) {
    host = host.substring(0, host.length - 1);
  }
  if (host.isEmpty) throw UnsafeTargetException('The URL has no host name.');
  if (host.codeUnits.any((c) => c > 127)) {
    throw UnsafeTargetException(
      'Use the ASCII (xn--) form of internationalised host names.',
    );
  }
  final port = uri.hasPort ? uri.port : (scheme == 'https' ? 443 : 80);
  if (port < 1 || port > 65535)
    throw UnsafeTargetException('The port number is not valid.');
  if (!allowPrivate &&
      (host == 'localhost' || _blockedSuffixes.any(host.endsWith))) {
    throw UnsafeTargetException(
      'Local and internal host names cannot be scanned.',
    );
  }
  var path = uri.path.isEmpty ? '/' : uri.path;
  if (uri.hasQuery) path += '?${uri.query}';
  final target = Target(
    url: text,
    scheme: scheme,
    host: host,
    port: port,
    path: path,
  );
  if (!resolve) return target;
  List<String> ips;
  List<InternetAddress> addresses;
  final literal = InternetAddress.tryParse(host);
  if (literal != null) {
    ips = [literal.address];
    addresses = [literal];
  } else {
    try {
      final found = await InternetAddress.lookup(
        host,
      ).timeout(const Duration(seconds: 10));
      ips = [for (final a in found) a.address];
      addresses = List<InternetAddress>.from(
        found,
      ); // lookup results carry the host name they were resolved from
    } on SocketException {
      throw UnsafeTargetException(
        "The host name '$host' could not be resolved.",
      );
    } on TimeoutException {
      throw UnsafeTargetException(
        "The host name '$host' could not be resolved in time.",
      );
    }
  }
  if (ips.isEmpty)
    throw UnsafeTargetException("The host name '$host' has no IP address.");
  if (!allowPrivate && ips.any((ip) => !isPublicIp(ip))) {
    throw UnsafeTargetException(
      'The address resolves to a private, loopback, link-local or reserved network, which cannot be scanned.',
    );
  }
  return Target(
    url: text,
    scheme: scheme,
    host: host,
    port: port,
    path: path,
    ips: ips,
    addresses: addresses,
  );
}

// ------------------------------------------------------------------- HTTP
class HttpResult {
  HttpResult({
    required this.url,
    required this.status,
    required this.reason,
    required this.headers,
    required this.body,
    required this.elapsedMs,
    this.truncated = false,
  });

  final String url;
  final int status;
  final String reason;
  final Map<String, List<String>> headers;
  final Uint8List body;
  final int elapsedMs;
  final bool truncated;

  String? header(String name) {
    final v = headers[name.toLowerCase()];
    return (v == null || v.isEmpty) ? null : v.first;
  }

  List<String> headerAll(String name) =>
      headers[name.toLowerCase()] ?? const [];

  String get text => utf8.decode(body, allowMalformed: true);

  bool get isHtml =>
      (header('content-type') ?? '').toLowerCase().contains('html');
}

class FetchResult {
  FetchResult(this.response, this.chain);
  final HttpResult response;
  final List<HttpResult> chain;
}

class SafeHttp {
  SafeHttp({
    this.allowPrivate = false,
    this.timeout = const Duration(seconds: 10),
    this.maxRequests = 120,
    this.maxBytes = 1000000,
    this.delay = Duration.zero,
    bool Function()? shouldCancel,
  }) : shouldCancel = shouldCancel ?? (() => false);

  final bool allowPrivate;
  final Duration timeout;
  final int maxRequests;
  final int maxBytes;
  final Duration delay;
  final bool Function() shouldCancel;
  int requestCount = 0;

  Future<FetchResult> request(
    String url, {
    String method = 'GET',
    Map<String, String>? headers,
    bool followRedirects = true,
    int maxRedirects = 5,
  }) async {
    final chain = <HttpResult>[];
    var current = url;
    var verb = method;
    for (var hop = 0; hop <= maxRedirects; hop++) {
      final resp = await _single(current, verb, headers ?? const {});
      chain.add(resp);
      final location = resp.header('location');
      if (followRedirects &&
          const [301, 302, 303, 307, 308].contains(resp.status) &&
          location != null) {
        current = Uri.parse(current).resolve(location).toString();
        if (verb != 'HEAD' && const [301, 302, 303].contains(resp.status))
          verb = 'GET';
        continue;
      }
      return FetchResult(resp, chain);
    }
    throw FetchException('protocol', 'Too many redirects.');
  }

  Future<HttpResult> _single(
    String url,
    String method,
    Map<String, String> extra,
  ) async {
    if (shouldCancel()) throw ScanCancelledException();
    if (requestCount >= maxRequests)
      throw ScanLimitException('The request limit for this scan was reached.');
    requestCount++;
    if (delay > Duration.zero && requestCount > 1)
      await Future<void>.delayed(delay);
    final target = await resolveTarget(url, allowPrivate: allowPrivate);
    FetchException? lastError;
    for (final pinned in target.addresses) {
      // The factory connects to the already-validated address. For https the socket must be secure: SecureSocket verifies
      // the certificate against pinned.host (the original host name), so no second DNS lookup can redirect the scan.
      final client = HttpClient()
        ..connectionTimeout = timeout
        ..idleTimeout = const Duration(seconds: 2)
        ..autoUncompress = false
        ..userAgent = userAgent
        ..findProxy = ((_) => 'DIRECT')
        ..connectionFactory = (uri, proxyHost, proxyPort) =>
            uri.scheme == 'https'
            ? SecureSocket.startConnect(pinned, uri.port)
            : Socket.startConnect(pinned, uri.port);
      // NOTE: no badCertificateCallback and no custom SecurityContext trust override: certificates are always validated.
      try {
        final started = DateTime.now();
        final req = await client
            .openUrl(method, Uri.parse(url))
            .timeout(timeout);
        req.followRedirects = false;
        req.headers
          ..set('accept', 'text/html,application/xhtml+xml,*/*;q=0.8')
          ..set('accept-encoding', 'identity')
          ..set('connection', 'close');
        extra.forEach((k, v) => req.headers.set(k, v));
        final resp = await req.close().timeout(timeout);
        final builder = BytesBuilder(copy: false);
        var truncated = false;
        if (method != 'HEAD') {
          final deadline = started.add(timeout * 3);
          await for (final chunk in resp.timeout(timeout)) {
            builder.add(chunk);
            if (builder.length > maxBytes || DateTime.now().isAfter(deadline)) {
              truncated = true;
              break;
            }
          }
        } else {
          await resp.drain<void>();
        }
        var body = builder.takeBytes();
        if (body.length > maxBytes)
          body = Uint8List.sublistView(body, 0, maxBytes);
        final headers = <String, List<String>>{};
        resp.headers.forEach(
          (name, values) =>
              headers[name.toLowerCase()] = List<String>.from(values),
        );
        return HttpResult(
          url: url,
          status: resp.statusCode,
          reason: resp.reasonPhrase,
          headers: headers,
          body: body,
          elapsedMs: DateTime.now().difference(started).inMilliseconds,
          truncated: truncated,
        );
      } on HandshakeException catch (e) {
        throw FetchException('tls', _tlsMessage(e.message, e.osError?.message));
      } on TlsException catch (e) {
        throw FetchException('tls', _tlsMessage(e.message, e.osError?.message));
      } on TimeoutException {
        lastError = FetchException('timeout', 'The connection timed out.');
      } on SocketException catch (e) {
        lastError = FetchException(
          'connect',
          'Could not connect: ${e.runtimeType}',
        );
      } on HttpException catch (e) {
        lastError = FetchException('protocol', 'HTTP error: ${e.message}');
      } finally {
        client.close(force: true);
      }
    }
    throw lastError ?? FetchException('connect', 'Could not connect.');
  }
}

String _tlsMessage(String message, String? os) {
  final raw = (os != null && os.isNotEmpty) ? os : message;
  return raw.replaceAll('CERTIFICATE_VERIFY_FAILED: ', '').trim();
}

// -------------------------------------------------------------------- TLS
class TlsInfo {
  TlsInfo({
    this.verified = false,
    this.error,
    this.certificateProblem = false,
    this.subject = '',
    this.issuer = '',
    this.notAfter,
    this.daysLeft,
  });
  final bool verified;
  final String? error;

  /// True when the handshake failed because the certificate could not be validated.
  final bool certificateProblem;
  final String subject;
  final String issuer;
  final DateTime? notAfter;
  final int? daysLeft;
}

/// Verified TLS handshake that reports the certificate subject, issuer and expiry.
Future<TlsInfo> inspectTls(
  String host,
  int port,
  String ip, {
  Duration timeout = const Duration(seconds: 10),
}) async {
  Socket? raw;
  try {
    raw = await Socket.connect(InternetAddress(ip), port, timeout: timeout);
    final secure = await SecureSocket.secure(
      raw,
      host: host,
    ).timeout(timeout); // default context: validates
    final cert = secure.peerCertificate;
    secure.destroy();
    if (cert == null) return TlsInfo(verified: true);
    final days = cert.endValidity.difference(DateTime.now()).inDays;
    return TlsInfo(
      verified: true,
      subject: cert.subject,
      issuer: cert.issuer,
      notAfter: cert.endValidity,
      daysLeft: days,
    );
  } on TlsException catch (e) {
    final rawMessage = '${e.message} ${e.osError?.message ?? ''}';
    return TlsInfo(
      error: _tlsMessage(e.message, e.osError?.message),
      certificateProblem: rawMessage.contains('CERTIFICATE_VERIFY_FAILED'),
    );
  } on TimeoutException {
    return TlsInfo(error: 'Could not connect: timeout');
  } on SocketException catch (e) {
    return TlsInfo(error: 'Could not connect: ${e.runtimeType}');
  } finally {
    raw?.destroy();
  }
}
