/// Website checks for the on-device scanner: passive analysis plus low-impact active probes.
/// Behaviour mirrors the server implementation (app/scanners/web_checks.py).
import 'dart:math';
import 'dart:typed_data';

import 'findings.dart';
import 'netsafe.dart';

class CheckInfo {
  const CheckInfo(this.id, this.label, this.kind, this.description);
  final String id;
  final String label;
  final String kind; // passive | active
  final String description;
}

const List<CheckInfo> webCheckCatalog = [
  CheckInfo(
    'availability',
    'Availability and HTTPS',
    'passive',
    'Reachability, HTTP status, HTTPS use and HTTP-to-HTTPS redirect.',
  ),
  CheckInfo(
    'headers',
    'Security headers',
    'passive',
    'CSP, HSTS, X-Content-Type-Options, clickjacking, Referrer and Permissions policies.',
  ),
  CheckInfo(
    'cookies',
    'Cookie flags',
    'passive',
    'Secure, HttpOnly and SameSite attributes on cookies set by the site.',
  ),
  CheckInfo(
    'tls',
    'TLS certificate',
    'passive',
    'Certificate validity, expiry date and issuer.',
  ),
  CheckInfo(
    'redirects',
    'Redirect behaviour',
    'passive',
    'HTTPS downgrades, cross-domain redirects and long chains.',
  ),
  CheckInfo(
    'errors',
    'Error disclosure',
    'passive',
    'Stack traces and database errors on the page and on a 404 response.',
  ),
  CheckInfo(
    'forms',
    'Forms and page content',
    'passive',
    'Insecure forms, mixed content and third-party scripts without integrity checks.',
  ),
  CheckInfo(
    'tech',
    'Technology disclosure',
    'passive',
    'Server, framework and generator information visible to visitors.',
  ),
  CheckInfo(
    'methods',
    'HTTP methods',
    'active',
    'OPTIONS and TRACE probes (2 requests).',
  ),
  CheckInfo(
    'exposure',
    'Sensitive files',
    'active',
    'Checks about 10 well-known paths such as /.git/HEAD and /.env, validating content.',
  ),
  CheckInfo(
    'cors',
    'CORS policy',
    'active',
    'One request with a foreign Origin header.',
  ),
  CheckInfo(
    'reflection',
    'Input reflection',
    'active',
    'One request with a harmless marker to see whether input is echoed unencoded.',
  ),
];

final List<String> passiveCheckIds = [
  for (final c in webCheckCatalog)
    if (c.kind == 'passive') c.id,
];
final List<String> activeCheckIds = [
  for (final c in webCheckCatalog)
    if (c.kind == 'active') c.id,
];

// ------------------------------------------------------------------ HTML
class FormInfo {
  FormInfo(this.action, this.method);
  final String action;
  final String method;
  final List<String> inputs = [];
  final List<String> hiddenNames = [];
}

class PageInfo {
  final List<FormInfo> forms = [];
  final List<({String src, String integrity})> scripts = [];
  final List<({String kind, String ref})> resources = [];
  String generator = '';
  final Set<String> hints = {};
}

final RegExp _tagRe = RegExp(r'<(/?)([a-zA-Z][a-zA-Z0-9]*)([^<>]*)>');
final RegExp _attrRe = RegExp(
  r'''([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?''',
);

PageInfo parsePage(String html) {
  final page = PageInfo();
  FormInfo? form;
  final text = html.length > 600000 ? html.substring(0, 600000) : html;
  for (final m in _tagRe.allMatches(text)) {
    final closing = m.group(1) == '/';
    final tag = m.group(2)!.toLowerCase();
    if (closing) {
      if (tag == 'form') form = null;
      continue;
    }
    final attrs = <String, String>{};
    for (final a in _attrRe.allMatches(m.group(3) ?? '')) {
      attrs[a.group(1)!.toLowerCase()] =
          a.group(2) ?? a.group(3) ?? a.group(4) ?? '';
    }
    if (tag == 'form' && page.forms.length < 50) {
      form = FormInfo(
        attrs['action'] ?? '',
        (attrs['method'] ?? 'get').toLowerCase(),
      );
      page.forms.add(form);
    } else if (tag == 'input' && form != null) {
      final type = (attrs['type'] ?? 'text').toLowerCase();
      form.inputs.add(type);
      if (type == 'hidden')
        form.hiddenNames.add((attrs['name'] ?? '').toLowerCase());
    } else if (tag == 'script' &&
        (attrs['src'] ?? '').isNotEmpty &&
        page.scripts.length < 200) {
      page.scripts.add((
        src: attrs['src']!,
        integrity: attrs['integrity'] ?? '',
      ));
      page.resources.add((kind: 'script', ref: attrs['src']!));
    } else if (tag == 'iframe' && (attrs['src'] ?? '').isNotEmpty) {
      page.resources.add((kind: 'iframe', ref: attrs['src']!));
    } else if (tag == 'link' &&
        (attrs['href'] ?? '').isNotEmpty &&
        (attrs['rel'] ?? '').toLowerCase().contains('stylesheet')) {
      page.resources.add((kind: 'stylesheet', ref: attrs['href']!));
    } else if (const ['img', 'source', 'audio', 'video'].contains(tag) &&
        (attrs['src'] ?? '').isNotEmpty) {
      page.resources.add((kind: 'media', ref: attrs['src']!));
    } else if (tag == 'meta' &&
        (attrs['name'] ?? '').toLowerCase() == 'generator') {
      final c = attrs['content'] ?? '';
      page.generator = c.length > 120 ? c.substring(0, 120) : c;
    }
    if ('${attrs['src'] ?? ''}${attrs['href'] ?? ''}'.contains('/wp-content/'))
      page.hints.add('WordPress');
  }
  return page;
}

// ------------------------------------------------------------------ context
class WebCtx {
  WebCtx({
    required this.http,
    required this.targetUrl,
    required this.selected,
    required this.activeAllowed,
    required this.progress,
    this.allowPrivate = false,
  });

  final SafeHttp http;
  final String targetUrl;
  final Set<String> selected;
  final bool activeAllowed;
  final void Function(int pct, String message) progress;
  final bool allowPrivate;
  final List<Json> findings = [];
  final List<String> notes = [];
  final Map<String, Object?> info = {};
  late HttpResult main;
  List<HttpResult> chain = [];
  PageInfo? _page;
  bool _pageParsed = false;

  void add(
    String ruleId,
    String evidence, {
    String? url,
    int? httpStatus,
    String? severity,
    String? confidence,
    String? findingType,
    String? title,
  }) {
    final f = makeWebFinding(
      ruleId,
      evidence,
      url: url,
      httpStatus: httpStatus,
      severity: severity,
      confidence: confidence,
      findingType: findingType,
      title: title,
    );
    for (final e in findings) {
      if (e['rule_id'] == f['rule_id'] && e['evidence'] == f['evidence'])
        return;
    }
    findings.add(f);
  }

  PageInfo? get page {
    if (!_pageParsed) {
      _pageParsed = true;
      if (main.isHtml) {
        try {
          _page = parsePage(main.text);
        } catch (_) {
          _page = null; // malformed markup must never fail the scan
        }
      }
    }
    return _page;
  }

  String get finalScheme => Uri.parse(main.url).scheme;
}

String _snippet(String text, int start, int end, int limit) {
  final s = start < 0 ? 0 : start;
  final e = end > text.length ? text.length : end;
  final out = text.substring(s, e).replaceAll(RegExp(r'\s+'), ' ');
  return out.length > limit ? out.substring(0, limit) : out;
}

String _hex(int bytes) {
  final r = Random.secure();
  return List.generate(
    bytes,
    (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
}

// ------------------------------------------------------------------ passive
Future<void> checkAvailability(WebCtx c) async {
  final m = c.main;
  final statusLine = 'HTTP ${m.status} ${m.reason} in ${m.elapsedMs} ms';
  c.info['status_line'] = statusLine;
  if (m.status >= 500)
    c.add('WEB-ERR-002', statusLine, url: m.url, httpStatus: m.status);
  final first = Uri.parse(c.targetUrl);
  if (c.finalScheme == 'http') {
    c.add(
      'WEB-HTTPS-001',
      'Final address ${m.url} uses http://. $statusLine.',
      url: m.url,
      httpStatus: m.status,
    );
  } else if (first.scheme == 'https') {
    try {
      final probe = await c.http.request(
        'http://${first.host}/',
        followRedirects: false,
      );
      final r = probe.response;
      final loc = r.header('location') ?? '';
      if (r.status < 300 || r.status >= 400) {
        if (r.status < 500) {
          c.add(
            'WEB-HTTPS-002',
            'http://${first.host}/ answered HTTP ${r.status} without redirecting.',
            url: 'http://${first.host}/',
            httpStatus: r.status,
            confidence: 'medium',
          );
        }
      } else if (!loc.toLowerCase().startsWith('https://')) {
        final shown = loc.length > 200 ? loc.substring(0, 200) : loc;
        c.add(
          'WEB-HTTPS-002',
          'http://${first.host}/ redirects to $shown, which is not HTTPS.',
          url: 'http://${first.host}/',
          httpStatus: r.status,
        );
      }
    } on FetchException {
      c.notes.add(
        'Port 80 on ${first.host} did not answer, so the HTTP-to-HTTPS redirect could not be checked.',
      );
    }
  }
}

List<String> _cspIssues(String csp) {
  final directives = <String, List<String>>{};
  for (final part in csp.split(';')) {
    final bits = part
        .trim()
        .split(RegExp(r'\s+'))
        .where((b) => b.isNotEmpty)
        .toList();
    if (bits.isNotEmpty)
      directives[bits.first.toLowerCase()] = bits
          .skip(1)
          .map((b) => b.toLowerCase())
          .toList();
  }
  final src = directives['script-src'] ?? directives['default-src'];
  if (src == null)
    return ['No script-src or default-src directive is defined.'];
  final issues = <String>[];
  final strict = src.any(
    (t) =>
        t.startsWith("'nonce-") ||
        t.startsWith("'sha") ||
        t == "'strict-dynamic'",
  );
  if (src.contains("'unsafe-inline'") && !strict)
    issues.add("script-src allows 'unsafe-inline'.");
  if (src.contains("'unsafe-eval'"))
    issues.add("script-src allows 'unsafe-eval'.");
  if (src.any((t) => const ['*', 'http:', 'https:', 'data:'].contains(t))) {
    issues.add('script-src allows a wildcard or whole-scheme source.');
  }
  return issues;
}

Future<void> checkHeaders(WebCtx c) async {
  final m = c.main;
  final url = m.url;
  final https = c.finalScheme == 'https';
  final csp = m.header('content-security-policy');
  if (csp == null || csp.isEmpty) {
    var ev = 'No Content-Security-Policy header in the response.';
    if (m.header('content-security-policy-report-only') != null) {
      ev +=
          ' Only Content-Security-Policy-Report-Only is present, which does not enforce anything.';
    }
    c.add('WEB-HDR-001', ev, url: url, httpStatus: m.status);
  } else {
    final issues = _cspIssues(csp);
    if (issues.isNotEmpty) {
      c.add(
        'WEB-HDR-002',
        '${issues.join(' ')}\nContent-Security-Policy: ${csp.length > 600 ? csp.substring(0, 600) : csp}',
        url: url,
      );
    }
  }
  if (https) {
    final hsts = m.header('strict-transport-security');
    if (hsts == null) {
      c.add(
        'WEB-HDR-003',
        'No Strict-Transport-Security header on the HTTPS response.',
        url: url,
      );
    } else {
      final age = RegExp(
        r'max-age\s*=\s*"?(\d+)',
        caseSensitive: false,
      ).firstMatch(hsts);
      if (age == null || (int.tryParse(age.group(1)!) ?? 0) < 15552000) {
        c.add(
          'WEB-HDR-004',
          'Strict-Transport-Security: ${hsts.length > 200 ? hsts.substring(0, 200) : hsts}',
          url: url,
        );
      }
    }
  }
  if ((m.header('x-content-type-options') ?? '').toLowerCase().trim() !=
      'nosniff') {
    c.add(
      'WEB-HDR-005',
      'X-Content-Type-Options: ${m.header('x-content-type-options') ?? '(missing)'}',
      url: url,
    );
  }
  final hasFrameAncestors = (csp ?? '').toLowerCase().contains(
    'frame-ancestors',
  );
  if (m.header('x-frame-options') == null && !hasFrameAncestors && m.isHtml) {
    c.add(
      'WEB-HDR-006',
      'Neither X-Frame-Options nor a CSP frame-ancestors directive is present.',
      url: url,
    );
  }
  if (m.header('referrer-policy') == null)
    c.add(
      'WEB-HDR-007',
      'No Referrer-Policy header in the response.',
      url: url,
    );
  if (m.header('permissions-policy') == null &&
      m.header('feature-policy') == null) {
    c.add(
      'WEB-HDR-008',
      'No Permissions-Policy header in the response.',
      url: url,
    );
  }
}

final RegExp _sessionish = RegExp(
  r'(sess|sid|auth|token|jwt|login|csrf|xsrf)',
  caseSensitive: false,
);

Future<void> checkCookies(WebCtx c) async {
  final problems = <String, List<({String evidence, bool sess})>>{};
  final seen = <String>{};
  for (final resp in c.chain) {
    for (final raw in resp.headerAll('set-cookie')) {
      final parts = raw.split(';').map((p) => p.trim()).toList();
      final name = parts.first.split('=').first.trim();
      if (name.isEmpty || seen.contains(name)) continue;
      seen.add(name);
      final attrs = <String, String>{};
      for (final p in parts.skip(1)) {
        final i = p.indexOf('=');
        attrs[(i < 0 ? p : p.substring(0, i)).trim().toLowerCase()] = i < 0
            ? ''
            : p.substring(i + 1).trim().toLowerCase();
      }
      final rest = parts.skip(1).join('; ');
      final shown =
          'Set-Cookie: $name=<redacted>; ${rest.length > 200 ? rest.substring(0, 200) : rest}';
      final sess = _sessionish.hasMatch(name);
      void flag(String rule) => problems.putIfAbsent(rule, () => []).add((
        evidence: shown,
        sess: sess,
      ));
      if (!attrs.containsKey('secure')) flag('WEB-COOKIE-001');
      if (!attrs.containsKey('httponly')) flag('WEB-COOKIE-002');
      if (!attrs.containsKey('samesite')) {
        flag('WEB-COOKIE-003');
      } else if (attrs['samesite'] == 'none' && !attrs.containsKey('secure')) {
        flag('WEB-COOKIE-004');
      }
    }
  }
  c.info['cookie_count'] = seen.length;
  problems.forEach((rule, items) {
    final anySess = items.any((i) => i.sess);
    final severity = (anySess || rule == 'WEB-COOKIE-003') ? null : 'low';
    c.add(
      rule,
      items.take(10).map((i) => i.evidence).join('\n'),
      url: c.main.url,
      severity: severity,
      confidence: anySess ? 'high' : 'medium',
    );
  });
}

Future<void> checkTls(WebCtx c) async {
  final fin = Uri.parse(c.main.url);
  final host = fin.host;
  final port = fin.scheme == 'https' ? (fin.hasPort ? fin.port : 443) : 443;
  Target t;
  try {
    t = await resolveTarget(
      'https://$host:$port/',
      allowPrivate: c.allowPrivate,
    );
  } on UnsafeTargetException catch (e) {
    c.notes.add('TLS inspection skipped: ${e.message}');
    return;
  }
  final info = await inspectTls(
    t.host,
    t.port,
    t.ips.first,
    timeout: c.http.timeout,
  );
  c.info['tls'] = info;
  final at = 'https://$host:$port/';
  if (info.error != null) {
    if (fin.scheme == 'https' || info.certificateProblem) {
      c.add('WEB-TLS-001', info.error!, url: at);
    } else {
      c.notes.add('HTTPS is not available on port 443 for this host.');
    }
    return;
  }
  final days = info.daysLeft;
  if (days != null && days <= 30) {
    c.add(
      'WEB-TLS-002',
      'Certificate expires ${info.notAfter?.toUtc().toIso8601String()} ($days days left).',
      url: at,
      severity: days <= 7 ? 'high' : null,
    );
  }
  c.add(
    'WEB-TLS-010',
    'Issuer: ${info.issuer}; subject: ${info.subject}; expires: ${info.notAfter?.toUtc().toIso8601String()} ($days days left).',
  );
}

Future<void> checkRedirects(WebCtx c) async {
  final chain = c.chain;
  final hops = chain
      .where((r) => const [301, 302, 303, 307, 308].contains(r.status))
      .length;
  if (hops > 3) {
    c.add(
      'WEB-REDIR-003',
      chain
          .take(8)
          .map(
            (r) =>
                '${r.status} ${r.url.length > 80 ? r.url.substring(0, 80) : r.url}',
          )
          .join(' -> '),
      url: chain.first.url,
    );
  }
  for (var i = 0; i + 1 < chain.length; i++) {
    final a = Uri.parse(chain[i].url);
    final b = Uri.parse(chain[i + 1].url);
    if (a.scheme == 'https' && b.scheme == 'http') {
      c.add(
        'WEB-REDIR-001',
        '${chain[i].url} redirected to ${chain[i + 1].url}',
        url: chain[i].url,
      );
    }
    String bare(String h) => h.startsWith('www.') ? h.substring(4) : h;
    if (bare(a.host) != bare(b.host))
      c.add(
        'WEB-REDIR-002',
        '${a.host} redirected to ${b.host}',
        url: chain[i].url,
      );
  }
}

final List<({RegExp re, String label})> _errorPatterns = [
  (
    re: RegExp(r'Traceback \(most recent call last\)'),
    label: 'Python stack trace',
  ),
  (
    re: RegExp(
      r'(?:Fatal error|Parse error|Warning)</b>:.{0,200}on line <b>\d+|(?:Fatal error|Parse error): .{0,200} on line \d+',
      dotAll: true,
    ),
    label: 'PHP error message',
  ),
  (re: RegExp(r'at [\w$.]+\([\w$]+\.java:\d+\)'), label: 'Java stack trace'),
  (
    re: RegExp(r"Server Error in '[^']*' Application"),
    label: 'ASP.NET error page',
  ),
  (
    re: RegExp(
      r'You have an error in your SQL syntax|SQLSTATE\[\w+\]|ORA-\d{5}|PSQLException|Microsoft OLE DB Provider',
    ),
    label: 'Database error message',
  ),
  (
    re: RegExp(
      r"You're seeing this error because you have <code>DEBUG = True|Werkzeug Debugger|Rails\.root:",
    ),
    label: 'Framework debug page',
  ),
];

Future<void> checkErrors(WebCtx c) async {
  final bodies = <({String where, String text, String url})>[
    (where: 'the page', text: _cap(c.main.text), url: c.main.url),
  ];
  final probeUrl = Uri.parse(
    c.main.url,
  ).resolve('/ssai-not-found-${_hex(4)}').toString();
  try {
    final probe = (await c.http.request(
      probeUrl,
      followRedirects: false,
    )).response;
    c.info['soft404'] = probe.status == 200;
    bodies.add((
      where: 'a 404 probe (HTTP ${probe.status})',
      text: _cap(probe.text),
      url: probeUrl,
    ));
  } on FetchException {
    // the probe is optional
  }
  for (final b in bodies) {
    for (final p in _errorPatterns) {
      final m = p.re.firstMatch(b.text);
      if (m != null) {
        c.add(
          'WEB-ERR-001',
          '${p.label} found in ${b.where}: ...${_snippet(b.text, m.start - 40, m.end + 120, 260)}...',
          url: b.url,
        );
        break;
      }
    }
  }
}

String _cap(String s) => s.length > 300000 ? s.substring(0, 300000) : s;

Future<void> checkForms(WebCtx c) async {
  final page = c.page;
  if (page == null) {
    c.notes.add(
      'The main response is not HTML, so form and content checks were skipped.',
    );
    return;
  }
  final https = c.finalScheme == 'https';
  final base = Uri.parse(c.main.url);
  final baseUrl = c.main.url;
  for (final form in page.forms) {
    final hasPw = form.inputs.contains('password');
    final action = form.action.isEmpty ? base : base.resolve(form.action);
    final actionText = action.toString();
    if (hasPw && !https)
      c.add(
        'WEB-FORM-001',
        'Form with password field at $baseUrl.',
        url: baseUrl,
      );
    if (action.scheme == 'http' && (https || hasPw)) {
      c.add(
        'WEB-FORM-002',
        'Form action: ${actionText.length > 300 ? actionText.substring(0, 300) : actionText}',
        url: baseUrl,
      );
    }
    if (hasPw && form.method == 'get') {
      c.add(
        'WEB-FORM-003',
        'Form action ${actionText.length > 200 ? actionText.substring(0, 200) : actionText} uses method GET.',
        url: baseUrl,
      );
    }
    if (form.method == 'post' &&
        !form.hiddenNames.any(
          (n) => RegExp(r'csrf|xsrf|token|nonce|authenticity').hasMatch(n),
        )) {
      c.add(
        'WEB-FORM-004',
        'POST form to ${actionText.length > 200 ? actionText.substring(0, 200) : actionText} has no hidden field that looks like a CSRF token.',
        url: baseUrl,
        confidence: 'low',
      );
    }
  }
  final active = <String>[];
  final passive = <String>[];
  for (final r in page.resources) {
    final full = base.resolve(r.ref).toString();
    if (https && full.toLowerCase().startsWith('http://')) {
      (r.kind == 'media' ? passive : active).add(
        '${r.kind}: ${full.length > 200 ? full.substring(0, 200) : full}',
      );
    }
  }
  if (active.isNotEmpty)
    c.add('WEB-MIXED-001', active.take(10).join('\n'), url: baseUrl);
  if (passive.isNotEmpty)
    c.add('WEB-MIXED-002', passive.take(10).join('\n'), url: baseUrl);
  final noSri = <String>[];
  for (final s in page.scripts) {
    final full = base.resolve(s.src);
    if (full.host.isNotEmpty &&
        base.host.isNotEmpty &&
        full.host != base.host &&
        s.integrity.isEmpty) {
      final t = full.toString();
      noSri.add(t.length > 200 ? t.substring(0, 200) : t);
    }
  }
  if (noSri.isNotEmpty)
    c.add(
      'WEB-SRI-001',
      noSri.take(10).join('\n'),
      url: baseUrl,
      confidence: 'medium',
    );
}

Future<void> checkTech(WebCtx c) async {
  final m = c.main;
  final detected = <String>[];
  final server = m.header('server');
  if (server != null && server.isNotEmpty) {
    detected.add('Server: $server');
    if (RegExp(r'\d+\.\d+|/\d').hasMatch(server))
      c.add('WEB-DISC-001', 'Server: $server', url: m.url);
  }
  for (final h in const [
    'x-powered-by',
    'x-aspnet-version',
    'x-aspnetmvc-version',
    'x-generator',
  ]) {
    final v = m.header(h);
    if (v != null && v.isNotEmpty) {
      detected.add('$h: $v');
      c.add(
        'WEB-DISC-002',
        '$h: $v',
        url: m.url,
        severity: RegExp(r'\d').hasMatch(v) ? 'low' : 'info',
      );
    }
  }
  final page = c.page;
  if (page != null && page.generator.isNotEmpty)
    detected.add('Generator meta tag: ${page.generator}');
  if (page != null) detected.addAll(page.hints.toList()..sort());
  const hints = {
    'PHPSESSID': 'PHP',
    'JSESSIONID': 'Java servlet container',
    'ASP.NET_SessionId': 'ASP.NET',
    'laravel_session': 'Laravel',
    'csrftoken': 'Django',
  };
  for (final resp in c.chain) {
    for (final raw in resp.headerAll('set-cookie')) {
      final hint = hints[raw.split('=').first.trim()];
      if (hint != null && !detected.contains(hint)) detected.add(hint);
    }
  }
  c.info['technologies'] = detected;
  if (detected.isNotEmpty)
    c.add('WEB-TECH-001', detected.take(20).join('\n'), url: m.url);
}

// ------------------------------------------------------------------- active
Future<void> checkMethods(WebCtx c) async {
  final sp = Uri.parse(c.main.url);
  final origin = '${sp.scheme}://${sp.authority}/';
  try {
    final r = (await c.http.request(
      origin,
      method: 'OPTIONS',
      followRedirects: false,
    )).response;
    final allow = r.header('allow') ?? '';
    final risky = allow
        .split(',')
        .map((x) => x.trim())
        .where(
          (x) => const [
            'PUT',
            'DELETE',
            'PATCH',
            'CONNECT',
          ].contains(x.toUpperCase()),
        );
    if (risky.isNotEmpty) {
      c.add(
        'WEB-ACT-002',
        'OPTIONS / returned Allow: ${allow.length > 200 ? allow.substring(0, 200) : allow}',
        url: origin,
        confidence: 'low',
        severity: 'low',
        findingType: 'potential',
      );
    }
  } on FetchException {
    // ignore
  }
  try {
    final probe = _hex(6);
    final r = (await c.http.request(
      origin,
      method: 'TRACE',
      headers: {'X-SSAI-Probe': probe},
      followRedirects: false,
    )).response;
    if (r.status == 200 && r.text.contains(probe)) {
      c.add(
        'WEB-ACT-002',
        'TRACE / returned HTTP 200 and echoed the request headers back.',
        url: origin,
        httpStatus: 200,
      );
    }
  } on FetchException {
    // ignore
  }
}

class _Exposure {
  const _Exposure(this.path, this.label, this.severity, this.test);
  final String path;
  final String label;
  final String severity;
  final bool Function(Uint8List body, String text) test;
}

bool _startsWithBytes(Uint8List b, List<int> prefix) {
  if (b.length < prefix.length) return false;
  for (var i = 0; i < prefix.length; i++) {
    if (b[i] != prefix[i]) return false;
  }
  return true;
}

bool _sqlDump(Uint8List b, String t) {
  final head = t.length > 200000 ? t.substring(0, 200000) : t;
  return head.contains('CREATE TABLE') || head.contains('INSERT INTO');
}

final List<_Exposure> _exposures = [
  _Exposure(
    '/.git/HEAD',
    'Git repository metadata',
    'high',
    (b, t) => t.trimLeft().startsWith('ref:'),
  ),
  _Exposure(
    '/.env',
    'Environment file',
    'high',
    (b, t) => RegExp(r'^[A-Z][A-Z0-9_]{2,}=.+', multiLine: true).hasMatch(t),
  ),
  _Exposure(
    '/.htpasswd',
    'Password file',
    'high',
    (b, t) => RegExp(r'^[\w.@-]+:(\$|\{)?\w').hasMatch(t.trimLeft()),
  ),
  _Exposure('/backup.sql', 'SQL dump', 'high', _sqlDump),
  _Exposure('/database.sql', 'SQL dump', 'high', _sqlDump),
  _Exposure(
    '/phpinfo.php',
    'phpinfo() output',
    'medium',
    (b, t) => t.contains('phpinfo()') || t.contains('PHP Version'),
  ),
  _Exposure(
    '/server-status',
    'Apache server-status page',
    'medium',
    (b, t) => t.contains('Apache Server Status'),
  ),
  _Exposure(
    '/.DS_Store',
    'macOS directory metadata',
    'low',
    (b, t) => _startsWithBytes(b, const [0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31]),
  ),
];

Future<void> checkExposure(WebCtx c) async {
  final sp = Uri.parse(c.main.url);
  final base = '${sp.scheme}://${sp.authority}';
  for (final e in _exposures) {
    try {
      final r = (await c.http.request(
        base + e.path,
        followRedirects: false,
      )).response;
      if (r.status == 200 && r.body.isNotEmpty && e.test(r.body, r.text)) {
        c.add(
          'WEB-ACT-001',
          '${e.label} is readable at ${base + e.path} (HTTP 200, ${r.body.length} bytes). Contents are intentionally not stored.',
          url: base + e.path,
          severity: e.severity,
          httpStatus: 200,
          title: 'Sensitive file exposed: ${e.path}',
        );
      }
    } on FetchException {
      continue;
    }
  }
  try {
    final r = (await c.http.request(
      '$base/.well-known/security.txt',
      followRedirects: false,
    )).response;
    if (!(r.status == 200 && r.text.toLowerCase().contains('contact:'))) {
      c.add(
        'WEB-INFO-001',
        '/.well-known/security.txt did not return a valid file.',
        url: base,
      );
    }
  } on FetchException {
    // ignore
  }
}

Future<void> checkCors(WebCtx c) async {
  const probe = 'https://ssai-probe.invalid';
  HttpResult r;
  try {
    r = (await c.http.request(
      c.main.url,
      headers: {'Origin': probe},
      followRedirects: false,
    )).response;
  } on FetchException {
    return;
  }
  final acao = r.header('access-control-allow-origin') ?? '';
  final creds =
      (r.header('access-control-allow-credentials') ?? '').toLowerCase() ==
      'true';
  if (acao == probe) {
    c.add(
      'WEB-ACT-003',
      'Origin $probe was reflected in Access-Control-Allow-Origin${creds ? ' together with Allow-Credentials: true.' : '.'}',
      url: c.main.url,
      severity: creds ? 'high' : 'medium',
    );
  } else if (acao == '*') {
    c.add(
      'WEB-ACT-003',
      'Access-Control-Allow-Origin: * (any website may read public responses).',
      url: c.main.url,
      severity: 'info',
      findingType: 'observation',
      title: 'CORS allows any origin (*)',
    );
  }
}

Future<void> checkReflection(WebCtx c) async {
  final marker = 'ssai${_hex(4)}';
  final payload = '$marker"\'<ssai>';
  final base = c.main.url.split('#').first;
  final sep = base.contains('?') ? '&' : '?';
  final encoded = payload
      .replaceAll('"', '%22')
      .replaceAll("'", '%27')
      .replaceAll('<', '%3C')
      .replaceAll('>', '%3E');
  final url = '$base${sep}ssai_probe=$encoded';
  HttpResult r;
  try {
    r = (await c.http.request(url, followRedirects: false)).response;
  } on FetchException {
    return;
  }
  final text = r.text;
  if (r.isHtml && text.contains(payload)) {
    final i = text.indexOf(payload);
    c.add(
      'WEB-ACT-004',
      'Harmless marker with special characters was echoed unencoded: ...${_snippet(text, i - 60, i + payload.length + 60, 300)}...',
      url: url,
      confidence: 'low',
    );
  }
}

// ------------------------------------------------------------------- runner
final List<({String id, Future<void> Function(WebCtx) run})> _steps = [
  (id: 'availability', run: checkAvailability),
  (id: 'headers', run: checkHeaders),
  (id: 'cookies', run: checkCookies),
  (id: 'tls', run: checkTls),
  (id: 'redirects', run: checkRedirects),
  (id: 'errors', run: checkErrors),
  (id: 'forms', run: checkForms),
  (id: 'tech', run: checkTech),
  (id: 'methods', run: checkMethods),
  (id: 'exposure', run: checkExposure),
  (id: 'cors', run: checkCors),
  (id: 'reflection', run: checkReflection),
];

CheckInfo _info(String id) => webCheckCatalog.firstWhere((c) => c.id == id);

Future<void> runWebChecks(WebCtx c) async {
  c.progress(5, 'Connecting to the target');
  FetchResult result;
  try {
    result = await c.http.request(c.targetUrl);
  } on FetchException catch (e) {
    if (e.kind == 'tls') {
      c.add('WEB-TLS-001', e.message, url: c.targetUrl);
      c.notes.add(
        'Page checks were skipped because the TLS certificate failed validation.',
      );
      return;
    }
    throw ScanFailure('Could not reach the target: ${e.message}');
  }
  c.main = result.response;
  c.chain = result.chain;
  final selected = [
    for (final s in _steps)
      if (c.selected.contains(s.id) &&
          (_info(s.id).kind == 'passive' || c.activeAllowed))
        s,
  ];
  for (var i = 0; i < selected.length; i++) {
    final s = selected[i];
    c.progress(
      10 + (80 * i / (selected.isEmpty ? 1 : selected.length)).floor(),
      'Checking: ${_info(s.id).label}',
    );
    try {
      await s.run(c);
    } on FetchException catch (e) {
      c.notes.add("Check '${_info(s.id).label}' was incomplete: ${e.message}");
    }
  }
  if (c.selected.any((id) => _info(id).kind == 'active') && !c.activeAllowed) {
    c.notes.add(
      'Active checks were not performed (they were not enabled for this scan).',
    );
  }
}
