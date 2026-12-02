/// Safe, in-memory ZIP reader (pure Dart). Nothing is written to disk and nothing is ever executed.
///
/// Rejects path traversal, encrypted entries, ZIP64 and zip bombs; skips symlinks, vendor folders,
/// binary and oversized files. Raw DEFLATE is decoded with dart:io's zlib with a hard output cap.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

class ZipException implements Exception {
  ZipException(this.message);
  final String message;
  @override
  String toString() => message;
}

class ZipLimits {
  const ZipLimits({
    this.maxFiles = 5000,
    this.maxTotalBytes = 200 * 1024 * 1024,
    this.maxFileBytes = 1024 * 1024,
    this.maxRatio = 100,
  });
  final int maxFiles;
  final int maxTotalBytes;
  final int maxFileBytes;
  final int maxRatio;
}

class ZipEntry {
  ZipEntry(
    this.name,
    this.method,
    this.flags,
    this.compressedSize,
    this.size,
    this.localOffset,
    this.externalAttr,
  );
  final String name;
  final int method;
  final int flags;
  final int compressedSize;
  final int size;
  final int localOffset;
  final int externalAttr;
}

const Set<String> skipDirs = {
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'venv',
  '.venv',
  '__pycache__',
  'dist',
  'build',
  'vendor',
  'target',
  '.idea',
  '.gradle',
  'site-packages',
  '.next',
  'bower_components',
  'Pods',
};
const Set<String> textExtensions = {
  '.py',
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.java',
  '.kt',
  '.kts',
  '.go',
  '.rb',
  '.php',
  '.cs',
  '.c',
  '.h',
  '.cpp',
  '.hpp',
  '.cc',
  '.rs',
  '.swift',
  '.m',
  '.scala',
  '.sh',
  '.bash',
  '.ps1',
  '.bat',
  '.sql',
  '.html',
  '.htm',
  '.vue',
  '.svelte',
  '.json',
  '.yml',
  '.yaml',
  '.toml',
  '.ini',
  '.cfg',
  '.conf',
  '.env',
  '.properties',
  '.xml',
  '.gradle',
  '.tf',
  '.dart',
  '.lua',
  '.pl',
  '.txt',
  '.md',
  '.cshtml',
  '.erb',
  '.jsp',
  '.asp',
  '.aspx',
  '.twig',
};
const Set<String> specialNames = {
  'dockerfile',
  'makefile',
  '.env',
  'requirements.txt',
  'gemfile',
  'pipfile',
  'composer.json',
  'composer.lock',
  'go.mod',
  'go.sum',
  'cargo.toml',
  'cargo.lock',
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pom.xml',
  'build.gradle',
  'pyproject.toml',
  'poetry.lock',
  '.npmrc',
  '.htaccess',
};
const Set<String> manifestNames = {
  'requirements.txt',
  'pipfile',
  'pyproject.toml',
  'poetry.lock',
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pom.xml',
  'build.gradle',
  'go.mod',
  'composer.json',
  'composer.lock',
  'gemfile',
  'cargo.toml',
  'cargo.lock',
};

int _u16(Uint8List d, int o) => d[o] | (d[o + 1] << 8);
int _u32(Uint8List d, int o) =>
    d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24);

List<ZipEntry> readCentralDirectory(Uint8List data) {
  if (data.length < 22)
    throw ZipException('The uploaded file is not a valid ZIP archive.');
  var eocd = -1;
  final lowest = data.length - 22 - 65535 < 0 ? 0 : data.length - 22 - 65535;
  for (var i = data.length - 22; i >= lowest; i--) {
    if (data[i] == 0x50 &&
        data[i + 1] == 0x4b &&
        data[i + 2] == 5 &&
        data[i + 3] == 6) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0)
    throw ZipException('The uploaded file is not a valid ZIP archive.');
  final count = _u16(data, eocd + 10);
  final cdSize = _u32(data, eocd + 12);
  final cdOffset = _u32(data, eocd + 16);
  if (count == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF) {
    throw ZipException('ZIP64 archives are not supported.');
  }
  if (cdOffset + cdSize > data.length)
    throw ZipException('The ZIP archive is damaged.');
  final entries = <ZipEntry>[];
  var p = cdOffset;
  for (var i = 0; i < count; i++) {
    if (p + 46 > data.length || _u32(data, p) != 0x02014b50)
      throw ZipException('The ZIP archive is damaged.');
    final flags = _u16(data, p + 8);
    final method = _u16(data, p + 10);
    final csize = _u32(data, p + 20);
    final usize = _u32(data, p + 24);
    final nameLen = _u16(data, p + 28);
    final extraLen = _u16(data, p + 30);
    final commentLen = _u16(data, p + 32);
    final ext = _u32(data, p + 38);
    final local = _u32(data, p + 42);
    if (p + 46 + nameLen > data.length)
      throw ZipException('The ZIP archive is damaged.');
    final name = utf8.decode(
      data.sublist(p + 46, p + 46 + nameLen),
      allowMalformed: true,
    );
    entries.add(ZipEntry(name, method, flags, csize, usize, local, ext));
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

class _CapSink implements Sink<List<int>> {
  _CapSink(this.cap);
  final int cap;
  final BytesBuilder out = BytesBuilder(copy: false);
  @override
  void add(List<int> data) {
    out.add(data);
    if (out.length > cap)
      throw ZipException(
        'A file exceeded its declared size (corrupt or malicious archive).',
      );
  }

  @override
  void close() {}
}

/// Returns the uncompressed bytes of [e]; never produces more than [cap] bytes.
Uint8List extractEntry(Uint8List data, ZipEntry e, {required int cap}) {
  final lo = e.localOffset;
  if (lo + 30 > data.length || _u32(data, lo) != 0x04034b50)
    throw ZipException('The ZIP archive is damaged.');
  final start = lo + 30 + _u16(data, lo + 26) + _u16(data, lo + 28);
  final end = start + e.compressedSize;
  if (end > data.length) throw ZipException('The ZIP archive is damaged.');
  final raw = Uint8List.sublistView(data, start, end);
  if (e.method == 0) {
    if (raw.length > cap)
      throw ZipException(
        'A file exceeded its declared size (corrupt or malicious archive).',
      );
    return raw;
  }
  if (e.method != 8)
    throw ZipException('Unsupported ZIP compression method ${e.method}.');
  final sink = _CapSink(cap);
  try {
    final conv = ZLibDecoder(raw: true).startChunkedConversion(sink);
    conv.add(raw);
    conv.close();
  } on FormatException {
    throw ZipException('The ZIP archive is damaged.');
  } on ZipException {
    rethrow;
  } on Exception {
    throw ZipException('The ZIP archive is damaged.');
  }
  return sink.out.takeBytes();
}

class ExtractedFile {
  ExtractedFile(this.path, this.text);
  final String path;
  final String text;
}

class ArchiveStats {
  int extracted = 0;
  int bytes = 0;
  int skippedVendor = 0;
  int skippedBinary = 0;
  int skippedLarge = 0;
  int skippedLinks = 0;
  final List<String> manifests = [];
}

/// Validates the archive and yields the scannable text files.
({List<ExtractedFile> files, ArchiveStats stats}) readArchive(
  Uint8List data, {
  ZipLimits limits = const ZipLimits(),
}) {
  if (data.length < 4 || data[0] != 0x50 || data[1] != 0x4b)
    throw ZipException('The file is not a ZIP archive.');
  final entries = readCentralDirectory(data);
  if (entries.length > limits.maxFiles * 4)
    throw ZipException('The archive contains too many entries.');
  final declared = entries.fold<int>(0, (a, e) => a + e.size);
  final packed = entries.fold<int>(0, (a, e) => a + e.compressedSize);
  if (declared > limits.maxTotalBytes) {
    throw ZipException(
      'The archive expands to more than ${limits.maxTotalBytes ~/ (1024 * 1024)} MB.',
    );
  }
  if (declared > 10 * 1024 * 1024 &&
      declared / (packed < 1 ? 1 : packed) > limits.maxRatio) {
    throw ZipException(
      'The archive compression ratio is suspiciously high (possible ZIP bomb).',
    );
  }
  final stats = ArchiveStats();
  final candidates = <({ZipEntry entry, List<String> parts})>[];
  for (final e in entries) {
    final name = e.name.replaceAll('\\', '/');
    if (name.contains('\u0000') ||
        name.startsWith('/') ||
        RegExp(r'^[A-Za-z]:').hasMatch(name) ||
        name.split('/').any((p) => p == '..')) {
      throw ZipException(
        'The archive contains an unsafe path (path traversal) and was rejected.',
      );
    }
    if ((e.flags & 1) != 0)
      throw ZipException('Encrypted ZIP archives are not supported.');
    if (name.endsWith('/')) continue;
    if (((e.externalAttr >> 16) & 0xF000) == 0xA000) {
      stats.skippedLinks++;
      continue;
    }
    final parts = name
        .split('/')
        .where((p) => p.isNotEmpty && p != '.')
        .toList();
    if (parts.isEmpty) continue;
    if (parts.sublist(0, parts.length - 1).any(skipDirs.contains)) {
      stats.skippedVendor++;
      continue;
    }
    final fname = parts.last.toLowerCase();
    final dot = fname.lastIndexOf('.');
    final ext = dot <= 0 ? '' : fname.substring(dot);
    if (!textExtensions.contains(ext) && !specialNames.contains(fname)) {
      stats.skippedBinary++;
      continue;
    }
    if (e.size > limits.maxFileBytes) {
      stats.skippedLarge++;
      continue;
    }
    candidates.add((entry: e, parts: parts));
  }
  if (candidates.length > limits.maxFiles)
    throw ZipException(
      'The archive has more than ${limits.maxFiles} scannable files.',
    );
  final files = <ExtractedFile>[];
  for (final c in candidates) {
    final bytes = extractEntry(data, c.entry, cap: limits.maxFileBytes);
    stats.extracted++;
    stats.bytes += bytes.length;
    final path = c.parts.join('/');
    if (manifestNames.contains(c.parts.last.toLowerCase()))
      stats.manifests.add(path);
    files.add(ExtractedFile(path, utf8.decode(bytes, allowMalformed: true)));
  }
  return (files: files, stats: stats);
}
