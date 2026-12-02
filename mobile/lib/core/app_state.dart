import 'package:flutter/material.dart';

import 'api_client.dart';
import 'app_info.dart';
import 'backend.dart';
import 'local_backend.dart';
import 'models.dart';
import 'settings_store.dart';
import 'url_rules.dart';

enum BootPhase { loading, ready, offline }

/// How the app works: on its own ([standalone]) or together with a SecureScan AI server ([server]).
enum AppMode { unset, standalone, server }

/// Holds the mode, the server address and session, and the backend used by the screens.
class AppState extends ChangeNotifier {
  AppState({SettingsStore? store}) : _store = store ?? SettingsStore();

  final SettingsStore _store;
  final GlobalKey<NavigatorState> navigatorKey = GlobalKey<NavigatorState>();

  static final AppUser localUser = AppUser(
    id: 0,
    username: 'local',
    fullName: 'This phone',
    role: 'user',
    roleLabel: 'Standalone mode',
    mustChangePassword: false,
    email: '',
  );

  BootPhase phase = BootPhase.loading;
  AppMode mode = AppMode.unset;
  String? bootError;
  String? serverUrl;
  String? token;
  AppUser? _remoteUser;
  String? notice;
  ApiClient? _remote;
  LocalBackend? _local;

  bool get isStandalone => mode == AppMode.standalone;
  bool get hasServer => serverUrl != null;
  bool get signedIn => isStandalone || (token != null && _remoteUser != null);
  AppUser? get user => isStandalone ? localUser : _remoteUser;

  /// The backend the screens talk to (the phone itself or the server).
  Backend get api => isStandalone ? _local! : _remote!;

  /// The server connection (only valid in server mode).
  ApiClient get remote => _remote!;

  /// The on-device backend (only valid in standalone mode).
  LocalBackend get local => _local!;

  void _buildRemote() {
    _remote?.close();
    _remote = serverUrl == null
        ? null
        : ApiClient(
            baseUrl: serverUrl!,
            token: token,
            onUnauthorized: _sessionExpired,
          );
  }

  Future<void> init() async {
    phase = BootPhase.loading;
    bootError = null;
    notifyListeners();
    final minimumSplash = Future<void>.delayed(
      const Duration(milliseconds: 1100),
    );
    var stored = await _store.readServer();
    if ((stored == null || stored.isEmpty) && kDefaultServer.isNotEmpty) {
      final check = normalizeServerUrl(kDefaultServer);
      if (check.isValid) stored = check.url;
    }
    serverUrl = (stored == null || stored.isEmpty) ? null : stored;
    token = await _store.readToken();
    final savedMode = await _store.readMode();
    mode = switch (savedMode) {
      'standalone' => AppMode.standalone,
      'server' => AppMode.server,
      _ =>
        (await _store.readServer()) != null
            ? AppMode.server
            : AppMode.unset, // apps from before standalone mode existed
    };
    _buildRemote();
    if (isStandalone) {
      _local ??= await LocalBackend.open();
    } else if (mode == AppMode.server && serverUrl != null && token != null) {
      try {
        _remoteUser = await remote.me();
      } on ApiException catch (e) {
        if (e.isUnauthorized) {
          token = null;
          await _store.writeToken(null);
          _buildRemote();
        } else {
          bootError = e.message;
          await minimumSplash;
          phase = BootPhase.offline;
          notifyListeners();
          return;
        }
      }
    }
    await minimumSplash;
    phase = BootPhase.ready;
    notifyListeners();
  }

  Future<void> setMode(AppMode next) async {
    mode = next;
    await _store.writeMode(switch (next) {
      AppMode.standalone => 'standalone',
      AppMode.server => 'server',
      AppMode.unset => null,
    });
    if (next == AppMode.standalone) _local ??= await LocalBackend.open();
    navigatorKey.currentState?.popUntil((route) => route.isFirst);
    notifyListeners();
  }

  Future<void> setServer(String url) async {
    final changed = url != serverUrl;
    serverUrl = url;
    await _store.writeServer(url);
    if (changed) {
      token = null;
      _remoteUser = null;
      await _store.writeToken(null);
    }
    _buildRemote();
    notifyListeners();
  }

  Future<void> login(String username, String password) async {
    final probe = ApiClient(baseUrl: serverUrl!);
    try {
      final result = await probe.login(username, password);
      token = result.token;
      _remoteUser = result.user;
      notice = null;
      await _store.writeToken(token);
      _buildRemote();
      notifyListeners();
    } finally {
      probe.close();
    }
  }

  void updateUser(AppUser updated) {
    _remoteUser = updated;
    notifyListeners();
  }

  Future<void> logout() async {
    try {
      await _remote?.logout();
    } finally {
      await _clearSession();
    }
  }

  Future<void> _clearSession() async {
    token = null;
    _remoteUser = null;
    await _store.writeToken(null);
    _buildRemote();
    navigatorKey.currentState?.popUntil((route) => route.isFirst);
    notifyListeners();
  }

  void _sessionExpired() {
    if (token == null || isStandalone) return;
    notice = 'Your session expired. Please sign in again.';
    _clearSession();
  }
}

/// Makes [AppState] available to the widget tree.
class AppScope extends InheritedNotifier<AppState> {
  const AppScope({super.key, required AppState state, required super.child})
    : super(notifier: state);

  static AppState of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<AppScope>();
    assert(scope != null, 'AppScope not found');
    return scope!.notifier!;
  }
}
