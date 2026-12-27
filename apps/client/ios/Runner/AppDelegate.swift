import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    excludeDataFromBackup()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    guard let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "EveryDeskNative") else { return }
    // Os outros métodos do canal são do runner desktop; aqui caem no caminho sem suporte nativo.
    FlutterMethodChannel(name: "everydesk/native", binaryMessenger: registrar.messenger())
      .setMethodCallHandler { call, result in
        switch call.method {
        case "keepScreenOn":
          UIApplication.shared.isIdleTimerDisabled = call.arguments as? Bool ?? false
          result(true)
        default:
          result(FlutterMethodNotImplemented)
        }
      }
  }

  /// Computadores salvos, histórico e certificados fixados ficam fora do backup do iCloud, como no
  /// Android; as senhas estão no Keychain. A pasta é a que o núcleo Rust abre
  /// (`ProjectDirs::from("org", "EveryDesk", "EveryDesk")`), criada aqui antes dele.
  private func excludeDataFromBackup() {
    guard
      var dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
        .appendingPathComponent("org.EveryDesk.EveryDesk", isDirectory: true)
    else { return }
    try? FileManager.default.createDirectory(
      at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? dir.setResourceValues(values)
  }
}
