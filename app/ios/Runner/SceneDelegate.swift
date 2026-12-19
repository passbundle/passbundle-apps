import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  // Opened by another app handing its passwords over (Exchange.swift).
  override func scene(
    _ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions
  ) {
    for activity in connectionOptions.userActivities { _ = Exchange.shared.take(activity) }
    super.scene(scene, willConnectTo: session, options: connectionOptions)
  }

  // The same, while PassBundle runs.
  override func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
    if Exchange.shared.take(userActivity) { return }
    super.scene(scene, continue: userActivity)
  }
}
