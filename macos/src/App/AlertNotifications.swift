import AppKit
import UserNotifications

/// Only a local alert UUID travels with a notification. Resolve it through the
/// authenticated dashboard when the user chooses to investigate.
@MainActor
final class AlertNotifications: NSObject, UNUserNotificationCenterDelegate {
    static let shared = AlertNotifications()
    private let center = UNUserNotificationCenter.current()
    private var polling = false
    private var lastDelivered: String?

    private struct Delivery: Decodable {
        struct Banner: Decodable {
            let alertId, title, subtitle, message: String
            let sound: Bool
        }
        let banner: Banner?
    }

    func register() {
        center.delegate = self
        let investigate = UNNotificationAction(identifier: "INVESTIGATE", title: "Investigate",
                                               options: [.foreground])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: "ALERT", actions: [investigate],
                                   intentIdentifiers: [], options: [])
        ])
    }

    func poll() async {
        guard !polling else { return }
        polling = true
        defer { polling = false }
        do {
            let settings = await center.notificationSettings()
            if settings.authorizationStatus == .notDetermined {
                guard try await center.requestAuthorization(options: [.alert, .sound]) else { return }
            } else if settings.authorizationStatus != .authorized {
                return
            }
            let path = "/api/notifications/poll"
            let delivery = try await PyNIDSClient.get(path, as: Delivery.self, method: "POST",
                                                       body: ["ack": lastDelivered ?? ""])
            guard let banner = delivery.banner, UUID(uuidString: banner.alertId) != nil else { return }
            let content = UNMutableNotificationContent()
            content.categoryIdentifier = "ALERT"
            content.title = banner.title
            content.subtitle = banner.subtitle
            content.body = banner.message
            if banner.sound { content.sound = .default }
            try await center.add(UNNotificationRequest(identifier: banner.alertId, content: content, trigger: nil))
            lastDelivered = banner.alertId
            _ = try await PyNIDSClient.request(path, method: "POST", body: ["ack": banner.alertId])
        } catch {
            // Unacknowledged deliveries fall back to the daemon's original banner.
        }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                             willPresent notification: UNNotification,
                                             withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void) {
        completion([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                             didReceive response: UNNotificationResponse,
                                             withCompletionHandler completion: @escaping () -> Void) {
        let id = response.notification.request.identifier
        guard [UNNotificationDefaultActionIdentifier, "INVESTIGATE"].contains(response.actionIdentifier),
              UUID(uuidString: id) != nil else { completion(); return }
        Task { @MainActor in
            NSWorkspace.shared.open(PyNIDSClient.dashboardLink("#events/" + id))
            completion()
        }
    }
}
