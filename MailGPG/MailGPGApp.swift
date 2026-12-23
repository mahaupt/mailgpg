// MailGPGApp.swift
// MailGPG

import SwiftUI

@main
struct MailGPGApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var body: some Scene {
        // Registration and status are handled by AppDelegate when the user
        // opens the app; this scene intentionally adds no Settings window.
        Settings { EmptyView() }
    }
}
