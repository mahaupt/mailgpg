// MailGPGApp.swift
// MailGPG

import SwiftUI

@main
struct MailGPGApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var body: some Scene {
        // The host app has no user-facing windows; it only registers its helper.
        Settings { EmptyView() }
    }
}
