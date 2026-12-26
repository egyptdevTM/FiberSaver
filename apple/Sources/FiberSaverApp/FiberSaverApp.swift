import SwiftUI

@main
struct FiberSaverApp: App {
    @StateObject private var vm = ShieldViewModel()

    var body: some Scene {
        WindowGroup {
            DashboardView(vm: vm)
                #if os(macOS)
                .frame(minWidth: 380, minHeight: 560)
                #endif
        }

        #if os(macOS)
        MenuBarExtra("FiberSaver", systemImage: vm.isActive ? "shield.fill" : "shield") {
            VStack(alignment: .leading, spacing: 6) {
                Text(vm.statusTitle).font(.headline)
                Button(vm.isActive ? vm.l10n.turnOff : vm.l10n.turnOn) {
                    vm.toggleShield()
                }
                Button(vm.config.pauseForGames ? vm.l10n.resumeSaving : vm.l10n.pauseForGames) {
                    vm.togglePauseForGames()
                }
                Divider()
                Button(vm.l10n.boostSavings) {
                    vm.boostSavings()
                }
                Divider()
                Button(vm.l10n.quit) {
                    NSApplication.shared.terminate(nil)
                }
            }
            .padding(6)
        }
        #endif
    }
}
