import SwiftUI
import FiberSaverCore

struct DashboardView: View {
    @ObservedObject var vm: ShieldViewModel
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    headerCard
                    savingsCard
                    controlsCard
                    qualityCard
                    quotaCard
                    familyCard
                    detailsCard
                    Text(vm.l10n.lowDataModeTip)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)
                }
                .padding()
            }
            .navigationTitle(vm.l10n.appName)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button(vm.isArabic ? "EN" : "عربي") {
                        vm.toggleLanguage()
                    }
                    .accessibilityLabel(vm.isArabic ? "Switch to English" : "Switch to Arabic")
                }
            }
        }
        .environment(\.layoutDirection, vm.isArabic ? .rightToLeft : .leftToRight)
    }

    private var headerCard: some View {
        HStack(spacing: 12) {
            Image(systemName: vm.isActive ? "shield.fill" : "shield")
                .font(.title2)
                .foregroundStyle(vm.config.pauseForGames ? .orange : (vm.isActive ? .green : .secondary))
            VStack(alignment: .leading, spacing: 2) {
                Text(vm.statusTitle)
                    .font(.headline)
                Text(rateLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(vm.isActive ? vm.l10n.turnOff : vm.l10n.turnOn) {
                vm.toggleShield()
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.isActive ? .secondary : .green)
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var savingsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(vm.l10n.savedVsUsed).font(.subheadline.weight(.semibold))
            HStack {
                VStack(alignment: .leading) {
                    Text(vm.l10n.estimatedSaved).font(.caption).foregroundStyle(.secondary)
                    Text(formatBytes(vm.savings.totalSavedEstBytes))
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.green)
                }
                Spacer()
                VStack(alignment: .trailing) {
                    Text(vm.l10n.used).font(.caption).foregroundStyle(.secondary)
                    Text(formatBytes(vm.plan.effectiveUsedBytes))
                        .font(.title3.weight(.bold))
                }
            }
            let total = max(Int64(1), vm.savings.totalSavedEstBytes + vm.plan.effectiveUsedBytes)
            ProgressView(value: Double(vm.savings.totalSavedEstBytes) / Double(total))
                .tint(.green)
            HStack {
                Text("\(vm.l10n.adsBlocked): \(vm.totals.dnsBlocked)")
                Spacer()
                Text("\(vm.l10n.updatesSlowed): \(formatBytes(vm.totals.bulkPaced))")
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var controlsCard: some View {
        HStack(spacing: 10) {
            Button(vm.config.pauseForGames ? vm.l10n.resumeSaving : vm.l10n.pauseForGames) {
                vm.togglePauseForGames()
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.config.pauseForGames ? .green : .orange)
            .frame(maxWidth: .infinity)

            Button(vm.l10n.boostSavings) {
                vm.boostSavings()
            }
            .buttonStyle(.bordered)
            .frame(maxWidth: .infinity)
        }
    }

    private var qualityCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(vm.l10n.videoQuality).font(.subheadline.weight(.semibold))
            HStack(spacing: 6) {
                ForEach(QualityPreset.allCases) { preset in
                    let selected = !vm.config.pauseForGames && QualityPreset.nearest(forMbps: vm.config.videoCapMbps) == preset
                    Button(preset.rawValue) {
                        vm.setQuality(preset)
                    }
                    .buttonStyle(.bordered)
                    .tint(selected ? .blue : .secondary)
                    .frame(maxWidth: .infinity)
                }
            }
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var quotaCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(vm.l10n.quota).font(.subheadline.weight(.semibold))
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(vm.l10n.capGB).font(.caption).foregroundStyle(.secondary)
                    TextField("150", text: $vm.capInput)
                        .textFieldStyle(.roundedBorder)
                        #if os(iOS)
                        .keyboardType(.decimalPad)
                        #endif
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(vm.l10n.renewDay).font(.caption).foregroundStyle(.secondary)
                    TextField("1", text: $vm.renewInput)
                        .textFieldStyle(.roundedBorder)
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }
                Button("Save") {
                    vm.applyQuotaInputs()
                }
                .buttonStyle(.bordered)
            }
            HStack {
                TextField(vm.l10n.ispUsedGB, text: $vm.ispInput)
                    .textFieldStyle(.roundedBorder)
                    #if os(iOS)
                    .keyboardType(.decimalPad)
                    #endif
                Button(vm.l10n.syncISP) {
                    vm.syncIspUsage()
                }
                .buttonStyle(.borderedProminent)
            }
            #if os(iOS)
            Text(vm.l10n.iosCounterNote)
                .font(.caption2)
                .foregroundStyle(.secondary)
            #endif
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var familyCard: some View {
        DisclosureGroup(vm.l10n.familyMode, isExpanded: $vm.showFamily) {
            VStack(alignment: .leading, spacing: 8) {
                Text("\(formatBytes(vm.family.otherDevicesTotalBytes)) (\(Int(vm.family.otherDevicesSharePct.rounded()))%)")
                    .font(.subheadline.weight(.semibold))
                if let url = URL(string: vm.family.routerURL) {
                    Button(vm.l10n.openRouter) {
                        openURL(url)
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(.top, 6)
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var detailsCard: some View {
        DisclosureGroup(vm.l10n.details, isExpanded: $vm.showDetails) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Version: \(FiberSaverMeta.version)")
                Text("\(vm.l10n.mode): \(vm.config.profile.rawValue)")
                Text("Blocklist: \(vm.config.blocklistPreset)")
                Text("Local Proxy Port: \(vm.config.pacPort)")
                Text("DNS Queries: \(vm.totals.dnsQueries)")
                Text("Remaining Days: \(vm.plan.daysLeft)")
                if let err = vm.lastError {
                    Text(err).foregroundStyle(.red)
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.top, 6)
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private var rateLabel: String {
        switch vm.savings.rateState {
        case .warming: return vm.l10n.rateWarming
        case .idle: return vm.l10n.rateIdle
        case .saving: return vm.l10n.rateSaving
        case .using: return vm.l10n.rateUsing
        }
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let b = Double(max(0, bytes))
        if b >= 1_000_000_000 { return String(format: "%.2f GB", b / 1_000_000_000) }
        if b >= 1_000_000 { return String(format: "%.1f MB", b / 1_000_000) }
        if b >= 1_000 { return String(format: "%.0f KB", b / 1_000) }
        return "\(bytes) B"
    }
}
