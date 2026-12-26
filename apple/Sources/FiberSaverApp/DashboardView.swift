import SwiftUI
import FiberSaverCore

private enum FiberBrand {
    static let brightTeal = Color(red: 0.078, green: 0.722, blue: 0.651) // #14B8A6
    static let deepTeal = Color(red: 0.024, green: 0.306, blue: 0.290)   // #064E4A
    static let mintCore = Color(red: 0.369, green: 0.918, blue: 0.831)   // #5EEAD4

    static func canvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.047, green: 0.078, blue: 0.078) // #0C1414
            : Color(red: 0.957, green: 0.969, blue: 0.969) // #F4F7F7
    }

    static func surface(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.075, green: 0.122, blue: 0.122) // #131F1F
            : Color.white                                  // #FFFFFF
    }

    static func line(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.137, green: 0.216, blue: 0.216) // #233737
            : Color(red: 0.839, green: 0.886, blue: 0.882) // #D6E2E1
    }

    static func accent(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.176, green: 0.831, blue: 0.749) // #2DD4BF
            : Color(red: 0.059, green: 0.463, blue: 0.431) // #0F766E
    }

    static func soft(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.063, green: 0.169, blue: 0.165) // #102B2A
            : Color(red: 0.902, green: 0.957, blue: 0.949) // #E6F4F2
    }

    static func ok(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.204, green: 0.827, blue: 0.600) // #34D399
            : Color(red: 0.016, green: 0.471, blue: 0.341) // #047857
    }

    static func warn(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.984, green: 0.749, blue: 0.141) // #FBBF24
            : Color(red: 0.706, green: 0.325, blue: 0.035) // #B45309
    }

    static func bad(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.973, green: 0.443, blue: 0.443) // #F87171
            : Color(red: 0.725, green: 0.110, blue: 0.110) // #B91C1C
    }
}

private struct FiberLatticeBackground: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            FiberBrand.canvas(scheme)
            Canvas { context, size in
                let step: CGFloat = 22
                let radius: CGFloat = 1.0
                let dotColor = FiberBrand.accent(scheme).opacity(scheme == .dark ? 0.12 : 0.11)
                var y: CGFloat = step / 2
                while y < size.height {
                    var x: CGFloat = step / 2
                    while x < size.width {
                        let rect = CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)
                        context.fill(Path(ellipseIn: rect), with: .color(dotColor))
                        x += step
                    }
                    y += step
                }
            }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}

private struct FiberPrismMark: View {
    var size: CGFloat = 34

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(LinearGradient(
                    colors: [FiberBrand.brightTeal, FiberBrand.deepTeal],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ))
            RoundedRectangle(cornerRadius: size * 0.12, style: .continuous)
                .stroke(Color.white, lineWidth: size * 0.09)
                .frame(width: size * 0.48, height: size * 0.48)
                .rotationEffect(.degrees(45))
            RoundedRectangle(cornerRadius: size * 0.06, style: .continuous)
                .fill(FiberBrand.mintCore)
                .frame(width: size * 0.19, height: size * 0.19)
                .rotationEffect(.degrees(45))
        }
        .frame(width: size, height: size)
        .shadow(color: FiberBrand.brightTeal.opacity(0.28), radius: 6, x: 0, y: 3)
        .accessibilityHidden(true)
    }
}

private struct FiberPrismWatermark: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(FiberBrand.accent(scheme), lineWidth: 10)
                .frame(width: 96, height: 96)
                .rotationEffect(.degrees(45))
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(FiberBrand.accent(scheme))
                .frame(width: 36, height: 36)
                .rotationEffect(.degrees(45))
        }
        .opacity(0.08)
        .accessibilityHidden(true)
    }
}

private struct FiberKicker: View {
    let title: String
    var highlighted: Bool = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        HStack(spacing: 6) {
            RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                .fill(FiberBrand.accent(scheme))
                .frame(width: 7, height: 7)
                .rotationEffect(.degrees(45))
                .accessibilityHidden(true)
            Text(title.uppercased())
                .font(.caption2.weight(.bold))
                .tracking(0.8)
                .foregroundStyle(highlighted ? FiberBrand.accent(scheme) : .secondary)
        }
    }
}

private struct FiberStatusDot: View {
    enum Mode {
        case saving, idle, paused, error, off
    }

    let mode: Mode
    let reduceMotion: Bool
    @Environment(\.colorScheme) private var scheme

    private var color: Color {
        switch mode {
        case .saving: return FiberBrand.ok(scheme)
        case .idle: return FiberBrand.accent(scheme)
        case .paused: return FiberBrand.warn(scheme)
        case .error: return FiberBrand.bad(scheme)
        case .off: return Color.secondary.opacity(0.55)
        }
    }

    var body: some View {
        let shouldPulse = mode == .saving && !reduceMotion
        TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: !shouldPulse)) { ctx in
            let phase = shouldPulse ? (sin(ctx.date.timeIntervalSinceReferenceDate * (.pi * 2.0 / 2.8)) + 1.0) * 0.5 : 0.0
            let dotScale = shouldPulse ? (1.0 + 0.22 * phase) : 1.0
            let dotOpacity = shouldPulse ? (1.0 - 0.28 * phase) : 1.0
            ZStack {
                Circle()
                    .fill(color.opacity(0.22))
                    .frame(width: 14, height: 14)
                Circle()
                    .fill(color)
                    .frame(width: 8, height: 8)
                    .scaleEffect(dotScale)
                    .opacity(dotOpacity)
            }
        }
        .accessibilityHidden(true)
    }
}

private struct FiberCardModifier: ViewModifier {
    var highlight: Bool = false
    var showWatermark: Bool = false
    @Environment(\.colorScheme) private var scheme

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let accent = FiberBrand.accent(scheme)
        content
            .padding()
            .background(
                ZStack(alignment: .topLeading) {
                    shape.fill(FiberBrand.surface(scheme).opacity(scheme == .dark ? 0.94 : 0.97))
                    if highlight {
                        shape.fill(
                            LinearGradient(
                                colors: [FiberBrand.soft(scheme), Color.clear],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                    }
                    if showWatermark {
                        FiberPrismWatermark()
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topTrailing)
                            .offset(x: 24, y: -26)
                    }
                    LinearGradient(
                        colors: highlight
                            ? [FiberBrand.brightTeal, FiberBrand.mintCore, Color.clear]
                            : [accent.opacity(0.55), Color.clear],
                        startPoint: .leading,
                        endPoint: .trailing
                    )
                    .frame(height: 2)
                }
                .clipShape(shape)
            )
            .overlay(
                shape.stroke(
                    highlight ? accent.opacity(0.32) : FiberBrand.line(scheme),
                    lineWidth: 1
                )
            )
            .shadow(color: Color.black.opacity(scheme == .dark ? 0.28 : 0.05), radius: 8, x: 0, y: 3)
    }
}

private struct FiberOpticalTile: View {
    let label: String
    let value: String
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.bold))
                .monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            ZStack(alignment: .top) {
                shape.fill(FiberBrand.surface(scheme).opacity(scheme == .dark ? 0.72 : 0.86))
                LinearGradient(
                    colors: [FiberBrand.accent(scheme).opacity(0.65), Color.clear],
                    startPoint: .leading,
                    endPoint: .trailing
                )
                .frame(height: 2)
            }
            .clipShape(shape)
        )
        .overlay(shape.stroke(FiberBrand.line(scheme), lineWidth: 1))
    }
}

private struct FiberStreamBar: View {
    let progress: Double
    let tint: Color
    var endTint: Color? = nil
    var isAnimating: Bool = false
    let reduceMotion: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.layoutDirection) private var layoutDirection

    var body: some View {
        let clamped = max(0.0, min(1.0, progress.isFinite ? progress : 0.0))
        let flowActive = isAnimating && !reduceMotion && clamped > 0.0
        let gradColors = endTint.map { [tint, $0] } ?? [tint, FiberBrand.brightTeal, FiberBrand.mintCore]
        GeometryReader { geo in
            let fillW = max(clamped > 0 ? 10 : 0, geo.size.width * clamped)
            ZStack(alignment: .leading) {
                Canvas { context, size in
                    let tickStep: CGFloat = 10
                    var x: CGFloat = 0
                    while x < size.width {
                        let rect = CGRect(x: x, y: 0, width: 7, height: size.height)
                        context.fill(Path(rect), with: .color(FiberBrand.line(scheme).opacity(0.9)))
                        x += tickStep
                    }
                }
                .clipShape(Capsule())

                if fillW > 0 {
                    TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: !flowActive)) { ctx in
                        let t = flowActive ? ctx.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 2.6) / 2.6 : -1.0
                        let rawSheenX = t >= 0 ? (-fillW * 0.5 + (fillW * 1.6) * t) : -fillW
                        let sheenX = layoutDirection == .rightToLeft ? -rawSheenX : rawSheenX
                        Capsule()
                            .fill(LinearGradient(
                                colors: gradColors,
                                startPoint: .leading,
                                endPoint: .trailing
                            ))
                            .overlay(
                                LinearGradient(
                                    colors: [Color.clear, Color.white.opacity(0.45), Color.clear],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                                .frame(width: max(22, fillW * 0.4))
                                .offset(x: sheenX)
                                .allowsHitTesting(false)
                            )
                            .clipShape(Capsule())
                            .frame(width: fillW)
                            .shadow(color: tint.opacity(0.35), radius: 4, x: 0, y: 0)
                            .animation(reduceMotion ? nil : .timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.24), value: clamped)
                    }
                }
            }
        }
        .frame(height: 10)
        .accessibilityElement(children: .ignore)
        .accessibilityValue("\(Int((clamped * 100).rounded()))%")
    }
}

private struct FiberCardRiseModifier: ViewModifier {
    let delay: Double
    let reduceMotion: Bool
    @State private var appeared = false

    func body(content: Content) -> some View {
        content
            .opacity(reduceMotion || appeared ? 1 : 0)
            .offset(y: reduceMotion || appeared ? 0 : 8)
            .onAppear {
                guard !appeared else { return }
                if reduceMotion {
                    appeared = true
                } else {
                    withAnimation(.timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.36).delay(delay)) {
                        appeared = true
                    }
                }
            }
    }
}

struct DashboardView: View {
    @ObservedObject var vm: ShieldViewModel
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var scheme

    private var dotMode: FiberStatusDot.Mode {
        if vm.lastError != nil { return .error }
        if !vm.isActive { return .off }
        if vm.config.pauseForGames { return .paused }
        return vm.savings.rateState == .saving ? .saving : .idle
    }

    var body: some View {
        NavigationStack {
            ZStack {
                FiberLatticeBackground()
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        headerCard
                            .modifier(FiberCardRiseModifier(delay: 0.0, reduceMotion: reduceMotion))
                        savingsCard
                            .modifier(FiberCardRiseModifier(delay: 0.06, reduceMotion: reduceMotion))
                        controlsCard
                            .modifier(FiberCardRiseModifier(delay: 0.10, reduceMotion: reduceMotion))
                        qualityCard
                            .modifier(FiberCardRiseModifier(delay: 0.14, reduceMotion: reduceMotion))
                        quotaCard
                            .modifier(FiberCardRiseModifier(delay: 0.18, reduceMotion: reduceMotion))
                        familyCard
                            .modifier(FiberCardRiseModifier(delay: 0.22, reduceMotion: reduceMotion))
                        detailsCard
                            .modifier(FiberCardRiseModifier(delay: 0.26, reduceMotion: reduceMotion))
                        Text(vm.l10n.lowDataModeTip)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 4)
                    }
                    .padding()
                }
                .scrollContentBackground(.hidden)
            }
            .navigationTitle(vm.l10n.appName)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Menu {
                        ForEach(AppLanguage.allCases) { option in
                            Button {
                                vm.setLanguage(option)
                            } label: {
                                if vm.config.language == option {
                                    Label(option.displayName, systemImage: "checkmark")
                                } else {
                                    Text(option.displayName)
                                }
                            }
                        }
                    } label: {
                        Label(vm.config.language.displayName, systemImage: "globe")
                    }
                    .accessibilityLabel(vm.l10n.language)
                }
            }
        }
        .environment(\.layoutDirection, vm.isArabic ? .rightToLeft : .leftToRight)
    }

    private var headerCard: some View {
        HStack(spacing: 12) {
            FiberPrismMark(size: 38)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(vm.statusTitle)
                        .font(.headline)
                    FiberStatusDot(mode: dotMode, reduceMotion: reduceMotion)
                }
                Text(rateLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(vm.isActive ? vm.l10n.turnOff : vm.l10n.turnOn) {
                vm.toggleShield()
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.isActive ? .secondary : FiberBrand.accent(scheme))
        }
        .modifier(FiberCardModifier(highlight: true, showWatermark: true))
    }

    private var savingsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            FiberKicker(title: vm.l10n.savedVsUsed, highlighted: true)
            HStack {
                VStack(alignment: .leading) {
                    Text(vm.l10n.estimatedSaved).font(.caption).foregroundStyle(.secondary)
                    Text("~\(formatBytes(vm.savings.totalSavedEstBytes))")
                        .font(.title2.weight(.bold))
                        .monospacedDigit()
                        .foregroundStyle(FiberBrand.accent(scheme))
                        .contentTransition(reduceMotion ? .identity : .numericText())
                        .animation(reduceMotion ? nil : .timingCurve(0.22, 1.0, 0.36, 1.0, duration: 0.28), value: vm.savings.totalSavedEstBytes)
                }
                Spacer()
                VStack(alignment: .trailing) {
                    Text(vm.l10n.used).font(.caption).foregroundStyle(.secondary)
                    Text(formatBytes(vm.plan.effectiveUsedBytes))
                        .font(.title2.weight(.bold))
                        .monospacedDigit()
                }
            }
            let savedD = Double(max(Int64(0), vm.savings.totalSavedEstBytes))
            let usedD = Double(max(Int64(0), vm.plan.effectiveUsedBytes))
            let denom = max(1.0, savedD + usedD)
            FiberStreamBar(
                progress: savedD / denom,
                tint: vm.config.pauseForGames ? FiberBrand.warn(scheme) : FiberBrand.accent(scheme),
                endTint: vm.config.pauseForGames ? FiberBrand.warn(scheme).opacity(0.75) : nil,
                isAnimating: dotMode == .saving,
                reduceMotion: reduceMotion
            )
            HStack(spacing: 8) {
                FiberOpticalTile(label: vm.l10n.adsBlocked, value: "\(vm.totals.dnsBlocked)")
                FiberOpticalTile(label: vm.l10n.updatesSlowed, value: formatBytes(vm.totals.bulkPaced))
            }
        }
        .modifier(FiberCardModifier(highlight: true, showWatermark: true))
    }

    private var controlsCard: some View {
        HStack(spacing: 10) {
            Button(vm.config.pauseForGames ? vm.l10n.resumeSaving : vm.l10n.pauseForGames) {
                vm.togglePauseForGames()
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.config.pauseForGames ? FiberBrand.ok(scheme) : FiberBrand.warn(scheme))
            .frame(maxWidth: .infinity)

            Button(vm.l10n.boostSavings) {
                vm.boostSavings()
            }
            .buttonStyle(.bordered)
            .tint(FiberBrand.accent(scheme))
            .frame(maxWidth: .infinity)
        }
    }

    private var qualityCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            FiberKicker(title: vm.l10n.videoQuality)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 54), spacing: 6)], spacing: 6) {
                ForEach(QualityPreset.allCases) { preset in
                    let selected = !vm.config.pauseForGames && QualityPreset.nearest(forMbps: vm.config.videoCapMbps) == preset
                    Button {
                        vm.setQuality(preset)
                    } label: {
                        Text(preset.shortLabel)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .tint(selected ? FiberBrand.accent(scheme) : .secondary)
                    .accessibilityLabel(preset.rawValue)
                }
            }
        }
        .modifier(FiberCardModifier())
    }

    private var quotaCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            FiberKicker(title: vm.l10n.quota)
            let capBytes = max(1.0, vm.config.monthlyCapGB * Budget.bytesPerGB)
            let pct = max(0.0, min(1.0, Double(vm.plan.effectiveUsedBytes) / capBytes))
            let quotaColor = pct >= 0.9 ? FiberBrand.bad(scheme) : (pct >= 0.75 ? FiberBrand.warn(scheme) : FiberBrand.accent(scheme))
            FiberStreamBar(
                progress: pct,
                tint: quotaColor,
                endTint: pct >= 0.75 ? quotaColor.opacity(0.75) : nil,
                isAnimating: dotMode == .saving,
                reduceMotion: reduceMotion
            )
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(vm.l10n.capGB).font(.caption).foregroundStyle(.secondary)
                    TextField("150", text: $vm.capInput)
                        .textFieldStyle(.roundedBorder)
                        .monospacedDigit()
                        #if os(iOS)
                        .keyboardType(.decimalPad)
                        #endif
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(vm.l10n.renewDay).font(.caption).foregroundStyle(.secondary)
                    TextField("1", text: $vm.renewInput)
                        .textFieldStyle(.roundedBorder)
                        .monospacedDigit()
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }
                Button(vm.l10n.save) {
                    vm.applyQuotaInputs()
                }
                .buttonStyle(.bordered)
                .tint(FiberBrand.accent(scheme))
            }
            HStack {
                TextField(vm.l10n.ispUsedGB, text: $vm.ispInput)
                    .textFieldStyle(.roundedBorder)
                    .monospacedDigit()
                    #if os(iOS)
                    .keyboardType(.decimalPad)
                    #endif
                Button(vm.l10n.syncISP) {
                    vm.syncIspUsage()
                }
                .buttonStyle(.borderedProminent)
                .tint(FiberBrand.accent(scheme))
            }
            if let inputErr = vm.inputError {
                Text(inputErr)
                    .font(.caption)
                    .foregroundStyle(FiberBrand.bad(scheme))
            }
            #if os(iOS)
            Text(vm.l10n.iosCounterNote)
                .font(.caption2)
                .foregroundStyle(.secondary)
            #endif
        }
        .modifier(FiberCardModifier())
    }

    private var familyCard: some View {
        DisclosureGroup(isExpanded: $vm.showFamily) {
            VStack(alignment: .leading, spacing: 8) {
                Text("\(formatBytes(vm.family.otherDevicesTotalBytes)) (\(Int(vm.family.otherDevicesSharePct.rounded()))%)")
                    .font(.subheadline.weight(.semibold))
                    .monospacedDigit()
                if let url = URL(string: vm.family.routerURL) {
                    Button(vm.l10n.openRouter) {
                        openURL(url)
                    }
                    .buttonStyle(.bordered)
                    .tint(FiberBrand.accent(scheme))
                }
            }
            .padding(.top, 6)
        } label: {
            FiberKicker(title: vm.l10n.familyMode)
        }
        .modifier(FiberCardModifier())
    }

    private var detailsCard: some View {
        DisclosureGroup(isExpanded: $vm.showDetails) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Version: \(FiberSaverMeta.version)")
                Text("\(vm.l10n.mode): \(vm.config.profile.rawValue)")
                Text("Blocklist: \(vm.config.blocklistPreset)")
                Text("Local Proxy Port: \(vm.config.pacPort)")
                Text("DNS Queries: \(vm.totals.dnsQueries)")
                Text("Remaining Days: \(vm.plan.daysLeft)")
                if let err = vm.lastError {
                    Text(err).foregroundStyle(FiberBrand.bad(scheme))
                }
            }
            .font(.caption)
            .monospacedDigit()
            .foregroundStyle(.secondary)
            .environment(\.layoutDirection, .leftToRight)
            .padding(.top, 6)
        } label: {
            FiberKicker(title: vm.l10n.details)
        }
        .modifier(FiberCardModifier())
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
        let clamped = max(0, bytes)
        let b = Double(clamped)
        if b >= 1_000_000_000 { return String(format: "%.2f GB", b / 1_000_000_000) }
        if b >= 1_000_000 { return String(format: "%.1f MB", b / 1_000_000) }
        if b >= 1_000 { return String(format: "%.0f KB", b / 1_000) }
        return "\(clamped) B"
    }
}
