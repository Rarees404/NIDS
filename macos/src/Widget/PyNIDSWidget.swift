import Charts
import SwiftUI
import WidgetKit

// MARK: - Timeline

struct Entry: TimelineEntry {
    let date: Date
    let snapshot: WidgetSnapshot?
}

struct Provider: TimelineProvider {
    func placeholder(in context: Context) -> Entry { Entry(date: .now, snapshot: nil) }

    func getSnapshot(in context: Context, completion: @escaping (Entry) -> Void) {
        Task { completion(Entry(date: .now, snapshot: try? await PyNIDSClient.widgetSnapshot())) }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<Entry>) -> Void) {
        Task {
            let snap = try? await PyNIDSClient.widgetSnapshot()
            // The menu bar app also asks WidgetKit to reload whenever new events
            // arrive and when PyNIDS is stopped, resumed, started or quit, so a
            // stopped / quit PyNIDS only needs a rare check.
            let idle = snap == nil || snap?.isPaused == true
            let next = Calendar.current.date(byAdding: .minute, value: idle ? 15 : 5, to: .now)!
            completion(Timeline(entries: [Entry(date: .now, snapshot: snap)], policy: .after(next)))
        }
    }
}

// MARK: - Root

struct PyNIDSWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: Entry

    var body: some View {
        Group {
            if let s = entry.snapshot {
                switch family {
                case .systemSmall: SmallView(s: s, date: entry.date)
                case .systemLarge: LargeView(s: s, date: entry.date)
                default: MediumView(s: s, date: entry.date)
                }
            } else {
                OfflineView(date: entry.date)
            }
        }
        .containerBackground(.fill.tertiary, for: .widget)
        .widgetURL(URL(string: (entry.snapshot?.flaggedPrograms ?? 0) > 0 && (entry.snapshot?.attention ?? 0) == 0
                              ? "pynids://connections" : "pynids://events"))
    }
}

// MARK: - Status model

/// What the widget headlines: capture state first, then whether anything
/// notable happened in the last hour.
struct Status {
    let symbol: String
    let color: Color
    let title: String
    let detail: String
    let count: Int?

    init(_ s: WidgetSnapshot) {
        let flagged = s.flaggedPrograms ?? 0
        if s.isPaused {
            symbol = "pause.circle"
            color = .secondary
            title = "Stopped"
            detail = "Detection is paused · resume from the menu bar"
            count = nil
        } else if s.needsRoot {
            symbol = "shield.slash"
            color = .secondary
            title = "Capture off"
            detail = "Run: sudo pynids daemon install"
            count = nil
        } else if s.degraded == true && s.attention == 0 && flagged == 0 {
            symbol = "exclamationmark.triangle"
            color = Palette.warning
            title = "Monitoring degraded"
            detail = "Check sensor status in the dashboard"
            count = nil
        } else if s.attention == 0 && flagged > 0 {
            symbol = Level.warning.symbol
            color = Palette.serious
            title = "Needs attention"
            detail = flagged == 1 ? "untrusted program online" : "untrusted programs online"
            count = flagged
        } else if s.attention == 0 {
            symbol = "checkmark.shield.fill"
            color = Palette.good
            title = "All clear"
            detail = "Nothing notable · last hour"
            count = nil
        } else {
            let level = Level(s.level)
            symbol = level == .ok ? Level.notice.symbol : level.symbol
            color = level == .ok ? Palette.warning : level.color
            title = (s.recentHigh ?? 0) > 0 ? "Needs attention" : "Worth a look"
            let high = s.recentHigh ?? 0
            let base = high > 0 ? "\(high) high · last hour" : "in the last hour"
            detail = flagged > 0 ? base + " · \(flagged) untrusted app\(flagged == 1 ? "" : "s")" : base
            count = s.attention
        }
    }
}

// MARK: - Building blocks

struct RestartLink: View {
    var body: some View {
        Link(destination: URL(string: "pynids://restart")!) {
            Image(systemName: "arrow.clockwise.circle")
                .font(.system(size: 15, weight: .medium))
                .frame(width: 24, height: 20)
                .contentShape(Rectangle())
        }
        .accessibilityLabel("Restart PyNIDS with the latest local app and widget")
        .help("Restart PyNIDS from the local checkout")
    }
}

struct Header: View {
    let status: Status

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: status.symbol)
                .foregroundStyle(status.color)
                .font(.system(size: 13, weight: .semibold))
            Text("PyNIDS").font(.system(size: 13, weight: .semibold))
            Spacer(minLength: 4)
            RestartLink()
        }
    }
}

struct Hero: View {
    let status: Status
    var compact = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            if let count = status.count {
                Text(Format.count(count))
                    .font(.system(size: compact ? 32 : 38, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(status.color)
                    .contentTransition(.numericText())
                Text(status.title)
                    .font(.system(size: 12, weight: .semibold))
            } else {
                Image(systemName: status.symbol)
                    .font(.system(size: compact ? 26 : 34, weight: .medium))
                    .foregroundStyle(status.color)
                    .padding(.bottom, 2)
                Text(status.title)
                    .font(.system(size: 15, weight: .semibold))
            }
            Text(status.detail)
                .font(.system(size: 10.5))
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .minimumScaleFactor(0.85)
        }
    }
}

struct Metric: View {
    let label: String
    let value: Int
    let symbol: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: symbol)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
                .frame(width: 14)
            Text(label).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
            Spacer(minLength: 2)
            Text(Format.count(value)).font(.system(size: 11.5, weight: .semibold)).monospacedDigit()
        }
    }
}

struct Throughput: View {
    let s: WidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                Text("Throughput").font(.system(size: 10)).foregroundStyle(.secondary)
                Spacer(minLength: 2)
                Text(Format.bits(s.bps)).font(.system(size: 10, weight: .semibold)).monospacedDigit()
            }
            Chart {
                ForEach(Array(s.seriesBps.enumerated()), id: \.offset) { i, v in
                    AreaMark(x: .value("t", i), y: .value("bps", v))
                        .foregroundStyle(Palette.series.opacity(0.14))
                        .interpolationMethod(.monotone)
                    LineMark(x: .value("t", i), y: .value("bps", v))
                        .foregroundStyle(Palette.series)
                        .lineStyle(StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
                        .interpolationMethod(.monotone)
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .chartYScale(domain: 0...max(1, (s.seriesBps.max() ?? 1) * 1.15))
        }
    }
}

struct Updated: View {
    let date: Date

    var body: some View {
        (Text("Updated ") + Text(date, style: .time))
            .font(.system(size: 9.5))
            .foregroundStyle(.tertiary)
    }
}

struct SectionTitle: View {
    let text: String

    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 9.5, weight: .semibold))
            .tracking(0.4)
            .foregroundStyle(.secondary)
    }
}

// MARK: - Sizes
//
// Real macOS widget sizes are 164×164, 344×164 and 344×344 points with ~16 pt
// content margins, and WidgetKit does not allow scrolling — every layout
// below is budgeted to fit 132×132, 312×132 and 312×312.

struct SmallView: View {
    let s: WidgetSnapshot
    let date: Date

    var body: some View {
        let status = Status(s)
        VStack(alignment: .leading, spacing: 0) {
            Header(status: status)
            Spacer(minLength: 2)
            Hero(status: status, compact: true)
            Spacer(minLength: 4)
            HStack(spacing: 9) {
                if s.flaggedPrograms != nil {
                    Label(Format.count(s.flaggedPrograms ?? 0), systemImage: "app.badge.checkmark")
                    Label(Format.count(s.exposedPorts ?? 0), systemImage: "door.left.hand.open")
                } else {
                    Label(Format.count(s.leaks), systemImage: "network.badge.shield.half.filled")
                }
                Label(Format.count(s.trackers), systemImage: "eye")
            }
            .font(.system(size: 10, weight: .medium))
            .monospacedDigit()
            .foregroundStyle(.secondary)
            .labelStyle(TightLabel())
            .lineLimit(1)
        }
    }
}

struct TightLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 3) { configuration.icon; configuration.title }
    }
}

/// Left column shared by the medium and large layouts.
struct StatusColumn: View {
    let s: WidgetSnapshot
    let date: Date

    var body: some View {
        let status = Status(s)
        VStack(alignment: .leading, spacing: 0) {
            Header(status: status)
            Spacer(minLength: 2)
            Hero(status: status, compact: true)
            Spacer(minLength: 2)
            Updated(date: date)
        }
    }
}

struct MediumView: View {
    let s: WidgetSnapshot
    let date: Date

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            StatusColumn(s: s, date: date)
                .frame(width: 118, alignment: .leading)
            VStack(alignment: .leading, spacing: 4) {
                if s.flaggedPrograms != nil {
                    Metric(label: "Untrusted apps", value: s.flaggedPrograms ?? 0, symbol: "app.badge.checkmark")
                    Metric(label: "Exposed ports", value: s.exposedPorts ?? 0, symbol: "door.left.hand.open")
                } else {
                    Metric(label: "Leaks & probes", value: s.leaks, symbol: "network.badge.shield.half.filled")
                    Metric(label: "Encrypted DNS", value: s.encryptedDns, symbol: "lock.shield")
                }
                Metric(label: "Trackers", value: s.trackers, symbol: "eye")
                Throughput(s: s).padding(.top, 3)
            }
        }
    }
}

struct LargeView: View {
    let s: WidgetSnapshot
    let date: Date

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .top, spacing: 14) {
                StatusColumn(s: s, date: date)
                    .frame(width: 118, alignment: .leading)
                VStack(alignment: .leading, spacing: 4) {
                    if s.flaggedPrograms != nil {
                        Metric(label: "Untrusted apps", value: s.flaggedPrograms ?? 0, symbol: "app.badge.checkmark")
                        Metric(label: "Exposed ports", value: s.exposedPorts ?? 0, symbol: "door.left.hand.open")
                    } else {
                        Metric(label: "Encrypted DNS", value: s.encryptedDns, symbol: "lock.shield")
                    }
                    Metric(label: "Trackers", value: s.trackers, symbol: "eye")
                    Metric(label: "Leaks & probes", value: s.leaks, symbol: "network.badge.shield.half.filled")
                    if s.flaggedPrograms == nil {
                        Metric(label: "Countries", value: s.countries, symbol: "globe")
                    }
                }
            }
            .frame(height: 104)

            Throughput(s: s).frame(height: 40)

            Divider()
            attention
            apps
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder
    private var attention: some View {
        VStack(alignment: .leading, spacing: 5) {
            SectionTitle(text: "Needs attention")
            let alerts = s.notableAlerts ?? []
            if s.isPaused {
                Label("Detection is stopped", systemImage: "pause.circle")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            } else if alerts.isEmpty {
                Label("Nothing notable in the last hour", systemImage: "checkmark.circle")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(alerts.prefix(2).enumerated()), id: \.offset) { _, a in
                    AlertLine(a: a)
                }
            }
        }
    }

    @ViewBuilder
    private var apps: some View {
        let top = Array(s.topApps.prefix(2))
        if !top.isEmpty {
            let total = max(s.totalBytes ?? top.reduce(0) { $0 + $1.bytes }, 1)
            VStack(alignment: .leading, spacing: 5) {
                SectionTitle(text: "Busiest apps")
                ForEach(top) { app in
                    HStack(spacing: 8) {
                        Text(app.app).font(.system(size: 11, weight: .medium)).lineLimit(1)
                            .frame(width: 96, alignment: .leading)
                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                Capsule().fill(Palette.series.opacity(0.14))
                                Capsule().fill(Palette.series)
                                    .frame(width: max(3, geo.size.width * min(1, app.bytes / total)))
                            }
                        }
                        .frame(height: 4)
                        Text(Format.bytes(app.bytes)).font(.system(size: 10)).monospacedDigit()
                            .foregroundStyle(.secondary)
                            .frame(width: 58, alignment: .trailing)
                    }
                    .frame(height: 14)
                }
            }
        }
    }
}

/// One alert in two short lines: "Encrypted DNS · mozilla.cloudflare-dns.com"
/// then "Medium · Safari · 4 min ago".
struct AlertLine: View {
    let a: BriefAlert

    var body: some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: Severity.symbol(a.severity ?? "LOW"))
                .font(.system(size: 11))
                .foregroundStyle(Severity.color(a.severity ?? "LOW"))
                .frame(width: 14)
            VStack(alignment: .leading, spacing: 1) {
                Group {
                    if let title = a.title {
                        Text(title).fontWeight(.semibold)
                            + Text(a.subject.map { " · \($0)" } ?? "")
                    } else {
                        Text(a.summary ?? a.message ?? "")
                    }
                }
                .font(.system(size: 11))
                .lineLimit(1)
                .truncationMode(.middle)
                Text([a.severity.map(Severity.label), a.app, Format.ago(a.timestamp)]
                    .compactMap { $0 }.joined(separator: " · "))
                    .font(.system(size: 9.5)).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }
}

struct OfflineView: View {
    let date: Date

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Image(systemName: "shield.slash").foregroundStyle(.secondary)
                Text("PyNIDS").font(.system(size: 13, weight: .semibold))
                Spacer(minLength: 4)
                RestartLink()
            }
            Spacer(minLength: 0)
            Text("Not running").font(.system(size: 15, weight: .semibold))
            Text("Start it from the menu bar, or in Terminal:")
                .font(.system(size: 10.5)).foregroundStyle(.secondary)
            Text("sudo pynids daemon install")
                .font(.system(size: 9.5, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Spacer(minLength: 0)
            Updated(date: date)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Widget

struct PyNIDSStatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "PyNIDSStatus", provider: Provider()) { entry in
            PyNIDSWidgetView(entry: entry)
        }
        .configurationDisplayName("PyNIDS")
        .description("What needs your attention: serious alerts, untrusted programs, exposed ports, trackers, and throughput.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

@main
struct PyNIDSWidgets: WidgetBundle {
    var body: some Widget {
        PyNIDSStatusWidget()
    }
}
