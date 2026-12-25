import Foundation
import SQLite3

public final class SQLiteStore: @unchecked Sendable {
    private let lock = NSLock()
    private var db: OpaquePointer?
    private let dbURL: URL
    private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    public init(url: URL) throws {
        self.dbURL = url
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var handle: OpaquePointer?
        if sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) != SQLITE_OK {
            let msg = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "sqlite open failed"
            sqlite3_close(handle)
            throw NSError(domain: "SQLiteStore", code: 1, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        self.db = handle
        sqlite3_busy_timeout(handle, 5000)
        try exec("PRAGMA journal_mode=WAL;")
        try exec("PRAGMA synchronous=NORMAL;")
        try exec("""
        CREATE TABLE IF NOT EXISTS usage_daily (
            day TEXT PRIMARY KEY,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            dns_queries INTEGER NOT NULL DEFAULT 0,
            dns_blocked INTEGER NOT NULL DEFAULT 0,
            video_paced INTEGER NOT NULL DEFAULT 0,
            video_saved INTEGER NOT NULL DEFAULT 0,
            bulk_paced INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """)
    }

    deinit {
        lock.lock()
        if let db {
            sqlite3_close(db)
            self.db = nil
        }
        lock.unlock()
    }

    public func addDaily(
        day: String,
        rxBytes: Int64 = 0,
        txBytes: Int64 = 0,
        dnsQueries: Int64 = 0,
        dnsBlocked: Int64 = 0,
        videoPaced: Int64 = 0,
        videoSaved: Int64 = 0,
        bulkPaced: Int64 = 0
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return }
        let sql = """
        INSERT INTO usage_daily (day, rx_bytes, tx_bytes, dns_queries, dns_blocked, video_paced, video_saved, bulk_paced)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(day) DO UPDATE SET
            rx_bytes = rx_bytes + excluded.rx_bytes,
            tx_bytes = tx_bytes + excluded.tx_bytes,
            dns_queries = dns_queries + excluded.dns_queries,
            dns_blocked = dns_blocked + excluded.dns_blocked,
            video_paced = video_paced + excluded.video_paced,
            video_saved = video_saved + excluded.video_saved,
            bulk_paced = bulk_paced + excluded.bulk_paced;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw lastError(db)
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, day, -1, transient)
        sqlite3_bind_int64(stmt, 2, max(0, rxBytes))
        sqlite3_bind_int64(stmt, 3, max(0, txBytes))
        sqlite3_bind_int64(stmt, 4, max(0, dnsQueries))
        sqlite3_bind_int64(stmt, 5, max(0, dnsBlocked))
        sqlite3_bind_int64(stmt, 6, max(0, videoPaced))
        sqlite3_bind_int64(stmt, 7, max(0, videoSaved))
        sqlite3_bind_int64(stmt, 8, max(0, bulkPaced))
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw lastError(db)
        }
    }

    public struct Totals: Equatable, Sendable {
        public let rxBytes: Int64
        public let txBytes: Int64
        public let dnsQueries: Int64
        public let dnsBlocked: Int64
        public let videoPaced: Int64
        public let videoSaved: Int64
        public let bulkPaced: Int64

        public init(
            rxBytes: Int64 = 0,
            txBytes: Int64 = 0,
            dnsQueries: Int64 = 0,
            dnsBlocked: Int64 = 0,
            videoPaced: Int64 = 0,
            videoSaved: Int64 = 0,
            bulkPaced: Int64 = 0
        ) {
            self.rxBytes = rxBytes
            self.txBytes = txBytes
            self.dnsQueries = dnsQueries
            self.dnsBlocked = dnsBlocked
            self.videoPaced = videoPaced
            self.videoSaved = videoSaved
            self.bulkPaced = bulkPaced
        }
    }

    public func sumSince(dayInclusive: String) throws -> Totals {
        lock.lock()
        defer { lock.unlock() }
        guard let db else {
            return Totals(rxBytes: 0, txBytes: 0, dnsQueries: 0, dnsBlocked: 0, videoPaced: 0, videoSaved: 0, bulkPaced: 0)
        }
        let sql = """
        SELECT
            COALESCE(SUM(rx_bytes), 0),
            COALESCE(SUM(tx_bytes), 0),
            COALESCE(SUM(dns_queries), 0),
            COALESCE(SUM(dns_blocked), 0),
            COALESCE(SUM(video_paced), 0),
            COALESCE(SUM(video_saved), 0),
            COALESCE(SUM(bulk_paced), 0)
        FROM usage_daily
        WHERE day >= ?;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw lastError(db)
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, dayInclusive, -1, transient)
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw lastError(db)
        }
        return Totals(
            rxBytes: sqlite3_column_int64(stmt, 0),
            txBytes: sqlite3_column_int64(stmt, 1),
            dnsQueries: sqlite3_column_int64(stmt, 2),
            dnsBlocked: sqlite3_column_int64(stmt, 3),
            videoPaced: sqlite3_column_int64(stmt, 4),
            videoSaved: sqlite3_column_int64(stmt, 5),
            bulkPaced: sqlite3_column_int64(stmt, 6)
        )
    }

    public func pruneOlderThan(dayExclusive: String) throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return 0 }
        let sql = "DELETE FROM usage_daily WHERE day < ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw lastError(db)
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, dayExclusive, -1, transient)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw lastError(db)
        }
        return Int(sqlite3_changes(db))
    }

    public func checkpointIfLarge(thresholdBytes: Int = 262_144) {
        let walURL = URL(fileURLWithPath: dbURL.path + "-wal")
        guard let size = ((try? FileManager.default.attributesOfItem(atPath: walURL.path))?[.size] as? NSNumber)?.intValue,
              size > thresholdBytes
        else {
            return
        }
        lock.lock()
        defer { lock.unlock() }
        if let db {
            sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE);", nil, nil, nil)
        }
    }

    public static func dayKey(_ date: Date, timeZone: TimeZone = .current) -> String {
        let fmt = DateFormatter()
        fmt.calendar = Calendar(identifier: .gregorian)
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = timeZone
        fmt.dateFormat = "yyyy-MM-dd"
        return fmt.string(from: date)
    }

    private func exec(_ sql: String) throws {
        guard let db else { return }
        if sqlite3_exec(db, sql, nil, nil, nil) != SQLITE_OK {
            throw lastError(db)
        }
    }

    private func lastError(_ db: OpaquePointer) -> NSError {
        let msg = String(cString: sqlite3_errmsg(db))
        return NSError(domain: "SQLiteStore", code: Int(sqlite3_errcode(db)), userInfo: [NSLocalizedDescriptionKey: msg])
    }
}
