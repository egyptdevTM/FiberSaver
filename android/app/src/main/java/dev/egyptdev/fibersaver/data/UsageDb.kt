package dev.egyptdev.fibersaver.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

data class CycleStats(
    val cycleKey: String,
    val dnsBlocked: Long,
    val dnsQueries: Long,
    val videoPacedBytes: Long,
    val videoSavedEstBytes: Long
)

class UsageDb private constructor(ctx: Context) : SQLiteOpenHelper(ctx.applicationContext, "fibersaver.db", null, 2) {
    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS cycle_stats (" +
                "cycle_key TEXT PRIMARY KEY, " +
                "dns_blocked INTEGER NOT NULL DEFAULT 0, " +
                "dns_queries INTEGER NOT NULL DEFAULT 0, " +
                "video_paced_bytes INTEGER NOT NULL DEFAULT 0, " +
                "video_saved_est_bytes INTEGER NOT NULL DEFAULT 0)"
        )
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS uid_names (" +
                "uid INTEGER PRIMARY KEY, " +
                "label TEXT NOT NULL)"
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS uid_names (" +
                "uid INTEGER PRIMARY KEY, " +
                "label TEXT NOT NULL)"
        )
    }

    @Synchronized
    fun saveUidName(uid: Int, label: String) {
        if (uid < 0 || label.isBlank()) return
        writableDatabase.execSQL(
            "INSERT OR REPLACE INTO uid_names(uid, label) VALUES(?, ?)",
            arrayOf<Any>(uid, label)
        )
    }

    @Synchronized
    fun getUidName(uid: Int): String? {
        if (uid < 0) return null
        readableDatabase.rawQuery(
            "SELECT label FROM uid_names WHERE uid = ?",
            arrayOf(uid.toString())
        ).use { c ->
            return if (c.moveToFirst()) c.getString(0) else null
        }
    }

    @Synchronized
    fun ensureCycle(cycleKey: String) {
        writableDatabase.execSQL(
            "INSERT OR IGNORE INTO cycle_stats(cycle_key) VALUES(?)",
            arrayOf(cycleKey)
        )
    }

    @Synchronized
    fun addDns(cycleKey: String, queries: Long, blocked: Long) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL("INSERT OR IGNORE INTO cycle_stats(cycle_key) VALUES(?)", arrayOf(cycleKey))
            db.execSQL(
                "UPDATE cycle_stats SET dns_queries = dns_queries + ?, dns_blocked = dns_blocked + ? WHERE cycle_key = ?",
                arrayOf<Any>(queries, blocked, cycleKey)
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    @Synchronized
    fun addVideo(cycleKey: String, pacedBytes: Long, savedEstBytes: Long) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL("INSERT OR IGNORE INTO cycle_stats(cycle_key) VALUES(?)", arrayOf(cycleKey))
            db.execSQL(
                "UPDATE cycle_stats SET video_paced_bytes = video_paced_bytes + ?, video_saved_est_bytes = video_saved_est_bytes + ? WHERE cycle_key = ?",
                arrayOf<Any>(pacedBytes, savedEstBytes, cycleKey)
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    @Synchronized
    fun read(cycleKey: String): CycleStats {
        readableDatabase.rawQuery(
            "SELECT dns_blocked, dns_queries, video_paced_bytes, video_saved_est_bytes FROM cycle_stats WHERE cycle_key = ?",
            arrayOf(cycleKey)
        ).use { c ->
            if (c.moveToFirst()) {
                return CycleStats(
                    cycleKey = cycleKey,
                    dnsBlocked = c.getLong(0),
                    dnsQueries = c.getLong(1),
                    videoPacedBytes = c.getLong(2),
                    videoSavedEstBytes = c.getLong(3)
                )
            }
        }
        return CycleStats(cycleKey, 0L, 0L, 0L, 0L)
    }

    companion object {
        @Volatile private var instance: UsageDb? = null

        fun getInstance(ctx: Context): UsageDb =
            instance ?: synchronized(this) {
                instance ?: UsageDb(ctx.applicationContext).also { instance = it }
            }
    }
}
