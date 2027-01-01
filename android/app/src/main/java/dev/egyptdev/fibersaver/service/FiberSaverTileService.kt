package dev.egyptdev.fibersaver.service

import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class FiberSaverTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply {
            state = if (FiberSaverVpnService.isRunning) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "FiberSaver"
            updateTile()
        }
    }

    override fun onClick() {
        if (FiberSaverVpnService.isRunning) {
            val stopIntent = Intent(this, FiberSaverVpnService::class.java).apply {
                action = FiberSaverVpnService.ACTION_STOP
            }
            startService(stopIntent)
            onStartListening()
            return
        }
        if (android.net.VpnService.prepare(this) != null) {
            val openApp = Intent(this, dev.egyptdev.fibersaver.ui.MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                val pi = android.app.PendingIntent.getActivity(
                    this, 0, openApp, android.app.PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(openApp)
            }
            return
        }
        val startIntent = Intent(this, FiberSaverVpnService::class.java).apply {
            action = FiberSaverVpnService.ACTION_START
        }
        try {
            startForegroundService(startIntent)
            qsTile?.apply {
                state = Tile.STATE_ACTIVE
                label = "FiberSaver"
                updateTile()
            }
        } catch (_: Exception) {
            // Android 12+ may restrict background FGS start from locked quick-settings; open app instead.
            val openApp = Intent(this, dev.egyptdev.fibersaver.ui.MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                val pi = android.app.PendingIntent.getActivity(
                    this, 0, openApp, android.app.PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(openApp)
            }
        }
    }
}
