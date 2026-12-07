package org.hopak.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.hopak.app.MainActivity
import org.hopak.app.crypto.KeystoreSeal

/**
 * Android Quick Settings tile allowing one-tap Hopak mesh connect/disconnect from the tablet's
 * status bar shade.
 */
class HopakTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        val hasProfile = KeystoreSeal.hasSlot(applicationContext, HopakVpnService.SLOT_SPOKE_PROFILE)
        if (!hasProfile || VpnService.prepare(this) != null) {
            val launch = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    10,
                    launch,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launch)
            }
            return
        }
        val phase = HopakVpnService.state.value.phase
        if (phase == HopakVpnService.TunnelPhase.CONNECTED || phase == HopakVpnService.TunnelPhase.CONNECTING) {
            HopakVpnService.stopTunnel(applicationContext)
        } else {
            HopakVpnService.startTunnel(applicationContext)
        }
        syncTileState()
    }

    private fun syncTileState() {
        val tile = qsTile ?: return
        val hasProfile = KeystoreSeal.hasSlot(applicationContext, HopakVpnService.SLOT_SPOKE_PROFILE)
        if (!hasProfile) {
            tile.state = Tile.STATE_UNAVAILABLE
            tile.subtitle = "No profile"
            tile.updateTile()
            return
        }
        when (HopakVpnService.state.value.phase) {
            HopakVpnService.TunnelPhase.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = "Connected"
            }
            HopakVpnService.TunnelPhase.CONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = "Connecting…"
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                tile.subtitle = "Off"
            }
        }
        tile.updateTile()
    }
}
