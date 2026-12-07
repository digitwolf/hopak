package org.hopak.app.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import org.hopak.app.crypto.KeystoreSeal

/**
 * Re-establishes the Hopak tunnel automatically after tablet reboot or app update when
 * "Connect on boot" is enabled and VPN permission is already granted.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val settings = HopakVpnService.loadSavedTunnelSettings(context)
        if (!settings.connectOnBoot) return
        if (!KeystoreSeal.hasSlot(context, HopakVpnService.SLOT_SPOKE_PROFILE)) return
        if (VpnService.prepare(context) == null) {
            HopakVpnService.startTunnel(context)
        }
    }
}
