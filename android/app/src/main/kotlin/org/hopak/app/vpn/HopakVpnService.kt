package org.hopak.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.hopak.app.MainActivity
import org.hopak.app.R
import org.hopak.app.crypto.KeystoreSeal
import org.hopak.app.jni.HopakNative
import org.hopak.app.model.EngineStatus
import org.hopak.app.model.IpText
import org.hopak.app.model.NativeJson
import org.hopak.app.model.NativeSpokeSummary
import org.hopak.app.model.NativeSpokeSummaryResult
import org.hopak.app.model.SpokeProfile
import org.hopak.app.model.TunnelSettings
import java.net.Inet6Address
import java.net.InetAddress
import java.security.SecureRandom

/**
 * Native Android `VpnService` driving Hopak's shared Rust `hpk_spoke` engine (`GotaTun` WireGuard
 * or `hopak-quinn` post-quantum QUIC) over an Android `IFF_TUN | IFF_NO_PI` descriptor
 * (`designs/android-tablet-client.md` §4).
 */
class HopakVpnService : VpnService() {
    enum class TunnelPhase {
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
        DISCONNECTING,
    }

    data class LiveTunnelSnapshot(
        val phase: TunnelPhase = TunnelPhase.DISCONNECTED,
        val connectedSinceEpochMs: Long? = null,
        val resolvedEndpoint: String? = null,
        val devicePublicKey: String? = null,
        val engine: EngineStatus? = null,
        val lastFailure: String? = null,
        val lastFailureEpochMs: Long? = null,
        val hadSessionThisConnection: Boolean = false,
    )

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private val vpnInterfaceLock = Any()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var isDestroyed: Boolean = false
    private var monitorJob: Job? = null
    private var lanFallbackJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var underlyingPhysicalNetwork: Network? = null
    @Volatile
    private var activeEndpointHost: String? = null
    @Volatile
    private var activeEndpointPort: Int = 0
    @Volatile
    private var activeFullTunnel: Boolean = false
    @Volatile
    private var activeUsingLan: Boolean = false

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                serviceScope.launch { stopTunnelInternal(userInitiated = true, failure = null) }
                return START_NOT_STICKY
            }
            ACTION_CONNECT, null -> {
                startForeground(NOTIFICATION_ID, buildNotification("Starting Hopak mesh tunnel…"))
                serviceScope.launch { startTunnelInternal() }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        serviceScope.launch {
            stopTunnelInternal(
                userInitiated = false,
                failure = "VPN permission was revoked or superseded by another VPN app in Android Settings.",
            )
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= ComponentCallbacks2.TRIM_MEMORY_BACKGROUND) {
            // Note: Spoke engine bounds packet buffers strictly; reclaim idle JVM allocations on background trim.
            System.gc()
        }
    }

    override fun onDestroy() {
        val existing = synchronized(vpnInterfaceLock) {
            isDestroyed = true
            val pfd = vpnInterface
            vpnInterface = null
            pfd
        }
        unregisterPhysicalNetworkCallback()
        HopakNative.spokeStop()
        runCatching { existing?.close() }
        _state.value = _state.value.copy(phase = TunnelPhase.DISCONNECTED, connectedSinceEpochMs = null)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun closeVpnInterface() {
        val existing = synchronized(vpnInterfaceLock) {
            val pfd = vpnInterface
            vpnInterface = null
            pfd
        }
        runCatching { existing?.close() }
    }

    private suspend fun startTunnelInternal() = tunnelMutex.withLock {
        if (synchronized(vpnInterfaceLock) { isDestroyed }) {
            return@withLock
        }

        val currentPhase = _state.value.phase
        if (currentPhase == TunnelPhase.CONNECTING || currentPhase == TunnelPhase.CONNECTED) {
            monitorJob?.cancel()
            monitorJob = null
            lanFallbackJob?.cancel()
            lanFallbackJob = null
            activeUsingLan = false
            HopakNative.spokeStop()
            closeVpnInterface()
        }

        _state.value = _state.value.copy(
            phase = TunnelPhase.CONNECTING,
            lastFailure = null,
            hadSessionThisConnection = false,
        )

        if (!HopakNative.isLoaded) {
            failStart("Native Rust library failed to load: ${HopakNative.loadError ?: "unknown error"}")
            return@withLock
        }

        val profileSecret = KeystoreSeal.openSlot(applicationContext, SLOT_SPOKE_PROFILE).getOrElse { err ->
            failStart("Could not unwrap profile from Android Hardware Keystore: ${err.message}")
            return@withLock
        }
        if (profileSecret == null) {
            failStart("No spoke profile is stored. Import a profile from your Hopak hub first.")
            return@withLock
        }

        var quicSeed: ByteArray? = null
        var optionsBytes: ByteArray? = null
        var pendingPfd: ParcelFileDescriptor? = null
        try {
            val summaryJson = HopakNative.spokeSummary(profileSecret)
            val summary = when (val res = NativeJson.parseSpokeSummary(summaryJson)) {
                is NativeSpokeSummaryResult.Success -> res.summary
                is NativeSpokeSummaryResult.Failure -> {
                    failStart("Profile rejected by Rust engine: ${res.reason}")
                    return@withLock
                }
            }

            val settings = loadSavedTunnelSettings(applicationContext)
            val savedProfile = loadSavedSpokeProfile(applicationContext)
            val onWifi = isPhysicalNetworkWifi()
            val localSubnets = if (onWifi) activePhysicalLinkSubnets() else emptyList()
            val candidates = savedProfile?.candidateEndpoints(
                override = settings.endpointOverride,
                preferLan = onWifi,
                localSubnets = localSubnets,
            ) ?: listOfNotNull(
                settings.endpointOverride?.let(IpText::endpoint)
                    ?: summary.endpoint?.let { IpText.EndpointParts(it.host, it.port, it.isIp) },
            )
            if (candidates.isEmpty()) {
                failStart("The spoke profile has no hub Endpoint.")
                return@withLock
            }

            if (settings.isQuinn) {
                quicSeed = loadOrCreateQuicSeed(applicationContext).getOrElse { err ->
                    failStart("Could not load post-quantum QUIC identity seed: ${err.message}")
                    return@withLock
                }
            }
            optionsBytes = settings.toWipableOptionsBytes(quicSeed)

            registerPhysicalNetworkCallback()
            val selected = candidates.firstNotNullOfOrNull { ep ->
                resolveHostOnPhysicalNetwork(ep.host)?.let { resolved -> ep to resolved }
            }
            if (selected == null) {
                failStart("Could not resolve hub endpoint '${candidates.first().host}' on the active network.")
                return@withLock
            }
            val effectiveEp = selected.first
            val resolvedIp = selected.second
            val isUsingLan = savedProfile != null &&
                settings.endpointOverride == null &&
                effectiveEp.host == savedProfile.lanEndpointHost &&
                effectiveEp.port == savedProfile.lanEndpointPort
            val targetPort = savedProfile?.effectivePortFor(effectiveEp, settings)
                ?: if (settings.isQuinn && settings.endpointOverride == null) settings.quicPort else effectiveEp.port
            val resolvedInet = resolvedIp.first
            val resolvedEndpointText = IpText.endpointText(resolvedIp.second, targetPort)

            activeEndpointHost = effectiveEp.host
            activeEndpointPort = targetPort
            activeFullTunnel = summary.fullTunnel
            activeUsingLan = isUsingLan

            // Keep `pfd` local until `spokeStart` returns so a concurrent `onDestroy()` can never
            // close `pfd.fd` while Rust executes `BorrowedFd::borrow_raw(tun_fd).try_clone_to_owned()`.
            val pfd = establishAndroidTun(summary, resolvedInet, resolvedIp.second)
            if (pfd == null) {
                failStart("Android refused to establish the VPN TUN interface (check VPN permission).")
                return@withLock
            }
            pendingPfd = pfd

            val rc = HopakNative.spokeStart(
                configUtf8 = profileSecret,
                endpoint = resolvedEndpointText,
                tunFd = pfd.fd,
                optionsUtf8 = optionsBytes,
            )
            if (rc != HopakNative.HPK_OK) {
                failStart("Rust tunnel engine failed to start: ${HopakNative.describeSpokeCode(rc)}.")
                return@withLock
            }

            var stalePfd: ParcelFileDescriptor? = null
            val installed = synchronized(vpnInterfaceLock) {
                if (isDestroyed) {
                    false
                } else {
                    stalePfd = vpnInterface
                    vpnInterface = pfd
                    pendingPfd = null
                    true
                }
            }
            runCatching { stalePfd?.close() }
            if (!installed) {
                HopakNative.spokeStop()
                return@withLock
            }

            val protoLabel = if (settings.isQuinn) "QUIC PQC" else "WireGuard"
            updateNotification("Connected ($protoLabel) · ${effectiveEp.host}:$targetPort")

            val initialEngine = NativeJson.parseEngineStatus(HopakNative.spokeStatus())
            _state.value = LiveTunnelSnapshot(
                phase = TunnelPhase.CONNECTED,
                connectedSinceEpochMs = System.currentTimeMillis(),
                resolvedEndpoint = resolvedEndpointText,
                devicePublicKey = summary.publicKey,
                engine = initialEngine,
                lastFailure = null,
                lastFailureEpochMs = null,
                hadSessionThisConnection = initialEngine?.handshakeAgeSeconds != null,
            )

            startStatusMonitorLoop()
            if (isUsingLan) {
                scheduleLanFallbackWatchdog(savedProfile, settings)
            }
        } finally {
            runCatching { pendingPfd?.close() }
            KeystoreSeal.wipe(profileSecret)
            KeystoreSeal.wipe(quicSeed)
            KeystoreSeal.wipe(optionsBytes)
        }
    }

    private fun establishAndroidTun(
        summary: NativeSpokeSummary,
        remoteInet: InetAddress,
        remoteCanonicalIp: String,
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Hopak Mesh")
            .setMtu(summary.mtu.coerceIn(1280, 1420))
            .setBlocking(false)

        val configureIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        builder.setConfigureIntent(configureIntent)

        underlyingPhysicalNetwork?.let { net ->
            builder.setUnderlyingNetworks(arrayOf(net))
        }

        for (addr in summary.addresses) {
            val prefix = if (addr.isIpv6) addr.prefix.coerceAtMost(128) else addr.prefix.coerceAtMost(32)
            builder.addAddress(addr.address, prefix)
        }

        val remoteIsV6 = remoteInet is Inet6Address
        for (route in summary.allowedIps) {
            val isDefault = route.prefix == 0
            if (isDefault && Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                // API 29–32 fallback: split 0.0.0.0/0 or ::/0 around the hub's resolved IP so outer
                // WireGuard/QUIC UDP datagrams never loop into tun0 while Hopak's own UI/Admin sockets
                // still route through 100.64.0.0/10 inside the mesh.
                if (!route.isIpv6 && !remoteIsV6) {
                    val split = RouteExcluder.ipv4DefaultComplement(remoteCanonicalIp)
                    if (split != null) {
                        split.forEach { builder.addRoute(it.address, it.prefixLength) }
                        continue
                    }
                } else if (route.isIpv6 && remoteIsV6) {
                    val split = RouteExcluder.ipv6DefaultComplement(remoteCanonicalIp)
                    if (split != null) {
                        split.forEach { builder.addRoute(it.address, it.prefixLength) }
                        continue
                    }
                }
            }
            builder.addRoute(route.address, route.prefix)
        }

        if (summary.fullTunnel && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val hostBits = if (remoteIsV6) 128 else 32
            val hasMatchingFamily = summary.addresses.any { it.isIpv6 == remoteIsV6 }
            if (hasMatchingFamily) {
                builder.excludeRoute(IpPrefix(remoteInet, hostBits))
            }
        }

        if (summary.fullTunnel) {
            for (dnsServer in summary.dns) {
                builder.addDnsServer(dnsServer)
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        return builder.establish()
    }

    private fun startStatusMonitorLoop() {
        monitorJob?.cancel()
        monitorJob = serviceScope.launch {
            while (isActive && _state.value.phase == TunnelPhase.CONNECTED) {
                val fatal = HopakNative.spokeTakeFatalError()
                if (fatal != null) {
                    stopTunnelInternal(
                        userInitiated = false,
                        failure = "Tunnel engine stopped unexpectedly: $fatal",
                    )
                    return@launch
                }

                val status = NativeJson.parseEngineStatus(HopakNative.spokeStatus())
                if (status != null) {
                    if (status.isFailed) {
                        stopTunnelInternal(
                            userInitiated = false,
                            failure = status.lastError ?: "The tunnel engine entered a failed state.",
                        )
                        return@launch
                    }
                    val hadSession = _state.value.hadSessionThisConnection || status.handshakeAgeSeconds != null
                    _state.value = _state.value.copy(
                        engine = status,
                        resolvedEndpoint = status.endpoint ?: _state.value.resolvedEndpoint,
                        hadSessionThisConnection = hadSession,
                    )
                }
                delay(2_000L)
            }
        }
    }

    private suspend fun stopTunnelInternal(userInitiated: Boolean, failure: String?) = tunnelMutex.withLock {
        _state.value = _state.value.copy(phase = TunnelPhase.DISCONNECTING)
        val currentJob = currentCoroutineContext()[Job]
        val jobToCancel = monitorJob
        monitorJob = null
        if (jobToCancel !== currentJob) {
            jobToCancel?.cancel()
        }
        val lanJobToCancel = lanFallbackJob
        lanFallbackJob = null
        activeUsingLan = false
        if (lanJobToCancel !== currentJob) {
            lanJobToCancel?.cancel()
        }
        unregisterPhysicalNetworkCallback()
        HopakNative.spokeStop()
        closeVpnInterface()

        val prev = _state.value
        _state.value = LiveTunnelSnapshot(
            phase = TunnelPhase.DISCONNECTED,
            connectedSinceEpochMs = null,
            resolvedEndpoint = null,
            devicePublicKey = prev.devicePublicKey,
            engine = NativeJson.parseEngineStatus(HopakNative.spokeStatus()),
            lastFailure = if (userInitiated) prev.lastFailure else (failure ?: prev.lastFailure),
            lastFailureEpochMs = if (!userInitiated && failure != null) System.currentTimeMillis() else prev.lastFailureEpochMs,
            hadSessionThisConnection = false,
        )
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun failStart(message: String) {
        unregisterPhysicalNetworkCallback()
        closeVpnInterface()
        _state.value = LiveTunnelSnapshot(
            phase = TunnelPhase.DISCONNECTED,
            lastFailure = message,
            lastFailureEpochMs = System.currentTimeMillis(),
        )
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun registerPhysicalNetworkCallback() {
        unregisterPhysicalNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = underlyingPhysicalNetwork
                underlyingPhysicalNetwork = network
                if (_state.value.phase == TunnelPhase.CONNECTED) {
                    setUnderlyingNetworks(arrayOf(network))
                    if (previous != null && previous != network) {
                        HopakNative.spokeNetChanged()
                        refreshEndpointOnRoam()
                    }
                }
            }

            override fun onLost(network: Network) {
                if (underlyingPhysicalNetwork == network) {
                    underlyingPhysicalNetwork = null
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterPhysicalNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        networkCallback?.let { cb ->
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        underlyingPhysicalNetwork = null
    }

    private fun isPhysicalNetworkWifi(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val net = underlyingPhysicalNetwork ?: cm.activeNetwork ?: return false
        val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun activePhysicalLinkSubnets(): List<Pair<String, Int>> {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val net = underlyingPhysicalNetwork ?: cm.activeNetwork ?: return emptyList()
        val props = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: return emptyList()
        return props.linkAddresses.mapNotNull { linkAddr ->
            val host = linkAddr.address?.hostAddress ?: return@mapNotNull null
            host to linkAddr.prefixLength
        }
    }

    private fun scheduleLanFallbackWatchdog(profile: SpokeProfile, settings: TunnelSettings) {
        lanFallbackJob?.cancel()
        lanFallbackJob = serviceScope.launch {
            delay(LAN_HANDSHAKE_FALLBACK_MS)
            if (_state.value.phase != TunnelPhase.CONNECTED || !activeUsingLan) return@launch
            val status = NativeJson.parseEngineStatus(HopakNative.spokeStatus())
            if (status?.handshakeAgeSeconds != null) return@launch

            val wan = IpText.EndpointParts(
                host = profile.endpointHost,
                port = profile.endpointPort,
                isIpLiteral = IpText.dottedQuad(profile.endpointHost) != null ||
                    IpText.v6(profile.endpointHost) != null,
            )
            val wanPort = profile.effectivePortFor(wan, settings)
            val resolved = resolveHostOnPhysicalNetwork(wan.host) ?: return@launch
            val epText = IpText.endpointText(resolved.second, wanPort)
            android.util.Log.i(
                "HopakVpnService",
                "LAN endpoint produced no handshake within ${LAN_HANDSHAKE_FALLBACK_MS}ms; falling back to WAN ${wan.host}:$wanPort",
            )
            activeEndpointHost = wan.host
            activeEndpointPort = wanPort
            activeUsingLan = false
            HopakNative.spokeSetEndpoint(epText)
            _state.value = _state.value.copy(resolvedEndpoint = epText)
            val protoLabel = if (settings.isQuinn) "QUIC PQC" else "WireGuard"
            updateNotification("Connected ($protoLabel) · ${wan.host}:$wanPort")
        }
    }

    private fun refreshEndpointOnRoam() {
        val settings = loadSavedTunnelSettings(applicationContext)
        val savedProfile = loadSavedSpokeProfile(applicationContext)
        val onWifi = isPhysicalNetworkWifi()
        val localSubnets = if (onWifi) activePhysicalLinkSubnets() else emptyList()
        val candidates = savedProfile?.candidateEndpoints(
            override = settings.endpointOverride,
            preferLan = onWifi,
            localSubnets = localSubnets,
        )
        lanFallbackJob?.cancel()
        lanFallbackJob = null
        serviceScope.launch {
            if (!candidates.isNullOrEmpty()) {
                val chosen = candidates.firstNotNullOfOrNull { ep ->
                    resolveHostOnPhysicalNetwork(ep.host)?.let { resolved -> ep to resolved }
                } ?: return@launch
                val ep = chosen.first
                val isUsingLan = settings.endpointOverride == null &&
                    ep.host == savedProfile.lanEndpointHost &&
                    ep.port == savedProfile.lanEndpointPort
                val port = savedProfile.effectivePortFor(ep, settings)
                activeEndpointHost = ep.host
                activeEndpointPort = port
                activeUsingLan = isUsingLan
                val epText = IpText.endpointText(chosen.second.second, port)
                if (!activeFullTunnel) {
                    HopakNative.spokeSetEndpoint(epText)
                }
                if (isUsingLan) {
                    scheduleLanFallbackWatchdog(savedProfile, settings)
                }
                return@launch
            }
            val host = activeEndpointHost ?: return@launch
            val port = activeEndpointPort
            if (port <= 0) return@launch
            val resolved = resolveHostOnPhysicalNetwork(host) ?: return@launch
            val epText = IpText.endpointText(resolved.second, port)
            if (!activeFullTunnel) {
                HopakNative.spokeSetEndpoint(epText)
            }
        }
    }

    private fun resolveHostOnPhysicalNetwork(host: String): Pair<InetAddress, String>? {
        IpText.dottedQuad(host)?.let { v4 ->
            val canon = IpText.formatIpv4(v4)
            return InetAddress.getByAddress(v4) to canon
        }
        IpText.v6(host)?.let { v6 ->
            val canon = IpText.formatIpv6(v6)
            return InetAddress.getByAddress(v6) to canon
        }
        return runCatching {
            val net = underlyingPhysicalNetwork
            val addrs = if (net != null) net.getAllByName(host) else InetAddress.getAllByName(host)
            // Prefer IPv4 first on dual-stack gateways unless only IPv6 is returned.
            val chosen = addrs.firstOrNull { it !is Inet6Address } ?: addrs.firstOrNull()
                ?: return@runCatching null
            val raw = chosen.address
            val canon = if (raw.size == 4) IpText.formatIpv4(raw) else IpText.formatIpv6(raw)
            chosen to canon
        }.getOrNull()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(subtitle: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, HopakVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_qs_tile)
            .setContentTitle("Hopak Mesh")
            .setContentText(subtitle)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, "Disconnect", stopIntent).build(),
            )
            .build()
    }

    private fun updateNotification(subtitle: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(subtitle))
    }

    companion object {
        const val ACTION_CONNECT = "org.hopak.app.action.CONNECT"
        const val ACTION_DISCONNECT = "org.hopak.app.action.DISCONNECT"

        const val SLOT_SPOKE_PROFILE = "spoke_profile_v1"
        const val SLOT_QUIC_SEED = "quic_identity_seed_v1"
        const val SLOT_ADMIN_BUNDLE = "admin_bundle_v1"

        const val PREFS_NAME = "hopak_public_prefs"
        const val KEY_TUNNEL_SETTINGS = "tunnel_settings_json"
        const val KEY_SPOKE_PROFILE_META = "spoke_profile_meta_json"
        const val KEY_ADMIN_META = "admin_credential_meta_json"
        const val KEY_ONBOARDING_DONE = "onboarding_done"

        private const val CHANNEL_ID = "hopak_vpn_tunnel"
        private const val NOTIFICATION_ID = 1001
        private const val LAN_HANDSHAKE_FALLBACK_MS = 5_000L

        private val _state = MutableStateFlow(LiveTunnelSnapshot())
        val state: StateFlow<LiveTunnelSnapshot> = _state.asStateFlow()

        fun startTunnel(context: Context) {
            val intent = Intent(context, HopakVpnService::class.java).setAction(ACTION_CONNECT)
            context.startForegroundService(intent)
        }

        fun stopTunnel(context: Context) {
            val intent = Intent(context, HopakVpnService::class.java).setAction(ACTION_DISCONNECT)
            context.startService(intent)
        }

        fun loadSavedTunnelSettings(context: Context): TunnelSettings {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_TUNNEL_SETTINGS, null)
            return raw?.let {
                runCatching { NativeJson.parser.decodeFromString<TunnelSettings>(it) }.getOrNull()
            } ?: TunnelSettings()
        }

        fun loadSavedSpokeProfile(context: Context): SpokeProfile? {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_SPOKE_PROFILE_META, null)
            return raw?.let {
                runCatching { NativeJson.parser.decodeFromString<SpokeProfile>(it) }.getOrNull()
            }
        }

        private fun loadOrCreateQuicSeed(context: Context): Result<ByteArray> {
            val existing = KeystoreSeal.openSlot(context, SLOT_QUIC_SEED).getOrElse { return Result.failure(it) }
            if (existing != null && existing.size == 32) {
                return Result.success(existing)
            }
            KeystoreSeal.wipe(existing)
            val fresh = ByteArray(32)
            SecureRandom().nextBytes(fresh)
            return KeystoreSeal.sealSlot(context, SLOT_QUIC_SEED, fresh).map { fresh }
        }
    }
}
