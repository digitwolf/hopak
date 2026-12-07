package org.hopak.app.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import org.hopak.app.model.ProfileParser
import org.hopak.app.model.SpokeProfile
import org.hopak.app.ui.theme.HopakColors
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Tablet-optimized modal flow for importing or replacing a Hopak spoke profile via CameraX + ZXing
 * QR scan, clipboard text paste, or Storage Access Framework `.conf` file import
 * (`ios/Sources/Hopak/Views/ProfileSetupView.swift` counterpart).
 */
@Composable
fun ProfileSetupDialog(
    replacing: Boolean,
    errorMessage: String?,
    onDismiss: () -> Unit,
    onSubmitProfileBytes: (ByteArray, Boolean) -> Unit,
) {
    var mode by remember { mutableStateOf("methods") } // methods | scan | paste | confirm
    var pasteText by remember { mutableStateOf("") }
    var draftProfile by remember { mutableStateOf<SpokeProfile?>(null) }
    var draftBytes by remember { mutableStateOf<ByteArray?>(null) }
    var localError by remember { mutableStateOf<String?>(null) }
    var connectImmediately by remember { mutableStateOf(true) }
    val context = LocalContext.current
    val isTablet = LocalConfiguration.current.screenWidthDp >= 600
    val deviceNoun = if (isTablet) "tablet" else "phone"

    val acceptCandidateBytes: (ByteArray, Boolean) -> Unit = { bytes, clearClipboard ->
        when (val parsed = ProfileParser.parse(bytes.decodeToString())) {
            is ProfileParser.Outcome.Valid -> {
                draftBytes?.fill(0)
                draftBytes = bytes
                draftProfile = parsed.profile
                localError = null
                if (clearClipboard) {
                    runCatching {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
                mode = "confirm"
            }
            is ProfileParser.Outcome.Invalid -> {
                bytes.fill(0)
                localError = parsed.message
                // Always exit camera scan mode on invalid QR so the error message is visible.
                if (mode == "scan") {
                    mode = "methods"
                }
            }
        }
    }

    val fileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    val raw = stream.readBytes()
                    if (raw.size > ProfileParser.MAX_LENGTH) {
                        localError = "File exceeds ${ProfileParser.MAX_LENGTH} bytes. Select the .conf spoke profile."
                    } else {
                        acceptCandidateBytes(raw, false)
                    }
                }
            }.onFailure { err ->
                localError = "Could not read file: ${err.message}"
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            // If dismissed without confirming, wipe any unsubmitted draft buffer.
            if (mode != "submitted") {
                draftBytes?.fill(0)
            }
        }
    }

    if (mode == "scan") {
        QrScannerDialog(
            title = "Scan Spoke Profile QR",
            onDismiss = { mode = "methods" },
            onQrDecoded = { text ->
                acceptCandidateBytes(text.encodeToByteArray(), false)
            },
        )
        return
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier
                .fillMaxWidth(if (isTablet) 0.76f else 0.95f)
                .padding(if (isTablet) 16.dp else 8.dp),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = when (mode) {
                        "confirm" -> "Confirm Spoke Profile"
                        "paste" -> "Paste Profile Text"
                        else -> if (replacing) "Replace Spoke Profile" else "Add Spoke Profile"
                    },
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )

                val shownError = localError ?: errorMessage
                if (shownError != null) {
                    Text(
                        text = shownError,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                when (mode) {
                    "methods" -> {
                        Text(
                            text = "Run `sudo hopak admin device add my-$deviceNoun` on your hub, then bring the profile onto this $deviceNoun:",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Button(
                            onClick = {
                                localError = null
                                mode = "scan"
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HopakColors.AccentProminentFill,
                                contentColor = Color.White,
                            ),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth().height(52.dp),
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                            Text("Scan QR Code with Camera")
                        }
                        OutlinedButton(
                            onClick = {
                                localError = null
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                                if (clipText.isNotBlank()) {
                                    acceptCandidateBytes(clipText.encodeToByteArray(), true)
                                    if (mode != "confirm") {
                                        pasteText = ""
                                        mode = "paste"
                                    }
                                } else {
                                    pasteText = ""
                                    mode = "paste"
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth().height(52.dp),
                        ) {
                            Icon(Icons.Filled.ContentPaste, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                            Text("Paste from Clipboard (Clears After Read)")
                        }
                        OutlinedButton(
                            onClick = {
                                localError = null
                                fileLauncher.launch(arrayOf("*/*"))
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth().height(52.dp),
                        ) {
                            Icon(Icons.Filled.FolderOpen, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                            Text("Import .conf Profile File")
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            TextButton(onClick = onDismiss) { Text("Cancel") }
                        }
                    }

                    "paste" -> {
                        OutlinedTextField(
                            value = pasteText,
                            onValueChange = { pasteText = it },
                            label = { Text("[Interface] … [Peer] …") },
                            minLines = 7,
                            maxLines = 12,
                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            TextButton(onClick = { mode = "methods" }) { Text("Back") }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = onDismiss) { Text("Cancel") }
                                Button(
                                    onClick = {
                                        val bytes = pasteText.encodeToByteArray()
                                        pasteText = ""
                                        acceptCandidateBytes(bytes, true)
                                    },
                                    enabled = pasteText.isNotBlank(),
                                ) {
                                    Text("Review Profile")
                                }
                            }
                        }
                    }

                    "confirm" -> {
                        val p = draftProfile
                        if (p != null) {
                            KeyValueRow("Hub Endpoint", p.endpoint, mono = true)
                            KeyValueRow("Device Address", p.addressesWithoutPrefix.joinToString(", "), mono = true)
                            KeyValueRow("Mesh Routes", p.meshPrefixes.joinToString(", "), mono = true)
                            p.hubAddress?.let { KeyValueRow("Hub Mesh IP", it, mono = true) }
                            KeyValueRow(
                                label = "Routing Mode",
                                value = if (p.isFullTunnel) "Full Tunnel (Internet Exit)" else "Mesh Only",
                            )
                            KeyValueRow("Hub Public Key", p.peerPublicKey, mono = true, stacked = true)

                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(
                                    checked = connectImmediately,
                                    onCheckedChange = { connectImmediately = it },
                                )
                                Text("Connect to Hopak mesh immediately after saving")
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            TextButton(onClick = {
                                draftBytes?.fill(0)
                                draftBytes = null
                                draftProfile = null
                                mode = "methods"
                            }) { Text("Back") }

                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = onDismiss) { Text("Cancel") }
                                Button(
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = HopakColors.AccentProminentFill,
                                        contentColor = Color.White,
                                    ),
                                    onClick = {
                                        val bytes = draftBytes ?: return@Button
                                        draftBytes = null
                                        mode = "submitted"
                                        onSubmitProfileBytes(bytes, connectImmediately)
                                    },
                                ) {
                                    Text(if (connectImmediately) "Save & Connect" else "Save Profile")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun QrScannerDialog(
    title: String,
    onDismiss: () -> Unit,
    onQrDecoded: (String) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            if (!hasCameraPermission) {
                Text("Grant camera permission to scan the QR code displayed on your Hopak hub.")
            } else {
                val delivered = remember { AtomicBoolean(false) }
                val executor = remember { Executors.newSingleThreadExecutor() }
                DisposableEffect(Unit) {
                    onDispose { executor.shutdown() }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(340.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color.Black),
                ) {
                    AndroidView(
                        modifier = Modifier.fillMaxWidth().height(340.dp),
                        factory = { ctx ->
                            val previewView = PreviewView(ctx)
                            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                            cameraProviderFuture.addListener({
                                val provider = cameraProviderFuture.get()
                                val preview = Preview.Builder().build().also {
                                    it.surfaceProvider = previewView.surfaceProvider
                                }
                                val reader = MultiFormatReader().apply {
                                    setHints(
                                        mapOf(
                                            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                                            DecodeHintType.CHARACTER_SET to "UTF-8",
                                        ),
                                    )
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                    .also { imageAnalysis ->
                                        imageAnalysis.setAnalyzer(executor) { proxy ->
                                            val decoded = decodeQrFromImageProxy(proxy, reader)
                                            if (decoded != null && delivered.compareAndSet(false, true)) {
                                                previewView.post { onQrDecoded(decoded) }
                                            }
                                        }
                                    }
                                runCatching {
                                    provider.unbindAll()
                                    provider.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        analysis,
                                    )
                                }
                            }, ContextCompat.getMainExecutor(ctx))
                            previewView
                        },
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

private fun decodeQrFromImageProxy(proxy: ImageProxy, reader: MultiFormatReader): String? {
    try {
        val plane = proxy.planes.firstOrNull() ?: return null
        val buffer = plane.buffer
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        val source = PlanarYUVLuminanceSource(
            data,
            plane.rowStride,
            proxy.height,
            0,
            0,
            proxy.width.coerceAtMost(plane.rowStride),
            proxy.height,
            false,
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        return runCatching { reader.decodeWithState(bitmap).text }.getOrNull()
    } catch (_: Exception) {
        return null
    } finally {
        reader.reset()
        proxy.close()
    }
}
