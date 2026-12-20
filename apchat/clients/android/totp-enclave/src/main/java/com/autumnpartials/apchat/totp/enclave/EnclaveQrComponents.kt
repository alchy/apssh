package com.autumnpartials.apchat.totp.enclave

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.concurrent.Executors

internal fun generateEnclaveQrBitmap(
    content: String,
    sizePx: Int = 512,
    darkArgb: Int = Color(0xFF121316).toArgb(),
    lightArgb: Int = Color(0xFFEEEEEE).toArgb()
): ImageBitmap? {
    if (content.isBlank() || sizePx <= 0) return null
    return try {
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val pixels = IntArray(sizePx * sizePx)
        for (y in 0 until sizePx) {
            val rowOffset = y * sizePx
            for (x in 0 until sizePx) {
                pixels[rowOffset + x] = if (matrix.get(x, y)) darkArgb else lightArgb
            }
        }
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        bmp.setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
        bmp.asImageBitmap()
    } catch (_: Throwable) {
        null
    }
}

@Composable
internal fun EnclaveQrCodeCard(
    payload: String,
    size: Dp = 196.dp,
    modifier: Modifier = Modifier
) {
    val colors = LocalEnclaveColors.current
    val bitmap = remember(payload) {
        generateEnclaveQrBitmap(
            content = payload,
            sizePx = 512,
            darkArgb = Color(0xFF121316).toArgb(),
            lightArgb = Color(0xFFEEEEEE).toArgb()
        )
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = Color(0xFFEEEEEE),
        border = BorderStroke(1.dp, colors.borderStrong),
        modifier = modifier
    ) {
        Box(
            modifier = Modifier
                .padding(10.dp)
                .size(size),
            contentAlignment = Alignment.Center
        ) {
            if (bitmap != null) {
                Image(bitmap = bitmap, contentDescription = "QR", modifier = Modifier.fillMaxSize())
            } else {
                Text(
                    text = "QR generation error",
                    color = Color(0xFF18181B),
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )
            }
        }
    }
}

/**
 * Live CameraX + ZXing `QRCodeReader` inside `:totp-enclave` (M-38):
 * - Supports BOTH single `otpauth://totp/...` QR scanning AND continuous `1/N..N/N` Multi-QR migration scanning!
 * - CameraX stays continuously open across frames `1..N` with an overlaid live progress pill (`Rámec k / N`)
 *   and closes only when all frames arrive (parent unmounts scanner) or user taps Cancel / Manual fallback.
 * - Never logs scanned secrets.
 */
@Composable
internal fun EnclaveCameraQrScanner(
    onQrScanned: (String) -> Unit,
    onManualFallback: () -> Unit,
    manualFallbackLabel: String = stringResource(R.string.totp_camera_manual_fallback),
    overlayStatusLabel: String? = null,
    overlayProgress: Float? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalEnclaveColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val currentOnScanned by rememberUpdatedState(onQrScanned)

    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var cameraError by remember { mutableStateOf<String?>(null) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasPermission = granted
        cameraError = if (!granted) {
            "Camera permission denied."
        } else {
            null
        }
    }

    if (!hasPermission || cameraError != null) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = colors.bgSubtle,
            border = BorderStroke(1.dp, colors.borderStrong),
            modifier = modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = cameraError ?: "Camera permission is required to scan TOTP QR codes.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )
                if (!hasPermission) {
                    Button(
                        onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                    ) {
                        Text(stringResource(R.string.totp_camera_allow_btn), fontWeight = FontWeight.SemiBold)
                    }
                }
                OutlinedButton(
                    onClick = onManualFallback,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp)
                ) {
                    Text(manualFallbackLabel, fontSize = 12.sp)
                }
            }
        }
        return
    }

    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember(context) {
        PreviewView(context).apply {
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }

    DisposableEffect(lifecycleOwner, previewView) {
        val mainExecutor = ContextCompat.getMainExecutor(context)
        val cameraProviderFuture = ProcessCameraProvider.getInstance(context)
        val reader = QRCodeReader()
        val decodeHints = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8"
        )
        var lastDispatchedValue: String? = null
        var lastDispatchedAtMs = 0L

        val listener = Runnable {
            try {
                val cameraProvider = cameraProviderFuture.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()

                analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                    try {
                        val decoded = decodeQrFromImageProxy(imageProxy, reader, decodeHints)
                        if (!decoded.isNullOrBlank()) {
                            val now = System.currentTimeMillis()
                            // Fast dispatch on distinct frames for continuous 1/N..N/N Multi-QR carousel!
                            if (decoded != lastDispatchedValue || now - lastDispatchedAtMs > 900L) {
                                lastDispatchedValue = decoded
                                lastDispatchedAtMs = now
                                mainExecutor.execute { currentOnScanned(decoded) }
                            }
                        }
                    } finally {
                        imageProxy.close()
                    }
                }

                cameraProvider.unbindAll()
                cameraProvider.bindToLifecycle(
                    lifecycleOwner,
                    CameraSelector.DEFAULT_BACK_CAMERA,
                    preview,
                    analysis
                )
            } catch (_: Throwable) {
                cameraError = "Unable to start camera viewfinder."
            }
        }

        cameraProviderFuture.addListener(listener, mainExecutor)

        onDispose {
            runCatching {
                if (cameraProviderFuture.isDone) {
                    cameraProviderFuture.get().unbindAll()
                }
            }
            analysisExecutor.shutdownNow()
        }
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(216.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(colors.bgTerminal)
                .border(1.5.dp, colors.accent, RoundedCornerShape(12.dp))
        ) {
            AndroidView(
                factory = { previewView },
                modifier = Modifier.fillMaxSize()
            )
            // Viewfinder target guide
            Box(
                modifier = Modifier
                    .padding(24.dp)
                    .fillMaxSize()
                    .border(1.5.dp, colors.accent.copy(alpha = 0.72f), RoundedCornerShape(10.dp))
            )
            if (!overlayStatusLabel.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.bgTerminal.copy(alpha = 0.86f),
                    border = BorderStroke(1.dp, colors.accentBorder),
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .padding(8.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = overlayStatusLabel,
                            color = colors.onAccent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                        if (overlayProgress != null) {
                            LinearProgressIndicator(
                                progress = { overlayProgress.coerceIn(0f, 1f) },
                                color = colors.statusOnline,
                                trackColor = colors.bgSubtle,
                                modifier = Modifier
                                    .fillMaxWidth(0.75f)
                                    .height(3.dp)
                            )
                        }
                    }
                }
            }
        }
        OutlinedButton(
            onClick = onManualFallback,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 44.dp)
        ) {
            Text(manualFallbackLabel, fontSize = 12.sp)
        }
    }
}

private fun decodeQrFromImageProxy(
    imageProxy: ImageProxy,
    reader: QRCodeReader,
    hints: Map<DecodeHintType, Any>
): String? {
    val yPlane = imageProxy.planes.firstOrNull() ?: return null
    val buffer = yPlane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    val width = imageProxy.width
    val height = imageProxy.height
    val rowStride = yPlane.rowStride

    val yuv = if (rowStride == width) {
        data
    } else {
        val compact = ByteArray(width * height)
        for (row in 0 until height) {
            val srcOffset = row * rowStride
            if (srcOffset + width <= data.size) {
                System.arraycopy(data, srcOffset, compact, row * width, width)
            }
        }
        compact
    }

    return try {
        val source = PlanarYUVLuminanceSource(yuv, width, height, 0, 0, width, height, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decode(bitmap, hints).text
    } catch (_: Throwable) {
        null
    } finally {
        reader.reset()
    }
}
