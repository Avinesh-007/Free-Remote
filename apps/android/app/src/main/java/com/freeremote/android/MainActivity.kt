package com.freeremote.android

import android.graphics.Bitmap
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import computer.iroh.IrohAndroid
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Initialize Iroh Android context for native JNI network observation
        try {
            IrohAndroid.installAndroidContext(applicationContext)
        } catch (_: Exception) {}

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF4CAF50),
                    secondary = Color(0xFF2196F3),
                    background = Color(0xFF121212),
                    surface = Color(0xFF1E1E1E)
                )
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    FreeRemoteScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FreeRemoteScreen() {
    val coroutineScope = rememberCoroutineScope()
    var connectionInput by remember { mutableStateOf("") }
    var statusText by remember { mutableStateOf("Idle - Enter Host connection string and tap Connect") }
    var isLoading by remember { mutableStateOf(false) }
    var isConnected by remember { mutableStateOf(false) }
    var handshakeInfo by remember { mutableStateOf<HandshakeInfo?>(null) }
    var sessionJob by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
    var result by remember { mutableStateOf<ConnectionResult?>(null) }
    var currentFrame by remember { mutableStateOf<Bitmap?>(null) }
    var currentMetrics by remember { mutableStateOf<FrameMetrics?>(null) }
    val logs = remember { mutableStateListOf<String>() }
    val scrollState = rememberScrollState()

    fun log(msg: String) {
        logs.add(msg)
        statusText = msg
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("FreeRemote", fontWeight = FontWeight.Bold, fontSize = 20.sp)
                        Text(
                            "Milestone 3: Screen Capture & Remote Display",
                            fontSize = 12.sp,
                            color = Color.LightGray
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color(0xFF1B2838),
                    titleContentColor = Color.White
                )
            )
        }
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(paddingValues)
                .padding(16.dp)
                .verticalScroll(scrollState),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Section 1: Host Connection String Input
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E)),
                shape = RoundedCornerShape(12.dp)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        "Windows Host Connection String",
                        fontWeight = FontWeight.SemiBold,
                        color = Color.White,
                        fontSize = 15.sp
                    )
                    OutlinedTextField(
                        value = connectionInput,
                        onValueChange = { connectionInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("Paste Hex string or JSON from Windows Host") },
                        maxLines = 3,
                        textStyle = LocalTextStyle.current.copy(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = Color.White
                        ),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = Color.Gray
                        )
                    )

                    if (isConnected) {
                        Button(
                            onClick = {
                                log("User disconnected.")
                                IrohClient.disconnect()
                                sessionJob?.cancel()
                                isConnected = false
                                isLoading = false
                                statusText = "Disconnected by user"
                            },
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD32F2F))
                        ) {
                            Text("Disconnect", color = Color.White, fontWeight = FontWeight.Bold)
                        }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Button(
                                onClick = {
                                    if (connectionInput.isBlank()) {
                                        statusText = "Please paste the host connection string first"
                                        return@Button
                                    }
                                    isLoading = true
                                    isConnected = false
                                    result = null
                                    currentFrame = null
                                    currentMetrics = null
                                    handshakeInfo = null
                                    logs.clear()
                                    log("Starting connection & screen exchange...")

                                    sessionJob = coroutineScope.launch {
                                        val res = IrohClient.executePocExchange(
                                            connectionInput = connectionInput,
                                            onStatusUpdate = { update -> log(update) },
                                            onHandshakeComplete = { handshake ->
                                                handshakeInfo = handshake
                                                isConnected = true
                                                log("Authenticated persistent session active!")
                                            },
                                            onFrameReceived = { bmp, metrics ->
                                                currentFrame = bmp
                                                currentMetrics = metrics
                                            }
                                        )
                                        result = res
                                        isLoading = false
                                        isConnected = false
                                    }
                                },
                                enabled = !isLoading,
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)
                            ) {
                                if (isLoading) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        color = Color.White,
                                        strokeWidth = 2.dp
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("Connecting...")
                                } else {
                                    Text("Connect & Stream", color = Color.Black, fontWeight = FontWeight.Bold)
                                }
                            }

                            if (isLoading) {
                                OutlinedButton(
                                    onClick = {
                                        IrohClient.disconnect()
                                        sessionJob?.cancel()
                                        isLoading = false
                                        isConnected = false
                                        statusText = "Cancelled by user"
                                    }
                                ) {
                                    Text("Cancel", color = Color(0xFFFF5252))
                                }
                            }
                        }
                    }
                }
            }

            // Section 2: Remote Desktop Display (Active Frame)
            if (currentFrame != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF141414)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.border(1.dp, Color(0xFF2E7D32), RoundedCornerShape(12.dp))
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .background(Color(0xFFFF1744), RoundedCornerShape(5.dp))
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    "LIVE REMOTE DESKTOP",
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFFFF5252),
                                    fontSize = 13.sp
                                )
                            }
                            currentMetrics?.let { m ->
                                Text(
                                    "${m.width}x${m.height} | Frame #${m.sequence}",
                                    fontSize = 11.sp,
                                    color = Color.LightGray
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(8.dp))

                        // Screen Frame Display
                        Image(
                            bitmap = currentFrame!!.asImageBitmap(),
                            contentDescription = "Windows Desktop Screen",
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(16f / 9f)
                                .clip(RoundedCornerShape(8.dp))
                                .border(1.dp, Color(0xFF333333), RoundedCornerShape(8.dp)),
                            contentScale = ContentScale.Fit
                        )

                        Spacer(modifier = Modifier.height(10.dp))

                        // Live Telemetry Row
                        currentMetrics?.let { m ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(Color(0xFF1E1E1E), RoundedCornerShape(8.dp))
                                    .padding(8.dp),
                                horizontalArrangement = Arrangement.SpaceAround
                            ) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text("FPS", fontSize = 10.sp, color = Color.Gray)
                                    Text(
                                        String.format("%.1f", m.measuredFps),
                                        fontWeight = FontWeight.Bold,
                                        color = Color(0xFF81C784),
                                        fontSize = 14.sp
                                    )
                                }
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text("Frame Size", fontSize = 10.sp, color = Color.Gray)
                                    Text(
                                        String.format("%.1f KB", m.payloadSizeBytes / 1024.0),
                                        fontWeight = FontWeight.Bold,
                                        color = Color(0xFF64B5F6),
                                        fontSize = 14.sp
                                    )
                                }
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text("Bandwidth", fontSize = 10.sp, color = Color.Gray)
                                    Text(
                                        String.format("%.1f KB/s", m.measuredBandwidthKbps / 8.0),
                                        fontWeight = FontWeight.Bold,
                                        color = Color(0xFFFFB74D),
                                        fontSize = 14.sp
                                    )
                                }
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text("Latency", fontSize = 10.sp, color = Color.Gray)
                                    Text(
                                        "${m.latencyMs} ms",
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White,
                                        fontSize = 14.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }

            val displayHostId = handshakeInfo?.verifiedHostId ?: result?.verifiedHostId
            val displayTransport = handshakeInfo?.transportPath ?: result?.transportPath
            val isSuccess = isConnected || result?.success == true
            val isFailure = !isConnected && !isLoading && result?.success == false

            // Section 3: Connection Status & Identity Card
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = when {
                        isSuccess -> Color(0xFF1B3820)
                        isFailure -> Color(0xFF381B1B)
                        isLoading -> Color(0xFF1B2838)
                        else -> Color(0xFF242424)
                    }
                ),
                shape = RoundedCornerShape(12.dp)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Connection Status", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = Color.White)
                    Text(
                        statusText,
                        fontSize = 13.sp,
                        color = when {
                            isSuccess -> Color(0xFF81C784)
                            isFailure -> Color(0xFFE57373)
                            else -> Color(0xFFB0BEC5)
                        }
                    )

                    if (displayHostId != null && displayTransport != null) {
                        HorizontalDivider(color = Color.DarkGray, modifier = Modifier.padding(vertical = 4.dp))
                        Text(
                            "Verified Host Endpoint ID:",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                            color = Color.LightGray
                        )
                        Text(
                            displayHostId,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = Color(0xFF64B5F6)
                        )

                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            "Transport Telemetry:",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                            color = Color.LightGray
                        )
                        Text(
                            displayTransport,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = if (displayTransport.contains("DIRECT")) Color(0xFF81C784) else Color(0xFFFFB74D)
                        )
                    }
                }
            }

            // Section 4: Bidirectional Message Exchange (Milestone 1 Handshake)
            val hs = handshakeInfo ?: if (result?.success == true) {
                result?.let {
                    HandshakeInfo(
                        localEndpointId = it.localEndpointId,
                        verifiedHostId = it.verifiedHostId,
                        transportPath = it.transportPath,
                        stream1Sent = it.stream1Sent,
                        stream1Received = it.stream1Received,
                        stream2Received = it.stream2Received,
                        stream2Sent = it.stream2Sent
                    )
                }
            } else null

            hs?.let { h ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E)),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            "Authentication Handshake (Streams 1 & 2)",
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                            color = Color.White
                        )

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(Color(0xFF2A2A2A), RoundedCornerShape(8.dp))
                                .padding(8.dp)
                        ) {
                            Text("Stream 1 (Ping-Pong):", fontSize = 11.sp, color = Color.Yellow)
                            Text("Sent: \"${h.stream1Sent}\"", fontSize = 11.sp, color = Color.White)
                            Text("Reply: \"${h.stream1Received}\"", fontSize = 11.sp, color = Color(0xFF81C784))
                        }

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(Color(0xFF2A2A2A), RoundedCornerShape(8.dp))
                                .padding(8.dp)
                        ) {
                            Text("Stream 2 (Reverse Probe):", fontSize = 11.sp, color = Color.Yellow)
                            Text("Probe: \"${h.stream2Received}\"", fontSize = 11.sp, color = Color.White)
                            Text("Ack: \"${h.stream2Sent}\"", fontSize = 11.sp, color = Color(0xFF81C784))
                        }
                    }
                }
            }

            // Section 5: Live Execution Log Viewer
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF0F0F0F)),
                shape = RoundedCornerShape(12.dp)
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Execution Logs", fontWeight = FontWeight.Bold, fontSize = 13.sp, color = Color.LightGray)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 90.dp, max = 200.dp)
                            .background(Color.Black, RoundedCornerShape(6.dp))
                            .padding(8.dp)
                            .verticalScroll(rememberScrollState())
                    ) {
                        if (logs.isEmpty()) {
                            Text("Logs will appear here during execution...", color = Color.DarkGray, fontSize = 11.sp)
                        } else {
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                for (entry in logs) {
                                    Text(
                                        "> $entry",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = if (entry.startsWith("Error")) Color(0xFFFF5252) else Color(0xFF80CBC4)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
