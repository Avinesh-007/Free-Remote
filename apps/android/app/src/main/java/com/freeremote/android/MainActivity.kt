package com.freeremote.android

import android.graphics.Bitmap
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import computer.iroh.IrohAndroid
import kotlinx.coroutines.launch

enum class ControlMode {
    DIRECT_TOUCH,
    VIRTUAL_TRACKPAD
}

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
    var isInputReady by remember { mutableStateOf(false) }
    var handshakeInfo by remember { mutableStateOf<HandshakeInfo?>(null) }
    var sessionJob by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
    var result by remember { mutableStateOf<ConnectionResult?>(null) }
    var currentFrame by remember { mutableStateOf<Bitmap?>(null) }
    var currentMetrics by remember { mutableStateOf<FrameMetrics?>(null) }
    val logs = remember { mutableStateListOf<String>() }
    val scrollState = rememberScrollState()

    // Remote Control State
    var controlMode by remember { mutableStateOf(ControlMode.DIRECT_TOUCH) }
    var isHoldLeftActive by remember { mutableStateOf(false) }
    var isKeyboardVisible by remember { mutableStateOf(false) }
    var imeInput by remember { mutableStateOf(TextFieldValue("")) }

    val focusRequester = remember { FocusRequester() }
    val keyboardController = LocalSoftwareKeyboardController.current
    val haptics = LocalHapticFeedback.current

    // Display Bounds Tracking for Letterbox Compensation
    var containerWidthPx by remember { mutableStateOf(0f) }
    var containerHeightPx by remember { mutableStateOf(0f) }
    var displayBounds by remember { mutableStateOf(CoordinateMapper.DisplayBounds(0f, 0f, 0f, 0f)) }

    // Update bounds whenever container or frame dimensions update
    LaunchedEffect(containerWidthPx, containerHeightPx, currentMetrics?.width, currentMetrics?.height) {
        val m = currentMetrics
        if (m != null && containerWidthPx > 0f && containerHeightPx > 0f) {
            displayBounds = CoordinateMapper.calculateFitBounds(
                containerWidthPx,
                containerHeightPx,
                m.width,
                m.height
            )
        }
    }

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
                            "Milestone 4: Remote Screen & Input Control",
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
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Hidden BasicTextField for receiving IME soft keyboard input
            BasicTextField(
                value = imeInput,
                onValueChange = { newVal ->
                    if (newVal.text.length > imeInput.text.length) {
                        val added = newVal.text.substring(imeInput.text.length)
                        for (ch in added) {
                            IrohClient.sendInput(InputProtocol.createKeyboardChar(ch))
                        }
                    } else if (newVal.text.length < imeInput.text.length) {
                        val deletedCount = imeInput.text.length - newVal.text.length
                        for (i in 0 until deletedCount) {
                            IrohClient.sendInput(
                                InputProtocol.createKeyboardKey(
                                    InputProtocol.VirtualKey.VK_BACK,
                                    InputProtocol.ButtonState.CLICK
                                )
                            )
                        }
                    }
                    imeInput = if (newVal.text.length > 20) TextFieldValue("") else newVal
                },
                modifier = Modifier
                    .size(1.dp)
                    .focusRequester(focusRequester)
                    .alpha(0.01f),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.None,
                    autoCorrect = false,
                    imeAction = ImeAction.Default
                ),
                keyboardActions = KeyboardActions(
                    onDone = {
                        IrohClient.sendInput(
                            InputProtocol.createKeyboardKey(
                                InputProtocol.VirtualKey.VK_RETURN,
                                InputProtocol.ButtonState.CLICK
                            )
                        )
                    }
                )
            )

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
                                isInputReady = false
                                isHoldLeftActive = false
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
                                    isInputReady = false
                                    isHoldLeftActive = false
                                    result = null
                                    currentFrame = null
                                    currentMetrics = null
                                    handshakeInfo = null
                                    logs.clear()
                                    log("Starting connection & remote session...")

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
                                            },
                                            onInputReady = { ready ->
                                                isInputReady = ready
                                                if (ready) {
                                                    log("Stream 4 Input ready: Remote control active!")
                                                }
                                            }
                                        )
                                        result = res
                                        isLoading = false
                                        isConnected = false
                                        isInputReady = false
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
                                        isInputReady = false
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

            // Section 2: Remote Control Toolbar (Mode Switch, Keyboard, Drag Lock)
            if (isConnected) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF1B2838)),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            // Status Badges
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .background(
                                            if (isInputReady) Color(0xFF4CAF50) else Color(0xFFFF9800),
                                            RoundedCornerShape(5.dp)
                                        )
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    if (isInputReady) "⚡ INPUT ACTIVE" else "⏳ INPUT CONNECTING",
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.sp,
                                    color = if (isInputReady) Color(0xFF81C784) else Color(0xFFFFB74D)
                                )
                            }

                            // Mode Selector
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                FilterChip(
                                    selected = controlMode == ControlMode.DIRECT_TOUCH,
                                    onClick = { controlMode = ControlMode.DIRECT_TOUCH },
                                    label = { Text("Direct Touch", fontSize = 11.sp) }
                                )
                                FilterChip(
                                    selected = controlMode == ControlMode.VIRTUAL_TRACKPAD,
                                    onClick = { controlMode = ControlMode.VIRTUAL_TRACKPAD },
                                    label = { Text("Trackpad", fontSize = 11.sp) }
                                )
                            }
                        }

                        // Action Bar: Keyboard Toggle and Drag Lock
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = {
                                    isKeyboardVisible = !isKeyboardVisible
                                    if (isKeyboardVisible) {
                                        focusRequester.requestFocus()
                                        keyboardController?.show()
                                    } else {
                                        keyboardController?.hide()
                                    }
                                },
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (isKeyboardVisible) Color(0xFF1565C0) else Color(0xFF263238)
                                )
                            ) {
                                Text(
                                    if (isKeyboardVisible) "⌨ Hide Keyboard" else "⌨ Soft Keyboard",
                                    color = Color.White,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }

                            OutlinedButton(
                                onClick = {
                                    isHoldLeftActive = !isHoldLeftActive
                                    if (isHoldLeftActive) {
                                        IrohClient.sendInput(
                                            InputProtocol.createMouseButton(
                                                InputProtocol.MouseButton.LEFT,
                                                InputProtocol.ButtonState.DOWN
                                            )
                                        )
                                        IrohClient.setLeftButtonHeld(true)
                                    } else {
                                        IrohClient.sendInput(
                                            InputProtocol.createMouseButton(
                                                InputProtocol.MouseButton.LEFT,
                                                InputProtocol.ButtonState.UP
                                            )
                                        )
                                        IrohClient.setLeftButtonHeld(false)
                                    }
                                },
                                modifier = Modifier.weight(1f),
                                colors = if (isHoldLeftActive) {
                                    ButtonDefaults.outlinedButtonColors(
                                        containerColor = Color(0xFFFF9800),
                                        contentColor = Color.Black
                                    )
                                } else {
                                    ButtonDefaults.outlinedButtonColors(contentColor = Color.LightGray)
                                }
                            ) {
                                Text(
                                    if (isHoldLeftActive) "🔒 Left Button Held" else "Hold Left Click",
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.sp
                                )
                            }
                        }

                        // Quick Navigation/Editing Keys Row
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val quickKeys = listOf(
                                "Esc" to InputProtocol.VirtualKey.VK_ESCAPE,
                                "Tab" to InputProtocol.VirtualKey.VK_TAB,
                                "Enter" to InputProtocol.VirtualKey.VK_RETURN,
                                "Space" to InputProtocol.VirtualKey.VK_SPACE,
                                "⌫" to InputProtocol.VirtualKey.VK_BACK,
                                "←" to InputProtocol.VirtualKey.VK_LEFT,
                                "↑" to InputProtocol.VirtualKey.VK_UP,
                                "↓" to InputProtocol.VirtualKey.VK_DOWN,
                                "→" to InputProtocol.VirtualKey.VK_RIGHT
                            )
                            for ((label, vk) in quickKeys) {
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(32.dp)
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(Color(0xFF2C3E50))
                                        .clickable {
                                            IrohClient.sendInput(
                                                InputProtocol.createKeyboardKey(
                                                    vk,
                                                    InputProtocol.ButtonState.CLICK
                                                )
                                            )
                                        },
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = label,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Section 3: Remote Desktop Display (Active Frame)
            if (currentFrame != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF141414)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.border(
                        1.dp,
                        if (controlMode == ControlMode.DIRECT_TOUCH && isConnected) Color(0xFF4CAF50) else Color(0xFF2E7D32),
                        RoundedCornerShape(12.dp)
                    )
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
                                    if (controlMode == ControlMode.DIRECT_TOUCH) "LIVE DESKTOP (DIRECT TOUCH)" else "LIVE DESKTOP",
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

                        // Screen Frame Display with Direct Touch Input Mapping
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(16f / 9f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(Color.Black)
                                .border(1.dp, Color(0xFF333333), RoundedCornerShape(8.dp))
                                .onGloballyPositioned { coordinates ->
                                    containerWidthPx = coordinates.size.width.toFloat()
                                    containerHeightPx = coordinates.size.height.toFloat()
                                }
                                .then(
                                    if (controlMode == ControlMode.DIRECT_TOUCH && isConnected && isInputReady) {
                                        Modifier.pointerInput(displayBounds, isHoldLeftActive, isConnected) {
                                            awaitEachGesture {
                                                val down = awaitFirstDown(requireUnconsumed = false)
                                                val startTime = System.currentTimeMillis()
                                                var hasMoved = false
                                                val touchSlop = viewConfiguration.touchSlop
                                                var currentNorm = CoordinateMapper.toNormalized(
                                                    down.position.x,
                                                    down.position.y,
                                                    displayBounds
                                                )

                                                // Move pointer to initial touch
                                                IrohClient.sendInput(
                                                    InputProtocol.createMouseMoveAbsolute(
                                                        currentNorm.first,
                                                        currentNorm.second
                                                    )
                                                )

                                                var isDraggingWithButton = false
                                                if (isHoldLeftActive) {
                                                    IrohClient.sendInput(
                                                        InputProtocol.createMouseButton(
                                                            InputProtocol.MouseButton.LEFT,
                                                            InputProtocol.ButtonState.DOWN
                                                        )
                                                    )
                                                    isDraggingWithButton = true
                                                }

                                                var isLongPressHandled = false

                                                while (true) {
                                                    val event = awaitPointerEvent()
                                                    val change = event.changes.firstOrNull { it.id == down.id } ?: break

                                                    if (!change.pressed) {
                                                        val duration = System.currentTimeMillis() - startTime
                                                        if (!hasMoved) {
                                                            if (duration >= 500L && !isLongPressHandled) {
                                                                // Long press right click
                                                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                                                IrohClient.sendInput(
                                                                    InputProtocol.createMouseButton(
                                                                        InputProtocol.MouseButton.RIGHT,
                                                                        InputProtocol.ButtonState.CLICK
                                                                    )
                                                                )
                                                            } else {
                                                                // Single tap left click
                                                                IrohClient.sendInput(
                                                                    InputProtocol.createMouseButton(
                                                                        InputProtocol.MouseButton.LEFT,
                                                                        InputProtocol.ButtonState.CLICK
                                                                    )
                                                                )
                                                            }
                                                        } else {
                                                            if (isDraggingWithButton) {
                                                                IrohClient.sendInput(
                                                                    InputProtocol.createMouseButton(
                                                                        InputProtocol.MouseButton.LEFT,
                                                                        InputProtocol.ButtonState.UP
                                                                    )
                                                                )
                                                            }
                                                        }
                                                        break
                                                    }

                                                    val dist = (change.position - down.position).getDistance()
                                                    if (dist > touchSlop) {
                                                        hasMoved = true
                                                    }

                                                    if (hasMoved) {
                                                        val norm = CoordinateMapper.toNormalized(
                                                            change.position.x,
                                                            change.position.y,
                                                            displayBounds
                                                        )
                                                        if (norm != currentNorm) {
                                                            currentNorm = norm
                                                            IrohClient.sendInput(
                                                                InputProtocol.createMouseMoveAbsolute(
                                                                    norm.first,
                                                                    norm.second
                                                                )
                                                            )
                                                        }
                                                    } else if (!isLongPressHandled && System.currentTimeMillis() - startTime >= 500L) {
                                                        isLongPressHandled = true
                                                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                                        IrohClient.sendInput(
                                                            InputProtocol.createMouseButton(
                                                                InputProtocol.MouseButton.RIGHT,
                                                                InputProtocol.ButtonState.CLICK
                                                            )
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    } else Modifier
                                )
                        ) {
                            Image(
                                bitmap = currentFrame!!.asImageBitmap(),
                                contentDescription = "Windows Desktop Screen",
                                modifier = Modifier.fillMaxSize(),
                                contentScale = ContentScale.Fit
                            )
                        }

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

            // Section 4: Virtual Trackpad Surface (When Trackpad Mode is active)
            if (controlMode == ControlMode.VIRTUAL_TRACKPAD && isConnected) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF1B222D)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, Color(0xFF2196F3), RoundedCornerShape(12.dp))
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("VIRTUAL TRACKPAD", fontWeight = FontWeight.Bold, color = Color(0xFF64B5F6), fontSize = 12.sp)
                            Text("Tap: Left Click | Long Press: Right Click", color = Color.Gray, fontSize = 11.sp)
                        }

                        // Touchpad Area
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(160.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(Color(0xFF0F141C))
                                .border(1.dp, Color(0xFF283747), RoundedCornerShape(8.dp))
                                .pointerInput(isHoldLeftActive, isConnected) {
                                    awaitEachGesture {
                                        val down = awaitFirstDown(requireUnconsumed = false)
                                        val startTime = System.currentTimeMillis()
                                        var hasMoved = false
                                        val touchSlop = viewConfiguration.touchSlop
                                        var lastPos = down.position

                                        var isDraggingWithButton = false
                                        if (isHoldLeftActive) {
                                            IrohClient.sendInput(
                                                InputProtocol.createMouseButton(
                                                    InputProtocol.MouseButton.LEFT,
                                                    InputProtocol.ButtonState.DOWN
                                                )
                                            )
                                            isDraggingWithButton = true
                                        }

                                        var isLongPressHandled = false
                                        var isTwoFingerTap = false

                                        while (true) {
                                            val event = awaitPointerEvent()
                                            if (event.changes.size >= 2) {
                                                isTwoFingerTap = true
                                            }

                                            val change = event.changes.firstOrNull { it.id == down.id } ?: break

                                            if (!change.pressed) {
                                                val duration = System.currentTimeMillis() - startTime
                                                if (!hasMoved) {
                                                    if (isTwoFingerTap || (duration >= 500L && !isLongPressHandled)) {
                                                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                                        IrohClient.sendInput(
                                                            InputProtocol.createMouseButton(
                                                                InputProtocol.MouseButton.RIGHT,
                                                                InputProtocol.ButtonState.CLICK
                                                            )
                                                        )
                                                    } else {
                                                        IrohClient.sendInput(
                                                            InputProtocol.createMouseButton(
                                                                InputProtocol.MouseButton.LEFT,
                                                                InputProtocol.ButtonState.CLICK
                                                            )
                                                        )
                                                    }
                                                } else {
                                                    if (isDraggingWithButton) {
                                                        IrohClient.sendInput(
                                                            InputProtocol.createMouseButton(
                                                                InputProtocol.MouseButton.LEFT,
                                                                InputProtocol.ButtonState.UP
                                                            )
                                                        )
                                                    }
                                                }
                                                break
                                            }

                                            val dx = (change.position.x - lastPos.x) * 1.3f
                                            val dy = (change.position.y - lastPos.y) * 1.3f
                                            val dist = (change.position - down.position).getDistance()
                                            if (dist > touchSlop) {
                                                hasMoved = true
                                            }

                                            if (hasMoved && (dx != 0f || dy != 0f)) {
                                                lastPos = change.position
                                                val deltaX = dx.toInt().coerceIn(-2000, 2000)
                                                val deltaY = dy.toInt().coerceIn(-2000, 2000)
                                                IrohClient.sendInput(
                                                    InputProtocol.createMouseMoveRelative(
                                                        deltaX,
                                                        deltaY
                                                    )
                                                )
                                            } else if (!isLongPressHandled && !isTwoFingerTap && System.currentTimeMillis() - startTime >= 500L) {
                                                isLongPressHandled = true
                                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                                IrohClient.sendInput(
                                                    InputProtocol.createMouseButton(
                                                        InputProtocol.MouseButton.RIGHT,
                                                        InputProtocol.ButtonState.CLICK
                                                    )
                                                )
                                            }
                                        }
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                "Slide finger to glide cursor\nTap to click",
                                textAlign = TextAlign.Center,
                                color = Color(0xFF4A5568),
                                fontSize = 12.sp
                            )
                        }

                        // Left & Right click thumb buttons
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = {
                                    IrohClient.sendInput(
                                        InputProtocol.createMouseButton(
                                            InputProtocol.MouseButton.LEFT,
                                            InputProtocol.ButtonState.CLICK
                                        )
                                    )
                                },
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2D3748))
                            ) {
                                Text("Left Click", color = Color.White, fontWeight = FontWeight.SemiBold)
                            }

                            Button(
                                onClick = {
                                    IrohClient.sendInput(
                                        InputProtocol.createMouseButton(
                                            InputProtocol.MouseButton.RIGHT,
                                            InputProtocol.ButtonState.CLICK
                                        )
                                    )
                                },
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2D3748))
                            ) {
                                Text("Right Click", color = Color.White, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }

            val displayHostId = handshakeInfo?.verifiedHostId ?: result?.verifiedHostId
            val displayTransport = handshakeInfo?.transportPath ?: result?.transportPath
            val isSuccess = isConnected || result?.success == true
            val isFailure = !isConnected && !isLoading && result?.success == false

            // Section 5: Connection Status & Identity Card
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

            // Section 6: Bidirectional Message Exchange (Milestone 1 Handshake)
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

            // Section 7: Live Execution Log Viewer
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
