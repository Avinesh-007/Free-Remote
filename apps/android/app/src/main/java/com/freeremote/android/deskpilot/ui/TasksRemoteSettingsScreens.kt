package com.freeremote.android.deskpilot.ui

import android.graphics.BitmapFactory
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.freeremote.android.ControlMode
import com.freeremote.android.CoordinateMapper
import com.freeremote.android.FrameMetrics
import com.freeremote.android.InputProtocol
import com.freeremote.android.deskpilot.ai.PendingApprovalPrompt
import com.freeremote.android.deskpilot.security.AndroidKeystoreSecretStore
import com.freeremote.android.deskpilot.security.LlmConfig
import com.freeremote.android.deskpilot.storage.ApprovalAuditRecord
import com.freeremote.android.deskpilot.storage.BenchmarkReportRecord
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import com.freeremote.android.deskpilot.storage.ExecutionHistoryEvent
import com.freeremote.android.deskpilot.storage.TaskStatus

@Composable
fun TaskCentreScreen(
    vm: DeskPilotViewModel,
    tasks: List<com.freeremote.android.deskpilot.storage.OrchestrationTask>,
    pendingApproval: PendingApprovalPrompt?,
    visualFallbackB64: String?
) {
    val scroll = rememberScrollState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (pendingApproval != null) {
            ApprovalGateCard(
                prompt = pendingApproval,
                onApprove = { vm.decideApproval(pendingApproval, true) },
                onReject = { vm.decideApproval(pendingApproval, false) }
            )
        }

        if (!visualFallbackB64.isNullOrBlank()) {
            val bmp = remember(visualFallbackB64) {
                runCatching {
                    val bytes = Base64.decode(visualFallbackB64, Base64.DEFAULT)
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                }.getOrNull()
            }
            if (bmp != null) {
                Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A1A)), shape = RoundedCornerShape(12.dp)) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Last Adaptive Visual Fallback Crop", fontWeight = FontWeight.Bold, fontSize = 13.sp, color = Color(0xFFFFB74D))
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Visual fallback region",
                            modifier = Modifier.fillMaxWidth().heightIn(max = 160.dp),
                            contentScale = ContentScale.Fit
                        )
                    }
                }
            }
        }

        if (tasks.isEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1C1C1C)), shape = RoundedCornerShape(14.dp)) {
                Text(
                    "No orchestration tasks yet. Submit a natural-language request from the Home AI tab.",
                    modifier = Modifier.padding(16.dp),
                    fontSize = 13.sp,
                    color = Color.LightGray
                )
            }
        }

        tasks.forEach { task ->
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1D1D1D)), shape = RoundedCornerShape(14.dp)) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(task.taskId, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = Color(0xFF90CAF9))
                        Text(
                            task.status.name,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                            color = when (task.status) {
                                TaskStatus.COMPLETED -> Color(0xFF81C784)
                                TaskStatus.FAILED, TaskStatus.RECONCILIATION_REQUIRED -> Color(0xFFEF5350)
                                TaskStatus.PAUSED_HYBRID, TaskStatus.AWAITING_APPROVAL -> Color(0xFFFFB74D)
                                else -> Color(0xFF64B5F6)
                            }
                        )
                    }
                    Text(task.requestText, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = Color.White)
                    val framingBytes = (task.totalStream6Bytes - task.totalAppPayloadBytes).coerceAtLeast(0L)
                    Text(
                        "Planner: ${task.plannerSource}\nBytes: App=${task.totalAppPayloadBytes}B + 24B-Hdr=${framingBytes}B (Total S6=${task.totalStream6Bytes}B) | Fallbacks: ${task.visualFallbackCount}",
                        fontSize = 11.sp,
                        color = Color(0xFFB0BEC5)
                    )

                    task.steps.forEach { step ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(Color(0xFF262626), RoundedCornerShape(8.dp))
                                .padding(8.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("${step.stepId}: ${step.title}", fontWeight = FontWeight.SemiBold, fontSize = 12.sp, color = Color.White, modifier = Modifier.weight(1f))
                                Text(step.lifecycleState.name, fontSize = 10.sp, fontWeight = FontWeight.Bold, color = Color(0xFF80CBC4))
                            }
                            Text(
                                "[${step.targetAlias}] ${step.operation} (${step.tierHint}, Risk=${step.riskLevel})${if (step.dependsOnStepIds.isNotEmpty()) " <- ${step.dependsOnStepIds}" else ""}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = Color.LightGray
                            )
                            if (!step.errorMessage.isNullOrBlank()) {
                                Text("Error: ${step.errorMessage}", fontSize = 10.sp, color = Color(0xFFEF9A9A))
                            }
                        }
                    }

                    if (task.consolidatedOutput.isNotBlank()) {
                        Text("Consolidated Output & Verification:", fontWeight = FontWeight.Bold, fontSize = 12.sp, color = Color(0xFF81C784))
                        Text(task.consolidatedOutput, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = Color.White)
                    }
                    if (!task.errorSummary.isNullOrBlank()) {
                        Text("Recovery / Error Note: ${task.errorSummary}", fontSize = 11.sp, color = Color(0xFFEF9A9A))
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        if (task.status == TaskStatus.RUNNING || task.status == TaskStatus.AWAITING_APPROVAL) {
                            OutlinedButton(
                                onClick = { vm.pauseTaskForManualTakeover(task.taskId, task.steps.firstOrNull()?.targetEndpointId) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Pause (Hybrid)", fontSize = 11.sp)
                            }
                        }
                        if (task.status == TaskStatus.PAUSED_HYBRID || task.status == TaskStatus.RECONCILIATION_REQUIRED) {
                            Button(onClick = { vm.resumeHybridTask(task.taskId) }, modifier = Modifier.weight(1f)) {
                                Text("Reconcile & Resume", fontSize = 11.sp)
                            }
                        }
                        if (task.status != TaskStatus.COMPLETED && task.status != TaskStatus.CANCELLED) {
                            TextButton(onClick = { vm.cancelTask(task.taskId) }) {
                                Text("Cancel", color = Color(0xFFEF5350), fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ManualRemoteControlScreen(
    vm: DeskPilotViewModel,
    endpoints: List<ComputerEndpointRecord>,
    activeEndpointId: String?,
    latestFrame: Pair<android.graphics.Bitmap, FrameMetrics>?,
    clipboardPreview: String
) {
    val activeEndpoint = endpoints.firstOrNull { it.endpointId == activeEndpointId }
    val scroll = rememberScrollState()
    var controlMode by remember { mutableStateOf(ControlMode.DIRECT_TOUCH) }
    var isHoldLeftActive by remember { mutableStateOf(false) }
    var imeInput by remember { mutableStateOf(TextFieldValue("")) }
    var clipboardInput by remember { mutableStateOf("") }
    val focusRequester = remember { FocusRequester() }
    val keyboardController = LocalSoftwareKeyboardController.current
    val haptics = LocalHapticFeedback.current

    var containerW by remember { mutableStateOf(0f) }
    var containerH by remember { mutableStateOf(0f) }
    var displayBounds by remember { mutableStateOf(CoordinateMapper.DisplayBounds(0f, 0f, 0f, 0f)) }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) vm.uploadUriViaStream5(uri)
    }

    LaunchedEffect(containerW, containerH, latestFrame?.second?.width, latestFrame?.second?.height) {
        val m = latestFrame?.second
        if (m != null && containerW > 0f && containerH > 0f) {
            displayBounds = CoordinateMapper.calculateFitBounds(containerW, containerH, m.width, m.height)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Endpoint selector + Emergency Stop
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    activeEndpoint?.alias ?: "No Endpoint Selected",
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    color = Color.White
                )
                Text(
                    activeEndpoint?.transportPath ?: "Pair and connect a computer in Computers tab",
                    fontSize = 11.sp,
                    color = Color.LightGray
                )
            }
            Button(
                onClick = { vm.emergencyStop() },
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC62828))
            ) {
                Text("Emergency Stop", fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
        }

        if (endpoints.size > 1) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                endpoints.forEach { ep ->
                    FilterChip(
                        selected = ep.endpointId == activeEndpointId,
                        onClick = { vm.endpointManager.selectManualEndpoint(ep.endpointId) },
                        label = { Text(ep.alias, fontSize = 11.sp) }
                    )
                }
            }
        }

        // Hidden IME input capture
        BasicTextField(
            value = imeInput,
            onValueChange = { newVal ->
                if (newVal.text.length > imeInput.text.length) {
                    newVal.text.substring(imeInput.text.length).forEach { ch ->
                        vm.sendInput(InputProtocol.createKeyboardChar(ch))
                    }
                } else if (newVal.text.length < imeInput.text.length) {
                    repeat(imeInput.text.length - newVal.text.length) {
                        vm.sendInput(InputProtocol.createKeyboardKey(InputProtocol.VirtualKey.VK_BACK, InputProtocol.ButtonState.CLICK))
                    }
                }
                imeInput = if (newVal.text.length > 20) TextFieldValue("") else newVal
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(onSend = {
                vm.sendInput(InputProtocol.createKeyboardKey(InputProtocol.VirtualKey.VK_RETURN, InputProtocol.ButtonState.CLICK))
            }),
            modifier = Modifier.size(1.dp).alpha(0f).focusRequester(focusRequester)
        )

        // Screen Display Box
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(16f / 9f)
                .clip(RoundedCornerShape(10.dp))
                .background(Color.Black)
                .border(1.dp, Color(0xFF37474F), RoundedCornerShape(10.dp))
                .onGloballyPositioned {
                    containerW = it.size.width.toFloat()
                    containerH = it.size.height.toFloat()
                }
                .then(
                    if (controlMode == ControlMode.DIRECT_TOUCH && activeEndpoint != null) {
                        Modifier.pointerInput(displayBounds, activeEndpointId) {
                            awaitEachGesture {
                                val down = awaitFirstDown(requireUnconsumed = false)
                                val downMs = System.currentTimeMillis()
                                var moved = false
                                var cur = CoordinateMapper.toNormalized(down.position.x, down.position.y, displayBounds)
                                vm.sendInput(InputProtocol.createMouseMoveAbsolute(cur.first, cur.second))
                                while (true) {
                                    val ev = awaitPointerEvent()
                                    val ch = ev.changes.firstOrNull() ?: break
                                    if (!ch.pressed) {
                                        if (!moved) {
                                            val dt = System.currentTimeMillis() - downMs
                                            if (dt >= 550L) {
                                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                                vm.sendInput(InputProtocol.createMouseButton(InputProtocol.MouseButton.RIGHT, InputProtocol.ButtonState.CLICK))
                                            } else {
                                                vm.sendInput(InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.CLICK))
                                            }
                                        }
                                        break
                                    }
                                    val dx = ch.position.x - down.position.x
                                    val dy = ch.position.y - down.position.y
                                    if (dx * dx + dy * dy > 100f) moved = true
                                    cur = CoordinateMapper.toNormalized(ch.position.x, ch.position.y, displayBounds)
                                    vm.sendInput(InputProtocol.createMouseMoveAbsolute(cur.first, cur.second))
                                    ch.consume()
                                }
                            }
                        }
                    } else Modifier
                ),
            contentAlignment = Alignment.Center
        ) {
            if (latestFrame != null) {
                Image(
                    bitmap = latestFrame.first.asImageBitmap(),
                    contentDescription = "Live Windows screen",
                    modifier = Modifier.fillMaxSize(),
                    contentScale = ContentScale.Fit
                )
            } else {
                Text(
                    "Start screen capture on the connected Windows host to view live desktop frames.",
                    fontSize = 12.sp,
                    color = Color.Gray,
                    modifier = Modifier.padding(16.dp)
                )
            }
        }

        // Control Bar
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = {
                    controlMode = if (controlMode == ControlMode.DIRECT_TOUCH) ControlMode.VIRTUAL_TRACKPAD else ControlMode.DIRECT_TOUCH
                },
                modifier = Modifier.weight(1f)
            ) {
                Text(if (controlMode == ControlMode.DIRECT_TOUCH) "Mode: Direct Touch" else "Mode: Trackpad", fontSize = 11.sp)
            }
            OutlinedButton(
                onClick = {
                    focusRequester.requestFocus()
                    keyboardController?.show()
                },
                modifier = Modifier.weight(1f)
            ) {
                Text("Keyboard", fontSize = 11.sp)
            }
            OutlinedButton(
                onClick = {
                    isHoldLeftActive = !isHoldLeftActive
                    val state = if (isHoldLeftActive) InputProtocol.ButtonState.DOWN else InputProtocol.ButtonState.UP
                    vm.sendInput(InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, state))
                },
                modifier = Modifier.weight(1f)
            ) {
                Text(if (isHoldLeftActive) "Release Left" else "Hold Left", fontSize = 11.sp)
            }
        }

        if (controlMode == ControlMode.VIRTUAL_TRACKPAD && activeEndpoint != null) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(110.dp)
                    .background(Color(0xFF1A2327), RoundedCornerShape(10.dp))
                    .border(1.dp, Color(0xFF37474F), RoundedCornerShape(10.dp))
                    .pointerInput(activeEndpointId) {
                        awaitEachGesture {
                            var prev = awaitFirstDown(requireUnconsumed = false).position
                            var moved = false
                            while (true) {
                                val ev = awaitPointerEvent()
                                val ch = ev.changes.firstOrNull() ?: break
                                if (!ch.pressed) {
                                    if (!moved) vm.sendInput(InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.CLICK))
                                    break
                                }
                                val dx = ((ch.position.x - prev.x) * 1.4f).toInt().coerceIn(-500, 500)
                                val dy = ((ch.position.y - prev.y) * 1.4f).toInt().coerceIn(-500, 500)
                                if (dx != 0 || dy != 0) {
                                    moved = true
                                    vm.sendInput(InputProtocol.createMouseMoveRelative(dx, dy))
                                    prev = ch.position
                                }
                                ch.consume()
                            }
                        }
                    },
                contentAlignment = Alignment.Center
            ) {
                Text("Trackpad Area (Drag to move • Tap to click)", fontSize = 11.sp, color = Color(0xFF80CBC4))
            }
        }

        // Quick Keys + Scroll
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
            listOf(
                "Esc" to InputProtocol.VirtualKey.VK_ESCAPE,
                "Tab" to InputProtocol.VirtualKey.VK_TAB,
                "Enter" to InputProtocol.VirtualKey.VK_RETURN,
                "↑" to InputProtocol.VirtualKey.VK_UP,
                "↓" to InputProtocol.VirtualKey.VK_DOWN,
                "⌫" to InputProtocol.VirtualKey.VK_BACK
            ).forEach { (label, vk) ->
                OutlinedButton(
                    onClick = { vm.sendInput(InputProtocol.createKeyboardKey(vk, InputProtocol.ButtonState.CLICK)) },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(2.dp)
                ) {
                    Text(label, fontSize = 11.sp)
                }
            }
        }

        // Clipboard + File Transfer (Stream 5)
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1C1C1C)), shape = RoundedCornerShape(12.dp)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Clipboard Sync & Stream 5 File Transfer", fontWeight = FontWeight.Bold, fontSize = 13.sp, color = Color.White)
                if (clipboardPreview.isNotBlank()) {
                    Text("Remote Clipboard: ${clipboardPreview.take(120)}", fontSize = 11.sp, color = Color(0xFF80CBC4))
                }
                OutlinedTextField(
                    value = clipboardInput,
                    onValueChange = { clipboardInput = it },
                    label = { Text("Text to send to remote clipboard", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { vm.readRemoteClipboard() }, modifier = Modifier.weight(1f)) {
                        Text("Pull Clipboard", fontSize = 11.sp)
                    }
                    OutlinedButton(onClick = { vm.sendRemoteClipboard(clipboardInput) }, modifier = Modifier.weight(1f)) {
                        Text("Push Clipboard", fontSize = 11.sp)
                    }
                    Button(onClick = { filePicker.launch(arrayOf("*/*")) }, modifier = Modifier.weight(1f)) {
                        Text("Send File", fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun ActivityAndSettingsScreen(
    vm: DeskPilotViewModel,
    llmConfig: LlmConfig,
    benchmarks: List<BenchmarkReportRecord>,
    approvals: List<ApprovalAuditRecord>,
    history: List<ExecutionHistoryEvent>,
    isBenchmarkRunning: Boolean,
    requireMediumApproval: Boolean
) {
    var providerType by remember(llmConfig) { mutableStateOf(llmConfig.providerType) }
    var baseUrl by remember(llmConfig) { mutableStateOf(llmConfig.baseUrl) }
    var modelName by remember(llmConfig) { mutableStateOf(llmConfig.modelName) }
    var apiKeyInput by remember { mutableStateOf("") }
    val scroll = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Benchmarking Card
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1A2634)), shape = RoundedCornerShape(14.dp)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Benchmarking & Experimental Telemetry", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = Color.White)
                Text(
                    "Measures real Stream 6 protocol bytes vs Stream 3 JPEG baseline, command RTT, recovery latency, duplicate prevention, and verification accuracy.",
                    fontSize = 12.sp,
                    color = Color(0xFFB0BEC5)
                )
                Button(
                    onClick = { vm.runBenchmarkSuite() },
                    enabled = !isBenchmarkRunning,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2E7D32))
                ) {
                    Text(if (isBenchmarkRunning) "Running Live Benchmark..." else "Run 5-Cycle Live Benchmark Suite")
                }
                benchmarks.take(3).forEach { bm ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(Color(0xFF101820), RoundedCornerShape(8.dp))
                            .padding(8.dp)
                    ) {
                        Text("${bm.workflowName} [${bm.conditionLabel}]", fontWeight = FontWeight.SemiBold, fontSize = 12.sp, color = Color(0xFF81C784))
                        Text(
                            "Stream 6 Median: ${bm.stream6MedianBytes}B | Visual Baseline: ${bm.stream3BaselineBytes}B (${String.format("%.1f", bm.bandwidthReductionPct)}% reduction)",
                            fontSize = 11.sp,
                            color = Color.White
                        )
                        Text(
                            "Latency: ${bm.commandLatencyMedianMs}ms | Completion: ${bm.medianCompletionMs}ms | Recovery: ${bm.recoveryMedianMs}ms | Duplicates: ${bm.duplicateSideEffects} | Verify: ${bm.verificationAccuracyPct}%",
                            fontSize = 10.sp,
                            color = Color.LightGray
                        )
                    }
                }
            }
        }

        // AI Provider Configuration (AndroidKeyStore)
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E)), shape = RoundedCornerShape(14.dp)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("AI Provider (AndroidKeyStore Encrypted)", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.White)
                Text(
                    "Active key: ${AndroidKeystoreSecretStore.redactSecret(llmConfig.apiKey)}",
                    fontSize = 11.sp,
                    color = if (llmConfig.hasApiKey) Color(0xFF81C784) else Color(0xFFFFB74D)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = providerType == "OPENAI_COMPATIBLE",
                        onClick = {
                            providerType = "OPENAI_COMPATIBLE"
                            baseUrl = "https://api.openai.com/v1/chat/completions"
                            modelName = "gpt-4o-mini"
                        },
                        label = { Text("OpenAI-Compat", fontSize = 11.sp) }
                    )
                    FilterChip(
                        selected = providerType == "GEMINI",
                        onClick = {
                            providerType = "GEMINI"
                            baseUrl = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
                            modelName = "gemini-2.5-flash"
                        },
                        label = { Text("Gemini API", fontSize = 11.sp) }
                    )
                }
                OutlinedTextField(value = baseUrl, onValueChange = { baseUrl = it }, label = { Text("Endpoint URL") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = modelName, onValueChange = { modelName = it }, label = { Text("Model") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    value = apiKeyInput,
                    onValueChange = { apiKeyInput = it },
                    label = { Text("New API Key (leave blank to keep / clear)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = { vm.saveLlmConfig(providerType, baseUrl, modelName, "") },
                        modifier = Modifier.weight(1f)
                    ) { Text("Clear Key", fontSize = 11.sp) }
                    Button(
                        onClick = {
                            vm.saveLlmConfig(providerType, baseUrl, modelName, apiKeyInput.ifBlank { llmConfig.apiKey })
                            apiKeyInput = ""
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("Save Securely", fontSize = 11.sp) }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Require confirmation for MEDIUM-risk writes", fontSize = 12.sp, color = Color.LightGray)
                    Switch(checked = requireMediumApproval, onCheckedChange = { vm.setMediumRiskApprovalRequired(it) })
                }
            }
        }

        // Security & Relay Trust Boundaries
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A1A)), shape = RoundedCornerShape(14.dp)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Security & Relay Trust Boundaries", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.White)
                Text(
                    "• Quic/TLS 1.3 + Ed25519 mutually authenticates Android & Windows endpoints before Streams 1-6.\n" +
                        "• Direct UDP P2P is preferred; DERP relay fallback only forwards encrypted ciphertext frames, though relay servers can observe peer EndpointIds, connection timing, and packet sizes.\n" +
                        "• Windows hosts are strictly execution-only with DPAPI allowlists, WAL journals, and local FRAU/FRAK loopback tokens.",
                    fontSize = 11.sp,
                    color = Color.LightGray
                )
            }
        }

        // Approvals & Execution Audit History
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF141414)), shape = RoundedCornerShape(14.dp)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Audit History (${history.size}) & Approvals (${approvals.size})", fontWeight = FontWeight.Bold, fontSize = 13.sp, color = Color.White)
                approvals.take(5).forEach { a ->
                    Text(
                        "[APR] ${if (a.approved) "ALLOW" else "DENY"} ${a.operation} on ${a.targetAlias} (${a.riskLevel})",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = if (a.approved) Color(0xFF81C784) else Color(0xFFEF9A9A)
                    )
                }
                history.take(25).forEach { ev ->
                    Text(
                        "[${ev.category}] ${ev.message}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = Color(0xFF80CBC4)
                    )
                }
            }
        }
    }
}
