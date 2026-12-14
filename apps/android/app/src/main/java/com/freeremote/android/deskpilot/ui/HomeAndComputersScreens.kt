package com.freeremote.android.deskpilot.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.freeremote.android.deskpilot.ai.PendingApprovalPrompt
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import com.freeremote.android.deskpilot.storage.EndpointStatus
import com.freeremote.android.deskpilot.storage.OperationMode
import com.freeremote.android.deskpilot.storage.OrchestrationTask

@Composable
fun HomeCommandCentreScreen(
    vm: DeskPilotViewModel,
    endpoints: List<ComputerEndpointRecord>,
    tasks: List<OrchestrationTask>,
    pendingApproval: PendingApprovalPrompt?,
    operationMode: OperationMode,
    logs: List<String>
) {
    var promptText by remember { mutableStateOf("") }
    val scroll = rememberScrollState()
    val onlineCount = endpoints.count { it.status == EndpointStatus.ONLINE }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // AI Status & Operating Mode Header Card
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF1A2634)),
            shape = RoundedCornerShape(14.dp)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Central Android AI Agent", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = Color.White)
                    Surface(
                        color = if (onlineCount > 0) Color(0xFF1B5E20) else Color(0xFF4E342E),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = "$onlineCount/${endpoints.size} Online",
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color.White
                        )
                    }
                }
                Text(
                    "Planner: ${vm.plannerStatusLabel}",
                    fontSize = 12.sp,
                    color = Color(0xFF90CAF9)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    OperationMode.entries.forEach { mode ->
                        val active = operationMode == mode
                        FilterChip(
                            selected = active,
                            onClick = {
                                vm.orchestrator.setOperationMode(mode)
                                if (mode == OperationMode.MANUAL) vm.selectTab(DeskPilotTab.REMOTE)
                            },
                            label = { Text(mode.name, fontSize = 11.sp) }
                        )
                    }
                }
            }
        }

        // Pending Human Risk-Gate Approval Banner
        if (pendingApproval != null) {
            ApprovalGateCard(
                prompt = pendingApproval,
                onApprove = { vm.decideApproval(pendingApproval, true) },
                onReject = { vm.decideApproval(pendingApproval, false) }
            )
        }

        // Natural-Language Prompt Composer
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E)),
            shape = RoundedCornerShape(14.dp)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Natural-Language Command Centre", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = Color.White)
                OutlinedTextField(
                    value = promptText,
                    onValueChange = { promptText = it },
                    placeholder = {
                        Text(
                            "e.g. Inspect the DeskPilot demo workspace, list the available project documents, read the selected files, produce a consolidated summary, export it as a PDF and independently verify the resulting PDF.",
                            fontSize = 12.sp
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3,
                    maxLines = 5
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            promptText = "Inspect the DeskPilot demo workspace, list the available project documents, read the selected files, produce a consolidated summary, export it as a PDF and independently verify the resulting PDF."
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Load Demo Prompt", fontSize = 12.sp)
                    }
                    Button(
                        onClick = { vm.submitAiPrompt(promptText) },
                        enabled = promptText.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2E7D32))
                    ) {
                        Text("Plan & Execute", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                }
            }
        }

        // Connected Endpoints Overview
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF1C1C1C)),
            shape = RoundedCornerShape(14.dp)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Connected Computers", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.White)
                    Text(
                        "Manage ->",
                        fontSize = 12.sp,
                        color = Color(0xFF64B5F6),
                        modifier = Modifier.clickable { vm.selectTab(DeskPilotTab.COMPUTERS) }
                    )
                }
                if (endpoints.isEmpty()) {
                    Text(
                        "No remote Windows computers paired yet. Open Computers tab to register your host.",
                        fontSize = 12.sp,
                        color = Color.Gray
                    )
                } else {
                    endpoints.forEach { ep ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(Color(0xFF262626), RoundedCornerShape(8.dp))
                                .padding(10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(ep.alias, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = Color.White)
                                Text(
                                    "${ep.transportPath}${if (ep.latencyMs >= 0) " (${ep.latencyMs}ms)" else ""}",
                                    fontSize = 11.sp,
                                    color = Color(0xFFB0BEC5)
                                )
                            }
                            Text(
                                ep.status.name,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (ep.status == EndpointStatus.ONLINE) Color(0xFF81C784) else Color(0xFFFFB74D)
                            )
                        }
                    }
                }
            }
        }

        // Latest Task & Activity Summary
        tasks.firstOrNull()?.let { latest ->
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF1C1C1C)),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.clickable { vm.selectTab(DeskPilotTab.TASKS) }
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Latest Task (${latest.taskId})", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.White)
                        Text(latest.status.name, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = Color(0xFF4CAF50))
                    }
                    Text(latest.requestText, fontSize = 12.sp, color = Color.LightGray, maxLines = 2)
                    val doneSteps = latest.steps.count { it.lifecycleState.name == "SUCCEEDED" }
                    LinearProgressIndicator(
                        progress = { if (latest.steps.isEmpty()) 0f else doneSteps.toFloat() / latest.steps.size },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        "$doneSteps/${latest.steps.size} steps complete • ${latest.totalStream6Bytes}B Stream 6 • Open Task Centre ->",
                        fontSize = 11.sp,
                        color = Color(0xFF90CAF9)
                    )
                }
            }
        }

        // Quick Action Row & Live Log Tail
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { vm.selectTab(DeskPilotTab.REMOTE) }, modifier = Modifier.weight(1f)) {
                Text("Manual Control", fontSize = 12.sp)
            }
            Button(
                onClick = { vm.emergencyStop() },
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC62828))
            ) {
                Text("Emergency Stop", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }

        if (logs.isNotEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF101010)), shape = RoundedCornerShape(12.dp)) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Recent Agent Telemetry", fontWeight = FontWeight.Bold, fontSize = 12.sp, color = Color.LightGray)
                    logs.take(5).forEach { entry ->
                        Text("> $entry", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = Color(0xFF80CBC4))
                    }
                }
            }
        }
    }
}

@Composable
fun ApprovalGateCard(
    prompt: PendingApprovalPrompt,
    onApprove: () -> Unit,
    onReject: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF3E2723)),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                "APPROVAL REQUIRED [${prompt.riskLevel}]",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
                color = Color(0xFFFFCC80)
            )
            Text("${prompt.title} on ${prompt.targetAlias}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = Color.White)
            Text("Operation: ${prompt.operation}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = Color(0xFFFFE0B2))
            Text("Args: ${prompt.argsPreview}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = Color.LightGray)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(onClick = onReject, modifier = Modifier.weight(1f)) {
                    Text("Deny", color = Color(0xFFEF9A9A))
                }
                Button(
                    onClick = onApprove,
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2E7D32))
                ) {
                    Text("Approve Action", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
fun ComputersManagementScreen(
    vm: DeskPilotViewModel,
    endpoints: List<ComputerEndpointRecord>
) {
    var aliasInput by remember { mutableStateOf("Main Workstation") }
    var connInput by remember { mutableStateOf("") }
    val scroll = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E)), shape = RoundedCornerShape(14.dp)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Pair & Register Windows Endpoint", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = Color.White)
                OutlinedTextField(
                    value = aliasInput,
                    onValueChange = { aliasInput = it },
                    label = { Text("Computer Alias") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = connInput,
                    onValueChange = { connInput = it },
                    label = { Text("Host Connection String (Hex / JSON / EndpointTicket)") },
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 3
                )
                Button(
                    onClick = {
                        vm.registerAndConnectEndpoint(aliasInput, connInput)
                        connInput = ""
                    },
                    enabled = connInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1565C0))
                ) {
                    Text("Register & Connect", fontWeight = FontWeight.Bold)
                }
            }
        }

        if (endpoints.isEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A1A)), shape = RoundedCornerShape(12.dp)) {
                Text(
                    "No computers registered yet. Start the Rust iroh host on Windows, approve Android's EndpointId, and paste the host connection string above.",
                    modifier = Modifier.padding(16.dp),
                    fontSize = 12.sp,
                    color = Color.LightGray
                )
            }
        }

        endpoints.forEach { ep ->
            var editingAlias by remember(ep.endpointId) { mutableStateOf(ep.alias) }
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1D1D1D)), shape = RoundedCornerShape(14.dp)) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(ep.alias, fontWeight = FontWeight.Bold, fontSize = 15.sp, color = Color.White)
                        Text(
                            ep.status.name,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                            color = if (ep.status == EndpointStatus.ONLINE) Color(0xFF81C784) else Color(0xFFFFB74D)
                        )
                    }
                    Text("ID: ${ep.endpointId}", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = Color(0xFF64B5F6))
                    Text("Transport: ${ep.transportPath} | Latency: ${if (ep.latencyMs >= 0) "${ep.latencyMs}ms" else "N/A"}", fontSize = 11.sp, color = Color.LightGray)
                    if (ep.machineName.isNotBlank()) {
                        Text("Host: ${ep.machineName} (${ep.osVersion}) • Remote AI: ${ep.hasLocalAiOnHost}", fontSize = 11.sp, color = Color(0xFFB0BEC5))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedTextField(
                            value = editingAlias,
                            onValueChange = { editingAlias = it },
                            singleLine = true,
                            label = { Text("Rename", fontSize = 10.sp) },
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { vm.endpointManager.renameEndpoint(ep.endpointId, editingAlias) }) {
                            Text("Save")
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        if (ep.status == EndpointStatus.ONLINE || ep.status == EndpointStatus.CONNECTING) {
                            OutlinedButton(onClick = { vm.endpointManager.disconnectEndpoint(ep.endpointId) }, modifier = Modifier.weight(1f)) {
                                Text("Disconnect", fontSize = 11.sp)
                            }
                        } else {
                            Button(onClick = { vm.endpointManager.connectEndpoint(ep.endpointId) }, modifier = Modifier.weight(1f)) {
                                Text("Connect", fontSize = 11.sp)
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                vm.endpointManager.selectManualEndpoint(ep.endpointId)
                                vm.selectTab(DeskPilotTab.REMOTE)
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Control", fontSize = 11.sp)
                        }
                        TextButton(onClick = { vm.endpointManager.revokeAndRemoveEndpoint(ep.endpointId) }) {
                            Text("Revoke", color = Color(0xFFEF5350), fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }
}
