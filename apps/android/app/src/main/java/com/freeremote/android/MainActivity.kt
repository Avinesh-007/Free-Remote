package com.freeremote.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.freeremote.android.deskpilot.ui.ActivityAndSettingsScreen
import com.freeremote.android.deskpilot.ui.ComputersManagementScreen
import com.freeremote.android.deskpilot.ui.DeskPilotTab
import com.freeremote.android.deskpilot.ui.DeskPilotViewModel
import com.freeremote.android.deskpilot.ui.HomeCommandCentreScreen
import com.freeremote.android.deskpilot.ui.ManualRemoteControlScreen
import com.freeremote.android.deskpilot.ui.TaskCentreScreen
import computer.iroh.IrohAndroid

enum class ControlMode {
    DIRECT_TOUCH,
    VIRTUAL_TRACKPAD
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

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
                    DeskPilotRootScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeskPilotRootScreen(vm: DeskPilotViewModel = viewModel()) {
    val selectedTab by vm.selectedTab.collectAsState()
    val endpoints by vm.endpointManager.endpoints.collectAsState()
    val activeManualId by vm.endpointManager.activeManualEndpointId.collectAsState()
    val latestFrame by vm.endpointManager.latestFrame.collectAsState()
    val tasks by vm.orchestrator.tasks.collectAsState()
    val pendingApproval by vm.orchestrator.pendingApproval.collectAsState()
    val operationMode by vm.orchestrator.operationMode.collectAsState()
    val history by vm.orchestrator.history.collectAsState()
    val visualFallbackB64 by vm.orchestrator.lastVisualFallbackBase64.collectAsState()
    val logs by vm.liveLogs.collectAsState()
    val banner by vm.bannerMessage.collectAsState()
    val llmConfig by vm.llmConfig.collectAsState()
    val benchmarks by vm.benchmarks.collectAsState()
    val approvals by vm.approvals.collectAsState()
    val clipboardPreview by vm.clipboardPreview.collectAsState()
    val isBenchmarkRunning by vm.isBenchmarkRunning.collectAsState()
    val requireMediumApproval by vm.requireMediumApproval.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("DeskPilot", fontWeight = FontWeight.Bold, fontSize = 20.sp)
                        Text(
                            "One AI • Multiple Computers • Mode: ${operationMode.name}",
                            fontSize = 11.sp,
                            color = Color(0xFF90CAF9)
                        )
                    }
                },
                actions = {
                    TextButton(onClick = { vm.emergencyStop() }) {
                        Text("STOP", color = Color(0xFFFF5252), fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color(0xFF15202B),
                    titleContentColor = Color.White
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = Color(0xFF15202B)) {
                DeskPilotTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { vm.selectTab(tab) },
                        icon = {
                            Text(
                                text = when (tab) {
                                    DeskPilotTab.HOME -> "AI"
                                    DeskPilotTab.COMPUTERS -> "PC"
                                    DeskPilotTab.TASKS -> "DAG"
                                    DeskPilotTab.REMOTE -> "CTL"
                                    DeskPilotTab.SETTINGS -> "SEC"
                                },
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.sp
                            )
                        },
                        label = { Text(tab.title, fontSize = 10.sp) }
                    )
                }
            }
        }
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding)) {
            if (!banner.isNullOrBlank()) {
                Snackbar(
                    modifier = Modifier.padding(8.dp).fillMaxWidth(),
                    action = {
                        TextButton(onClick = { vm.dismissBanner() }) {
                            Text("OK")
                        }
                    }
                ) {
                    Text(banner!!, fontSize = 12.sp)
                }
            }

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (selectedTab) {
                    DeskPilotTab.HOME -> HomeCommandCentreScreen(
                        vm = vm,
                        endpoints = endpoints,
                        tasks = tasks,
                        pendingApproval = pendingApproval,
                        operationMode = operationMode,
                        logs = logs
                    )
                    DeskPilotTab.COMPUTERS -> ComputersManagementScreen(
                        vm = vm,
                        endpoints = endpoints
                    )
                    DeskPilotTab.TASKS -> TaskCentreScreen(
                        vm = vm,
                        tasks = tasks,
                        pendingApproval = pendingApproval,
                        visualFallbackB64 = visualFallbackB64
                    )
                    DeskPilotTab.REMOTE -> ManualRemoteControlScreen(
                        vm = vm,
                        endpoints = endpoints,
                        activeEndpointId = activeManualId,
                        latestFrame = latestFrame,
                        clipboardPreview = clipboardPreview
                    )
                    DeskPilotTab.SETTINGS -> ActivityAndSettingsScreen(
                        vm = vm,
                        llmConfig = llmConfig,
                        benchmarks = benchmarks,
                        approvals = approvals,
                        history = history,
                        isBenchmarkRunning = isBenchmarkRunning,
                        requireMediumApproval = requireMediumApproval
                    )
                }
            }
        }
    }
}
