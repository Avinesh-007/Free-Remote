package com.freeremote.android.deskpilot.ui

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.freeremote.android.InputProtocol
import com.freeremote.android.deskpilot.ai.DeskPilotOrchestrator
import com.freeremote.android.deskpilot.ai.OpenAiCompatibleLlmProvider
import com.freeremote.android.deskpilot.ai.PendingApprovalPrompt
import com.freeremote.android.deskpilot.benchmark.BenchmarkRunner
import com.freeremote.android.deskpilot.network.MultiEndpointManager
import com.freeremote.android.deskpilot.protocol.Stream6Protocol
import com.freeremote.android.deskpilot.security.AndroidKeystoreSecretStore
import com.freeremote.android.deskpilot.security.LlmConfig
import com.freeremote.android.deskpilot.storage.ApprovalAuditRecord
import com.freeremote.android.deskpilot.storage.BenchmarkReportRecord
import com.freeremote.android.deskpilot.storage.OperationMode
import com.freeremote.android.deskpilot.storage.SqliteDeskPilotStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject

enum class DeskPilotTab(val title: String) {
    HOME("Home AI"),
    COMPUTERS("Computers"),
    TASKS("Tasks"),
    REMOTE("Remote"),
    SETTINGS("Activity")
}

class DeskPilotViewModel(application: Application) : AndroidViewModel(application) {

    private val secretStore = AndroidKeystoreSecretStore(application)
    val store = SqliteDeskPilotStore(application)

    private val _llmConfig = MutableStateFlow(secretStore.loadLlmConfig())
    val llmConfig: StateFlow<LlmConfig> = _llmConfig.asStateFlow()

    private val llmProvider = OpenAiCompatibleLlmProvider(configProvider = { _llmConfig.value })

    private val _liveLogs = MutableStateFlow<List<String>>(emptyList())
    val liveLogs: StateFlow<List<String>> = _liveLogs.asStateFlow()

    private val _bannerMessage = MutableStateFlow<String?>(null)
    val bannerMessage: StateFlow<String?> = _bannerMessage.asStateFlow()

    private val _selectedTab = MutableStateFlow(DeskPilotTab.HOME)
    val selectedTab: StateFlow<DeskPilotTab> = _selectedTab.asStateFlow()

    private val _benchmarks = MutableStateFlow(store.getBenchmarks(20))
    val benchmarks: StateFlow<List<BenchmarkReportRecord>> = _benchmarks.asStateFlow()

    private val _approvals = MutableStateFlow(store.getAllApprovals())
    val approvals: StateFlow<List<ApprovalAuditRecord>> = _approvals.asStateFlow()

    private val _clipboardPreview = MutableStateFlow("")
    val clipboardPreview: StateFlow<String> = _clipboardPreview.asStateFlow()

    private val _isBenchmarkRunning = MutableStateFlow(false)
    val isBenchmarkRunning: StateFlow<Boolean> = _isBenchmarkRunning.asStateFlow()

    private val _requireMediumApproval = MutableStateFlow(true)
    val requireMediumApproval: StateFlow<Boolean> = _requireMediumApproval.asStateFlow()

    val endpointManager = MultiEndpointManager(store) { msg -> appendLog(msg) }

    val orchestrator = DeskPilotOrchestrator(
        store = store,
        llmProvider = llmProvider,
        endpointListProvider = { endpointManager.endpoints.value },
        transportLookup = { eid -> endpointManager.getTransport(eid) },
        onLog = { msg -> appendLog(msg) }
    )

    private val benchmarkRunner = BenchmarkRunner(store)

    val plannerStatusLabel: String
        get() = llmProvider.providerLabel

    fun selectTab(tab: DeskPilotTab) {
        _selectedTab.value = tab
    }

    fun dismissBanner() {
        _bannerMessage.value = null
    }

    fun registerAndConnectEndpoint(alias: String, connectionString: String) {
        val res = endpointManager.registerEndpoint(alias, connectionString)
        res.onSuccess { rec ->
            _bannerMessage.value = "Registered '${rec.alias}'. Connecting over iroh QUIC..."
            endpointManager.connectEndpoint(rec.endpointId)
        }.onFailure { err ->
            _bannerMessage.value = "Invalid connection string: ${err.message}"
        }
    }

    fun submitAiPrompt(promptText: String) {
        val trimmed = promptText.trim()
        if (trimmed.isEmpty()) {
            _bannerMessage.value = "Enter a natural-language task request first."
            return
        }
        viewModelScope.launch {
            orchestrator.requireApprovalForMediumRisk = _requireMediumApproval.value
            val res = orchestrator.planAndExecute(trimmed)
            res.onSuccess { task ->
                _bannerMessage.value = "Task ${task.taskId} planned (${task.steps.size} steps)."
                _selectedTab.value = DeskPilotTab.TASKS
            }.onFailure { err ->
                _bannerMessage.value = err.message ?: "Unable to plan task."
            }
        }
    }

    fun decideApproval(prompt: PendingApprovalPrompt, approved: Boolean) {
        orchestrator.approvePendingStep(prompt.commandId, approved)
        _approvals.value = store.getAllApprovals()
    }

    fun pauseTaskForManualTakeover(taskId: String, targetEndpointId: String?) {
        orchestrator.pauseForManualTakeover(taskId)
        if (!targetEndpointId.isNullOrBlank()) {
            endpointManager.selectManualEndpoint(targetEndpointId)
        }
        _bannerMessage.value = "Task paused for Hybrid Manual Takeover."
        _selectedTab.value = DeskPilotTab.REMOTE
    }

    fun resumeHybridTask(taskId: String) {
        viewModelScope.launch {
            val res = orchestrator.resumeFromHybridTakeover(taskId)
            res.onSuccess { task ->
                _bannerMessage.value = "Reconciled & task status: ${task.status}"
            }.onFailure { err ->
                _bannerMessage.value = "Resume blocked: ${err.message}"
            }
        }
    }

    fun cancelTask(taskId: String) {
        viewModelScope.launch {
            orchestrator.cancelTask(taskId)
        }
    }

    fun emergencyStop() {
        viewModelScope.launch {
            orchestrator.emergencyStopAll()
            _bannerMessage.value = "EMERGENCY STOP triggered across all endpoints."
        }
    }

    fun saveLlmConfig(providerType: String, baseUrl: String, model: String, apiKey: String) {
        val cfg = LlmConfig(providerType, baseUrl, model, apiKey)
        secretStore.saveLlmConfig(cfg)
        _llmConfig.value = secretStore.loadLlmConfig()
        _bannerMessage.value = if (cfg.hasApiKey) {
            "Encrypted API key saved in AndroidKeyStore (${cfg.modelName})."
        } else {
            "Cleared API key; using Local Deterministic Planner."
        }
    }

    fun setMediumRiskApprovalRequired(required: Boolean) {
        _requireMediumApproval.value = required
        orchestrator.requireApprovalForMediumRisk = required
    }

    fun readRemoteClipboard() {
        val eid = endpointManager.activeManualEndpointId.value ?: return
        val transport = endpointManager.getTransport(eid) ?: return
        viewModelScope.launch {
            transport.executeCommand(
                sessionId = "manual",
                taskId = "clipboard",
                commandId = "clip-get-${System.currentTimeMillis()}",
                operation = "clipboard.get",
                args = JSONObject(),
                riskLevel = Stream6Protocol.RiskLevel.LOW,
                approvedByUser = true
            ).onSuccess { res ->
                val text = res.packet.json.optJSONObject("output")?.optString("text", "") ?: ""
                _clipboardPreview.value = text
                _bannerMessage.value = "Fetched clipboard (${text.length} chars) from remote host."
            }.onFailure { err ->
                _bannerMessage.value = "Clipboard read failed: ${err.message}"
            }
        }
    }

    fun sendRemoteClipboard(text: String) {
        val eid = endpointManager.activeManualEndpointId.value ?: return
        val transport = endpointManager.getTransport(eid) ?: return
        viewModelScope.launch {
            transport.executeCommand(
                sessionId = "manual",
                taskId = "clipboard",
                commandId = "clip-set-${System.currentTimeMillis()}",
                operation = "clipboard.set",
                args = JSONObject().put("text", text),
                riskLevel = Stream6Protocol.RiskLevel.MEDIUM,
                approvedByUser = true
            ).onSuccess { res ->
                val ok = res.packet.json.optString("status") == "SUCCEEDED"
                _bannerMessage.value = if (ok) "Sent ${text.length} chars to remote clipboard." else "Clipboard write denied by remote permission gate."
            }.onFailure { err ->
                _bannerMessage.value = "Clipboard send failed: ${err.message}"
            }
        }
    }

    fun uploadUriViaStream5(uri: Uri) {
        val eid = endpointManager.activeManualEndpointId.value ?: return
        val session = endpointManager.getSession(eid) ?: return
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val cr = getApplication<Application>().contentResolver
                var fileName = "upload_${System.currentTimeMillis()}.bin"
                cr.query(uri, null, null, null, null)?.use { c ->
                    val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0 && c.moveToFirst()) {
                        fileName = c.getString(nameIdx)
                    }
                }
                val bytes = cr.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Cannot read selected file URI")
                session.uploadFileViaStream5(fileName, bytes).getOrThrow()
                fileName to bytes.size
            }.onSuccess { (name, sz) ->
                _bannerMessage.value = "Offered '$name' ($sz B) over Stream 5 FRFT to remote host."
            }.onFailure { err ->
                _bannerMessage.value = "File upload failed: ${err.message}"
            }
        }
    }

    fun runBenchmarkSuite() {
        val onlineTransports = endpointManager.endpoints.value
            .mapNotNull { endpointManager.getTransport(it.endpointId) }
            .filter { it.isStream6Ready }
        if (onlineTransports.isEmpty()) {
            _bannerMessage.value = "Connect at least one Windows endpoint with Stream 6 online before benchmarking."
            return
        }
        _isBenchmarkRunning.value = true
        viewModelScope.launch {
            val res = benchmarkRunner.runLiveSuite(onlineTransports, runs = 5)
            _isBenchmarkRunning.value = false
            res.onSuccess { bm ->
                _benchmarks.value = store.getBenchmarks(20)
                _bannerMessage.value = "Benchmark complete: ${bm.stream6MedianBytes}B Stream 6 vs ${bm.stream3BaselineBytes}B visual baseline (${String.format("%.1f", bm.bandwidthReductionPct)}% savings)."
            }.onFailure { err ->
                _bannerMessage.value = "Benchmark error: ${err.message}"
            }
        }
    }

    fun sendInput(packet: ByteArray): Boolean = endpointManager.sendManualInput(packet)

    fun clickCenterAndReleaseEmergencyKeys() {
        sendInput(InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.UP))
    }

    private fun appendLog(msg: String) {
        val list = _liveLogs.value.toMutableList()
        list.add(0, msg)
        if (list.size > 150) list.removeAt(list.lastIndex)
        _liveLogs.value = list
    }
}
