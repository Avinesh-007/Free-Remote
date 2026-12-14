package com.freeremote.android.deskpilot.ai

import com.freeremote.android.deskpilot.network.DeskPilotTransport
import com.freeremote.android.deskpilot.protocol.Stream6Protocol
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.CommandLifecycleState
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel
import com.freeremote.android.deskpilot.storage.ApprovalAuditRecord
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import com.freeremote.android.deskpilot.storage.DeskPilotStore
import com.freeremote.android.deskpilot.storage.EndpointStatus
import com.freeremote.android.deskpilot.storage.ExecutionHistoryEvent
import com.freeremote.android.deskpilot.storage.OperationMode
import com.freeremote.android.deskpilot.storage.OrchestrationTask
import com.freeremote.android.deskpilot.storage.TaskStatus
import com.freeremote.android.deskpilot.storage.TaskStepPlan
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class PendingApprovalPrompt(
    val taskId: String,
    val stepId: String,
    val commandId: String,
    val title: String,
    val targetAlias: String,
    val operation: String,
    val argsPreview: String,
    val riskLevel: RiskLevel
)

/**
 * Sole central AI orchestrator running exclusively on Android.
 * Coordinates planning, risk gating, human approvals, multi-computer parallel execution,
 * crash-safe reconciliation, hybrid pause/resume, adaptive visual fallback, and independent verification.
 */
class DeskPilotOrchestrator(
    private val store: DeskPilotStore,
    private val llmProvider: LlmProvider,
    private val endpointListProvider: () -> List<ComputerEndpointRecord>,
    private val transportLookup: (String) -> DeskPilotTransport?,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val sessionId: String = "dp-sess-${UUID.randomUUID().toString().take(8)}"
    private val seqCounter = AtomicLong(1L)

    private val _tasks = MutableStateFlow<List<OrchestrationTask>>(emptyList())
    val tasks: StateFlow<List<OrchestrationTask>> = _tasks.asStateFlow()

    private val _pendingApproval = MutableStateFlow<PendingApprovalPrompt?>(null)
    val pendingApproval: StateFlow<PendingApprovalPrompt?> = _pendingApproval.asStateFlow()

    private val _operationMode = MutableStateFlow(OperationMode.AUTONOMOUS)
    val operationMode: StateFlow<OperationMode> = _operationMode.asStateFlow()

    private val _history = MutableStateFlow(store.getRecentHistory(100))
    val history: StateFlow<List<ExecutionHistoryEvent>> = _history.asStateFlow()

    private val _lastVisualFallbackBase64 = MutableStateFlow<String?>(null)
    val lastVisualFallbackBase64: StateFlow<String?> = _lastVisualFallbackBase64.asStateFlow()

    @Volatile var requireApprovalForMediumRisk: Boolean = true
    private val approvalGates = ConcurrentHashMap<String, CompletableDeferred<Boolean>>()
    private val runningJobs = ConcurrentHashMap<String, Job>()
    private val stateVersionCache = ConcurrentHashMap<String, Long>()
    private val demoWorkspaceCache = ConcurrentHashMap<String, String>()

    init {
        reconstructStateOnStartup()
    }

    private fun reconstructStateOnStartup() {
        val loaded = store.getAllTasks().map { task ->
            if (task.status == TaskStatus.RUNNING || task.status == TaskStatus.AWAITING_APPROVAL) {
                val fixedSteps = task.steps.map { st ->
                    if (st.lifecycleState == CommandLifecycleState.SENT ||
                        st.lifecycleState == CommandLifecycleState.EXECUTING ||
                        st.lifecycleState == CommandLifecycleState.ACKNOWLEDGED
                    ) {
                        st.copy(lifecycleState = CommandLifecycleState.UNKNOWN_OUTCOME)
                    } else st
                }
                val updated = task.copy(
                    status = TaskStatus.RECONCILIATION_REQUIRED,
                    steps = fixedSteps,
                    errorSummary = "App restarted during active orchestration. Reconcile endpoint journal before resuming."
                )
                store.saveTask(updated)
                store.appendHistory(
                    ExecutionHistoryEvent(
                        taskId = updated.taskId,
                        endpointId = "-",
                        category = "RECOVERY",
                        message = "Task reconstructed from SQLite; marked RECONCILIATION_REQUIRED."
                    )
                )
                updated
            } else task
        }
        _tasks.value = loaded
        _history.value = store.getRecentHistory(100)
    }

    fun setOperationMode(mode: OperationMode) {
        _operationMode.value = mode
    }

    suspend fun planAndExecute(requestText: String): Result<OrchestrationTask> {
        val onlineEndpoints = endpointListProvider().filter {
            it.status == EndpointStatus.ONLINE || transportLookup(it.endpointId)?.isStream6Ready == true
        }
        if (onlineEndpoints.isEmpty()) {
            return Result.failure(IllegalStateException("No online Windows endpoints with Stream 6 ready. Connect at least one computer first."))
        }

        recordHistory("-", "-", "AI_PLAN", "Planning request via ${llmProvider.providerLabel}: $requestText")
        val planResult = llmProvider.generatePlan(requestText, onlineEndpoints)
        if (planResult.isFailure) {
            val err = planResult.exceptionOrNull() ?: IllegalStateException("Planning failed")
            recordHistory("-", "-", "AI_ERROR", "Planner failed: ${err.message}")
            return Result.failure(err)
        }

        val validated = PlanPolicyValidator.validate(planResult.getOrThrow())
        if (validated.isFailure) {
            val err = validated.exceptionOrNull() ?: SecurityException("Plan rejected by policy")
            recordHistory("-", "-", "POLICY_BLOCK", "Plan rejected: ${err.message}")
            return Result.failure(err)
        }

        val workflow = validated.getOrThrow()
        val taskId = "task-${UUID.randomUUID().toString().take(8)}"
        val steps = workflow.steps.map { draft ->
            TaskStepPlan(
                stepId = draft.stepId,
                title = draft.title,
                targetAlias = draft.targetAlias,
                targetEndpointId = draft.targetEndpointId,
                operation = draft.operation,
                argsJson = draft.args.toString(),
                dependsOnStepIds = draft.dependsOnStepIds,
                riskLevel = draft.riskLevel,
                tierHint = draft.tierHint,
                expectedOutcome = draft.expectedOutcome,
                commandId = "cmd-${taskId}-${draft.stepId}",
                lifecycleState = CommandLifecycleState.VALIDATED
            )
        }

        val initialTask = OrchestrationTask(
            taskId = taskId,
            sessionId = sessionId,
            requestText = requestText,
            plannerSource = workflow.plannerSource,
            status = TaskStatus.PLANNED,
            steps = steps,
            llmInferenceBytes = workflow.inferenceBytes
        )
        // Durable write BEFORE sending any remote commands
        store.saveTask(initialTask)
        refreshTasksState()
        recordHistory(taskId, "-", "ORCHESTRATOR", "Persisted ${steps.size}-step DAG plan before dispatch.")

        val job = scope.launch {
            executeTaskLoop(taskId)
        }
        runningJobs[taskId] = job
        return Result.success(initialTask)
    }

    suspend fun awaitTaskCompletion(taskId: String): OrchestrationTask? {
        runningJobs[taskId]?.join()
        return store.getTask(taskId)
    }

    fun approvePendingStep(commandId: String, approved: Boolean, note: String = "") {
        val currentPrompt = _pendingApproval.value
        if (currentPrompt != null && currentPrompt.commandId == commandId) {
            store.insertApproval(
                ApprovalAuditRecord(
                    approvalId = "apr-${UUID.randomUUID().toString().take(8)}",
                    taskId = currentPrompt.taskId,
                    stepId = currentPrompt.stepId,
                    commandId = commandId,
                    operation = currentPrompt.operation,
                    targetAlias = currentPrompt.targetAlias,
                    riskLevel = currentPrompt.riskLevel,
                    approved = approved,
                    decidedAtMs = System.currentTimeMillis(),
                    note = note.ifBlank { if (approved) "Approved by user" else "Denied by user" }
                )
            )
            recordHistory(
                currentPrompt.taskId,
                currentPrompt.targetAlias,
                "RISK_GATE",
                "${if (approved) "APPROVED" else "REJECTED"} ${currentPrompt.operation} (${currentPrompt.riskLevel})"
            )
            _pendingApproval.value = null
        }
        approvalGates.remove(commandId)?.complete(approved)
    }

    fun pauseForManualTakeover(taskId: String) {
        runningJobs[taskId]?.cancel()
        store.updateTaskStatus(taskId, TaskStatus.PAUSED_HYBRID)
        _operationMode.value = OperationMode.HYBRID
        recordHistory(taskId, "-", "HYBRID", "Paused autonomous execution for manual remote takeover.")
        refreshTasksState()
    }

    suspend fun resumeFromHybridTakeover(taskId: String): Result<OrchestrationTask> {
        val task = store.getTask(taskId) ?: return Result.failure(IllegalArgumentException("Unknown task"))
        recordHistory(taskId, "-", "HYBRID", "Refreshing desktop state & reconciling endpoint journals before resume...")

        val endpointIds = task.steps.map { it.targetEndpointId }.distinct()
        for (eid in endpointIds) {
            val transport = transportLookup(eid) ?: continue
            // 1. Refresh semantic state
            transport.requestStateDelta(0L).onSuccess { res ->
                val sv = res.packet.json.optLong("stateVersion", 0L)
                stateVersionCache[eid] = sv
            }
            // 2. Reconcile WAL journal to detect completed / unknown commands
            reconcileTaskWithEndpoint(taskId, transport)
        }

        val refreshed = store.getTask(taskId) ?: return Result.failure(IllegalStateException("Task disappeared"))
        val hasUnknown = refreshed.steps.any {
            it.lifecycleState == CommandLifecycleState.UNKNOWN_OUTCOME ||
                it.lifecycleState == CommandLifecycleState.RECONCILIATION_REQUIRED
        }
        if (hasUnknown) {
            store.updateTaskStatus(
                taskId,
                TaskStatus.RECONCILIATION_REQUIRED,
                errorSummary = "Ambiguous side effects detected in endpoint journal; resolve manually before continuing."
            )
            refreshTasksState()
            return Result.success(store.getTask(taskId)!!)
        }

        _operationMode.value = OperationMode.AUTONOMOUS
        store.updateTaskStatus(taskId, TaskStatus.RUNNING, errorSummary = "")
        refreshTasksState()
        val job = scope.launch { executeTaskLoop(taskId) }
        runningJobs[taskId] = job
        return Result.success(store.getTask(taskId)!!)
    }

    suspend fun reconcileTaskWithEndpoint(taskId: String, transport: DeskPilotTransport) {
        val task = store.getTask(taskId) ?: return
        val recRes = transport.reconcile(task.sessionId).getOrNull() ?: return
        val cmdArray = recRes.packet.json.optJSONArray("commands") ?: return
        val journalById = mutableMapOf<String, JSONObject>()
        for (i in 0 until cmdArray.length()) {
            val obj = cmdArray.getJSONObject(i)
            val cid = obj.optString("CommandId", obj.optString("commandId", ""))
            if (cid.isNotBlank()) journalById[cid] = obj
        }

        for (step in task.steps) {
            if (step.targetEndpointId != transport.endpointId) continue
            val jRec = journalById[step.commandId] ?: continue
            val jStatus = jRec.optString("Status", jRec.optString("status", ""))
            val receipt = jRec.optString("ReceiptJson", jRec.optString("receiptJson", ""))
            when (jStatus) {
                "SUCCEEDED" -> {
                    store.updateStep(
                        taskId,
                        step.copy(
                            lifecycleState = CommandLifecycleState.SUCCEEDED,
                            resultJson = receipt.ifBlank { step.resultJson }
                        )
                    )
                }
                "UNKNOWN_OUTCOME", "EXECUTING", "ACKNOWLEDGED" -> {
                    store.updateStep(
                        taskId,
                        step.copy(
                            lifecycleState = CommandLifecycleState.RECONCILIATION_REQUIRED,
                            errorMessage = "Interrupted on endpoint ($jStatus); reconciliation required."
                        )
                    )
                }
                "FAILED" -> {
                    store.updateStep(
                        taskId,
                        step.copy(
                            lifecycleState = CommandLifecycleState.FAILED,
                            errorMessage = jRec.optString("ErrorMessage", "Failed on endpoint")
                        )
                    )
                }
            }
        }
        refreshTasksState()
    }

    suspend fun cancelTask(taskId: String) {
        runningJobs.remove(taskId)?.cancel()
        val task = store.getTask(taskId)
        task?.steps?.filter {
            it.lifecycleState == CommandLifecycleState.EXECUTING ||
                it.lifecycleState == CommandLifecycleState.APPROVAL_REQUIRED ||
                it.lifecycleState == CommandLifecycleState.CREATED
        }?.forEach { st ->
            approvalGates.remove(st.commandId)?.complete(false)
            transportLookup(st.targetEndpointId)?.cancelCommand(st.commandId, "Cancelled by user")
            store.updateStep(taskId, st.copy(lifecycleState = CommandLifecycleState.CANCELLED))
        }
        _pendingApproval.value = null
        store.updateTaskStatus(taskId, TaskStatus.CANCELLED, errorSummary = "Cancelled by user")
        recordHistory(taskId, "-", "CONTROL", "Task cancelled cleanly.")
        refreshTasksState()
    }

    suspend fun emergencyStopAll() {
        runningJobs.keys.toList().forEach { tid -> cancelTask(tid) }
        endpointListProvider().forEach { ep ->
            transportLookup(ep.endpointId)?.cancelCommand("*", "GLOBAL EMERGENCY STOP")
        }
        onLog("[DESKPILOT:EMERGENCY_STOP] Halted all autonomous tasks across all endpoints.")
    }

    private suspend fun executeTaskLoop(taskId: String) {
        try {
            store.updateTaskStatus(taskId, TaskStatus.RUNNING)
            refreshTasksState()

            val collectedDocs = ConcurrentHashMap<String, String>()
            var totalBytes = store.getTask(taskId)?.totalStream6Bytes ?: 0L
            var totalAppBytes = store.getTask(taskId)?.totalAppPayloadBytes ?: 0L
            var visualFallbacks = store.getTask(taskId)?.visualFallbackCount ?: 0

            while (true) {
                val task = store.getTask(taskId) ?: return
                if (task.status == TaskStatus.CANCELLED || task.status == TaskStatus.PAUSED_HYBRID) return

                val doneIds = task.steps.filter { it.lifecycleState == CommandLifecycleState.SUCCEEDED }.map { it.stepId }.toSet()
                val failedSteps = task.steps.filter {
                    it.lifecycleState == CommandLifecycleState.FAILED ||
                        it.lifecycleState == CommandLifecycleState.CANCELLED ||
                        it.lifecycleState == CommandLifecycleState.UNKNOWN_OUTCOME ||
                        it.lifecycleState == CommandLifecycleState.RECONCILIATION_REQUIRED
                }
                if (failedSteps.isNotEmpty()) {
                    val hasReconcile = failedSteps.any {
                        it.lifecycleState == CommandLifecycleState.UNKNOWN_OUTCOME ||
                            it.lifecycleState == CommandLifecycleState.RECONCILIATION_REQUIRED
                    }
                    val finalStatus = if (hasReconcile) TaskStatus.RECONCILIATION_REQUIRED else TaskStatus.FAILED
                    val summary = failedSteps.joinToString("; ") { "${it.stepId}: ${it.errorMessage ?: it.lifecycleState}" }
                    store.updateTaskStatus(
                        taskId,
                        finalStatus,
                        errorSummary = summary,
                        totalStream6Bytes = totalBytes,
                        totalAppPayloadBytes = totalAppBytes,
                        visualFallbackCount = visualFallbacks
                    )
                    refreshTasksState()
                    return
                }

                if (doneIds.size == task.steps.size) {
                    val verifications = task.steps
                        .filter { it.verificationJson.isNotBlank() || it.operation == "fs.verify_file" }
                        .joinToString("\n") { "${it.title}: ${it.resultJson.ifBlank { it.verificationJson }}" }
                    val consolidated = buildFinalTaskReport(task, collectedDocs)
                    store.updateTaskStatus(
                        taskId,
                        TaskStatus.COMPLETED,
                        consolidatedOutput = consolidated,
                        verificationSummary = verifications.ifBlank { "All ${task.steps.size} steps returned verified receipts." },
                        totalStream6Bytes = totalBytes,
                        totalAppPayloadBytes = totalAppBytes,
                        visualFallbackCount = visualFallbacks
                    )
                    recordHistory(
                        taskId,
                        "-",
                        "COMPLETE",
                        "Task completed (${totalAppBytes}B app payload / ${totalBytes}B Stream 6 wire)."
                    )
                    refreshTasksState()
                    return
                }

                val readySteps = task.steps.filter { st ->
                    (st.lifecycleState == CommandLifecycleState.VALIDATED || st.lifecycleState == CommandLifecycleState.CREATED) &&
                        st.dependsOnStepIds.all { dep -> doneIds.contains(dep) }
                }
                if (readySteps.isEmpty()) {
                    store.updateTaskStatus(taskId, TaskStatus.FAILED, errorSummary = "No runnable steps remaining (blocked DAG).")
                    refreshTasksState()
                    return
                }

                val waveOutcomes = coroutineScope {
                    readySteps.map { step ->
                        async {
                            executeSingleStep(task, step, collectedDocs)
                        }
                    }.awaitAll()
                }

                waveOutcomes.forEach { (bytesAdded, appBytesAdded, usedFallback) ->
                    totalBytes += bytesAdded
                    totalAppBytes += appBytesAdded
                    if (usedFallback) visualFallbacks++
                }
                store.updateTaskStatus(
                    taskId,
                    TaskStatus.RUNNING,
                    totalStream6Bytes = totalBytes,
                    totalAppPayloadBytes = totalAppBytes,
                    visualFallbackCount = visualFallbacks
                )
                refreshTasksState()
            }
        } catch (_: CancellationException) {
            // Handled explicitly by pauseForManualTakeover / cancelTask
        } catch (e: Exception) {
            store.updateTaskStatus(taskId, TaskStatus.FAILED, errorSummary = e.message)
            refreshTasksState()
        } finally {
            runningJobs.remove(taskId)
        }
    }

    private suspend fun executeSingleStep(
        task: OrchestrationTask,
        rawStep: TaskStepPlan,
        collectedDocs: ConcurrentHashMap<String, String>
    ): Triple<Long, Long, Boolean> {
        var step = rawStep
        var stepBytes = 0L
        var stepAppBytes = 0L
        var usedFallback = false

        // Resolve dynamic placeholder arguments cleanly on Android AI
        val resolvedArgs = JSONObject(step.argsJson)
        if (step.operation == "doc.export_pdf" &&
            resolvedArgs.optString("content", "") == "__SYNTHESIZED_FROM_COLLECTED__"
        ) {
            val synthesized = if (collectedDocs.isNotEmpty()) {
                val res = llmProvider.synthesizeReport(
                    task.requestText,
                    collectedDocs.entries.map { it.key to it.value }
                ).getOrNull()
                if (res != null) {
                    store.updateTaskStatus(task.taskId, TaskStatus.RUNNING, llmInferenceBytes = task.llmInferenceBytes + res.second)
                    res.first
                } else {
                    "Report for: ${task.requestText}\n" + collectedDocs.entries.joinToString("\n\n") { "${it.key}:\n${it.value.take(500)}" }
                }
            } else {
                "DeskPilot Execution Summary for request: ${task.requestText}\nNo readable source documents matched on endpoints."
            }
            resolvedArgs.put("content", synthesized)
        }

                // Resolve "__DEMO_WORKSPACE__" dynamically from endpoint info/capability registration
                resolvedArgs.keys().forEach { key ->
                    val rawVal = resolvedArgs.optString(key, "")
                    if (rawVal.contains("__DEMO_WORKSPACE__")) {
                        val ws = demoWorkspaceCache[step.targetEndpointId]
                            ?: endpointListProvider().firstOrNull { it.endpointId == step.targetEndpointId }?.demoWorkspace
                            ?: ""
                        if (ws.isNotBlank()) {
                            resolvedArgs.put(key, rawVal.replace("__DEMO_WORKSPACE__", ws))
                        } else if (key == "root" || key == "path") {
                            resolvedArgs.remove(key)
                        }
                    }
                }

                // Resolve "__FROM_STEP__:<stepId>:<field>" references
                resolvedArgs.keys().forEach { key ->
                    val v = resolvedArgs.optString(key, "")
                    if (v.startsWith("__FROM_STEP__:")) {
                        val parts = v.split(":")
                        if (parts.size == 3) {
                            val refStep = store.getTask(task.taskId)?.steps?.firstOrNull { it.stepId == parts[1] }
                            val refJson = runCatching { JSONObject(refStep?.resultJson ?: "{}") }.getOrNull()
                            val resolvedVal = refJson?.optJSONObject("output")?.optString(parts[2], "") ?: ""
                            if (resolvedVal.isNotBlank()) {
                                resolvedArgs.put(key, resolvedVal)
                            }
                        }
                    }
                }

        // Risk Gate check
        val needsApproval = step.riskLevel == RiskLevel.HIGH ||
            (requireApprovalForMediumRisk && step.riskLevel == RiskLevel.MEDIUM)
        if (needsApproval) {
            step = step.copy(lifecycleState = CommandLifecycleState.APPROVAL_REQUIRED)
            store.updateStep(task.taskId, step)
            store.updateTaskStatus(task.taskId, TaskStatus.AWAITING_APPROVAL)
            refreshTasksState()

            val gate = CompletableDeferred<Boolean>()
            approvalGates[step.commandId] = gate
            _pendingApproval.value = PendingApprovalPrompt(
                taskId = task.taskId,
                stepId = step.stepId,
                commandId = step.commandId,
                title = step.title,
                targetAlias = step.targetAlias,
                operation = step.operation,
                argsPreview = resolvedArgs.toString().take(180),
                riskLevel = step.riskLevel
            )
            val approved = gate.await()
            if (!approved) {
                store.updateStep(
                    task.taskId,
                    step.copy(lifecycleState = CommandLifecycleState.CANCELLED, errorMessage = "Denied by human risk gate")
                )
                return Triple(0L, 0L, false)
            }
            step = step.copy(lifecycleState = CommandLifecycleState.APPROVED)
            store.updateStep(task.taskId, step)
            store.updateTaskStatus(task.taskId, TaskStatus.RUNNING)
            refreshTasksState()
        }

        // Resolve transport (with safe reassignment for LOW-risk read-only steps if target dropped offline)
        var transport = transportLookup(step.targetEndpointId)?.takeIf { it.isStream6Ready }
        if (transport == null && step.riskLevel == RiskLevel.LOW) {
            val alternate = endpointListProvider().firstOrNull {
                it.endpointId != step.targetEndpointId && transportLookup(it.endpointId)?.isStream6Ready == true
            }
            if (alternate != null) {
                transport = transportLookup(alternate.endpointId)
                recordHistory(task.taskId, alternate.alias, "REASSIGN", "Reassigned '${step.title}' from offline ${step.targetAlias} -> ${alternate.alias}")
                step = step.copy(targetEndpointId = alternate.endpointId, targetAlias = alternate.alias)
            }
        }
        if (transport == null) {
            store.updateStep(
                task.taskId,
                step.copy(lifecycleState = CommandLifecycleState.FAILED, errorMessage = "Endpoint '${step.targetAlias}' offline or Stream 6 unavailable")
            )
            return Triple(0L, 0L, false)
        }

        // Semantic state precondition check for UIA mutations
        val pre = JSONObject()
        if (step.operation.startsWith("uia.") && step.operation != "uia.inspect_tree") {
            stateVersionCache[transport.endpointId]?.let { sv -> pre.put("expectedStateVersion", sv) }
        }

        val seq = seqCounter.getAndIncrement()
        val startMs = System.currentTimeMillis()
        step = step.copy(sequenceNumber = seq, lifecycleState = CommandLifecycleState.SENT, argsJson = resolvedArgs.toString())
        store.updateStep(task.taskId, step)
        refreshTasksState()

        val execOutcome = transport.executeCommand(
            sessionId = task.sessionId,
            taskId = task.taskId,
            commandId = step.commandId,
            operation = step.operation,
            args = resolvedArgs,
            riskLevel = step.riskLevel,
            approvedByUser = needsApproval || step.riskLevel != RiskLevel.HIGH,
            preconditions = if (pre.length() > 0) pre else null
        )

        if (execOutcome.isFailure) {
            val err = execOutcome.exceptionOrNull()?.message ?: "Transport timeout/disconnect"
            store.updateStep(
                task.taskId,
                step.copy(
                    lifecycleState = CommandLifecycleState.UNKNOWN_OUTCOME,
                    errorMessage = "$err (marked UNKNOWN_OUTCOME; reconcile before retry)",
                    durationMs = System.currentTimeMillis() - startMs
                )
            )
            return Triple(0L, 0L, false)
        }

        val outcome = execOutcome.getOrThrow()
        stepBytes += outcome.wireBytesSent + outcome.wireBytesReceived
        stepAppBytes += outcome.totalAppPayloadBytes
        val respJson = outcome.packet.json
        val respStatus = respJson.optString("status", "FAILED")
        val sv = respJson.optLong("stateVersion", 0L)
        if (sv > 0L) stateVersionCache[transport.endpointId] = sv
        if (step.operation == "sys.info") {
            val wsPath = respJson.optJSONObject("output")?.optString("demoWorkspace", "") ?: ""
            if (wsPath.isNotBlank()) demoWorkspaceCache[transport.endpointId] = wsPath
        }

        if (respStatus == "RECONCILIATION_REQUIRED") {
            store.updateStep(
                task.taskId,
                step.copy(
                    lifecycleState = CommandLifecycleState.RECONCILIATION_REQUIRED,
                    resultJson = outcome.packet.jsonPayload,
                    errorMessage = respJson.optString("errorMessage", "Endpoint requested reconciliation"),
                    bytesTransmitted = stepBytes,
                    appPayloadBytes = stepAppBytes,
                    durationMs = outcome.roundTripMs
                )
            )
            return Triple(stepBytes, stepAppBytes, false)
        }

        if (respStatus != "SUCCEEDED") {
            // Adaptive visual fallback if UIA inspection produced nothing or UI element wasn't found
            if (step.operation.startsWith("uia.")) {
                val visOutcome = transport.requestVisualFallback(
                    "vis-${step.commandId}",
                    JSONObject().put("maxWidth", 480).put("quality", 55)
                ).getOrNull()
                if (visOutcome != null) {
                    stepBytes += visOutcome.wireBytesSent + visOutcome.wireBytesReceived
                    stepAppBytes += visOutcome.totalAppPayloadBytes
                    usedFallback = true
                    val b64 = visOutcome.packet.json.optJSONObject("data")?.optString("imageBase64", "")
                    if (!b64.isNullOrBlank()) _lastVisualFallbackBase64.value = b64
                }
            }
            store.updateStep(
                task.taskId,
                step.copy(
                    lifecycleState = CommandLifecycleState.FAILED,
                    resultJson = outcome.packet.jsonPayload,
                    errorMessage = respJson.optString("errorMessage", "Remote execution failed"),
                    bytesTransmitted = stepBytes,
                    appPayloadBytes = stepAppBytes,
                    durationMs = outcome.roundTripMs,
                    visualFallbackUsed = usedFallback
                )
            )
            return Triple(stepBytes, stepAppBytes, usedFallback)
        }

        // If this was fs.search, automatically collect content of top 3 matching documents via doc.read_document
        if (step.operation == "fs.search") {
            val matches = respJson.optJSONObject("output")?.optJSONArray("matches") ?: JSONArray()
            val collectCount = minOf(3, matches.length())
            for (i in 0 until collectCount) {
                val item = matches.getJSONObject(i)
                val path = item.optString("path", "")
                val name = item.optString("name", "doc_$i")
                if (path.isNotBlank()) {
                    val readCid = "read-${step.commandId}-$i"
                    val readRes = transport.executeCommand(
                        sessionId = task.sessionId,
                        taskId = task.taskId,
                        commandId = readCid,
                        operation = "doc.read_document",
                        args = JSONObject().put("path", path).put("maxChars", 3000),
                        riskLevel = RiskLevel.LOW,
                        approvedByUser = true
                    ).getOrNull()
                    if (readRes != null) {
                        stepBytes += readRes.wireBytesSent + readRes.wireBytesReceived
                        stepAppBytes += readRes.totalAppPayloadBytes
                        val docContent = readRes.packet.json.optJSONObject("output")?.optString("content", "")
                        if (!docContent.isNullOrBlank()) {
                            collectedDocs["${step.targetAlias} :: $name"] = docContent
                        }
                    }
                }
            }
        }

        // If uia.inspect_tree returned 0 accessible nodes, trigger adaptive visual fallback cleanly
        if (step.operation == "uia.inspect_tree") {
            val nodeCount = respJson.optJSONObject("output")?.optInt("nodeCount", -1) ?: -1
            if (nodeCount == 0) {
                val visOutcome = transport.requestVisualFallback(
                    "vis-${step.commandId}",
                    JSONObject().put("maxWidth", 420).put("quality", 50)
                ).getOrNull()
                if (visOutcome != null) {
                    stepBytes += visOutcome.wireBytesSent + visOutcome.wireBytesReceived
                    stepAppBytes += visOutcome.totalAppPayloadBytes
                    usedFallback = true
                    val b64 = visOutcome.packet.json.optJSONObject("data")?.optString("imageBase64", "")
                    if (!b64.isNullOrBlank()) _lastVisualFallbackBase64.value = b64
                    recordHistory(task.taskId, step.targetAlias, "VISUAL_FALLBACK", "UIA returned 0 controls; captured targeted ${visOutcome.wireBytesReceived}B fallback image.")
                }
            }
        }

        store.updateStep(
            task.taskId,
            step.copy(
                lifecycleState = CommandLifecycleState.SUCCEEDED,
                resultJson = outcome.packet.jsonPayload,
                bytesTransmitted = stepBytes,
                appPayloadBytes = stepAppBytes,
                durationMs = outcome.roundTripMs,
                visualFallbackUsed = usedFallback
            )
        )
        return Triple(stepBytes, stepAppBytes, usedFallback)
    }

    private fun buildFinalTaskReport(
        task: OrchestrationTask,
        collectedDocs: Map<String, String>
    ): String {
        val sb = StringBuilder()
        sb.append("Orchestration Complete (${task.plannerSource})\n")
        if (collectedDocs.isNotEmpty()) {
            sb.append("Collected & analyzed ${collectedDocs.size} real remote document(s).\n")
        }
        val latest = store.getTask(task.taskId)?.steps ?: task.steps
        latest.forEach { st ->
            sb.append("- [").append(st.targetAlias).append("] ").append(st.title)
                .append(" -> ").append(st.lifecycleState)
                .append(" (").append(st.bytesTransmitted).append("B)\n")
        }
        return sb.toString()
    }

    private fun recordHistory(taskId: String, endpointId: String, category: String, message: String) {
        onLog("[$category] $message")
        store.appendHistory(
            ExecutionHistoryEvent(
                taskId = taskId,
                endpointId = endpointId,
                category = category,
                message = message
            )
        )
        _history.value = store.getRecentHistory(100)
    }

    private fun refreshTasksState() {
        _tasks.value = store.getAllTasks()
    }
}
