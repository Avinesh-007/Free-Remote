package com.freeremote.android.deskpilot.storage

import com.freeremote.android.deskpilot.protocol.Stream6Protocol.CommandLifecycleState
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.ExecutionTier
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel

enum class EndpointStatus {
    OFFLINE,
    CONNECTING,
    ONLINE,
    ERROR
}

enum class TaskStatus {
    PLANNED,
    AWAITING_APPROVAL,
    RUNNING,
    PAUSED_HYBRID,
    COMPLETED,
    FAILED,
    RECONCILIATION_REQUIRED,
    CANCELLED
}

enum class OperationMode {
    AUTONOMOUS,
    MANUAL,
    HYBRID
}

data class ComputerEndpointRecord(
    val endpointId: String,
    val alias: String,
    val connectionString: String,
    val status: EndpointStatus = EndpointStatus.OFFLINE,
    val transportPath: String = "Not connected",
    val latencyMs: Long = -1L,
    val lastSeenMs: Long = 0L,
    val machineName: String = "",
    val osVersion: String = "",
    val capabilitiesJson: String = "[]",
    val allowedRootsJson: String = "[]",
    val demoWorkspace: String = "",
    val hasLocalAiOnHost: Boolean = false,
    val remoteInputAllowed: Boolean = false,
    val desktopStateVersion: Long = 0L,
    val activeTaskCount: Int = 0
)

data class TaskStepPlan(
    val stepId: String,
    val title: String,
    val targetAlias: String,
    val targetEndpointId: String,
    val operation: String,
    val argsJson: String,
    val dependsOnStepIds: List<String> = emptyList(),
    val riskLevel: RiskLevel = RiskLevel.LOW,
    val tierHint: ExecutionTier = ExecutionTier.TIER1_NATIVE,
    val expectedOutcome: String = "",
    val commandId: String = "",
    val sequenceNumber: Long = 0L,
    val lifecycleState: CommandLifecycleState = CommandLifecycleState.CREATED,
    val resultJson: String = "",
    val verificationJson: String = "",
    val errorMessage: String? = null,
    val bytesTransmitted: Long = 0L,
    val appPayloadBytes: Long = 0L,
    val durationMs: Long = 0L,
    val visualFallbackUsed: Boolean = false
)

data class OrchestrationTask(
    val taskId: String,
    val sessionId: String,
    val requestText: String,
    val plannerSource: String,
    val status: TaskStatus = TaskStatus.PLANNED,
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = System.currentTimeMillis(),
    val steps: List<TaskStepPlan> = emptyList(),
    val consolidatedOutput: String = "",
    val verificationSummary: String = "",
    val totalStream6Bytes: Long = 0L,
    val totalAppPayloadBytes: Long = 0L,
    val llmInferenceBytes: Long = 0L,
    val visualFallbackCount: Int = 0,
    val errorSummary: String? = null
)

data class ApprovalAuditRecord(
    val approvalId: String,
    val taskId: String,
    val stepId: String,
    val commandId: String,
    val operation: String,
    val targetAlias: String,
    val riskLevel: RiskLevel,
    val approved: Boolean,
    val decidedAtMs: Long,
    val note: String
)

data class ExecutionHistoryEvent(
    val eventId: Long = 0L,
    val timestampMs: Long = System.currentTimeMillis(),
    val taskId: String,
    val endpointId: String,
    val category: String,
    val message: String
)

data class BenchmarkReportRecord(
    val runId: String,
    val timestampMs: Long,
    val workflowName: String,
    val conditionLabel: String,
    val runsCount: Int,
    val stream6MedianBytes: Long,
    val stream3BaselineBytes: Long,
    val bandwidthReductionPct: Double,
    val medianCompletionMs: Long,
    val commandLatencyMedianMs: Long,
    val recoveryMedianMs: Long,
    val duplicateSideEffects: Int,
    val verificationAccuracyPct: Double,
    val visualFallbackRatePct: Double,
    val multiComputerParallelMs: Long,
    val rawDetailsJson: String
)
