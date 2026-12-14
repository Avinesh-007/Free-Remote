package com.freeremote.android.deskpilot.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.CommandLifecycleState
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.ExecutionTier
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel
import org.json.JSONArray

interface DeskPilotStore {
    fun upsertEndpoint(endpoint: ComputerEndpointRecord)
    fun deleteEndpoint(endpointId: String)
    fun getAllEndpoints(): List<ComputerEndpointRecord>

    fun saveTask(task: OrchestrationTask)
    fun updateTaskStatus(taskId: String, status: TaskStatus, consolidatedOutput: String? = null, verificationSummary: String? = null, errorSummary: String? = null, totalStream6Bytes: Long? = null, totalAppPayloadBytes: Long? = null, llmInferenceBytes: Long? = null, visualFallbackCount: Int? = null)
    fun updateStep(taskId: String, step: TaskStepPlan)
    fun getAllTasks(): List<OrchestrationTask>
    fun getTask(taskId: String): OrchestrationTask?

    fun insertApproval(record: ApprovalAuditRecord)
    fun getApprovalsForTask(taskId: String): List<ApprovalAuditRecord>
    fun getAllApprovals(): List<ApprovalAuditRecord>

    fun appendHistory(event: ExecutionHistoryEvent)
    fun getRecentHistory(limit: Int = 100): List<ExecutionHistoryEvent>

    fun saveBenchmark(report: BenchmarkReportRecord)
    fun getBenchmarks(limit: Int = 25): List<BenchmarkReportRecord>
}

class InMemoryDeskPilotStore : DeskPilotStore {
    private val endpoints = linkedMapOf<String, ComputerEndpointRecord>()
    private val tasks = linkedMapOf<String, OrchestrationTask>()
    private val approvals = mutableListOf<ApprovalAuditRecord>()
    private val history = mutableListOf<ExecutionHistoryEvent>()
    private val benchmarks = mutableListOf<BenchmarkReportRecord>()
    private var nextEventId = 1L

    @Synchronized override fun upsertEndpoint(endpoint: ComputerEndpointRecord) {
        endpoints[endpoint.endpointId] = endpoint
    }

    @Synchronized override fun deleteEndpoint(endpointId: String) {
        endpoints.remove(endpointId)
    }

    @Synchronized override fun getAllEndpoints(): List<ComputerEndpointRecord> = endpoints.values.toList()

    @Synchronized override fun saveTask(task: OrchestrationTask) {
        tasks[task.taskId] = task
    }

    @Synchronized override fun updateTaskStatus(
        taskId: String,
        status: TaskStatus,
        consolidatedOutput: String?,
        verificationSummary: String?,
        errorSummary: String?,
        totalStream6Bytes: Long?,
        totalAppPayloadBytes: Long?,
        llmInferenceBytes: Long?,
        visualFallbackCount: Int?
    ) {
        val prev = tasks[taskId] ?: return
        tasks[taskId] = prev.copy(
            status = status,
            updatedAtMs = System.currentTimeMillis(),
            consolidatedOutput = consolidatedOutput ?: prev.consolidatedOutput,
            verificationSummary = verificationSummary ?: prev.verificationSummary,
            errorSummary = errorSummary ?: prev.errorSummary,
            totalStream6Bytes = totalStream6Bytes ?: prev.totalStream6Bytes,
            totalAppPayloadBytes = totalAppPayloadBytes ?: prev.totalAppPayloadBytes,
            llmInferenceBytes = llmInferenceBytes ?: prev.llmInferenceBytes,
            visualFallbackCount = visualFallbackCount ?: prev.visualFallbackCount
        )
    }

    @Synchronized override fun updateStep(taskId: String, step: TaskStepPlan) {
        val prev = tasks[taskId] ?: return
        val newSteps = prev.steps.map { if (it.stepId == step.stepId) step else it }
        tasks[taskId] = prev.copy(steps = newSteps, updatedAtMs = System.currentTimeMillis())
    }

    @Synchronized override fun getAllTasks(): List<OrchestrationTask> =
        tasks.values.sortedByDescending { it.createdAtMs }

    @Synchronized override fun getTask(taskId: String): OrchestrationTask? = tasks[taskId]

    @Synchronized override fun insertApproval(record: ApprovalAuditRecord) {
        approvals.add(0, record)
    }

    @Synchronized override fun getApprovalsForTask(taskId: String): List<ApprovalAuditRecord> =
        approvals.filter { it.taskId == taskId }

    @Synchronized override fun getAllApprovals(): List<ApprovalAuditRecord> = approvals.toList()

    @Synchronized override fun appendHistory(event: ExecutionHistoryEvent) {
        history.add(0, event.copy(eventId = nextEventId++))
        if (history.size > 500) history.removeAt(history.lastIndex)
    }

    @Synchronized override fun getRecentHistory(limit: Int): List<ExecutionHistoryEvent> =
        history.take(limit)

    @Synchronized override fun saveBenchmark(report: BenchmarkReportRecord) {
        benchmarks.add(0, report)
    }

    @Synchronized override fun getBenchmarks(limit: Int): List<BenchmarkReportRecord> =
        benchmarks.take(limit)
}

/**
 * Durable Android SQLite database storing central AI orchestration state, endpoints,
 * plans, command sequences, approvals, execution history, and benchmarks.
 */
class SqliteDeskPilotStore(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION),
    DeskPilotStore {

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.setForeignKeyConstraintsEnabled(true)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS endpoints (
                endpoint_id TEXT PRIMARY KEY,
                alias TEXT NOT NULL,
                connection_string TEXT NOT NULL,
                last_seen_ms INTEGER NOT NULL DEFAULT 0,
                machine_name TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                allowed_roots_json TEXT NOT NULL DEFAULT '[]',
                demo_workspace TEXT NOT NULL DEFAULT ''
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                request_text TEXT NOT NULL,
                planner_source TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                consolidated_output TEXT NOT NULL DEFAULT '',
                verification_summary TEXT NOT NULL DEFAULT '',
                total_stream6_bytes INTEGER NOT NULL DEFAULT 0,
                total_app_payload_bytes INTEGER NOT NULL DEFAULT 0,
                llm_inference_bytes INTEGER NOT NULL DEFAULT 0,
                visual_fallback_count INTEGER NOT NULL DEFAULT 0,
                error_summary TEXT
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS task_steps (
                task_id TEXT NOT NULL,
                step_order INTEGER NOT NULL,
                step_id TEXT NOT NULL,
                title TEXT NOT NULL,
                target_alias TEXT NOT NULL,
                target_endpoint_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                args_json TEXT NOT NULL,
                depends_on_json TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                tier_hint TEXT NOT NULL,
                expected_outcome TEXT NOT NULL,
                command_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                lifecycle_state TEXT NOT NULL,
                result_json TEXT NOT NULL DEFAULT '',
                verification_json TEXT NOT NULL DEFAULT '',
                error_message TEXT,
                bytes_transmitted INTEGER NOT NULL DEFAULT 0,
                app_payload_bytes INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                visual_fallback_used INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (task_id, step_id),
                FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                target_alias TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                approved INTEGER NOT NULL,
                decided_at_ms INTEGER NOT NULL,
                note TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS history_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                task_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS benchmarks (
                run_id TEXT PRIMARY KEY,
                timestamp_ms INTEGER NOT NULL,
                workflow_name TEXT NOT NULL,
                condition_label TEXT NOT NULL,
                runs_count INTEGER NOT NULL,
                stream6_median_bytes INTEGER NOT NULL,
                stream3_baseline_bytes INTEGER NOT NULL,
                bandwidth_reduction_pct REAL NOT NULL,
                median_completion_ms INTEGER NOT NULL,
                command_latency_median_ms INTEGER NOT NULL,
                recovery_median_ms INTEGER NOT NULL,
                duplicate_side_effects INTEGER NOT NULL,
                verification_accuracy_pct REAL NOT NULL,
                visual_fallback_rate_pct REAL NOT NULL,
                multi_computer_parallel_ms INTEGER NOT NULL,
                raw_details_json TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            runCatching { db.execSQL("ALTER TABLE endpoints ADD COLUMN demo_workspace TEXT NOT NULL DEFAULT ''") }
            runCatching { db.execSQL("ALTER TABLE tasks ADD COLUMN total_app_payload_bytes INTEGER NOT NULL DEFAULT 0") }
            runCatching { db.execSQL("ALTER TABLE task_steps ADD COLUMN app_payload_bytes INTEGER NOT NULL DEFAULT 0") }
        }
    }

    @Synchronized
    override fun upsertEndpoint(endpoint: ComputerEndpointRecord) {
        val cv = ContentValues().apply {
            put("endpoint_id", endpoint.endpointId)
            put("alias", endpoint.alias)
            put("connection_string", endpoint.connectionString)
            put("last_seen_ms", endpoint.lastSeenMs)
            put("machine_name", endpoint.machineName)
            put("os_version", endpoint.osVersion)
            put("capabilities_json", endpoint.capabilitiesJson)
            put("allowed_roots_json", endpoint.allowedRootsJson)
            put("demo_workspace", endpoint.demoWorkspace)
        }
        writableDatabase.insertWithOnConflict("endpoints", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    @Synchronized
    override fun deleteEndpoint(endpointId: String) {
        writableDatabase.delete("endpoints", "endpoint_id = ?", arrayOf(endpointId))
    }

    @Synchronized
    override fun getAllEndpoints(): List<ComputerEndpointRecord> {
        val list = mutableListOf<ComputerEndpointRecord>()
        readableDatabase.rawQuery(
            "SELECT endpoint_id, alias, connection_string, last_seen_ms, machine_name, os_version, capabilities_json, allowed_roots_json, demo_workspace FROM endpoints ORDER BY alias ASC",
            null
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    ComputerEndpointRecord(
                        endpointId = c.getString(0),
                        alias = c.getString(1),
                        connectionString = c.getString(2),
                        status = EndpointStatus.OFFLINE,
                        lastSeenMs = c.getLong(3),
                        machineName = c.getString(4),
                        osVersion = c.getString(5),
                        capabilitiesJson = c.getString(6),
                        allowedRootsJson = c.getString(7),
                        demoWorkspace = c.getString(8)
                    )
                )
            }
        }
        return list
    }

    @Synchronized
    override fun saveTask(task: OrchestrationTask) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            val cv = ContentValues().apply {
                put("task_id", task.taskId)
                put("session_id", task.sessionId)
                put("request_text", task.requestText)
                put("planner_source", task.plannerSource)
                put("status", task.status.name)
                put("created_at_ms", task.createdAtMs)
                put("updated_at_ms", task.updatedAtMs)
                put("consolidated_output", task.consolidatedOutput)
                put("verification_summary", task.verificationSummary)
                put("total_stream6_bytes", task.totalStream6Bytes)
                put("total_app_payload_bytes", task.totalAppPayloadBytes)
                put("llm_inference_bytes", task.llmInferenceBytes)
                put("visual_fallback_count", task.visualFallbackCount)
                put("error_summary", task.errorSummary)
            }
            db.insertWithOnConflict("tasks", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            db.delete("task_steps", "task_id = ?", arrayOf(task.taskId))
            task.steps.forEachIndexed { idx, step ->
                db.insert("task_steps", null, stepToValues(task.taskId, idx, step))
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    @Synchronized
    override fun updateTaskStatus(
        taskId: String,
        status: TaskStatus,
        consolidatedOutput: String?,
        verificationSummary: String?,
        errorSummary: String?,
        totalStream6Bytes: Long?,
        totalAppPayloadBytes: Long?,
        llmInferenceBytes: Long?,
        visualFallbackCount: Int?
    ) {
        val cv = ContentValues().apply {
            put("status", status.name)
            put("updated_at_ms", System.currentTimeMillis())
            if (consolidatedOutput != null) put("consolidated_output", consolidatedOutput)
            if (verificationSummary != null) put("verification_summary", verificationSummary)
            if (errorSummary != null) put("error_summary", errorSummary)
            if (totalStream6Bytes != null) put("total_stream6_bytes", totalStream6Bytes)
            if (totalAppPayloadBytes != null) put("total_app_payload_bytes", totalAppPayloadBytes)
            if (llmInferenceBytes != null) put("llm_inference_bytes", llmInferenceBytes)
            if (visualFallbackCount != null) put("visual_fallback_count", visualFallbackCount)
        }
        writableDatabase.update("tasks", cv, "task_id = ?", arrayOf(taskId))
    }

    @Synchronized
    override fun updateStep(taskId: String, step: TaskStepPlan) {
        val cv = ContentValues().apply {
            put("target_endpoint_id", step.targetEndpointId)
            put("target_alias", step.targetAlias)
            put("command_id", step.commandId)
            put("sequence_number", step.sequenceNumber)
            put("lifecycle_state", step.lifecycleState.name)
            put("result_json", step.resultJson)
            put("verification_json", step.verificationJson)
            put("error_message", step.errorMessage)
            put("bytes_transmitted", step.bytesTransmitted)
            put("app_payload_bytes", step.appPayloadBytes)
            put("duration_ms", step.durationMs)
            put("visual_fallback_used", if (step.visualFallbackUsed) 1 else 0)
        }
        writableDatabase.update("task_steps", cv, "task_id = ? AND step_id = ?", arrayOf(taskId, step.stepId))
        writableDatabase.update(
            "tasks",
            ContentValues().apply { put("updated_at_ms", System.currentTimeMillis()) },
            "task_id = ?",
            arrayOf(taskId)
        )
    }

    @Synchronized
    override fun getAllTasks(): List<OrchestrationTask> {
        val list = mutableListOf<OrchestrationTask>()
        readableDatabase.rawQuery(
            "SELECT task_id, session_id, request_text, planner_source, status, created_at_ms, updated_at_ms, consolidated_output, verification_summary, total_stream6_bytes, total_app_payload_bytes, llm_inference_bytes, visual_fallback_count, error_summary FROM tasks ORDER BY created_at_ms DESC",
            null
        ).use { c ->
            while (c.moveToNext()) {
                val tid = c.getString(0)
                list.add(
                    OrchestrationTask(
                        taskId = tid,
                        sessionId = c.getString(1),
                        requestText = c.getString(2),
                        plannerSource = c.getString(3),
                        status = runCatching { TaskStatus.valueOf(c.getString(4)) }.getOrDefault(TaskStatus.FAILED),
                        createdAtMs = c.getLong(5),
                        updatedAtMs = c.getLong(6),
                        steps = readSteps(tid),
                        consolidatedOutput = c.getString(7),
                        verificationSummary = c.getString(8),
                        totalStream6Bytes = c.getLong(9),
                        totalAppPayloadBytes = c.getLong(10),
                        llmInferenceBytes = c.getLong(11),
                        visualFallbackCount = c.getInt(12),
                        errorSummary = if (c.isNull(13)) null else c.getString(13)
                    )
                )
            }
        }
        return list
    }

    @Synchronized
    override fun getTask(taskId: String): OrchestrationTask? =
        getAllTasks().firstOrNull { it.taskId == taskId }

    private fun readSteps(taskId: String): List<TaskStepPlan> {
        val steps = mutableListOf<TaskStepPlan>()
        readableDatabase.rawQuery(
            "SELECT step_id, title, target_alias, target_endpoint_id, operation, args_json, depends_on_json, risk_level, tier_hint, expected_outcome, command_id, sequence_number, lifecycle_state, result_json, verification_json, error_message, bytes_transmitted, app_payload_bytes, duration_ms, visual_fallback_used FROM task_steps WHERE task_id = ? ORDER BY step_order ASC",
            arrayOf(taskId)
        ).use { c ->
            while (c.moveToNext()) {
                val depArr = JSONArray(c.getString(6))
                val deps = List(depArr.length()) { depArr.getString(it) }
                steps.add(
                    TaskStepPlan(
                        stepId = c.getString(0),
                        title = c.getString(1),
                        targetAlias = c.getString(2),
                        targetEndpointId = c.getString(3),
                        operation = c.getString(4),
                        argsJson = c.getString(5),
                        dependsOnStepIds = deps,
                        riskLevel = runCatching { RiskLevel.valueOf(c.getString(7)) }.getOrDefault(RiskLevel.MEDIUM),
                        tierHint = runCatching { ExecutionTier.valueOf(c.getString(8)) }.getOrDefault(ExecutionTier.TIER1_NATIVE),
                        expectedOutcome = c.getString(9),
                        commandId = c.getString(10),
                        sequenceNumber = c.getLong(11),
                        lifecycleState = runCatching { CommandLifecycleState.valueOf(c.getString(12)) }
                            .getOrDefault(CommandLifecycleState.UNKNOWN_OUTCOME),
                        resultJson = c.getString(13),
                        verificationJson = c.getString(14),
                        errorMessage = if (c.isNull(15)) null else c.getString(15),
                        bytesTransmitted = c.getLong(16),
                        appPayloadBytes = c.getLong(17),
                        durationMs = c.getLong(18),
                        visualFallbackUsed = c.getInt(19) != 0
                    )
                )
            }
        }
        return steps
    }

    @Synchronized
    override fun insertApproval(record: ApprovalAuditRecord) {
        val cv = ContentValues().apply {
            put("approval_id", record.approvalId)
            put("task_id", record.taskId)
            put("step_id", record.stepId)
            put("command_id", record.commandId)
            put("operation", record.operation)
            put("target_alias", record.targetAlias)
            put("risk_level", record.riskLevel.name)
            put("approved", if (record.approved) 1 else 0)
            put("decided_at_ms", record.decidedAtMs)
            put("note", record.note)
        }
        writableDatabase.insertWithOnConflict("approvals", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    @Synchronized
    override fun getApprovalsForTask(taskId: String): List<ApprovalAuditRecord> =
        getAllApprovals().filter { it.taskId == taskId }

    @Synchronized
    override fun getAllApprovals(): List<ApprovalAuditRecord> {
        val list = mutableListOf<ApprovalAuditRecord>()
        readableDatabase.rawQuery(
            "SELECT approval_id, task_id, step_id, command_id, operation, target_alias, risk_level, approved, decided_at_ms, note FROM approvals ORDER BY decided_at_ms DESC",
            null
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    ApprovalAuditRecord(
                        approvalId = c.getString(0),
                        taskId = c.getString(1),
                        stepId = c.getString(2),
                        commandId = c.getString(3),
                        operation = c.getString(4),
                        targetAlias = c.getString(5),
                        riskLevel = RiskLevel.valueOf(c.getString(6)),
                        approved = c.getInt(7) != 0,
                        decidedAtMs = c.getLong(8),
                        note = c.getString(9)
                    )
                )
            }
        }
        return list
    }

    @Synchronized
    override fun appendHistory(event: ExecutionHistoryEvent) {
        val cv = ContentValues().apply {
            put("timestamp_ms", event.timestampMs)
            put("task_id", event.taskId)
            put("endpoint_id", event.endpointId)
            put("category", event.category)
            put("message", event.message)
        }
        writableDatabase.insert("history_events", null, cv)
    }

    @Synchronized
    override fun getRecentHistory(limit: Int): List<ExecutionHistoryEvent> {
        val list = mutableListOf<ExecutionHistoryEvent>()
        readableDatabase.rawQuery(
            "SELECT event_id, timestamp_ms, task_id, endpoint_id, category, message FROM history_events ORDER BY event_id DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    ExecutionHistoryEvent(
                        eventId = c.getLong(0),
                        timestampMs = c.getLong(1),
                        taskId = c.getString(2),
                        endpointId = c.getString(3),
                        category = c.getString(4),
                        message = c.getString(5)
                    )
                )
            }
        }
        return list
    }

    @Synchronized
    override fun saveBenchmark(report: BenchmarkReportRecord) {
        val cv = ContentValues().apply {
            put("run_id", report.runId)
            put("timestamp_ms", report.timestampMs)
            put("workflow_name", report.workflowName)
            put("condition_label", report.conditionLabel)
            put("runs_count", report.runsCount)
            put("stream6_median_bytes", report.stream6MedianBytes)
            put("stream3_baseline_bytes", report.stream3BaselineBytes)
            put("bandwidth_reduction_pct", report.bandwidthReductionPct)
            put("median_completion_ms", report.medianCompletionMs)
            put("command_latency_median_ms", report.commandLatencyMedianMs)
            put("recovery_median_ms", report.recoveryMedianMs)
            put("duplicate_side_effects", report.duplicateSideEffects)
            put("verification_accuracy_pct", report.verificationAccuracyPct)
            put("visual_fallback_rate_pct", report.visualFallbackRatePct)
            put("multi_computer_parallel_ms", report.multiComputerParallelMs)
            put("raw_details_json", report.rawDetailsJson)
        }
        writableDatabase.insertWithOnConflict("benchmarks", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    @Synchronized
    override fun getBenchmarks(limit: Int): List<BenchmarkReportRecord> {
        val list = mutableListOf<BenchmarkReportRecord>()
        readableDatabase.rawQuery(
            "SELECT run_id, timestamp_ms, workflow_name, condition_label, runs_count, stream6_median_bytes, stream3_baseline_bytes, bandwidth_reduction_pct, median_completion_ms, command_latency_median_ms, recovery_median_ms, duplicate_side_effects, verification_accuracy_pct, visual_fallback_rate_pct, multi_computer_parallel_ms, raw_details_json FROM benchmarks ORDER BY timestamp_ms DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    BenchmarkReportRecord(
                        runId = c.getString(0),
                        timestampMs = c.getLong(1),
                        workflowName = c.getString(2),
                        conditionLabel = c.getString(3),
                        runsCount = c.getInt(4),
                        stream6MedianBytes = c.getLong(5),
                        stream3BaselineBytes = c.getLong(6),
                        bandwidthReductionPct = c.getDouble(7),
                        medianCompletionMs = c.getLong(8),
                        commandLatencyMedianMs = c.getLong(9),
                        recoveryMedianMs = c.getLong(10),
                        duplicateSideEffects = c.getInt(11),
                        verificationAccuracyPct = c.getDouble(12),
                        visualFallbackRatePct = c.getDouble(13),
                        multiComputerParallelMs = c.getLong(14),
                        rawDetailsJson = c.getString(15)
                    )
                )
            }
        }
        return list
    }

    private fun stepToValues(taskId: String, order: Int, s: TaskStepPlan): ContentValues = ContentValues().apply {
        put("task_id", taskId)
        put("step_order", order)
        put("step_id", s.stepId)
        put("title", s.title)
        put("target_alias", s.targetAlias)
        put("target_endpoint_id", s.targetEndpointId)
        put("operation", s.operation)
        put("args_json", s.argsJson)
        put("depends_on_json", JSONArray(s.dependsOnStepIds).toString())
        put("risk_level", s.riskLevel.name)
        put("tier_hint", s.tierHint.name)
        put("expected_outcome", s.expectedOutcome)
        put("command_id", s.commandId)
        put("sequence_number", s.sequenceNumber)
        put("lifecycle_state", s.lifecycleState.name)
        put("result_json", s.resultJson)
        put("verification_json", s.verificationJson)
        put("error_message", s.errorMessage)
        put("bytes_transmitted", s.bytesTransmitted)
        put("app_payload_bytes", s.appPayloadBytes)
        put("duration_ms", s.durationMs)
        put("visual_fallback_used", if (s.visualFallbackUsed) 1 else 0)
    }

    companion object {
        private const val DB_NAME = "deskpilot_orchestration.db"
        private const val DB_VERSION = 2
    }
}
