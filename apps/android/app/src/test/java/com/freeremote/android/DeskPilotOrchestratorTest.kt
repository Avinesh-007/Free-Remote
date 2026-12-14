package com.freeremote.android

import com.freeremote.android.deskpilot.ai.DeskPilotOrchestrator
import com.freeremote.android.deskpilot.ai.DeterministicTaskPlanner
import com.freeremote.android.deskpilot.ai.PlanPolicyValidator
import com.freeremote.android.deskpilot.ai.PlannedStepDraft
import com.freeremote.android.deskpilot.ai.PlannedWorkflow
import com.freeremote.android.deskpilot.benchmark.BenchmarkRunner
import com.freeremote.android.deskpilot.network.DeskPilotTransport
import com.freeremote.android.deskpilot.network.Stream6ExchangeOutcome
import com.freeremote.android.deskpilot.protocol.Stream6Protocol
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.CommandLifecycleState
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.ExecutionTier
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.MsgType
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import com.freeremote.android.deskpilot.storage.EndpointStatus
import com.freeremote.android.deskpilot.storage.InMemoryDeskPilotStore
import com.freeremote.android.deskpilot.storage.OperationMode
import com.freeremote.android.deskpilot.storage.OrchestrationTask
import com.freeremote.android.deskpilot.storage.TaskStatus
import com.freeremote.android.deskpilot.storage.TaskStepPlan
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

class DeskPilotOrchestratorTest {

    private class FakeEndpointTransport(
        override val endpointId: String,
        private val alias: String,
        private val uiaNodeCount: Int = 2,
        private val simulatedLatencyMs: Long = 5L
    ) : DeskPilotTransport {
        override var isStream6Ready: Boolean = true
        override var isStream34Ready: Boolean = true
        val executedOperations = CopyOnWriteArrayList<String>()
        var reconcileCalled = 0
        var visualFallbackCalled = 0

        override suspend fun queryCapabilities(): Result<Stream6ExchangeOutcome> {
            val pkt = makeRespPacket(MsgType.CAPABILITY_REGISTER, 1, JSONObject().put("hasLocalAi", false))
            return Result.success(Stream6ExchangeOutcome(pkt, 26, pkt.jsonPayload.length.toLong() + 24L, 2))
        }

        override suspend fun executeCommand(
            sessionId: String,
            taskId: String,
            commandId: String,
            operation: String,
            args: JSONObject,
            riskLevel: RiskLevel,
            approvedByUser: Boolean,
            preconditions: JSONObject?,
            timeoutMs: Long
        ): Result<Stream6ExchangeOutcome> {
            delay(simulatedLatencyMs)
            executedOperations.add("$commandId:$operation")

            val reqBytes = Stream6Protocol.buildCommandRequest(
                1, sessionId, taskId, commandId, operation, args, riskLevel, preconditions, timeoutMs
            ).size.toLong()

            val output = JSONObject()
            when (operation) {
                "fs.search" -> {
                    output.put("count", 1)
                    output.put("matches", JSONArray().put(JSONObject().apply {
                        put("name", "${alias}_report.md")
                        put("path", "C:\\Docs\\${alias}_report.md")
                        put("sizeBytes", 512)
                    }))
                }
                "doc.read_document" -> {
                    output.put("name", "${alias}_report.md")
                    output.put("content", "Status update from $alias: Q4 target met at 98%.")
                }
                "doc.export_pdf" -> {
                    output.put("path", "C:\\Docs\\Consolidated.pdf")
                    output.put("sizeBytes", 1420)
                    output.put("verified", true)
                }
                "fs.verify_file" -> {
                    output.put("path", args.optString("path", "C:\\Docs\\Consolidated.pdf"))
                    output.put("exists", true)
                    output.put("verified", true)
                    output.put("sizeBytes", 1420)
                }
                "uia.inspect_tree" -> {
                    output.put("nodeCount", uiaNodeCount)
                    output.put("stateVersion", 3L)
                }
                "sys.info" -> {
                    output.put("machineName", alias)
                    output.put("demoWorkspace", "C:\\Users\\Demo\\Documents\\DeskPilotDemo")
                }
                else -> {
                    output.put("machineName", alias)
                }
            }

            val respJson = JSONObject().apply {
                put("commandId", commandId)
                put("taskId", taskId)
                put("operation", operation)
                put("status", "SUCCEEDED")
                put("stateVersion", 3L)
                put("output", output)
            }
            val respPkt = makeRespPacket(MsgType.COMMAND_RESULT, 1, respJson)
            return Result.success(
                Stream6ExchangeOutcome(respPkt, reqBytes, respJson.toString().length.toLong() + 24L, simulatedLatencyMs)
            )
        }

        override suspend fun requestStateDelta(sinceVersion: Long): Result<Stream6ExchangeOutcome> {
            val pkt = makeRespPacket(
                MsgType.STATE_DELTA,
                1,
                JSONObject().put("stateVersion", 4L).put("nodeCount", uiaNodeCount)
            )
            return Result.success(Stream6ExchangeOutcome(pkt, 40, 80, 2))
        }

        override suspend fun requestVisualFallback(commandId: String, args: JSONObject): Result<Stream6ExchangeOutcome> {
            visualFallbackCalled++
            val pkt = makeRespPacket(
                MsgType.VISUAL_FALLBACK_RESP,
                1,
                JSONObject().put("commandId", commandId).put("success", true)
                    .put("data", JSONObject().put("width", 320).put("height", 180).put("imageBase64", ""))
            )
            return Result.success(Stream6ExchangeOutcome(pkt, 60, 420, 12))
        }

        override suspend fun reconcile(sessionId: String): Result<Stream6ExchangeOutcome> {
            reconcileCalled++
            val pkt = makeRespPacket(
                MsgType.RECONCILE_RESP,
                1,
                JSONObject().put("sessionId", sessionId).put("stateVersion", 4L).put("commands", JSONArray())
            )
            return Result.success(Stream6ExchangeOutcome(pkt, 45, 95, 3))
        }

        override suspend fun cancelCommand(commandId: String, reason: String): Result<Boolean> = Result.success(true)
        override suspend fun pingHeartbeat(): Result<Long> = Result.success(simulatedLatencyMs)
        override fun sendInput(packet: ByteArray): Boolean = true

        private fun makeRespPacket(type: MsgType, seq: Long, json: JSONObject): Stream6Protocol.DpcrPacket {
            val raw = Stream6Protocol.serializePacket(type, seq, 1, json)
            return Stream6Protocol.parsePacket(raw)!!
        }
    }

    @Test
    fun testStream6DpcrFramingAndRejections() {
        val pkt = Stream6Protocol.buildCommandRequest(
            sequence = 7,
            sessionId = "s1",
            taskId = "t1",
            commandId = "c1",
            operation = "fs.list",
            args = JSONObject().put("path", "C:/Docs"),
            riskLevel = RiskLevel.LOW
        )
        assertTrue("Compact command packet expected <= 200B, was ${pkt.size}", pkt.size <= 200)
        val parsed = Stream6Protocol.parsePacket(pkt)
        assertNotNull(parsed)
        assertEquals(MsgType.COMMAND_REQUEST, parsed!!.header.msgType)
        assertEquals(7L, parsed.header.sequence)

        val badMagic = pkt.copyOf().apply { this[0] = 'X'.code.toByte() }
        assertNull(Stream6Protocol.parsePacket(badMagic))

        val truncated = pkt.copyOfRange(0, pkt.size - 1)
        assertNull(Stream6Protocol.parsePacket(truncated))
    }

    @Test
    fun testPlanPolicyValidatorBlocksShellPathsAndCycles() {
        val shellPlan = PlannedWorkflow(
            "TEST",
            listOf(
                PlannedStepDraft(
                    "s1", "Shell", "ep1", "PC", "app.launch_allowlisted",
                    JSONObject().put("app", "powershell.exe"), emptyList(), RiskLevel.LOW, ExecutionTier.TIER1_NATIVE, "x"
                )
            ),
            0L
        )
        assertTrue(PlanPolicyValidator.validate(shellPlan).isFailure)

        val tokenLeakPlan = PlannedWorkflow(
            "TEST",
            listOf(
                PlannedStepDraft(
                    "s1", "ReadToken", "ep1", "PC", "fs.read_text",
                    JSONObject().put("path", "C:\\Users\\x\\AppData\\Local\\FreeRemote\\ipc_deskpilot.token"),
                    emptyList(), RiskLevel.LOW, ExecutionTier.TIER1_NATIVE, "x"
                )
            ),
            0L
        )
        assertTrue(PlanPolicyValidator.validate(tokenLeakPlan).isFailure)

        val cyclicPlan = PlannedWorkflow(
            "TEST",
            listOf(
                PlannedStepDraft("a", "A", "ep1", "PC", "sys.info", JSONObject(), listOf("b"), RiskLevel.LOW, ExecutionTier.TIER1_NATIVE, "x"),
                PlannedStepDraft("b", "B", "ep1", "PC", "sys.info", JSONObject(), listOf("a"), RiskLevel.LOW, ExecutionTier.TIER1_NATIVE, "x")
            ),
            0L
        )
        assertTrue(PlanPolicyValidator.validate(cyclicPlan).isFailure)
    }

    @Test
    fun testMultiComputerParallelDocumentCompareExportAndVerify() = runBlocking {
        val store = InMemoryDeskPilotStore()
        val epA = ComputerEndpointRecord("ep-A", "Workstation-A", "connA", EndpointStatus.ONLINE, latencyMs = 8)
        val epB = ComputerEndpointRecord("ep-B", "Laptop-B", "connB", EndpointStatus.ONLINE, latencyMs = 15)
        store.upsertEndpoint(epA)
        store.upsertEndpoint(epB)

        val trA = FakeEndpointTransport("ep-A", "Workstation-A")
        val trB = FakeEndpointTransport("ep-B", "Laptop-B")
        val transports = mapOf("ep-A" to trA, "ep-B" to trB)

        val orchestrator = DeskPilotOrchestrator(
            store = store,
            llmProvider = DeterministicTaskPlanner(),
            endpointListProvider = { listOf(epA, epB) },
            transportLookup = { transports[it] },
            onLog = {}
        )

        val planned = orchestrator.planAndExecute(
            "Find the latest project documents across my connected computers, compare them, and export a consolidated PDF report."
        ).getOrThrow()

        // Approve any pending risk gate prompt (export_pdf with overwrite=true)
        val approverJob = launch {
            while (orchestrator.tasks.value.firstOrNull { it.taskId == planned.taskId }?.status !in
                listOf(TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)
            ) {
                orchestrator.pendingApproval.value?.let { prompt ->
                    orchestrator.approvePendingStep(prompt.commandId, true, "Unit test approved")
                }
                delay(15)
            }
        }

        val finalTask = orchestrator.awaitTaskCompletion(planned.taskId)!!
        approverJob.cancel()

        assertEquals(TaskStatus.COMPLETED, finalTask.status)
        assertTrue(trA.executedOperations.any { it.endsWith("fs.search") })
        assertTrue(trB.executedOperations.any { it.endsWith("fs.search") })
        assertTrue(trA.executedOperations.any { it.endsWith("doc.export_pdf") })
        assertTrue(trA.executedOperations.any { it.endsWith("fs.verify_file") })
        assertTrue(finalTask.totalStream6Bytes > 0)
        assertTrue(store.getAllApprovals().isNotEmpty())
    }

    @Test
    fun testStartupCrashRecoveryAndHybridResumeReconciliation() = runBlocking {
        val store = InMemoryDeskPilotStore()
        val epA = ComputerEndpointRecord("ep-A", "PC-A", "connA", EndpointStatus.ONLINE)
        val trA = FakeEndpointTransport("ep-A", "PC-A")

        // Simulate task interrupted mid-execution before Android app restart
        store.saveTask(
            OrchestrationTask(
                taskId = "task-interrupted",
                sessionId = "sess-old",
                requestText = "Generate report",
                plannerSource = "LOCAL_DETERMINISTIC",
                status = TaskStatus.RUNNING,
                steps = listOf(
                    TaskStepPlan(
                        stepId = "s1",
                        title = "Write PDF",
                        targetAlias = "PC-A",
                        targetEndpointId = "ep-A",
                        operation = "doc.export_pdf",
                        argsJson = "{}",
                        commandId = "cmd-lost",
                        lifecycleState = CommandLifecycleState.EXECUTING
                    )
                )
            )
        )

        val orchestrator = DeskPilotOrchestrator(
            store = store,
            llmProvider = DeterministicTaskPlanner(),
            endpointListProvider = { listOf(epA) },
            transportLookup = { trA },
            onLog = {}
        )

        val reconstructed = store.getTask("task-interrupted")!!
        assertEquals(TaskStatus.RECONCILIATION_REQUIRED, reconstructed.status)
        assertEquals(CommandLifecycleState.UNKNOWN_OUTCOME, reconstructed.steps.first().lifecycleState)

        // Hybrid Pause & Reconcile check
        orchestrator.pauseForManualTakeover("task-interrupted")
        assertEquals(OperationMode.HYBRID, orchestrator.operationMode.value)
        val resumed = orchestrator.resumeFromHybridTakeover("task-interrupted").getOrThrow()
        assertEquals(1, trA.reconcileCalled)
        assertEquals(TaskStatus.RECONCILIATION_REQUIRED, resumed.status)
    }

    @Test
    fun testAdaptiveVisualFallbackAndBenchmarkSuite() = runBlocking {
        val store = InMemoryDeskPilotStore()
        val ep = ComputerEndpointRecord("ep-A", "PC-A", "connA", EndpointStatus.ONLINE)
        val tr = FakeEndpointTransport("ep-A", "PC-A", uiaNodeCount = 0)
        val orch = DeskPilotOrchestrator(
            store = store,
            llmProvider = DeterministicTaskPlanner(),
            endpointListProvider = { listOf(ep) },
            transportLookup = { tr },
            onLog = {}
        )

        val task = orch.planAndExecute("Inspect window controls on my computer").getOrThrow()
        val completed = orch.awaitTaskCompletion(task.taskId)!!
        assertEquals(TaskStatus.COMPLETED, completed.status)
        assertEquals(1, tr.visualFallbackCalled)
        assertEquals(1, completed.visualFallbackCount)

        val bm = BenchmarkRunner(store).runLiveSuite(listOf(tr), runs = 3).getOrThrow()
        assertEquals(3, bm.runsCount)
        assertEquals(0, bm.duplicateSideEffects)
        assertTrue(bm.stream6MedianBytes < bm.stream3BaselineBytes)
        assertTrue(bm.bandwidthReductionPct > 90.0)
        assertFalse(store.getBenchmarks().isEmpty())
    }

    @Test
    fun testDemoWorkspaceWorkflowListReadPdfExportVerifyAndByteSeparation() = runBlocking {
        val store = InMemoryDeskPilotStore()
        val ep = ComputerEndpointRecord("ep-A", "Main-PC", "connA", EndpointStatus.ONLINE, latencyMs = 6)
        val tr = FakeEndpointTransport("ep-A", "Main-PC")
        val orch = DeskPilotOrchestrator(
            store = store,
            llmProvider = DeterministicTaskPlanner(),
            endpointListProvider = { listOf(ep) },
            transportLookup = { tr },
            onLog = {}
        )

        val task = orch.planAndExecute(
            "Inspect the DeskPilot demo workspace, list the available project documents, read the selected files, produce a consolidated summary, export it as a PDF and independently verify the resulting PDF."
        ).getOrThrow()

        val approver = launch {
            while (orch.tasks.value.firstOrNull { it.taskId == task.taskId }?.status !in
                listOf(TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)
            ) {
                orch.pendingApproval.value?.let { p -> orch.approvePendingStep(p.commandId, true, "Approved demo export") }
                delay(15)
            }
        }
        val completed = orch.awaitTaskCompletion(task.taskId)!!
        approver.cancel()

        assertEquals(TaskStatus.COMPLETED, completed.status)
        assertTrue(tr.executedOperations.any { it.endsWith("sys.info") })
        assertTrue(tr.executedOperations.any { it.endsWith("fs.list") })
        assertTrue(tr.executedOperations.any { it.endsWith("fs.search") })
        assertTrue(tr.executedOperations.any { it.endsWith("doc.read_document") })
        assertTrue(tr.executedOperations.any { it.endsWith("doc.export_pdf") })
        assertTrue(tr.executedOperations.any { it.endsWith("fs.verify_file") })
        assertTrue(completed.totalAppPayloadBytes > 0)
        assertTrue(completed.totalStream6Bytes > completed.totalAppPayloadBytes)
    }
}
