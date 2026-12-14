package com.freeremote.android.deskpilot.ai

import com.freeremote.android.deskpilot.protocol.Stream6Protocol.ExecutionTier
import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel
import com.freeremote.android.deskpilot.security.LlmConfig
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

data class PlannedStepDraft(
    val stepId: String,
    val title: String,
    val targetEndpointId: String,
    val targetAlias: String,
    val operation: String,
    val args: JSONObject,
    val dependsOnStepIds: List<String>,
    val riskLevel: RiskLevel,
    val tierHint: ExecutionTier,
    val expectedOutcome: String
)

data class PlannedWorkflow(
    val plannerSource: String,
    val steps: List<PlannedStepDraft>,
    val inferenceBytes: Long
)

interface LlmProvider {
    val providerLabel: String
    val isExternalLlm: Boolean

    suspend fun generatePlan(
        request: String,
        endpoints: List<ComputerEndpointRecord>
    ): Result<PlannedWorkflow>

    suspend fun synthesizeReport(
        request: String,
        collectedDocuments: List<Pair<String, String>>
    ): Result<Pair<String, Long>>
}

/**
 * Modular external LLM HTTPS client (supports OpenAI-compatible Chat Completions & Gemini generateContent).
 * Enforces timeouts, validates structured JSON plan outputs, and never hardcodes credentials.
 */
class OpenAiCompatibleLlmProvider(
    private val configProvider: () -> LlmConfig,
    private val fallbackPlanner: LlmProvider = DeterministicTaskPlanner()
) : LlmProvider {

    override val providerLabel: String
        get() {
            val cfg = configProvider()
            return if (cfg.hasApiKey) "${cfg.providerType} (${cfg.modelName})" else fallbackPlanner.providerLabel
        }

    override val isExternalLlm: Boolean
        get() = configProvider().hasApiKey

    override suspend fun generatePlan(
        request: String,
        endpoints: List<ComputerEndpointRecord>
    ): Result<PlannedWorkflow> = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        if (!cfg.hasApiKey) {
            return@withContext fallbackPlanner.generatePlan(request, endpoints)
        }

        try {
            val endpointDesc = JSONArray().apply {
                endpoints.forEach { ep ->
                    put(JSONObject().apply {
                        put("endpointId", ep.endpointId)
                        put("alias", ep.alias)
                        put("status", ep.status.name)
                        put("latencyMs", ep.latencyMs)
                    })
                }
            }

            val systemPrompt = """
                You are the central DeskPilot AI Orchestrator running ONLY on Android.
                Convert the user request into a compact JSON object matching:
                {"steps":[{"stepId":"s1","title":"...","targetEndpointId":"...","operation":"fs.search|fs.list|doc.read_document|fs.write_text|doc.export_pdf|fs.verify_file|sys.info|uia.inspect_tree|uia.invoke|visual.capture_region|app.launch_allowlisted|clipboard.get","args":{...},"dependsOn":[],"risk":"LOW|MEDIUM|HIGH","tier":"TIER1_NATIVE|TIER2_UIA|TIER3_VISUAL","expectedOutcome":"..."}]}
                Never emit arbitrary shell commands. Use parallel independent steps across available endpoints. Return ONLY valid JSON.
            """.trimIndent()
            val userPrompt = "User request: $request\nAvailable computers: $endpointDesc"

            val (rawText, wireBytes) = callLlmHttp(cfg, systemPrompt, userPrompt)
            val cleanedJson = extractJsonObjectString(rawText)
            val root = JSONObject(cleanedJson)
            val arr = root.getJSONArray("steps")
            val aliasById = endpoints.associateBy({ it.endpointId }, { it.alias })
            val primary = endpoints.first()

            val drafts = mutableListOf<PlannedStepDraft>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val eid = obj.optString("targetEndpointId", primary.endpointId)
                    .ifBlank { primary.endpointId }
                val depsJson = obj.optJSONArray("dependsOn") ?: JSONArray()
                val deps = List(depsJson.length()) { depsJson.getString(it) }
                val risk = runCatching { RiskLevel.valueOf(obj.optString("risk", "MEDIUM")) }
                    .getOrDefault(RiskLevel.MEDIUM)
                val tier = runCatching { ExecutionTier.valueOf(obj.optString("tier", "TIER1_NATIVE")) }
                    .getOrDefault(ExecutionTier.TIER1_NATIVE)

                drafts.add(
                    PlannedStepDraft(
                        stepId = obj.optString("stepId", "step_${i + 1}"),
                        title = obj.optString("title", obj.optString("operation")),
                        targetEndpointId = eid,
                        targetAlias = aliasById[eid] ?: eid.take(8),
                        operation = obj.getString("operation"),
                        args = obj.optJSONObject("args") ?: JSONObject(),
                        dependsOnStepIds = deps,
                        riskLevel = risk,
                        tierHint = tier,
                        expectedOutcome = obj.optString("expectedOutcome", "Operation completes cleanly")
                    )
                )
            }

            Result.success(PlannedWorkflow("EXTERNAL_LLM:${cfg.modelName}", drafts, wireBytes))
        } catch (e: Exception) {
            Result.failure(IllegalStateException("External LLM plan failed: ${e.message}", e))
        }
    }

    override suspend fun synthesizeReport(
        request: String,
        collectedDocuments: List<Pair<String, String>>
    ): Result<Pair<String, Long>> = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        if (!cfg.hasApiKey) {
            return@withContext fallbackPlanner.synthesizeReport(request, collectedDocuments)
        }

        try {
            val docsBuilder = StringBuilder()
            collectedDocuments.forEachIndexed { idx, (label, text) ->
                docsBuilder.append("=== Document ${idx + 1}: $label ===\n")
                docsBuilder.append(text.take(2500)).append("\n\n")
            }
            val (reply, wireBytes) = callLlmHttp(
                cfg,
                "Synthesize and compare the collected remote project documents concisely with clear findings and recommendations.",
                "Request: $request\n\n$docsBuilder"
            )
            Result.success(reply to wireBytes)
        } catch (_: Exception) {
            // Fall back cleanly to deterministic synthesis with honest failure note if LLM network errors mid-run
            val det = fallbackPlanner.synthesizeReport(request, collectedDocuments).getOrThrow()
            Result.success(("[External LLM unavailable; deterministic synthesis applied]\n\n" + det.first) to det.second)
        }
    }

    private fun callLlmHttp(cfg: LlmConfig, systemPrompt: String, userPrompt: String): Pair<String, Long> {
        val isGemini = cfg.providerType.equals("GEMINI", ignoreCase = true) ||
            cfg.baseUrl.contains("generativelanguage.googleapis.com", ignoreCase = true)

        val requestUrl = if (isGemini) {
            val sep = if (cfg.baseUrl.contains("?")) "&" else "?"
            "${cfg.baseUrl}${sep}key=${cfg.apiKey}"
        } else {
            cfg.baseUrl
        }

        val payloadObj = if (isGemini) {
            JSONObject().apply {
                put("contents", JSONArray().put(JSONObject().apply {
                    put("parts", JSONArray().put(JSONObject().apply {
                        put("text", "$systemPrompt\n\n$userPrompt")
                    }))
                }))
            }
        } else {
            JSONObject().apply {
                put("model", cfg.modelName)
                put("temperature", 0.1)
                put("messages", JSONArray().apply {
                    put(JSONObject().put("role", "system").put("content", systemPrompt))
                    put(JSONObject().put("role", "user").put("content", userPrompt))
                })
            }
        }

        val bodyStr = payloadObj.toString()
        val conn = (URL(requestUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 20_000
            readTimeout = 25_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            if (!isGemini) {
                setRequestProperty("Authorization", "Bearer ${cfg.apiKey}")
            }
        }

        try {
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(bodyStr) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respText = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from LLM provider")
            }

            val respJson = JSONObject(respText)
            val content = if (isGemini) {
                respJson.getJSONArray("candidates")
                    .getJSONObject(0)
                    .getJSONObject("content")
                    .getJSONArray("parts")
                    .getJSONObject(0)
                    .getString("text")
            } else {
                respJson.getJSONArray("choices")
                    .getJSONObject(0)
                    .getJSONObject("message")
                    .getString("content")
            }
            val totalBytes = bodyStr.toByteArray(Charsets.UTF_8).size.toLong() +
                respText.toByteArray(Charsets.UTF_8).size.toLong()
            return content to totalBytes
        } finally {
            conn.disconnect()
        }
    }

    private fun extractJsonObjectString(raw: String): String {
        val start = raw.indexOf('{')
        val end = raw.lastIndexOf('}')
        if (start >= 0 && end > start) return raw.substring(start, end + 1)
        return raw.trim()
    }
}

/**
 * Honest offline/unconfigured deterministic task planner on Android.
 * Clearly reports LOCAL_DETERMINISTIC and never pretends to be a generative LLM.
 */
class DeterministicTaskPlanner : LlmProvider {
    override val providerLabel: String = "Local Deterministic Planner (No LLM API Key Configured)"
    override val isExternalLlm: Boolean = false

    override suspend fun generatePlan(
        request: String,
        endpoints: List<ComputerEndpointRecord>
    ): Result<PlannedWorkflow> {
        if (endpoints.isEmpty()) {
            return Result.failure(IllegalStateException("No Windows endpoints registered or online."))
        }

        val lower = request.lowercase()
        val primary = endpoints.minByOrNull { if (it.latencyMs >= 0) it.latencyMs else Long.MAX_VALUE }
            ?: endpoints.first()

        val drafts = mutableListOf<PlannedStepDraft>()

        // Detect document / workspace collection + compare + consolidated PDF report scenario
        val wantsPdfOrReport = lower.contains("pdf") || lower.contains("report") ||
            lower.contains("compar") || lower.contains("summar") || lower.contains("document") ||
            lower.contains("spreadsheet") || lower.contains("sheet") || lower.contains("workspace") ||
            lower.contains("demo")

        if (wantsPdfOrReport) {
            val useDemoWorkspace = lower.contains("workspace") || lower.contains("demo")
            val sysIds = mutableListOf<String>()
            val listIds = mutableListOf<String>()
            val searchIds = mutableListOf<String>()

            // Step 1: Discover capabilities & exact permitted workspace path from endpoints in parallel
            endpoints.forEachIndexed { idx, ep ->
                val sysId = "sys_${idx + 1}"
                sysIds.add(sysId)
                drafts.add(
                    PlannedStepDraft(
                        stepId = sysId,
                        title = "Inspect environment & demo workspace on ${ep.alias}",
                        targetEndpointId = ep.endpointId,
                        targetAlias = ep.alias,
                        operation = "sys.info",
                        args = JSONObject(),
                        dependsOnStepIds = emptyList(),
                        riskLevel = RiskLevel.LOW,
                        tierHint = ExecutionTier.TIER1_NATIVE,
                        expectedOutcome = "Receive ${ep.alias} telemetry and permitted DeskPilot workspace path"
                    )
                )
            }

            // Step 2: List demo workspace directory explicitly if workspace/demo requested
            if (useDemoWorkspace) {
                val lid = "list_ws_1"
                listIds.add(lid)
                drafts.add(
                    PlannedStepDraft(
                        stepId = lid,
                        title = "List files in DeskPilot demo workspace on ${primary.alias}",
                        targetEndpointId = primary.endpointId,
                        targetAlias = primary.alias,
                        operation = "fs.list",
                        args = JSONObject().put("path", "__DEMO_WORKSPACE__").put("limit", 25),
                        dependsOnStepIds = sysIds,
                        riskLevel = RiskLevel.LOW,
                        tierHint = ExecutionTier.TIER1_NATIVE,
                        expectedOutcome = "Directory listing of permitted demo workspace"
                    )
                )
            }

            // Parallel search & document read across ALL connected endpoints
            endpoints.forEachIndexed { idx, ep ->
                val sid = "search_${idx + 1}"
                searchIds.add(sid)
                val deps = if (useDemoWorkspace && ep.endpointId == primary.endpointId) listIds else sysIds
                drafts.add(
                    PlannedStepDraft(
                        stepId = sid,
                        title = "Discover & read documents on ${ep.alias}",
                        targetEndpointId = ep.endpointId,
                        targetAlias = ep.alias,
                        operation = "fs.search",
                        args = JSONObject().apply {
                            if (useDemoWorkspace) put("root", "__DEMO_WORKSPACE__")
                            put("query", "")
                            put("limit", 5)
                        },
                        dependsOnStepIds = deps,
                        riskLevel = RiskLevel.LOW,
                        tierHint = ExecutionTier.TIER1_NATIVE,
                        expectedOutcome = "Non-empty list of permitted documents on ${ep.alias}"
                    )
                )
            }

            // Export consolidated PDF inside dedicated demo workspace when targeted
            val exportPath = if (useDemoWorkspace) {
                "__DEMO_WORKSPACE__\\DeskPilot_Consolidated_Report_${System.currentTimeMillis() / 1000}.pdf"
            } else {
                "DeskPilot_Consolidated_Report_${System.currentTimeMillis() / 1000}.pdf"
            }

            drafts.add(
                PlannedStepDraft(
                    stepId = "export_pdf",
                    title = "Export consolidated PDF on ${primary.alias}",
                    targetEndpointId = primary.endpointId,
                    targetAlias = primary.alias,
                    operation = "doc.export_pdf",
                    args = JSONObject().apply {
                        put("path", exportPath)
                        put("title", "DeskPilot Consolidated Report")
                        put("content", "__SYNTHESIZED_FROM_COLLECTED__")
                        put("overwrite", true)
                    },
                    dependsOnStepIds = searchIds,
                    riskLevel = RiskLevel.MEDIUM,
                    tierHint = ExecutionTier.TIER1_NATIVE,
                    expectedOutcome = "Consolidated PDF created in permitted workspace on ${primary.alias}"
                )
            )
            drafts.add(
                PlannedStepDraft(
                    stepId = "verify_pdf",
                    title = "Independently verify exported PDF",
                    targetEndpointId = primary.endpointId,
                    targetAlias = primary.alias,
                    operation = "fs.verify_file",
                    args = JSONObject().apply {
                        put("path", "__FROM_STEP__:export_pdf:path")
                        put("minBytes", 150)
                    },
                    dependsOnStepIds = listOf("export_pdf"),
                    riskLevel = RiskLevel.LOW,
                    tierHint = ExecutionTier.TIER1_NATIVE,
                    expectedOutcome = "PDF exists, size >= 150 bytes, valid %PDF header and %%EOF"
                )
            )
        } else if (lower.contains("window") || lower.contains("ui") || lower.contains("screen") || lower.contains("app")) {
            drafts.add(
                PlannedStepDraft(
                    stepId = "inspect_uia",
                    title = "Inspect accessible desktop windows on ${primary.alias}",
                    targetEndpointId = primary.endpointId,
                    targetAlias = primary.alias,
                    operation = "uia.inspect_tree",
                    args = JSONObject().put("sinceVersion", primary.desktopStateVersion),
                    dependsOnStepIds = emptyList(),
                    riskLevel = RiskLevel.LOW,
                    tierHint = ExecutionTier.TIER2_UIA,
                    expectedOutcome = "Compact semantic snapshot or delta received"
                )
            )
        } else {
            endpoints.forEachIndexed { idx, ep ->
                drafts.add(
                    PlannedStepDraft(
                        stepId = "sys_${idx + 1}",
                        title = "Inspect system status & roots on ${ep.alias}",
                        targetEndpointId = ep.endpointId,
                        targetAlias = ep.alias,
                        operation = "sys.info",
                        args = JSONObject(),
                        dependsOnStepIds = emptyList(),
                        riskLevel = RiskLevel.LOW,
                        tierHint = ExecutionTier.TIER1_NATIVE,
                        expectedOutcome = "Host telemetry and permitted folders verified"
                    )
                )
            }
        }

        return Result.success(PlannedWorkflow("LOCAL_DETERMINISTIC", drafts, 0L))
    }

    override suspend fun synthesizeReport(
        request: String,
        collectedDocuments: List<Pair<String, String>>
    ): Result<Pair<String, Long>> {
        val sb = StringBuilder()
        sb.append("DeskPilot Deterministic Document Consolidation\n")
        sb.append("Request: ").append(request).append("\n")
        sb.append("Sources Analyzed: ").append(collectedDocuments.size).append("\n\n")
        collectedDocuments.forEachIndexed { idx, (sourceLabel, excerpt) ->
            sb.append("${idx + 1}. $sourceLabel\n")
            val lines = excerpt.lines().filter { it.isNotBlank() }.take(8)
            if (lines.isEmpty()) {
                sb.append("   (No readable text extracted)\n")
            } else {
                lines.forEach { sb.append("   - ").append(it.take(160)).append("\n") }
            }
            sb.append("\n")
        }
        return Result.success(sb.toString() to 0L)
    }
}
