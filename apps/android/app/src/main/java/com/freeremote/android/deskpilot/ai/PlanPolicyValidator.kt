package com.freeremote.android.deskpilot.ai

import com.freeremote.android.deskpilot.protocol.Stream6Protocol.RiskLevel

/**
 * Validates all planner outputs (external LLM or local deterministic) against an explicit
 * allowlist before creating executable tasks. Prevents arbitrary shell injection, path
 * traversal, cyclic DAGs, and underestimated risk levels.
 */
object PlanPolicyValidator {

    private val ALLOWED_OPERATIONS = mapOf(
        "fs.list" to RiskLevel.LOW,
        "fs.search" to RiskLevel.LOW,
        "fs.stat" to RiskLevel.LOW,
        "fs.read_text" to RiskLevel.LOW,
        "doc.read_document" to RiskLevel.LOW,
        "fs.verify_file" to RiskLevel.LOW,
        "sys.info" to RiskLevel.LOW,
        "clipboard.get" to RiskLevel.LOW,
        "uia.inspect_tree" to RiskLevel.LOW,
        "visual.capture_region" to RiskLevel.LOW,
        "fs.write_text" to RiskLevel.MEDIUM,
        "doc.export_pdf" to RiskLevel.MEDIUM,
        "clipboard.set" to RiskLevel.MEDIUM,
        "app.launch_allowlisted" to RiskLevel.MEDIUM,
        "uia.invoke" to RiskLevel.MEDIUM,
        "uia.set_value" to RiskLevel.MEDIUM,
        "uia.select_item" to RiskLevel.MEDIUM,
        "visual.click" to RiskLevel.MEDIUM,
        "visual.type_text" to RiskLevel.MEDIUM
    )

    private val BLOCKED_PATH_FRAGMENTS = listOf(
        "\\windows\\", "/windows/", "\\system32", "/system32", "\\appdata\\local\\freeremote",
        "ipc_capture_input.token", "ipc_file_transfer.token", "ipc_deskpilot.token",
        "host_identity.dpapi", "authorized_peers.dpapi", ".."
    )

    fun validate(workflow: PlannedWorkflow): Result<PlannedWorkflow> {
        if (workflow.steps.isEmpty()) {
            return Result.failure(IllegalArgumentException("Plan contains zero steps."))
        }
        if (workflow.steps.size > 24) {
            return Result.failure(IllegalArgumentException("Plan exceeds maximum 24 steps."))
        }

        val stepIds = workflow.steps.map { it.stepId }.toSet()
        if (stepIds.size != workflow.steps.size) {
            return Result.failure(IllegalArgumentException("Duplicate stepId detected in plan."))
        }

        val normalizedSteps = mutableListOf<PlannedStepDraft>()
        for (step in workflow.steps) {
            val minRisk = ALLOWED_OPERATIONS[step.operation]
                ?: return Result.failure(SecurityException("Operation '${step.operation}' is rejected by DeskPilot policy allowlist."))

            val argsRaw = step.args.toString().lowercase()
            for (frag in BLOCKED_PATH_FRAGMENTS) {
                if (argsRaw.contains(frag)) {
                    return Result.failure(SecurityException("Arguments for '${step.stepId}' contain blocked path/token pattern '$frag'."))
                }
            }

            if (step.operation == "app.launch_allowlisted") {
                val app = step.args.optString("app", "").lowercase()
                if (app.contains("powershell") || app.contains("cmd") || app.contains("bash") || app.contains("wscript")) {
                    return Result.failure(SecurityException("Arbitrary shell execution ('$app') blocked by DeskPilot policy."))
                }
            }

            for (dep in step.dependsOnStepIds) {
                if (!stepIds.contains(dep) || dep == step.stepId) {
                    return Result.failure(IllegalArgumentException("Invalid dependency '$dep' on step '${step.stepId}'."))
                }
            }

            // Escalate risk conservatively if overwrite=true or caller marked HIGH
            val overwrite = step.args.optBoolean("overwrite", false)
            val effectiveRisk = when {
                step.riskLevel == RiskLevel.HIGH -> RiskLevel.HIGH
                overwrite && (step.operation == "fs.write_text" || step.operation == "doc.export_pdf") -> RiskLevel.HIGH
                minRisk.ordinal > step.riskLevel.ordinal -> minRisk
                else -> step.riskLevel
            }

            normalizedSteps.add(step.copy(riskLevel = effectiveRisk))
        }

        if (hasCycle(normalizedSteps)) {
            return Result.failure(IllegalArgumentException("Plan dependency graph contains a cycle."))
        }

        return Result.success(workflow.copy(steps = normalizedSteps))
    }

    private fun hasCycle(steps: List<PlannedStepDraft>): Boolean {
        val depsMap = steps.associate { it.stepId to it.dependsOnStepIds }
        val state = mutableMapOf<String, Int>() // 0=unvisited, 1=visiting, 2=done

        fun dfs(id: String): Boolean {
            when (state[id]) {
                1 -> return true
                2 -> return false
            }
            state[id] = 1
            for (d in depsMap[id].orEmpty()) {
                if (dfs(d)) return true
            }
            state[id] = 2
            return false
        }

        return steps.any { dfs(it.stepId) }
    }
}
