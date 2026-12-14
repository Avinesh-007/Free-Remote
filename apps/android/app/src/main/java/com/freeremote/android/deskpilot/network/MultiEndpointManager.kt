package com.freeremote.android.deskpilot.network

import android.graphics.Bitmap
import com.freeremote.android.FrameMetrics
import com.freeremote.android.IrohClient
import com.freeremote.android.deskpilot.storage.ComputerEndpointRecord
import com.freeremote.android.deskpilot.storage.DeskPilotStore
import com.freeremote.android.deskpilot.storage.EndpointStatus
import com.freeremote.android.deskpilot.storage.ExecutionHistoryEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/**
 * Coordinates simultaneous authenticated sessions to multiple registered Windows endpoints.
 * Persists registered computers via DeskPilotStore and tracks online status, latency,
 * capabilities, and active Stream 3/4/5/6 telemetry.
 */
class MultiEndpointManager(
    private val store: DeskPilotStore,
    private val onLog: (String) -> Unit
) {
    private val sessions = ConcurrentHashMap<String, EndpointSession>()
    private val _endpoints = MutableStateFlow(store.getAllEndpoints())
    val endpoints: StateFlow<List<ComputerEndpointRecord>> = _endpoints.asStateFlow()

    private val _activeManualEndpointId = MutableStateFlow<String?>(null)
    val activeManualEndpointId: StateFlow<String?> = _activeManualEndpointId.asStateFlow()

    private val _latestFrame = MutableStateFlow<Pair<Bitmap, FrameMetrics>?>(null)
    val latestFrame: StateFlow<Pair<Bitmap, FrameMetrics>?> = _latestFrame.asStateFlow()

    fun registerEndpoint(alias: String, connectionString: String): Result<ComputerEndpointRecord> {
        return runCatching {
            val (_, hostId) = IrohClient.parseHostAddress(connectionString)
            val cleanAlias = alias.trim().ifBlank { "Computer-${hostId.take(6)}" }
            val record = ComputerEndpointRecord(
                endpointId = hostId,
                alias = cleanAlias,
                connectionString = connectionString.trim(),
                status = EndpointStatus.OFFLINE,
                lastSeenMs = System.currentTimeMillis()
            )
            store.upsertEndpoint(record)
            store.appendHistory(ExecutionHistoryEvent(taskId = "-", endpointId = hostId, category = "PAIRING", message = "Registered endpoint '$cleanAlias' ($hostId)"))
            refreshFromStore()
            record
        }
    }

    fun renameEndpoint(endpointId: String, newAlias: String) {
        val current = _endpoints.value.firstOrNull { it.endpointId == endpointId } ?: return
        val updated = current.copy(alias = newAlias.trim().ifBlank { current.alias })
        store.upsertEndpoint(updated)
        updateInState(updated)
    }

    fun revokeAndRemoveEndpoint(endpointId: String) {
        sessions.remove(endpointId)?.disconnect()
        store.deleteEndpoint(endpointId)
        store.appendHistory(ExecutionHistoryEvent(taskId = "-", endpointId = endpointId, category = "SECURITY", message = "Revoked and removed endpoint"))
        if (_activeManualEndpointId.value == endpointId) {
            _activeManualEndpointId.value = null
        }
        refreshFromStore()
    }

    fun connectEndpoint(endpointId: String) {
        val record = _endpoints.value.firstOrNull { it.endpointId == endpointId } ?: return
        sessions[endpointId]?.disconnect()
        updateInState(record.copy(status = EndpointStatus.CONNECTING, transportPath = "Connecting..."))

        val session = EndpointSession(
            endpointId = endpointId,
            alias = record.alias,
            connectionString = record.connectionString,
            onStatusUpdate = { msg -> onLog(msg) },
            onFrameReceived = { bmp, metrics ->
                if (_activeManualEndpointId.value == null || _activeManualEndpointId.value == endpointId) {
                    _activeManualEndpointId.value = endpointId
                    _latestFrame.value = bmp to metrics
                }
            },
            onTelemetryChanged = { path, rtt, online, s6Ready, s34Ready, capJson ->
                val cur = _endpoints.value.firstOrNull { it.endpointId == endpointId } ?: return@EndpointSession
                var machine = cur.machineName
                var os = cur.osVersion
                var caps = cur.capabilitiesJson
                var roots = cur.allowedRootsJson
                var demoWs = cur.demoWorkspace
                var remoteAllowed = cur.remoteInputAllowed
                var stateVer = cur.desktopStateVersion
                if (!capJson.isNullOrBlank()) {
                    runCatching {
                        val obj = JSONObject(capJson)
                        machine = obj.optString("machineName", machine)
                        os = obj.optString("osVersion", os)
                        caps = obj.optJSONArray("capabilities")?.toString() ?: caps
                        roots = obj.optJSONArray("allowedRoots")?.toString() ?: roots
                        demoWs = obj.optString("demoWorkspace", demoWs)
                        remoteAllowed = obj.optBoolean("remoteInputAllowed", remoteAllowed)
                        stateVer = obj.optLong("stateVersion", stateVer)
                    }
                }
                val updated = cur.copy(
                    status = if (online) EndpointStatus.ONLINE else EndpointStatus.OFFLINE,
                    transportPath = path,
                    latencyMs = rtt,
                    lastSeenMs = if (online) System.currentTimeMillis() else cur.lastSeenMs,
                    machineName = machine,
                    osVersion = os,
                    capabilitiesJson = caps,
                    allowedRootsJson = roots,
                    demoWorkspace = demoWs,
                    remoteInputAllowed = remoteAllowed,
                    desktopStateVersion = stateVer
                )
                store.upsertEndpoint(updated)
                updateInState(updated)
            }
        )
        sessions[endpointId] = session
        if (_activeManualEndpointId.value == null) {
            _activeManualEndpointId.value = endpointId
        }
        session.start()
    }

    fun disconnectEndpoint(endpointId: String) {
        sessions.remove(endpointId)?.disconnect()
        val cur = _endpoints.value.firstOrNull { it.endpointId == endpointId } ?: return
        updateInState(cur.copy(status = EndpointStatus.OFFLINE, transportPath = "Disconnected"))
    }

    fun selectManualEndpoint(endpointId: String) {
        _activeManualEndpointId.value = endpointId
    }

    fun getTransport(endpointId: String): DeskPilotTransport? = sessions[endpointId]
    fun getSession(endpointId: String): EndpointSession? = sessions[endpointId]

    fun getOnlineEndpoints(): List<ComputerEndpointRecord> =
        _endpoints.value.filter { it.status == EndpointStatus.ONLINE }

    fun sendManualInput(packet: ByteArray): Boolean {
        val targetId = _activeManualEndpointId.value ?: return false
        return sessions[targetId]?.sendInput(packet) == true
    }

    private fun refreshFromStore() {
        val liveById = _endpoints.value.associateBy { it.endpointId }
        _endpoints.value = store.getAllEndpoints().map { stored ->
            val live = liveById[stored.endpointId]
            if (live != null && sessions.containsKey(stored.endpointId)) {
                stored.copy(status = live.status, transportPath = live.transportPath, latencyMs = live.latencyMs)
            } else stored
        }
    }

    private fun updateInState(updated: ComputerEndpointRecord) {
        _endpoints.value = _endpoints.value.map { if (it.endpointId == updated.endpointId) updated else it }
    }
}
