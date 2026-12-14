package com.freeremote.android.deskpilot.network

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import com.freeremote.android.ALPN_POC
import com.freeremote.android.CONNECT_TIMEOUT_MS
import com.freeremote.android.FileTransferProtocol
import com.freeremote.android.FrameMetrics
import com.freeremote.android.InputProtocol
import com.freeremote.android.IrohClient
import com.freeremote.android.STREAM_TIMEOUT_MS
import com.freeremote.android.deskpilot.protocol.Stream6Protocol
import computer.iroh.Connection
import computer.iroh.Endpoint
import computer.iroh.EndpointOptions
import computer.iroh.presetN0
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class Stream6ExchangeOutcome(
    val packet: Stream6Protocol.DpcrPacket,
    val wireBytesSent: Long,
    val wireBytesReceived: Long,
    val roundTripMs: Long,
    val appPayloadSentBytes: Long = (wireBytesSent - Stream6Protocol.HEADER_SIZE).coerceAtLeast(0L),
    val appPayloadReceivedBytes: Long = (wireBytesReceived - Stream6Protocol.HEADER_SIZE).coerceAtLeast(0L),
    val framingBytes: Long = (Stream6Protocol.HEADER_SIZE * 2L)
) {
    val totalAppPayloadBytes: Long get() = appPayloadSentBytes + appPayloadReceivedBytes
}

interface DeskPilotTransport {
    val endpointId: String
    val isStream6Ready: Boolean
    val isStream34Ready: Boolean

    suspend fun queryCapabilities(): Result<Stream6ExchangeOutcome>
    suspend fun executeCommand(
        sessionId: String,
        taskId: String,
        commandId: String,
        operation: String,
        args: JSONObject,
        riskLevel: Stream6Protocol.RiskLevel,
        approvedByUser: Boolean,
        preconditions: JSONObject? = null,
        timeoutMs: Long = 15_000L
    ): Result<Stream6ExchangeOutcome>

    suspend fun requestStateDelta(sinceVersion: Long): Result<Stream6ExchangeOutcome>
    suspend fun requestVisualFallback(commandId: String, args: JSONObject): Result<Stream6ExchangeOutcome>
    suspend fun reconcile(sessionId: String): Result<Stream6ExchangeOutcome>
    suspend fun cancelCommand(commandId: String, reason: String): Result<Boolean>
    suspend fun pingHeartbeat(): Result<Long>
    fun sendInput(packet: ByteArray): Boolean
}

/**
 * Manages one live authenticated QUIC session to a single Windows endpoint across Streams 1..6.
 * Streams 3, 4, 5, and 6 are dispatched concurrently by their 16-byte ready beacons so
 * Stream 6 autonomous commands operate even when visual screen frames (Stream 3) are idle.
 */
class EndpointSession(
    override val endpointId: String,
    val alias: String,
    private val connectionString: String,
    private val onStatusUpdate: (String) -> Unit,
    private val onFrameReceived: (Bitmap, FrameMetrics) -> Unit,
    private val onTelemetryChanged: (transportPath: String, rttMs: Long, online: Boolean, s6Ready: Boolean, s34Ready: Boolean, capJson: String?) -> Unit
) : DeskPilotTransport {

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val s6Seq = AtomicLong(1L)
    private val s6WriteMutex = Mutex()
    private val pendingByCommandId = ConcurrentHashMap<String, CompletableDeferred<Pair<Stream6Protocol.DpcrPacket, Long>>>()
    private val pendingTypedQueue = ConcurrentHashMap<Stream6Protocol.MsgType, Channel<Pair<Stream6Protocol.DpcrPacket, Long>>>()

    private var endpoint: Endpoint? = null
    private var connection: Connection? = null
    private var mainJob: Job? = null
    private var inputChannel: Channel<ByteArray>? = null
    private var s5SendChannel: Channel<ByteArray>? = null
    private var s6Send: computer.iroh.SendStream? = null

    @Volatile override var isStream6Ready: Boolean = false
        private set
    @Volatile override var isStream34Ready: Boolean = false
        private set

    fun start(sharedEndpoint: Endpoint? = null) {
        if (mainJob?.isActive == true) return
        mainJob = scope.launch {
            runSessionLoop(sharedEndpoint)
        }
    }

    private suspend fun runSessionLoop(sharedEndpoint: Endpoint?) {
        var ownedEndpoint: Endpoint? = null
        try {
            val (targetAddr, expectedHostId) = IrohClient.parseHostAddress(connectionString)
            val ep = sharedEndpoint ?: run {
                val options = EndpointOptions().apply {
                    preset = presetN0()
                    alpns = listOf(ALPN_POC)
                }
                Endpoint.bind(options).also { ownedEndpoint = it }
            }
            endpoint = ep

            val localId = ep.id().toString()
            onStatusUpdate("[$alias] Dialing Windows endpoint $expectedHostId...")
            val conn = withTimeout(CONNECT_TIMEOUT_MS) { ep.connect(targetAddr, ALPN_POC) }
            connection = conn

            val verifiedHostId = conn.remoteId().toString()
            if (verifiedHostId != expectedHostId) {
                throw SecurityException("EndpointId mismatch: expected $expectedHostId got $verifiedHostId")
            }

            // Stream 1 & Stream 2 mutual probe
            val bi1 = withTimeout(STREAM_TIMEOUT_MS) { conn.openBi() }
            bi1.send().writeAll("DeskPilot::ClientPing [$localId]".toByteArray(Charsets.UTF_8))
            bi1.send().finish()
            withTimeout(STREAM_TIMEOUT_MS) { bi1.recv().readToEnd(4096u) }

            val bi2 = withTimeout(STREAM_TIMEOUT_MS) { conn.acceptBi() }
            withTimeout(STREAM_TIMEOUT_MS) { bi2.recv().readToEnd(4096u) }
            bi2.send().writeAll("DeskPilot::ClientAck [$localId]".toByteArray(Charsets.UTF_8))
            bi2.send().finish()

            val pathInfo = inspectPath(conn)
            onTelemetryChanged(pathInfo.first, pathInfo.second, true, false, false, null)
            onStatusUpdate("[$alias] Authenticated QUIC handshake complete ($verifiedHostId).")

            val streamJobs = mutableListOf<Job>()
            // Host opens Stream 3, Stream 4, Stream 5, Stream 6 sequentially; accept concurrently by beacon
            for (i in 0 until 4) {
                val bi = try {
                    withTimeout(STREAM_TIMEOUT_MS) { conn.acceptBi() }
                } catch (_: Exception) {
                    break
                }
                val recv = bi.recv()
                val beaconBytes = recv.readExact(16u)
                val beacon = String(beaconBytes, Charsets.US_ASCII)
                when (beacon) {
                    "FR_STREAM3_READY" -> {
                        streamJobs += scope.launch { runStream3Loop(recv) }
                    }
                    "FR_STREAM4_READY" -> {
                        val ch = Channel<ByteArray>(128)
                        inputChannel = ch
                        isStream34Ready = true
                        onTelemetryChanged(pathInfo.first, pathInfo.second, true, isStream6Ready, true, null)
                        streamJobs += scope.launch { runStream4Loop(bi.send(), ch) }
                    }
                    "FR_STREAM5_READY" -> {
                        val ch5 = Channel<ByteArray>(64)
                        s5SendChannel = ch5
                        streamJobs += scope.launch { runStream5Loop(bi.send(), recv, ch5) }
                    }
                    Stream6Protocol.STREAM6_BEACON -> {
                        s6Send = bi.send()
                        isStream6Ready = true
                        onTelemetryChanged(pathInfo.first, pathInfo.second, true, true, isStream34Ready, null)
                        onStatusUpdate("[$alias] Stream 6 (DeskPilot Command/Result) online!")
                        streamJobs += scope.launch { runStream6ReadLoop(recv) }
                        // Query endpoint capabilities immediately on Stream 6 startup
                        scope.launch {
                            queryCapabilities().onSuccess { res ->
                                onTelemetryChanged(
                                    pathInfo.first,
                                    pathInfo.second,
                                    true,
                                    true,
                                    isStream34Ready,
                                    res.packet.jsonPayload
                                )
                            }
                        }
                    }
                }
            }

            // Keep supervising until disconnected
            while (scope.isActive && connection != null && streamJobs.any { it.isActive }) {
                delay(1500)
                if (isStream6Ready) {
                    pingHeartbeat().onSuccess { rtt ->
                        val p = inspectPath(conn)
                        onTelemetryChanged(p.first, rtt, true, isStream6Ready, isStream34Ready, null)
                    }
                }
            }
        } catch (e: Exception) {
            onStatusUpdate("[$alias] Connection error: ${e.message}")
        } finally {
            isStream6Ready = false
            isStream34Ready = false
            inputChannel?.close()
            s5SendChannel?.close()
            try { connection?.close(0L, "Session closed".toByteArray(Charsets.UTF_8)) } catch (_: Exception) {}
            try { ownedEndpoint?.close() } catch (_: Exception) {}
            connection = null
            s6Send = null
            pendingByCommandId.values.forEach { it.completeExceptionally(IllegalStateException("Disconnected")) }
            pendingByCommandId.clear()
            onTelemetryChanged("Disconnected", -1L, false, false, false, null)
        }
    }

    private suspend fun runStream3Loop(recv: computer.iroh.RecvStream) {
        var framesThisSec = 0
        var bytesThisSec = 0L
        var lastMetricTime = System.currentTimeMillis()
        var currentFps = 0.0
        var currentKbps = 0.0

        while (scope.isActive) {
            val header = try { recv.readExact(29u) } catch (_: Exception) { break }
            if (header.size < 29 ||
                header[0] != 'F'.code.toByte() || header[1] != 'R'.code.toByte() ||
                header[2] != 'F'.code.toByte() || header[3] != 'R'.code.toByte()
            ) break

            val bb = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN).apply { position(4) }
            val seq = bb.long
            val tsMs = bb.long
            val w = bb.short.toInt() and 0xFFFF
            val h = bb.short.toInt() and 0xFFFF
            bb.get() // codec
            val payloadLen = bb.int
            if (payloadLen <= 0 || payloadLen > 2 * 1024 * 1024) break

            val payload = try { recv.readExact(payloadLen.toUInt()) } catch (_: Exception) { break }
            if (payload.size < payloadLen) continue
            val bmp = BitmapFactory.decodeByteArray(payload, 0, payload.size)
            val now = System.currentTimeMillis()
            framesThisSec++
            bytesThisSec += 29L + payloadLen
            val elapsed = now - lastMetricTime
            if (elapsed >= 1000L) {
                currentFps = (framesThisSec * 1000.0) / elapsed
                currentKbps = (bytesThisSec * 8.0) / 1024.0 / (elapsed / 1000.0)
                framesThisSec = 0
                bytesThisSec = 0L
                lastMetricTime = now
            }
            if (bmp != null) {
                onFrameReceived(
                    bmp,
                    FrameMetrics(
                        sequence = seq,
                        timestampMs = tsMs,
                        width = w,
                        height = h,
                        payloadSizeBytes = payloadLen,
                        latencyMs = (now - tsMs).coerceAtLeast(0L),
                        measuredFps = currentFps,
                        measuredBandwidthKbps = currentKbps
                    )
                )
            }
        }
    }

    private suspend fun runStream4Loop(send: computer.iroh.SendStream, ch: Channel<ByteArray>) {
        try {
            for (pkt in ch) {
                send.writeAll(pkt)
            }
        } catch (_: Exception) {
        } finally {
            try { send.finish() } catch (_: Exception) {}
        }
    }

    private suspend fun runStream5Loop(
        send: computer.iroh.SendStream,
        recv: computer.iroh.RecvStream,
        outbound: Channel<ByteArray>
    ) {
        val writer = scope.launch {
            try {
                for (pkt in outbound) send.writeAll(pkt)
            } catch (_: Exception) {
            }
        }
        try {
            val hdr = ByteArray(FileTransferProtocol.HEADER_SIZE)
            while (scope.isActive) {
                val readHdr = recv.readExact(FileTransferProtocol.HEADER_SIZE.toUInt())
                if (readHdr.size < FileTransferProtocol.HEADER_SIZE) break
                val parsed = FileTransferProtocol.parseHeader(readHdr) ?: break
                val body = if (parsed.payloadLength > 0) recv.readExact(parsed.payloadLength.toUInt()) else ByteArray(0)
                onStatusUpdate("[$alias] Stream 5 RX packet ${parsed.type} (${body.size}B)")
            }
        } catch (_: Exception) {
        } finally {
            writer.cancel()
        }
    }

    private suspend fun runStream6ReadLoop(recv: computer.iroh.RecvStream) {
        while (scope.isActive) {
            val hdrBytes = try { recv.readExact(Stream6Protocol.HEADER_SIZE.toUInt()) } catch (_: Exception) { break }
            if (hdrBytes.size < Stream6Protocol.HEADER_SIZE) break
            val hdr = Stream6Protocol.parseHeader(hdrBytes) ?: break
            val payloadBytes = if (hdr.payloadLength > 0) {
                try { recv.readExact(hdr.payloadLength.toUInt()) } catch (_: Exception) { break }
            } else ByteArray(0)
            if (payloadBytes.size != hdr.payloadLength) break

            val fullPacket = ByteArray(hdrBytes.size + payloadBytes.size)
            hdrBytes.copyInto(fullPacket, 0)
            payloadBytes.copyInto(fullPacket, hdrBytes.size)
            val parsed = Stream6Protocol.parsePacket(fullPacket) ?: continue
            val wireLen = fullPacket.size.toLong()

            val cid = parsed.json.optString("cid", parsed.json.optString("commandId", ""))
            if (cid.isNotBlank() &&
                (hdr.msgType == Stream6Protocol.MsgType.COMMAND_RESULT ||
                    hdr.msgType == Stream6Protocol.MsgType.VISUAL_FALLBACK_RESP ||
                    hdr.msgType == Stream6Protocol.MsgType.ERROR)
            ) {
                pendingByCommandId.remove(cid)?.complete(parsed to wireLen)
                continue
            }

            if (hdr.msgType == Stream6Protocol.MsgType.COMMAND_ACK && cid.isNotBlank()) {
                val status = parsed.json.optString("status", "")
                if (status == "CANCELLED" || status == "FAILED") {
                    pendingByCommandId.remove(cid)?.complete(parsed to wireLen)
                }
                continue
            }

            val ch = pendingTypedQueue.getOrPut(hdr.msgType) { Channel(Channel.UNLIMITED) }
            ch.trySend(parsed to wireLen)
        }
    }

    override suspend fun queryCapabilities(): Result<Stream6ExchangeOutcome> =
        sendTypedRequest(Stream6Protocol.MsgType.CAPABILITY_QUERY, Stream6Protocol.MsgType.CAPABILITY_REGISTER, JSONObject(), 8_000L)

    override suspend fun requestStateDelta(sinceVersion: Long): Result<Stream6ExchangeOutcome> =
        sendTypedRequest(
            Stream6Protocol.MsgType.STATE_SNAPSHOT_REQ,
            Stream6Protocol.MsgType.STATE_DELTA,
            JSONObject().put("sinceVersion", sinceVersion),
            10_000L
        )

    override suspend fun requestVisualFallback(commandId: String, args: JSONObject): Result<Stream6ExchangeOutcome> {
        val deferred = CompletableDeferred<Pair<Stream6Protocol.DpcrPacket, Long>>()
        pendingByCommandId[commandId] = deferred
        val body = JSONObject().put("cid", commandId).put("args", args)
        val start = System.currentTimeMillis()
        return sendRawAndAwaitDeferred(deferred, commandId, start, 15_000L) { seq ->
            Stream6Protocol.serializePacket(Stream6Protocol.MsgType.VISUAL_FALLBACK_REQ, seq, 0, body)
        }
    }

    override suspend fun reconcile(sessionId: String): Result<Stream6ExchangeOutcome> =
        sendTypedRequest(
            Stream6Protocol.MsgType.RECONCILE_REQ,
            Stream6Protocol.MsgType.RECONCILE_RESP,
            JSONObject().put("sessionId", sessionId),
            10_000L
        )

    override suspend fun cancelCommand(commandId: String, reason: String): Result<Boolean> {
        val send = s6Send ?: return Result.failure(IllegalStateException("Stream 6 offline"))
        return runCatching {
            s6WriteMutex.withLock {
                val pkt = Stream6Protocol.serializePacket(
                    Stream6Protocol.MsgType.COMMAND_CANCEL,
                    s6Seq.getAndIncrement(),
                    0,
                    JSONObject().put("cid", commandId).put("reason", reason)
                )
                send.writeAll(pkt)
            }
            true
        }
    }

    override suspend fun pingHeartbeat(): Result<Long> {
        val start = System.currentTimeMillis()
        val res = sendTypedRequest(
            Stream6Protocol.MsgType.HEARTBEAT_PING,
            Stream6Protocol.MsgType.HEARTBEAT_PONG,
            JSONObject().put("tsMs", start),
            4_000L
        )
        return res.map { System.currentTimeMillis() - start }
    }

    override suspend fun executeCommand(
        sessionId: String,
        taskId: String,
        commandId: String,
        operation: String,
        args: JSONObject,
        riskLevel: Stream6Protocol.RiskLevel,
        approvedByUser: Boolean,
        preconditions: JSONObject?,
        timeoutMs: Long
    ): Result<Stream6ExchangeOutcome> {
        val deferred = CompletableDeferred<Pair<Stream6Protocol.DpcrPacket, Long>>()
        pendingByCommandId[commandId] = deferred
        return sendRawAndAwaitDeferred(deferred, commandId, System.currentTimeMillis(), timeoutMs + 3000L) { seq ->
            val body = JSONObject().apply {
                put("v", Stream6Protocol.PROTOCOL_VERSION)
                put("sid", sessionId)
                put("tid", taskId)
                put("cid", commandId)
                put("seq", seq)
                put("op", operation)
                put("args", args)
                put("risk", riskLevel.name)
                put("approvedByUser", approvedByUser)
                put("timeoutMs", timeoutMs)
                if (preconditions != null && preconditions.length() > 0) put("pre", preconditions)
            }
            Stream6Protocol.serializePacket(Stream6Protocol.MsgType.COMMAND_REQUEST, seq, 0, body)
        }
    }

    private suspend fun sendRawAndAwaitDeferred(
        deferred: CompletableDeferred<Pair<Stream6Protocol.DpcrPacket, Long>>,
        commandId: String,
        startMs: Long,
        waitTimeoutMs: Long,
        packetBuilder: (seq: Long) -> ByteArray
    ): Result<Stream6ExchangeOutcome> {
        val send = s6Send ?: run {
            pendingByCommandId.remove(commandId)
            return Result.failure(IllegalStateException("Stream 6 offline"))
        }
        return try {
            val sentSize = s6WriteMutex.withLock {
                val pkt = packetBuilder(s6Seq.getAndIncrement())
                send.writeAll(pkt)
                pkt.size.toLong()
            }
            val (respPkt, rxBytes) = withTimeout(waitTimeoutMs) { deferred.await() }
            Result.success(
                Stream6ExchangeOutcome(
                    packet = respPkt,
                    wireBytesSent = sentSize,
                    wireBytesReceived = rxBytes,
                    roundTripMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
                )
            )
        } catch (e: Exception) {
            pendingByCommandId.remove(commandId)
            Result.failure(e)
        }
    }

    private suspend fun sendTypedRequest(
        reqType: Stream6Protocol.MsgType,
        expectedRespType: Stream6Protocol.MsgType,
        body: JSONObject,
        timeoutMs: Long
    ): Result<Stream6ExchangeOutcome> {
        val send = s6Send ?: return Result.failure(IllegalStateException("Stream 6 offline"))
        val ch = pendingTypedQueue.getOrPut(expectedRespType) { Channel(Channel.UNLIMITED) }
        val start = System.currentTimeMillis()
        return try {
            val sentSize = s6WriteMutex.withLock {
                val pkt = Stream6Protocol.serializePacket(reqType, s6Seq.getAndIncrement(), 0, body)
                send.writeAll(pkt)
                pkt.size.toLong()
            }
            val (respPkt, rxBytes) = withTimeout(timeoutMs) { ch.receive() }
            Result.success(
                Stream6ExchangeOutcome(
                    packet = respPkt,
                    wireBytesSent = sentSize,
                    wireBytesReceived = rxBytes,
                    roundTripMs = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun uploadFileViaStream5(fileName: String, content: ByteArray): Result<Long> {
        val ch5 = s5SendChannel ?: return Result.failure(IllegalStateException("Stream 5 not ready"))
        return runCatching {
            val tid = FileTransferProtocol.generateTransferId()
            val sha = MessageDigest.getInstance("SHA-256").digest(content)
            val offer = FileTransferProtocol.serializeOffer(
                transferId = tid,
                direction = FileTransferProtocol.TransferDirection.CLIENT_TO_HOST,
                fileName = fileName,
                fileSize = content.size.toLong(),
                sha256 = sha
            )
            ch5.send(offer)
            var totalSent = offer.size.toLong()
            var offset = 0L
            var chunkIdx = 0
            while (offset < content.size) {
                val len = minOf(FileTransferProtocol.MAX_CHUNK_DATA_SIZE, content.size - offset.toInt())
                val slice = content.copyOfRange(offset.toInt(), offset.toInt() + len)
                val dataPkt = FileTransferProtocol.serializeData(tid, chunkIdx, offset, slice)
                ch5.send(dataPkt)
                totalSent += dataPkt.size
                offset += len
                chunkIdx++
            }
            val eof = FileTransferProtocol.serializeEof(tid, chunkIdx, sha)
            ch5.send(eof)
            totalSent + eof.size
        }
    }

    override fun sendInput(packet: ByteArray): Boolean {
        val ch = inputChannel ?: return false
        if (!isStream34Ready) return false
        return ch.trySend(packet).isSuccess
    }

    fun disconnect() {
        mainJob?.cancel()
        isStream6Ready = false
        isStream34Ready = false
        inputChannel?.close()
        s5SendChannel?.close()
        try { connection?.close(0L, "User disconnected".toByteArray(Charsets.UTF_8)) } catch (_: Exception) {}
        connection = null
    }

    private fun inspectPath(conn: Connection): Pair<String, Long> {
        return try {
            val paths = conn.paths()
            val chosen = paths.firstOrNull { it.isSelected } ?: paths.firstOrNull()
            if (chosen != null) {
                val kind = when {
                    chosen.isIp -> "Direct P2P (UDP)"
                    chosen.isRelay -> "Relay Fallback (DERP)"
                    else -> "Negotiating"
                }
                "$kind -> ${chosen.remoteAddr}" to chosen.rttMs.toLong()
            } else {
                "Path probing..." to -1L
            }
        } catch (e: Exception) {
            "Path check: ${e.message}" to -1L
        }
    }
}
