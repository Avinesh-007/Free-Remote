package com.freeremote.android.deskpilot.protocol

import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

object Stream6Protocol {
    const val PROTOCOL_VERSION: Int = 1
    const val HEADER_SIZE: Int = 24
    const val MAX_PAYLOAD_SIZE: Int = 2 * 1024 * 1024 // 2 MiB
    const val MAX_COMMAND_REQUEST_PAYLOAD_SIZE: Int = 65_536 // 64 KiB
    const val MAX_PACKET_SIZE: Int = HEADER_SIZE + MAX_PAYLOAD_SIZE

    val MAGIC: ByteArray = byteArrayOf('D'.code.toByte(), 'P'.code.toByte(), 'C'.code.toByte(), 'R'.code.toByte())
    const val STREAM6_BEACON: String = "FR_STREAM6_READY"

    enum class MsgType(val code: Int) {
        CAPABILITY_QUERY(1),
        CAPABILITY_REGISTER(2),
        COMMAND_REQUEST(3),
        COMMAND_ACK(4),
        COMMAND_RESULT(5),
        COMMAND_CANCEL(6),
        STATE_SNAPSHOT_REQ(7),
        STATE_DELTA(8),
        VISUAL_FALLBACK_REQ(9),
        VISUAL_FALLBACK_RESP(10),
        RECONCILE_REQ(11),
        RECONCILE_RESP(12),
        HEARTBEAT_PING(13),
        HEARTBEAT_PONG(14),
        ERROR(15);

        companion object {
            fun fromCode(code: Int): MsgType? = entries.firstOrNull { it.code == code }
        }
    }

    enum class RiskLevel {
        LOW,
        MEDIUM,
        HIGH
    }

    enum class ExecutionTier {
        TIER1_NATIVE,
        TIER2_UIA,
        TIER3_VISUAL
    }

    enum class CommandLifecycleState {
        CREATED,
        VALIDATED,
        APPROVAL_REQUIRED,
        APPROVED,
        SENT,
        ACKNOWLEDGED,
        EXECUTING,
        SUCCEEDED,
        FAILED,
        UNKNOWN_OUTCOME,
        RECONCILIATION_REQUIRED,
        CANCELLED
    }

    data class DpcrHeader(
        val version: Int,
        val msgType: MsgType,
        val flags: Int,
        val reserved: Int,
        val sequence: Long,
        val sessionTag: Int,
        val payloadLength: Int
    )

    data class DpcrPacket(
        val header: DpcrHeader,
        val jsonPayload: String,
        val json: JSONObject
    )

    fun parseHeader(buffer: ByteArray): DpcrHeader? {
        if (buffer.size < HEADER_SIZE) return null
        if (buffer[0] != MAGIC[0] || buffer[1] != MAGIC[1] || buffer[2] != MAGIC[2] || buffer[3] != MAGIC[3]) {
            return null
        }
        val version = buffer[4].toInt() and 0xFF
        if (version != PROTOCOL_VERSION) return null

        val msgType = MsgType.fromCode(buffer[5].toInt() and 0xFF) ?: return null
        val flags = buffer[6].toInt() and 0xFF
        if (flags != 0) return null

        val reserved = buffer[7].toInt() and 0xFF
        if (reserved != 0) return null

        val bb = ByteBuffer.wrap(buffer, 8, 16).order(ByteOrder.LITTLE_ENDIAN)
        val sequence = bb.long
        if (sequence < 0L) return null
        val sessionTag = bb.int
        val payloadLenLong = bb.int.toLong() and 0xFFFFFFFFL
        if (payloadLenLong > MAX_PAYLOAD_SIZE.toLong()) return null

        return DpcrHeader(
            version = version,
            msgType = msgType,
            flags = flags,
            reserved = reserved,
            sequence = sequence,
            sessionTag = sessionTag,
            payloadLength = payloadLenLong.toInt()
        )
    }

    fun parsePacket(packet: ByteArray): DpcrPacket? {
        val header = parseHeader(packet) ?: return null
        if (packet.size != HEADER_SIZE + header.payloadLength) return null

        if (header.msgType == MsgType.COMMAND_REQUEST && header.payloadLength > MAX_COMMAND_REQUEST_PAYLOAD_SIZE) {
            return null
        }

        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val payloadStr = decoder.decode(
                ByteBuffer.wrap(packet, HEADER_SIZE, header.payloadLength)
            ).toString()
            val trimmed = payloadStr.trimStart()
            if (!trimmed.startsWith("{")) return null
            val jsonObj = JSONObject(payloadStr)
            DpcrPacket(header, payloadStr, jsonObj)
        } catch (_: CharacterCodingException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    fun serializePacket(
        msgType: MsgType,
        sequence: Long,
        sessionTag: Int = 0,
        jsonPayload: JSONObject
    ): ByteArray {
        require(sequence >= 1L) { "Sequence must be >= 1" }
        val payloadStr = jsonPayload.toString()
        val payloadBytes = payloadStr.toByteArray(Charsets.UTF_8)
        require(payloadBytes.size <= MAX_PAYLOAD_SIZE) { "Payload exceeds $MAX_PAYLOAD_SIZE bytes" }
        if (msgType == MsgType.COMMAND_REQUEST) {
            require(payloadBytes.size <= MAX_COMMAND_REQUEST_PAYLOAD_SIZE) {
                "CommandRequest payload exceeds $MAX_COMMAND_REQUEST_PAYLOAD_SIZE bytes"
            }
        }

        val packet = ByteArray(HEADER_SIZE + payloadBytes.size)
        MAGIC.copyInto(packet, 0)
        packet[4] = PROTOCOL_VERSION.toByte()
        packet[5] = msgType.code.toByte()
        packet[6] = 0
        packet[7] = 0
        val bb = ByteBuffer.wrap(packet, 8, 16).order(ByteOrder.LITTLE_ENDIAN)
        bb.putLong(sequence)
        bb.putInt(sessionTag)
        bb.putInt(payloadBytes.size)
        payloadBytes.copyInto(packet, HEADER_SIZE)
        return packet
    }

    fun buildCommandRequest(
        sequence: Long,
        sessionId: String,
        taskId: String,
        commandId: String,
        operation: String,
        args: JSONObject,
        riskLevel: RiskLevel,
        preconditions: JSONObject? = null,
        timeoutMs: Long = 15_000L
    ): ByteArray {
        val body = JSONObject().apply {
            put("v", PROTOCOL_VERSION)
            put("sid", sessionId)
            put("tid", taskId)
            put("cid", commandId)
            put("seq", sequence)
            put("op", operation)
            put("args", args)
            put("risk", riskLevel.name)
            put("timeoutMs", timeoutMs)
            if (preconditions != null && preconditions.length() > 0) {
                put("pre", preconditions)
            }
        }
        return serializePacket(MsgType.COMMAND_REQUEST, sequence, 0, body)
    }
}
