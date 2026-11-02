package com.freeremote.android

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicLong

/**
 * FreeRemote Input Protocol (FRIN) Definitions and Binary Serializer for Android.
 * Header length is exactly 25 bytes.
 * All multi-byte numeric fields are encoded in Little-Endian.
 *
 * Packet Layout:
 *   Offset  Size  Type    Endianness  Field          Description
 *   0..3    4B    ASCII   -           Magic          "FRIN" (0x46, 0x52, 0x49, 0x4E)
 *   4..11   8B    UInt64  Little      Sequence       Monotonic sequence number
 *   12..19  8B    UInt64  Little      TimestampMs    Sender Unix epoch timestamp in ms
 *   20      1B    UInt8   -           EventType      Event type ID (1..5)
 *   21..24  4B    UInt32  Little      PayloadLength  Payload byte count (2..4B)
 *   25..N   Var   Bytes   Little      Payload        Event-specific payload
 */
object InputProtocol {
    const val HEADER_SIZE = 25
    const val MAX_PACKET_SIZE = 64
    val MAGIC = byteArrayOf('F'.code.toByte(), 'R'.code.toByte(), 'I'.code.toByte(), 'N'.code.toByte())

    val STREAM4_BEACON = "FR_STREAM4_READY".toByteArray(Charsets.US_ASCII)

    object EventType {
        const val MOUSE_MOVE_ABSOLUTE: Byte = 1
        const val MOUSE_MOVE_RELATIVE: Byte = 2
        const val MOUSE_BUTTON: Byte = 3
        const val KEYBOARD_CHAR: Byte = 4
        const val KEYBOARD_KEY: Byte = 5
    }

    object MouseButton {
        const val LEFT: Byte = 1
        const val RIGHT: Byte = 2
        const val MIDDLE: Byte = 3
    }

    object ButtonState {
        const val DOWN: Byte = 1
        const val UP: Byte = 2
        const val CLICK: Byte = 3
    }

    object VirtualKey {
        const val VK_BACK: Byte = 0x08
        const val VK_TAB: Byte = 0x09
        const val VK_RETURN: Byte = 0x0D
        const val VK_ESCAPE: Byte = 0x1B
        const val VK_SPACE: Byte = 0x20
        const val VK_LEFT: Byte = 0x25
        const val VK_UP: Byte = 0x26
        const val VK_RIGHT: Byte = 0x27
        const val VK_DOWN: Byte = 0x28

        fun isAllowed(vk: Byte): Boolean = when (vk) {
            VK_BACK, VK_TAB, VK_RETURN, VK_ESCAPE, VK_SPACE,
            VK_LEFT, VK_UP, VK_RIGHT, VK_DOWN -> true
            else -> false
        }
    }

    private val sequenceCounter = AtomicLong(1L)

    fun resetSequence(initial: Long = 1L) {
        sequenceCounter.set(initial)
    }

    fun nextSequence(): Long = sequenceCounter.getAndIncrement()

    fun createHeader(
        sequence: Long,
        timestampMs: Long,
        eventType: Byte,
        payloadLength: Int
    ): ByteArray {
        val buffer = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(sequence)
        buffer.putLong(timestampMs)
        buffer.put(eventType)
        buffer.putInt(payloadLength)
        return buffer.array()
    }

    fun createMouseMoveAbsolute(normX: Int, normY: Int): ByteArray {
        val clampedX = normX.coerceIn(0, 65535)
        val clampedY = normY.coerceIn(0, 65535)
        val seq = nextSequence()
        val ts = System.currentTimeMillis()

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 4).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(seq)
        buffer.putLong(ts)
        buffer.put(EventType.MOUSE_MOVE_ABSOLUTE)
        buffer.putInt(4)
        buffer.putShort(clampedX.toShort())
        buffer.putShort(clampedY.toShort())
        return buffer.array()
    }

    fun createMouseMoveRelative(deltaX: Int, deltaY: Int): ByteArray {
        val clampedX = deltaX.coerceIn(-2000, 2000)
        val clampedY = deltaY.coerceIn(-2000, 2000)
        val seq = nextSequence()
        val ts = System.currentTimeMillis()

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 4).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(seq)
        buffer.putLong(ts)
        buffer.put(EventType.MOUSE_MOVE_RELATIVE)
        buffer.putInt(4)
        buffer.putShort(clampedX.toShort())
        buffer.putShort(clampedY.toShort())
        return buffer.array()
    }

    fun createMouseButton(button: Byte, state: Byte): ByteArray {
        require(button in 1..3) { "Invalid mouse button: $button" }
        require(state in 1..3) { "Invalid button state: $state" }
        val seq = nextSequence()
        val ts = System.currentTimeMillis()

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 2).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(seq)
        buffer.putLong(ts)
        buffer.put(EventType.MOUSE_BUTTON)
        buffer.putInt(2)
        buffer.put(button)
        buffer.put(state)
        return buffer.array()
    }

    fun createKeyboardChar(char: Char): ByteArray {
        val seq = nextSequence()
        val ts = System.currentTimeMillis()

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 2).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(seq)
        buffer.putLong(ts)
        buffer.put(EventType.KEYBOARD_CHAR)
        buffer.putInt(2)
        buffer.putChar(char)
        return buffer.array()
    }

    fun createKeyboardKey(virtualKey: Byte, state: Byte): ByteArray {
        require(VirtualKey.isAllowed(virtualKey)) { "Disallowed virtual key: 0x%02X".format(virtualKey) }
        require(state in 1..3) { "Invalid key state: $state" }
        val seq = nextSequence()
        val ts = System.currentTimeMillis()

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 2).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(seq)
        buffer.putLong(ts)
        buffer.put(EventType.KEYBOARD_KEY)
        buffer.putInt(2)
        buffer.put(virtualKey)
        buffer.put(state)
        return buffer.array()
    }

    fun validatePacket(packet: ByteArray): Boolean {
        if (packet.size < HEADER_SIZE || packet.size > MAX_PACKET_SIZE) return false
        for (i in 0..3) {
            if (packet[i] != MAGIC[i]) return false
        }
        val buffer = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(20)
        val eventType = buffer.get()
        val payloadLen = buffer.int
        if (packet.size != HEADER_SIZE + payloadLen) return false
        val expectedLen = when (eventType) {
            EventType.MOUSE_MOVE_ABSOLUTE, EventType.MOUSE_MOVE_RELATIVE -> 4
            EventType.MOUSE_BUTTON, EventType.KEYBOARD_CHAR, EventType.KEYBOARD_KEY -> 2
            else -> return false
        }
        return payloadLen == expectedLen
    }
}

/**
 * Coordinate letterboxing calculation helper for ContentScale.Fit.
 */
object CoordinateMapper {
    data class DisplayBounds(
        val offsetX: Float,
        val offsetY: Float,
        val displayWidth: Float,
        val displayHeight: Float
    )

    fun calculateFitBounds(
        containerWidth: Float,
        containerHeight: Float,
        frameWidth: Int,
        frameHeight: Int
    ): DisplayBounds {
        if (containerWidth <= 0f || containerHeight <= 0f || frameWidth <= 0 || frameHeight <= 0) {
            return DisplayBounds(0f, 0f, containerWidth, containerHeight)
        }
        val scale = minOf(containerWidth / frameWidth.toFloat(), containerHeight / frameHeight.toFloat())
        val dispW = frameWidth * scale
        val dispH = frameHeight * scale
        val offX = (containerWidth - dispW) / 2f
        val offY = (containerHeight - dispH) / 2f
        return DisplayBounds(offX, offY, dispW, dispH)
    }

    fun toNormalized(
        touchX: Float,
        touchY: Float,
        bounds: DisplayBounds
    ): Pair<Int, Int> {
        val relX = (touchX - bounds.offsetX).coerceIn(0f, bounds.displayWidth)
        val relY = (touchY - bounds.offsetY).coerceIn(0f, bounds.displayHeight)

        val normX = if (bounds.displayWidth > 0f) {
            ((relX / bounds.displayWidth) * 65535f).toInt().coerceIn(0, 65535)
        } else 0

        val normY = if (bounds.displayHeight > 0f) {
            ((relY / bounds.displayHeight) * 65535f).toInt().coerceIn(0, 65535)
        } else 0

        return Pair(normX, normY)
    }
}
