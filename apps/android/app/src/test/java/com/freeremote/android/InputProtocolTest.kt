package com.freeremote.android

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class InputProtocolTest {

    @Before
    fun setUp() {
        InputProtocol.resetSequence(1L)
    }

    @Test
    fun testHeaderLayoutAndLittleEndian() {
        val seq = 123456789L
        val ts = 1600000000000L
        val eventType = InputProtocol.EventType.MOUSE_MOVE_ABSOLUTE
        val payloadLen = 4

        val header = InputProtocol.createHeader(seq, ts, eventType, payloadLen)
        assertEquals(InputProtocol.HEADER_SIZE, header.size)

        // Validate Magic "FRIN"
        assertEquals('F'.code.toByte(), header[0])
        assertEquals('R'.code.toByte(), header[1])
        assertEquals('I'.code.toByte(), header[2])
        assertEquals('N'.code.toByte(), header[3])

        // Parse Little-Endian
        val buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(4)
        assertEquals(seq, buf.long)
        assertEquals(ts, buf.long)
        assertEquals(eventType, buf.get())
        assertEquals(payloadLen, buf.int)
    }

    @Test
    fun testMouseMoveAbsoluteSerialization() {
        val normX = 32768
        val normY = 16384
        val packet = InputProtocol.createMouseMoveAbsolute(normX, normY)

        assertEquals(InputProtocol.HEADER_SIZE + 4, packet.size)
        assertTrue(InputProtocol.validatePacket(packet))

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(20)
        assertEquals(InputProtocol.EventType.MOUSE_MOVE_ABSOLUTE, buf.get())
        assertEquals(4, buf.int)
        assertEquals(normX.toShort(), buf.short)
        assertEquals(normY.toShort(), buf.short)
    }

    @Test
    fun testMouseMoveAbsoluteClamping() {
        val packetUnder = InputProtocol.createMouseMoveAbsolute(-100, 70000)
        val buf = ByteBuffer.wrap(packetUnder).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(25)
        val clampedX = buf.short.toInt() and 0xFFFF
        val clampedY = buf.short.toInt() and 0xFFFF
        assertEquals(0, clampedX)
        assertEquals(65535, clampedY)
    }

    @Test
    fun testMouseMoveRelativeSerialization() {
        val deltaX = -150
        val deltaY = 300
        val packet = InputProtocol.createMouseMoveRelative(deltaX, deltaY)

        assertEquals(InputProtocol.HEADER_SIZE + 4, packet.size)
        assertTrue(InputProtocol.validatePacket(packet))

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(20)
        assertEquals(InputProtocol.EventType.MOUSE_MOVE_RELATIVE, buf.get())
        assertEquals(4, buf.int)
        assertEquals(deltaX.toShort(), buf.short)
        assertEquals(deltaY.toShort(), buf.short)
    }

    @Test
    fun testMouseMoveRelativeClamping() {
        val packetOver = InputProtocol.createMouseMoveRelative(2500, -2500)
        val buf = ByteBuffer.wrap(packetOver).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(25)
        assertEquals(2000.toShort(), buf.short)
        assertEquals((-2000).toShort(), buf.short)
    }

    @Test
    fun testMouseButtonSerialization() {
        val packet = InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.CLICK)

        assertEquals(InputProtocol.HEADER_SIZE + 2, packet.size)
        assertTrue(InputProtocol.validatePacket(packet))

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(20)
        assertEquals(InputProtocol.EventType.MOUSE_BUTTON, buf.get())
        assertEquals(2, buf.int)
        assertEquals(InputProtocol.MouseButton.LEFT, buf.get())
        assertEquals(InputProtocol.ButtonState.CLICK, buf.get())
    }

    @Test(expected = IllegalArgumentException::class)
    fun testMouseButtonInvalidButtonRejection() {
        InputProtocol.createMouseButton(4.toByte(), InputProtocol.ButtonState.DOWN)
    }

    @Test(expected = IllegalArgumentException::class)
    fun testMouseButtonInvalidStateRejection() {
        InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, 0.toByte())
    }

    @Test
    fun testKeyboardCharSerialization() {
        val testChar = 'Z'
        val packet = InputProtocol.createKeyboardChar(testChar)

        assertEquals(InputProtocol.HEADER_SIZE + 2, packet.size)
        assertTrue(InputProtocol.validatePacket(packet))

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(20)
        assertEquals(InputProtocol.EventType.KEYBOARD_CHAR, buf.get())
        assertEquals(2, buf.int)
        assertEquals(testChar, buf.char)
    }

    @Test
    fun testKeyboardKeyWhitelist() {
        val allowedKeys = listOf(
            InputProtocol.VirtualKey.VK_BACK,
            InputProtocol.VirtualKey.VK_TAB,
            InputProtocol.VirtualKey.VK_RETURN,
            InputProtocol.VirtualKey.VK_ESCAPE,
            InputProtocol.VirtualKey.VK_SPACE,
            InputProtocol.VirtualKey.VK_LEFT,
            InputProtocol.VirtualKey.VK_UP,
            InputProtocol.VirtualKey.VK_RIGHT,
            InputProtocol.VirtualKey.VK_DOWN
        )

        for (vk in allowedKeys) {
            val packet = InputProtocol.createKeyboardKey(vk, InputProtocol.ButtonState.CLICK)
            assertTrue(InputProtocol.validatePacket(packet))
            val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
            buf.position(25)
            assertEquals(vk, buf.get())
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun testKeyboardKeyDisallowedKeyRejection() {
        // Disallowed Windows key (0x5B)
        InputProtocol.createKeyboardKey(0x5B.toByte(), InputProtocol.ButtonState.DOWN)
    }

    @Test
    fun testSequenceMonotonicity() {
        InputProtocol.resetSequence(100L)
        val p1 = InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.DOWN)
        val p2 = InputProtocol.createMouseButton(InputProtocol.MouseButton.LEFT, InputProtocol.ButtonState.UP)

        val seq1 = ByteBuffer.wrap(p1).order(ByteOrder.LITTLE_ENDIAN).getLong(4)
        val seq2 = ByteBuffer.wrap(p2).order(ByteOrder.LITTLE_ENDIAN).getLong(4)

        assertEquals(100L, seq1)
        assertEquals(101L, seq2)
        assertTrue(seq2 > seq1)
    }

    @Test
    fun testMaxPacketSizeLimit() {
        val p1 = InputProtocol.createMouseMoveAbsolute(1000, 2000)
        val p2 = InputProtocol.createMouseMoveRelative(50, -50)
        val p3 = InputProtocol.createMouseButton(1, 1)
        val p4 = InputProtocol.createKeyboardChar('A')
        val p5 = InputProtocol.createKeyboardKey(InputProtocol.VirtualKey.VK_RETURN, 1)

        assertTrue(p1.size <= InputProtocol.MAX_PACKET_SIZE)
        assertTrue(p2.size <= InputProtocol.MAX_PACKET_SIZE)
        assertTrue(p3.size <= InputProtocol.MAX_PACKET_SIZE)
        assertTrue(p4.size <= InputProtocol.MAX_PACKET_SIZE)
        assertTrue(p5.size <= InputProtocol.MAX_PACKET_SIZE)
    }

    @Test
    fun testStream4ReadyBeacon() {
        assertEquals(16, InputProtocol.STREAM4_BEACON.size)
        assertEquals("FR_STREAM4_READY", String(InputProtocol.STREAM4_BEACON, Charsets.US_ASCII))
    }

    @Test
    fun testCoordinateMapperLetterboxPillarbox() {
        // Container 1000 x 500 (2:1 wider than 16:9) -> Pillarboxed horizontally
        val bounds = CoordinateMapper.calculateFitBounds(1000f, 500f, 1920, 1080)

        // Height fits exactly: 500
        assertEquals(500f, bounds.displayHeight, 0.1f)
        // Width should be 500 * (16/9) = 888.88
        val expectedW = 500f * (1920f / 1080f)
        assertEquals(expectedW, bounds.displayWidth, 0.1f)
        assertEquals((1000f - expectedW) / 2f, bounds.offsetX, 0.1f)
        assertEquals(0f, bounds.offsetY, 0.1f)

        // Center touch should map to ~32767
        val center = CoordinateMapper.toNormalized(500f, 250f, bounds)
        assertEquals(32767.0, center.first.toDouble(), 50.0)
        assertEquals(32767.0, center.second.toDouble(), 50.0)

        // Left black bar touch (X=10) should clamp to 0
        val leftBar = CoordinateMapper.toNormalized(10f, 250f, bounds)
        assertEquals(0, leftBar.first)

        // Right black bar touch (X=990) should clamp to 65535
        val rightBar = CoordinateMapper.toNormalized(990f, 250f, bounds)
        assertEquals(65535, rightBar.first)
    }

    @Test
    fun testCoordinateMapperLetterboxBars() {
        // Container 500 x 1000 (1:2 taller than 16:9 portrait) -> Letterboxed vertically
        val bounds = CoordinateMapper.calculateFitBounds(500f, 1000f, 1920, 1080)

        // Width fits exactly: 500
        assertEquals(500f, bounds.displayWidth, 0.1f)
        // Height should be 500 / (16/9) = 281.25
        val expectedH = 500f * (1080f / 1920f)
        assertEquals(expectedH, bounds.displayHeight, 0.1f)
        assertEquals(0f, bounds.offsetX, 0.1f)
        assertEquals((1000f - expectedH) / 2f, bounds.offsetY, 0.1f)

        // Top black bar touch (Y=50) should clamp to 0
        val topBar = CoordinateMapper.toNormalized(250f, 50f, bounds)
        assertEquals(0, topBar.second)

        // Bottom black bar touch (Y=950) should clamp to 65535
        val bottomBar = CoordinateMapper.toNormalized(250f, 950f, bounds)
        assertEquals(65535, bottomBar.second)
    }
}
