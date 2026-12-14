package com.freeremote.android

import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class FileTransferProtocolTest {

    @Test
    fun testSharedConstants() {
        assertEquals(27, FileTransferProtocol.HEADER_SIZE)
        assertEquals(16, FileTransferProtocol.CHUNK_METADATA_SIZE)
        assertEquals(65536, FileTransferProtocol.MAX_CHUNK_DATA_SIZE)
        assertEquals(65552, FileTransferProtocol.MAX_DATA_PAYLOAD_SIZE)
        assertEquals(65579, FileTransferProtocol.MAX_PACKET_SIZE)
        assertEquals(2147483648L, FileTransferProtocol.MAX_FILE_SIZE)
        assertEquals(255, FileTransferProtocol.MAX_FILENAME_BYTES)

        assertArrayEquals(
            byteArrayOf('F'.code.toByte(), 'R'.code.toByte(), 'F'.code.toByte(), 'T'.code.toByte()),
            FileTransferProtocol.MAGIC
        )
        assertEquals("FR_STREAM5_READY", String(FileTransferProtocol.STREAM5_BEACON, Charsets.US_ASCII))
        assertEquals(32, FileTransferProtocol.EMPTY_FILE_SHA256.size)
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            FileTransferProtocol.EMPTY_FILE_SHA256_HEX
        )
    }

    @Test
    fun testTransferIdGenerationAndValidation() {
        assertFalse(FileTransferProtocol.isValidTransferId(0uL))

        for (i in 0 until 50) {
            val id = FileTransferProtocol.generateTransferId()
            assertTrue(FileTransferProtocol.isValidTransferId(id))
            assertNotEquals(0uL, id)
        }
    }

    @Test
    fun testTransferDirectionValidation() {
        // Android client role
        assertTrue(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, isHost = false, isOutgoing = true))
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.HOST_TO_CLIENT, isHost = false, isOutgoing = true))
        assertTrue(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.HOST_TO_CLIENT, isHost = false, isOutgoing = false))
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, isHost = false, isOutgoing = false))

        // Windows host role
        assertTrue(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.HOST_TO_CLIENT, isHost = true, isOutgoing = true))
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, isHost = true, isOutgoing = true))
        assertTrue(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, isHost = true, isOutgoing = false))
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(FileTransferProtocol.TransferDirection.HOST_TO_CLIENT, isHost = true, isOutgoing = false))

        // Invalid direction byte
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(0, isHost = false, isOutgoing = true))
        assertFalse(FileTransferProtocol.isValidDirectionForPeer(3, isHost = false, isOutgoing = true))
    }

    @Test
    fun testHeaderSerializationAndParsingRoundtrip() {
        val transferId = 0x1122334455667788uL
        val type = FileTransferProtocol.PacketType.DATA
        val payloadLen = 1024
        val timestamp = 1700000000000uL

        val bytes = FileTransferProtocol.serializeHeader(transferId, type, payloadLen, timestamp)
        assertEquals(FileTransferProtocol.HEADER_SIZE, bytes.size)

        // Validate Little-Endian layout
        val bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val magic = ByteArray(4)
        bb.get(magic)
        assertArrayEquals(FileTransferProtocol.MAGIC, magic)
        assertEquals(transferId.toLong(), bb.long)
        assertEquals(type, bb.get())
        assertEquals(payloadLen, bb.int)
        assertEquals(0.toShort(), bb.short) // Reserved
        assertEquals(timestamp.toLong(), bb.long)

        val header = FileTransferProtocol.parseHeader(bytes)
        assertNotNull(header)
        assertEquals(transferId, header!!.transferId)
        assertEquals(type, header.type)
        assertEquals(payloadLen, header.payloadLength)
        assertEquals(0u.toUShort(), header.reserved)
        assertEquals(timestamp, header.timestampMs)
    }

    @Test
    fun testHeaderMalformedRejections() {
        val validBytes = FileTransferProtocol.serializeHeader(1uL, FileTransferProtocol.PacketType.DATA, 100)

        // Buffer too short
        assertNull(FileTransferProtocol.parseHeader(validBytes.copyOfRange(0, 26)))

        // Bad magic
        val badMagic = validBytes.clone()
        badMagic[0] = 'X'.code.toByte()
        assertNull(FileTransferProtocol.parseHeader(badMagic))

        // Zero transferId
        val zeroId = validBytes.clone()
        ByteBuffer.wrap(zeroId).order(ByteOrder.LITTLE_ENDIAN).putLong(4, 0L)
        assertNull(FileTransferProtocol.parseHeader(zeroId))

        // Invalid packet type (< 1 or > 6)
        val badType = validBytes.clone()
        badType[12] = 0
        assertNull(FileTransferProtocol.parseHeader(badType))
        badType[12] = 7
        assertNull(FileTransferProtocol.parseHeader(badType))

        // Excessive payload length (> 65552)
        val hugePayload = validBytes.clone()
        ByteBuffer.wrap(hugePayload).order(ByteOrder.LITTLE_ENDIAN).putInt(13, 65553)
        assertNull(FileTransferProtocol.parseHeader(hugePayload))

        // Non-zero reserved field
        val badReserved = validBytes.clone()
        ByteBuffer.wrap(badReserved).order(ByteOrder.LITTLE_ENDIAN).putShort(17, 1.toShort())
        assertNull(FileTransferProtocol.parseHeader(badReserved))
    }

    @Test
    fun testOfferPacketRoundtripAndParsing() {
        val transferId = 42uL
        val fileSize = 1048576L // 1 MB
        val direction = FileTransferProtocol.TransferDirection.CLIENT_TO_HOST
        val sha256 = ByteArray(32) { (it + 1).toByte() }
        val fileName = "résumé_测试_Отчёт.pdf"

        val packet = FileTransferProtocol.serializeOffer(transferId, fileSize, direction, sha256, fileName)
        assertTrue(packet.size >= FileTransferProtocol.HEADER_SIZE + 44)

        val header = FileTransferProtocol.parseHeader(packet)
        assertNotNull(header)
        assertEquals(transferId, header!!.transferId)
        assertEquals(FileTransferProtocol.PacketType.OFFER, header.type)

        val payload = packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size)
        val offer = FileTransferProtocol.parseOffer(payload)
        assertNotNull(offer)
        assertEquals(fileSize, offer!!.fileSize)
        assertEquals(direction, offer.direction)
        assertArrayEquals(sha256, offer.sha256)
        assertEquals(fileName, offer.fileName)
    }

    @Test
    fun testOfferRejections() {
        val transferId = 100uL
        val sha256 = ByteArray(32) { 0xAA.toByte() }

        // Size > 2 GB throws upon serialization
        assertThrows(IllegalArgumentException::class.java) {
            FileTransferProtocol.serializeOffer(transferId, 2147483649L, FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, sha256, "big.zip")
        }

        // Invalid direction throws
        assertThrows(IllegalArgumentException::class.java) {
            FileTransferProtocol.serializeOffer(transferId, 1024L, 99.toByte(), sha256, "file.zip")
        }

        // Parse corrupted payload
        val validPacket = FileTransferProtocol.serializeOffer(transferId, 1024L, FileTransferProtocol.TransferDirection.CLIENT_TO_HOST, sha256, "test.txt")
        val validPayload = validPacket.copyOfRange(FileTransferProtocol.HEADER_SIZE, validPacket.size)

        // Truncated payload
        assertNull(FileTransferProtocol.parseOffer(validPayload.copyOfRange(0, 42)))

        // Payload with nameLen exceeding actual length
        val badPayload = validPayload.clone()
        ByteBuffer.wrap(badPayload).order(ByteOrder.LITTLE_ENDIAN).putShort(41, 100.toShort())
        assertNull(FileTransferProtocol.parseOffer(badPayload))
    }

    @Test
    fun testZeroByteFileOffer() {
        val transferId = 500uL
        val emptyDigest = FileTransferProtocol.EMPTY_FILE_SHA256

        val packet = FileTransferProtocol.serializeOffer(
            transferId,
            0L,
            FileTransferProtocol.TransferDirection.CLIENT_TO_HOST,
            emptyDigest,
            "empty.txt"
        )
        val payload = packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size)
        val offer = FileTransferProtocol.parseOffer(payload)
        assertNotNull(offer)
        assertEquals(0L, offer!!.fileSize)
        assertArrayEquals(emptyDigest, offer.sha256)

        // Corrupted 0-byte offer (hash does not match empty digest)
        val badDigest = ByteArray(32) { 0xFF.toByte() }
        val badPacket = FileTransferProtocol.serializeOffer(
            transferId,
            0L,
            FileTransferProtocol.TransferDirection.CLIENT_TO_HOST,
            badDigest,
            "empty.txt"
        )
        val badPayload = badPacket.copyOfRange(FileTransferProtocol.HEADER_SIZE, badPacket.size)
        assertNull(FileTransferProtocol.parseOffer(badPayload))
    }

    @Test
    fun testResponsePacketRoundtripAndValidation() {
        for (status in FileTransferProtocol.ResponseStatus.ACCEPTED..FileTransferProtocol.ResponseStatus.INVALID_METADATA) {
            val statusByte = status.toByte()
            val packet = FileTransferProtocol.serializeResponse(123uL, statusByte)
            assertEquals(FileTransferProtocol.HEADER_SIZE + 1, packet.size)

            val header = FileTransferProtocol.parseHeader(packet)
            assertNotNull(header)
            assertEquals(FileTransferProtocol.PacketType.RESPONSE, header!!.type)
            assertEquals(1, header.payloadLength)

            val response = FileTransferProtocol.parseResponse(packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size))
            assertNotNull(response)
            assertEquals(statusByte, response!!.status)
        }

        // Invalid response status
        assertNull(FileTransferProtocol.parseResponse(byteArrayOf(0)))
        assertNull(FileTransferProtocol.parseResponse(byteArrayOf(7)))
        assertNull(FileTransferProtocol.parseResponse(byteArrayOf(1, 2))) // Length != 1
    }

    @Test
    fun testDataPacketRoundtripAndValidation() {
        val transferId = 777uL
        val chunkIndex = 5
        val fileOffset = 327680L
        val chunkData = ByteArray(65536) { (it and 0xFF).toByte() } // Max 64 KB

        val packet = FileTransferProtocol.serializeData(transferId, chunkIndex, fileOffset, chunkData)
        assertEquals(FileTransferProtocol.HEADER_SIZE + FileTransferProtocol.CHUNK_METADATA_SIZE + 65536, packet.size)
        assertEquals(FileTransferProtocol.MAX_PACKET_SIZE, packet.size)

        val header = FileTransferProtocol.parseHeader(packet)
        assertNotNull(header)
        assertEquals(FileTransferProtocol.PacketType.DATA, header!!.type)
        assertEquals(FileTransferProtocol.MAX_DATA_PAYLOAD_SIZE, header.payloadLength)

        val payload = packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size)
        val data = FileTransferProtocol.parseData(payload)
        assertNotNull(data)
        assertEquals(chunkIndex, data!!.chunkIndex)
        assertEquals(fileOffset, data.fileOffset)
        assertEquals(65536, data.chunkLength)
        assertArrayEquals(chunkData, data.chunkData)
    }

    @Test
    fun testDataPacketRejections() {
        val transferId = 777uL

        // Empty chunk throws
        assertThrows(IllegalArgumentException::class.java) {
            FileTransferProtocol.serializeData(transferId, 0, 0L, ByteArray(0))
        }

        // Chunk exceeding 64 KB throws
        assertThrows(IllegalArgumentException::class.java) {
            FileTransferProtocol.serializeData(transferId, 0, 0L, ByteArray(65537))
        }

        // Payload with mismatched length
        val validPacket = FileTransferProtocol.serializeData(transferId, 0, 0L, ByteArray(100))
        val validPayload = validPacket.copyOfRange(FileTransferProtocol.HEADER_SIZE, validPacket.size)

        // Metadata claims 100 bytes but payload truncated to 50 bytes
        assertNull(FileTransferProtocol.parseData(validPayload.copyOfRange(0, FileTransferProtocol.CHUNK_METADATA_SIZE + 50)))
    }

    @Test
    fun testEofPacketRoundtripAndValidation() {
        val transferId = 999uL
        val totalChunks = 16
        val sha256 = ByteArray(32) { (it * 3).toByte() }

        val packet = FileTransferProtocol.serializeEof(transferId, totalChunks, sha256)
        assertEquals(FileTransferProtocol.HEADER_SIZE + 36, packet.size)

        val header = FileTransferProtocol.parseHeader(packet)
        assertNotNull(header)
        assertEquals(FileTransferProtocol.PacketType.EOF, header!!.type)
        assertEquals(36, header.payloadLength)

        val eof = FileTransferProtocol.parseEof(packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size))
        assertNotNull(eof)
        assertEquals(totalChunks, eof!!.totalChunks)
        assertArrayEquals(sha256, eof.finalSha256)

        // Payload size != 36 rejected
        assertNull(FileTransferProtocol.parseEof(ByteArray(35)))
        assertNull(FileTransferProtocol.parseEof(ByteArray(37)))
    }

    @Test
    fun testAckPacketRoundtripAndValidation() {
        for (status in FileTransferProtocol.AckStatus.SUCCESS_VERIFIED..FileTransferProtocol.AckStatus.STORAGE_ERROR) {
            val statusByte = status.toByte()
            val packet = FileTransferProtocol.serializeAck(123uL, statusByte)
            assertEquals(FileTransferProtocol.HEADER_SIZE + 1, packet.size)

            val header = FileTransferProtocol.parseHeader(packet)
            assertNotNull(header)
            assertEquals(FileTransferProtocol.PacketType.ACK, header!!.type)

            val ack = FileTransferProtocol.parseAck(packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size))
            assertNotNull(ack)
            assertEquals(statusByte, ack!!.status)
        }

        // Invalid ack status
        assertNull(FileTransferProtocol.parseAck(byteArrayOf(0)))
        assertNull(FileTransferProtocol.parseAck(byteArrayOf(4)))
        assertNull(FileTransferProtocol.parseAck(ByteArray(0)))
    }

    @Test
    fun testCancelPacketRoundtripAndValidation() {
        for (reason in FileTransferProtocol.CancelReason.USER_CANCELLED..FileTransferProtocol.CancelReason.STORAGE_ERROR) {
            val reasonByte = reason.toByte()
            val packet = FileTransferProtocol.serializeCancel(123uL, reasonByte)
            assertEquals(FileTransferProtocol.HEADER_SIZE + 1, packet.size)

            val header = FileTransferProtocol.parseHeader(packet)
            assertNotNull(header)
            assertEquals(FileTransferProtocol.PacketType.CANCEL, header!!.type)

            val cancel = FileTransferProtocol.parseCancel(packet.copyOfRange(FileTransferProtocol.HEADER_SIZE, packet.size))
            assertNotNull(cancel)
            assertEquals(reasonByte, cancel!!.reason)
        }

        // Invalid cancel reason
        assertNull(FileTransferProtocol.parseCancel(byteArrayOf(0)))
        assertNull(FileTransferProtocol.parseCancel(byteArrayOf(5)))
        assertNull(FileTransferProtocol.parseCancel(ByteArray(2)))
    }

    @Test
    fun testFilenameSanitizationCases() {
        // Simple valid filename
        assertEquals("document.pdf", FileTransferProtocol.sanitizeFileName("document.pdf"))

        // Unicode preservation
        assertEquals("résumé.docx", FileTransferProtocol.sanitizeFileName("résumé.docx"))
        assertEquals("照片.png", FileTransferProtocol.sanitizeFileName("照片.png"))
        assertEquals("Отчёт.xlsx", FileTransferProtocol.sanitizeFileName("Отчёт.xlsx"))
        assertEquals("日本語のテスト.txt", FileTransferProtocol.sanitizeFileName("日本語のテスト.txt"))
        assertEquals("مستند.pdf", FileTransferProtocol.sanitizeFileName("مستند.pdf"))

        // Path traversal stripped
        assertEquals("evil.exe", FileTransferProtocol.sanitizeFileName("../../evil.exe"))
        assertEquals("cmd.exe", FileTransferProtocol.sanitizeFileName("..\\..\\Windows\\System32\\cmd.exe"))
        assertEquals("file.txt", FileTransferProtocol.sanitizeFileName("/var/log/file.txt"))

        // Alternate Data Streams neutralized
        assertEquals("file.txt_hidden.exe", FileTransferProtocol.sanitizeFileName("file.txt:hidden.exe"))

        // Trailing dots and spaces stripped
        assertEquals("report.pdf", FileTransferProtocol.sanitizeFileName("report.pdf..."))
        assertEquals("test.txt", FileTransferProtocol.sanitizeFileName("test.txt   "))
        assertEquals("data.csv", FileTransferProtocol.sanitizeFileName("data.csv. . . "))

        // Windows reserved device names prefixed
        assertEquals("_CON", FileTransferProtocol.sanitizeFileName("CON"))
        assertEquals("_con.txt", FileTransferProtocol.sanitizeFileName("con.txt"))
        assertEquals("_PRN.pdf", FileTransferProtocol.sanitizeFileName("PRN.pdf"))
        assertEquals("_AUX", FileTransferProtocol.sanitizeFileName("AUX"))
        assertEquals("_nul.tar.gz", FileTransferProtocol.sanitizeFileName("nul.tar.gz"))
        assertEquals("_COM1.log", FileTransferProtocol.sanitizeFileName("COM1.log"))
        assertEquals("_com9", FileTransferProtocol.sanitizeFileName("com9"))
        assertEquals("_lpt1.dat", FileTransferProtocol.sanitizeFileName("lpt1.dat"))
        assertEquals("_LPT9", FileTransferProtocol.sanitizeFileName("LPT9"))

        // Invalid characters replaced
        assertEquals("bad_name_file_.txt", FileTransferProtocol.sanitizeFileName("bad<name>file*.txt"))
        assertEquals("test_pipe_quote_.doc", FileTransferProtocol.sanitizeFileName("test|pipe\"quote?.doc"))

        // Control characters replaced
        assertEquals("file__Name.txt", FileTransferProtocol.sanitizeFileName("file\u0000\u001FName.txt"))

        // Empty / blank fallbacks
        assertEquals("unnamed_file", FileTransferProtocol.sanitizeFileName(null))
        assertEquals("unnamed_file", FileTransferProtocol.sanitizeFileName(""))
        assertEquals("unnamed_file", FileTransferProtocol.sanitizeFileName("   "))
        assertEquals("unnamed_file", FileTransferProtocol.sanitizeFileName("..."))
        assertEquals("unnamed_file", FileTransferProtocol.sanitizeFileName("/\\/\\"))

        // Truncation to 255 bytes while preserving extension
        val longStem = "a".repeat(300)
        val sanitizedLong = FileTransferProtocol.sanitizeFileName("$longStem.pdf")
        assertTrue(sanitizedLong.toByteArray(Charsets.UTF_8).size <= 255)
        assertTrue(sanitizedLong.endsWith(".pdf"))
    }

    @Test
    fun testUtf8TruncationNeverSplitsMultibyteOrProducesReplacementChar() {
        // SEC-04: Chinese multibyte truncation
        val longChinese = "中文测试数据".repeat(30)
        val sanitizedChinese = FileTransferProtocol.sanitizeFileName("$longChinese.txt")
        assertTrue(sanitizedChinese.toByteArray(Charsets.UTF_8).size <= 255)
        assertFalse(sanitizedChinese.contains('\uFFFD'))
        assertTrue(sanitizedChinese.endsWith(".txt"))

        // SEC-04: Surrogate pairs (emojis) truncation
        val longEmojis = "🚀✨🎉".repeat(30)
        val sanitizedEmojis = FileTransferProtocol.sanitizeFileName("$longEmojis.pdf")
        assertTrue(sanitizedEmojis.toByteArray(Charsets.UTF_8).size <= 255)
        assertFalse(sanitizedEmojis.contains('\uFFFD'))
        assertTrue(sanitizedEmojis.endsWith(".pdf"))

        // SEC-04: Extremely long extension (> 255 bytes)
        val longExt = "file." + "a".repeat(300)
        val sanitizedLongExt = FileTransferProtocol.sanitizeFileName(longExt)
        assertTrue(sanitizedLongExt.toByteArray(Charsets.UTF_8).size <= 255)
        assertFalse(sanitizedLongExt.contains('\uFFFD'))
        assertTrue(sanitizedLongExt.isNotBlank())

        // SEC-04: Truncated stem does not leave trailing spaces/dots before extension
        val trailingStem = "x".repeat(240) + " . . ."
        val sanitizedTrailing = FileTransferProtocol.sanitizeFileName("$trailingStem.dat")
        assertTrue(sanitizedTrailing.toByteArray(Charsets.UTF_8).size <= 255)
        assertFalse(sanitizedTrailing.endsWith(" .dat"))
        assertFalse(sanitizedTrailing.endsWith("..dat"))

        // SEC-04: Truncation leading to Windows reserved device name
        val reservedCandidate = "con123." + "x".repeat(251)
        val sanitizedReserved = FileTransferProtocol.sanitizeFileName(reservedCandidate)
        assertTrue(sanitizedReserved.toByteArray(Charsets.UTF_8).size <= 255)
        assertTrue(sanitizedReserved.startsWith("_con."))
    }
}
