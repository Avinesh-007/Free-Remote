package com.freeremote.android

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.regex.Pattern

/**
 * FreeRemote File Transfer Protocol (FRFT) Definitions, Binary Packet Serializers,
 * Parsers, and Filename Sanitization for Android.
 *
 * Common Header: Exactly 27 bytes, Little-Endian.
 * Layout:
 *   Offset  Size  Type    Endianness  Field          Description
 *   0..3    4B    ASCII   -           Magic          "FRFT" (0x46, 0x52, 0x46, 0x54)
 *   4..11   8B    UInt64  Little      TransferId     Cryptographically random non-zero ID
 *   12      1B    UInt8   -           PacketType     1=Offer, 2=Response, 3=Data, 4=Eof, 5=Ack, 6=Cancel
 *   13..16  4B    UInt32  Little      PayloadLength  Payload byte count (0..65,552)
 *   17..18  2B    UInt16  Little      Reserved       Must be 0x0000
 *   19..26  8B    UInt64  Little      TimestampMs    Sender Unix epoch timestamp in ms
 */
object FileTransferProtocol {
    const val HEADER_SIZE = 27
    const val CHUNK_METADATA_SIZE = 16
    const val MAX_CHUNK_DATA_SIZE = 65536         // 64 KB
    const val MAX_DATA_PAYLOAD_SIZE = 65552       // 16 + 65536
    const val MAX_PACKET_SIZE = 65579            // 27 + 65552
    const val MAX_FILE_SIZE = 2147483648L         // 2 GB
    const val MAX_FILENAME_BYTES = 255

    val MAGIC = byteArrayOf('F'.code.toByte(), 'R'.code.toByte(), 'F'.code.toByte(), 'T'.code.toByte())
    val STREAM5_BEACON = "FR_STREAM5_READY".toByteArray(Charsets.US_ASCII)

    const val EMPTY_FILE_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    val EMPTY_FILE_SHA256: ByteArray by lazy { hexToBytes(EMPTY_FILE_SHA256_HEX) }

    object PacketType {
        const val OFFER: Byte = 1
        const val RESPONSE: Byte = 2
        const val DATA: Byte = 3
        const val EOF: Byte = 4
        const val ACK: Byte = 5
        const val CANCEL: Byte = 6

        fun isValid(type: Byte): Boolean = type in OFFER..CANCEL
    }

    object TransferDirection {
        const val CLIENT_TO_HOST: Byte = 1 // Android -> Windows
        const val HOST_TO_CLIENT: Byte = 2 // Windows -> Android

        fun isValid(direction: Byte): Boolean =
            direction == CLIENT_TO_HOST || direction == HOST_TO_CLIENT
    }

    object ResponseStatus {
        const val ACCEPTED: Byte = 1
        const val REJECTED_BY_USER: Byte = 2
        const val DISALLOWED_BY_POLICY: Byte = 3
        const val INSUFFICIENT_DISK_SPACE: Byte = 4
        const val BUSY_TRANSFER_IN_PROGRESS: Byte = 5
        const val INVALID_METADATA: Byte = 6

        fun isValid(status: Byte): Boolean = status in ACCEPTED..INVALID_METADATA
    }

    object AckStatus {
        const val SUCCESS_VERIFIED: Byte = 1
        const val HASH_MISMATCH: Byte = 2
        const val STORAGE_ERROR: Byte = 3

        fun isValid(status: Byte): Boolean = status in SUCCESS_VERIFIED..STORAGE_ERROR
    }

    object CancelReason {
        const val USER_CANCELLED: Byte = 1
        const val TIMEOUT: Byte = 2
        const val PROTOCOL_VIOLATION: Byte = 3
        const val STORAGE_ERROR: Byte = 4

        fun isValid(reason: Byte): Boolean = reason in USER_CANCELLED..STORAGE_ERROR
    }

    data class Header(
        val transferId: ULong,
        val type: Byte,
        val payloadLength: Int,
        val reserved: UShort,
        val timestampMs: ULong
    )

    data class OfferPayload(
        val fileSize: Long,
        val direction: Byte,
        val sha256: ByteArray,
        val fileName: String
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is OfferPayload) return false
            return fileSize == other.fileSize &&
                    direction == other.direction &&
                    sha256.contentEquals(other.sha256) &&
                    fileName == other.fileName
        }

        override fun hashCode(): Int {
            var result = fileSize.hashCode()
            result = 31 * result + direction
            result = 31 * result + sha256.contentHashCode()
            result = 31 * result + fileName.hashCode()
            return result
        }
    }

    data class ResponsePayload(
        val status: Byte
    )

    data class DataPayload(
        val chunkIndex: Int,
        val fileOffset: Long,
        val chunkLength: Int,
        val chunkData: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DataPayload) return false
            return chunkIndex == other.chunkIndex &&
                    fileOffset == other.fileOffset &&
                    chunkLength == other.chunkLength &&
                    chunkData.contentEquals(other.chunkData)
        }

        override fun hashCode(): Int {
            var result = chunkIndex
            result = 31 * result + fileOffset.hashCode()
            result = 31 * result + chunkLength
            result = 31 * result + chunkData.contentHashCode()
            return result
        }
    }

    data class EofPayload(
        val totalChunks: Int,
        val finalSha256: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EofPayload) return false
            return totalChunks == other.totalChunks &&
                    finalSha256.contentEquals(other.finalSha256)
        }

        override fun hashCode(): Int {
            var result = totalChunks
            result = 31 * result + finalSha256.contentHashCode()
            return result
        }
    }

    data class AckPayload(
        val status: Byte
    )

    data class CancelPayload(
        val reason: Byte
    )

    private val secureRandom = SecureRandom()
    private val reservedWindowsDevicePattern = Pattern.compile(
        "^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\..*)?$"
    )

    /**
     * Generates a cryptographically secure non-zero 64-bit Transfer ID.
     */
    fun generateTransferId(): ULong {
        while (true) {
            val id = secureRandom.nextLong().toULong()
            if (id != 0uL) {
                return id
            }
        }
    }

    /**
     * Validates whether a Transfer ID is non-zero.
     */
    fun isValidTransferId(id: ULong): Boolean = id != 0uL

    /**
     * Validates transfer direction against peer roles.
     * Android is always Client; Windows is always Host.
     */
    fun isValidDirectionForPeer(direction: Byte, isHost: Boolean, isOutgoing: Boolean): Boolean {
        if (!TransferDirection.isValid(direction)) return false
        return if (isHost) {
            if (isOutgoing) direction == TransferDirection.HOST_TO_CLIENT
            else direction == TransferDirection.CLIENT_TO_HOST
        } else {
            if (isOutgoing) direction == TransferDirection.CLIENT_TO_HOST
            else direction == TransferDirection.HOST_TO_CLIENT
        }
    }

    /**
     * Parses a 27-byte FRFT common header.
     */
    fun parseHeader(buffer: ByteArray, offset: Int = 0, length: Int = buffer.size - offset): Header? {
        if (length < HEADER_SIZE || offset + HEADER_SIZE > buffer.size) {
            return null
        }

        // 1. Magic check "FRFT"
        if (buffer[offset] != MAGIC[0] || buffer[offset + 1] != MAGIC[1] ||
            buffer[offset + 2] != MAGIC[2] || buffer[offset + 3] != MAGIC[3]
        ) {
            return null
        }

        val bb = ByteBuffer.wrap(buffer, offset, HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        bb.position(4) // Skip magic

        val transferId = bb.long.toULong()
        if (transferId == 0uL) return null

        val type = bb.get()
        if (!PacketType.isValid(type)) return null

        val payloadLength = bb.int
        if (payloadLength < 0 || payloadLength > MAX_DATA_PAYLOAD_SIZE) return null

        val reserved = bb.short.toUShort()
        if (reserved != 0u.toUShort()) return null

        val timestampMs = bb.long.toULong()

        return Header(transferId, type, payloadLength, reserved, timestampMs)
    }

    /**
     * Serializes a 27-byte FRFT common header.
     */
    fun serializeHeader(
        transferId: ULong,
        type: Byte,
        payloadLength: Int,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(transferId != 0uL) { "TransferId must be non-zero." }
        require(payloadLength in 0..MAX_DATA_PAYLOAD_SIZE) { "PayloadLength out of bounds: $payloadLength" }
        require(PacketType.isValid(type)) { "Invalid PacketType: $type" }

        val buffer = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(MAGIC)
        buffer.putLong(transferId.toLong())
        buffer.put(type)
        buffer.putInt(payloadLength)
        buffer.putShort(0.toShort()) // Reserved
        buffer.putLong(timestampMs.toLong())
        return buffer.array()
    }

    /**
     * Serializes an FRFT_OFFER packet (Header + Offer Payload).
     */
    fun serializeOffer(
        transferId: ULong,
        fileSize: Long,
        direction: Byte,
        sha256: ByteArray,
        fileName: String,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(fileSize in 0..MAX_FILE_SIZE) { "FileSize out of bounds: $fileSize" }
        require(TransferDirection.isValid(direction)) { "Invalid direction: $direction" }
        require(sha256.size == 32) { "SHA-256 digest must be exactly 32 bytes." }

        val sanitized = sanitizeFileName(fileName)
        val nameBytes = sanitized.toByteArray(Charsets.UTF_8)
        require(nameBytes.isNotEmpty() && nameBytes.size <= MAX_FILENAME_BYTES) {
            "Filename byte length must be between 1 and 255 bytes."
        }

        val payloadLen = 8 + 1 + 32 + 2 + nameBytes.size
        val buffer = ByteBuffer.allocate(HEADER_SIZE + payloadLen).order(ByteOrder.LITTLE_ENDIAN)

        buffer.put(serializeHeader(transferId, PacketType.OFFER, payloadLen, timestampMs))
        buffer.putLong(fileSize)
        buffer.put(direction)
        buffer.put(sha256)
        buffer.putShort(nameBytes.size.toShort())
        buffer.put(nameBytes)

        return buffer.array()
    }

    /**
     * Parses an FRFT_OFFER payload.
     */
    fun parseOffer(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): OfferPayload? {
        if (length < 44 || offset + length > payload.size) return null

        val bb = ByteBuffer.wrap(payload, offset, length).order(ByteOrder.LITTLE_ENDIAN)
        val fileSize = bb.long
        if (fileSize < 0 || fileSize > MAX_FILE_SIZE) return null

        val direction = bb.get()
        if (!TransferDirection.isValid(direction)) return null

        val sha256 = ByteArray(32)
        bb.get(sha256)

        val nameLen = bb.short.toInt() and 0xFFFF
        if (nameLen <= 0 || nameLen > MAX_FILENAME_BYTES) return null
        if (length != 43 + nameLen) return null

        val nameBytes = ByteArray(nameLen)
        bb.get(nameBytes)
        val rawName = String(nameBytes, Charsets.UTF_8)
        val sanitized = sanitizeFileName(rawName)

        // Zero-byte file verification
        if (fileSize == 0L && !MessageDigest.isEqual(sha256, EMPTY_FILE_SHA256)) {
            return null
        }

        return OfferPayload(fileSize, direction, sha256, sanitized)
    }

    /**
     * Serializes an FRFT_RESPONSE packet.
     */
    fun serializeResponse(
        transferId: ULong,
        status: Byte,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(ResponseStatus.isValid(status)) { "Invalid ResponseStatus: $status" }
        val buffer = ByteBuffer.allocate(HEADER_SIZE + 1).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(serializeHeader(transferId, PacketType.RESPONSE, 1, timestampMs))
        buffer.put(status)
        return buffer.array()
    }

    /**
     * Parses an FRFT_RESPONSE payload.
     */
    fun parseResponse(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): ResponsePayload? {
        if (length != 1 || offset >= payload.size) return null
        val status = payload[offset]
        if (!ResponseStatus.isValid(status)) return null
        return ResponsePayload(status)
    }

    /**
     * Serializes an FRFT_DATA packet.
     */
    fun serializeData(
        transferId: ULong,
        chunkIndex: Int,
        fileOffset: Long,
        chunkData: ByteArray,
        chunkOffset: Int = 0,
        chunkLength: Int = chunkData.size - chunkOffset,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(chunkIndex >= 0) { "ChunkIndex must be non-negative: $chunkIndex" }
        require(fileOffset >= 0) { "FileOffset must be non-negative: $fileOffset" }
        require(chunkLength in 1..MAX_CHUNK_DATA_SIZE) { "Chunk length out of bounds: $chunkLength" }

        val payloadLen = CHUNK_METADATA_SIZE + chunkLength
        val buffer = ByteBuffer.allocate(HEADER_SIZE + payloadLen).order(ByteOrder.LITTLE_ENDIAN)

        buffer.put(serializeHeader(transferId, PacketType.DATA, payloadLen, timestampMs))
        buffer.putInt(chunkIndex)
        buffer.putLong(fileOffset)
        buffer.putInt(chunkLength)
        buffer.put(chunkData, chunkOffset, chunkLength)

        return buffer.array()
    }

    /**
     * Parses an FRFT_DATA payload.
     */
    fun parseData(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): DataPayload? {
        if (length <= CHUNK_METADATA_SIZE || offset + length > payload.size) return null

        val bb = ByteBuffer.wrap(payload, offset, length).order(ByteOrder.LITTLE_ENDIAN)
        val chunkIndex = bb.int
        val fileOffset = bb.long
        val chunkLength = bb.int

        if (chunkIndex < 0 || fileOffset < 0) return null
        if (chunkLength <= 0 || chunkLength > MAX_CHUNK_DATA_SIZE) return null
        if (length != CHUNK_METADATA_SIZE + chunkLength) return null

        val chunkBytes = ByteArray(chunkLength)
        bb.get(chunkBytes)

        return DataPayload(chunkIndex, fileOffset, chunkLength, chunkBytes)
    }

    /**
     * Serializes an FRFT_EOF packet.
     */
    fun serializeEof(
        transferId: ULong,
        totalChunks: Int,
        finalSha256: ByteArray,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(totalChunks >= 0) { "TotalChunks must be non-negative: $totalChunks" }
        require(finalSha256.size == 32) { "Final SHA-256 digest must be exactly 32 bytes." }

        val buffer = ByteBuffer.allocate(HEADER_SIZE + 36).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(serializeHeader(transferId, PacketType.EOF, 36, timestampMs))
        buffer.putInt(totalChunks)
        buffer.put(finalSha256)

        return buffer.array()
    }

    /**
     * Parses an FRFT_EOF payload.
     */
    fun parseEof(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): EofPayload? {
        if (length != 36 || offset + length > payload.size) return null

        val bb = ByteBuffer.wrap(payload, offset, length).order(ByteOrder.LITTLE_ENDIAN)
        val totalChunks = bb.int
        if (totalChunks < 0) return null

        val sha256 = ByteArray(32)
        bb.get(sha256)

        return EofPayload(totalChunks, sha256)
    }

    /**
     * Serializes an FRFT_ACK packet.
     */
    fun serializeAck(
        transferId: ULong,
        status: Byte,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(AckStatus.isValid(status)) { "Invalid AckStatus: $status" }
        val buffer = ByteBuffer.allocate(HEADER_SIZE + 1).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(serializeHeader(transferId, PacketType.ACK, 1, timestampMs))
        buffer.put(status)
        return buffer.array()
    }

    /**
     * Parses an FRFT_ACK payload.
     */
    fun parseAck(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): AckPayload? {
        if (length != 1 || offset >= payload.size) return null
        val status = payload[offset]
        if (!AckStatus.isValid(status)) return null
        return AckPayload(status)
    }

    /**
     * Serializes an FRFT_CANCEL packet.
     */
    fun serializeCancel(
        transferId: ULong,
        reason: Byte,
        timestampMs: ULong = System.currentTimeMillis().toULong()
    ): ByteArray {
        require(CancelReason.isValid(reason)) { "Invalid CancelReason: $reason" }
        val buffer = ByteBuffer.allocate(HEADER_SIZE + 1).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(serializeHeader(transferId, PacketType.CANCEL, 1, timestampMs))
        buffer.put(reason)
        return buffer.array()
    }

    /**
     * Parses an FRFT_CANCEL payload.
     */
    fun parseCancel(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): CancelPayload? {
        if (length != 1 || offset >= payload.size) return null
        val reason = payload[offset]
        if (!CancelReason.isValid(reason)) return null
        return CancelPayload(reason)
    }

    /**
     * Unicode-preserving filename sanitizer.
     * Strips directory components, neutralizes alternate data streams, strips trailing dots/spaces,
     * prefixes Windows reserved device names, replaces invalid filesystem characters,
     * and truncates to 255 UTF-8 bytes while preserving extension.
     */
    fun sanitizeFileName(rawFileName: String?): String {
        if (rawFileName.isNullOrBlank()) return "unnamed_file"

        // 1. Strip path components (both / and \)
        val nameAfterSlash = rawFileName.substringAfterLast('/').substringAfterLast('\\')

        // 2. Neutralize Alternate Data Streams (colon syntax) and invalid chars
        // Prohibited: < > : " / \ | ? * and ASCII control characters 0x00..0x1F, 0x7F
        val sb = StringBuilder(nameAfterSlash.length)
        for (c in nameAfterSlash) {
            val code = c.code
            if (code < 0x20 || code == 0x7F || c == '<' || c == '>' || c == ':' || c == '"' ||
                c == '/' || c == '\\' || c == '|' || c == '?' || c == '*'
            ) {
                sb.append('_')
            } else {
                sb.append(c)
            }
        }
        var sanitized = sb.toString()

        // 3. Strip trailing dots and spaces
        while (sanitized.isNotEmpty() && (sanitized.last() == '.' || sanitized.last() == ' ')) {
            sanitized = sanitized.substring(0, sanitized.length - 1)
        }

        if (sanitized.isBlank()) return "unnamed_file"

        // Strip trailing dots and spaces from stem before extension
        val rawExt = sanitized.substringAfterLast('.', "")
        val hasRawExt = rawExt.isNotEmpty() && rawExt.length < sanitized.length
        if (hasRawExt) {
            val rawExtWithDot = ".$rawExt"
            var rawStem = sanitized.substring(0, sanitized.length - rawExtWithDot.length)
            while (rawStem.isNotEmpty() && (rawStem.last() == '.' || rawStem.last() == ' ')) {
                rawStem = rawStem.substring(0, rawStem.length - 1)
            }
            if (rawStem.isEmpty()) {
                rawStem = "file"
            }
            sanitized = rawStem + rawExtWithDot
        }

        // 4. Handle Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
        if (reservedWindowsDevicePattern.matcher(sanitized).matches()) {
            sanitized = "_$sanitized"
        }

        // 5. Truncate to maximum 255 UTF-8 bytes while preserving extension if possible
        if (sanitized.toByteArray(Charsets.UTF_8).size > MAX_FILENAME_BYTES) {
            val ext = sanitized.substringAfterLast('.', "")
            val hasExt = ext.isNotEmpty() && ext.length < sanitized.length
            val extWithDot = if (hasExt) ".$ext" else ""
            val extBytes = extWithDot.toByteArray(Charsets.UTF_8)

            // If extension is reasonably sized, preserve it and truncate stem
            if (hasExt && extBytes.size < MAX_FILENAME_BYTES) {
                val maxStemBytes = MAX_FILENAME_BYTES - extBytes.size
                var stem = sanitized.substring(0, sanitized.length - extWithDot.length)

                while (stem.toByteArray(Charsets.UTF_8).size > maxStemBytes && stem.isNotEmpty()) {
                    stem = trimLastCodePoint(stem)
                }

                // Strip trailing dots and spaces from truncated stem
                while (stem.isNotEmpty() && (stem.last() == '.' || stem.last() == ' ')) {
                    stem = stem.substring(0, stem.length - 1)
                }

                if (stem.isEmpty()) {
                    stem = "file"
                }

                sanitized = stem + extWithDot
            }

            // If still over 255 bytes, truncate the whole name code-point by code-point
            while (sanitized.toByteArray(Charsets.UTF_8).size > MAX_FILENAME_BYTES && sanitized.isNotEmpty()) {
                sanitized = trimLastCodePoint(sanitized)
            }

            // Strip trailing dots and spaces exposed after truncation
            while (sanitized.isNotEmpty() && (sanitized.last() == '.' || sanitized.last() == ' ')) {
                sanitized = sanitized.substring(0, sanitized.length - 1)
            }

            if (sanitized.isBlank()) {
                sanitized = "unnamed_file"
            }
        }

        // 6. Ensure Windows reserved device names are safely prefixed even after truncation
        if (reservedWindowsDevicePattern.matcher(sanitized).matches()) {
            sanitized = "_$sanitized"
            while (sanitized.toByteArray(Charsets.UTF_8).size > MAX_FILENAME_BYTES && sanitized.length > 1) {
                sanitized = "_" + trimLastCodePoint(sanitized.substring(1))
            }
        }

        return sanitized
    }

    /**
     * Safely trims one complete Unicode code point from the end of a string,
     * ensuring surrogate pairs are never split.
     */
    private fun trimLastCodePoint(s: String): String {
        if (s.isEmpty()) return ""
        return if (s.length >= 2 && s.last().isLowSurrogate() && s[s.length - 2].isHighSurrogate()) {
            s.substring(0, s.length - 2)
        } else {
            s.substring(0, s.length - 1)
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val result = ByteArray(hex.length / 2)
        for (i in result.indices) {
            val index = i * 2
            result[i] = hex.substring(index, index + 2).toInt(16).toByte()
        }
        return result
    }
}
