using System;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace FreeRemote.Windows.DeskPilot;

public static class DeskPilotProtocol
{
    public const int ProtocolVersion = 1;
    public const int HeaderSize = 24;
    public const int MaxPayloadSize = 2 * 1024 * 1024; // 2 MiB
    public const int MaxCommandRequestPayloadSize = 65_536; // 64 KiB
    public const int MaxPacketSize = HeaderSize + MaxPayloadSize;

    public const int DefaultIpcPort = 49155;
    public const string TokenFileName = "ipc_deskpilot.token";
    public static readonly byte[] Magic = "DPCR"u8.ToArray();

    public enum MsgType : byte
    {
        CapabilityQuery = 1,
        CapabilityRegister = 2,
        CommandRequest = 3,
        CommandAck = 4,
        CommandResult = 5,
        CommandCancel = 6,
        StateSnapshotReq = 7,
        StateDelta = 8,
        VisualFallbackReq = 9,
        VisualFallbackResp = 10,
        ReconcileReq = 11,
        ReconcileResp = 12,
        HeartbeatPing = 13,
        HeartbeatPong = 14,
        Error = 15
    }

    public readonly record struct DpcrHeader(
        byte Version,
        MsgType MessageType,
        byte Flags,
        byte Reserved,
        ulong Sequence,
        uint SessionTag,
        uint PayloadLength
    );

    public static bool TryParseHeader(ReadOnlySpan<byte> buffer, out DpcrHeader header)
    {
        header = default;
        if (buffer.Length < HeaderSize)
            return false;

        if (!buffer[..4].SequenceEqual(Magic))
            return false;

        byte version = buffer[4];
        if (version != ProtocolVersion)
            return false;

        byte rawType = buffer[5];
        if (!Enum.IsDefined(typeof(MsgType), rawType))
            return false;

        byte flags = buffer[6];
        if (flags != 0)
            return false;

        byte reserved = buffer[7];
        if (reserved != 0)
            return false;

        ulong seq = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(8, 8));
        uint sessionTag = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(16, 4));
        uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(20, 4));
        if (payloadLen > MaxPayloadSize)
            return false;

        header = new DpcrHeader(version, (MsgType)rawType, flags, reserved, seq, sessionTag, payloadLen);
        return true;
    }

    public static bool TryParsePacket(ReadOnlySpan<byte> packet, out DpcrHeader header, out string jsonPayload)
    {
        jsonPayload = string.Empty;
        if (!TryParseHeader(packet, out header))
            return false;

        int expectedLen = HeaderSize + (int)header.PayloadLength;
        if (packet.Length != expectedLen)
            return false;

        try
        {
            var decoder = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            jsonPayload = decoder.GetString(packet.Slice(HeaderSize, (int)header.PayloadLength));
            using var doc = JsonDocument.Parse(jsonPayload);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return false;

            if (header.MessageType == MsgType.CommandRequest && header.PayloadLength > MaxCommandRequestPayloadSize)
                return false;

            return true;
        }
        catch
        {
            return false;
        }
    }

    public static byte[] SerializePacket(MsgType msgType, ulong sequence, uint sessionTag, string jsonPayload)
    {
        if (!Enum.IsDefined(typeof(MsgType), msgType))
            throw new ArgumentOutOfRangeException(nameof(msgType));

        if (string.IsNullOrEmpty(jsonPayload))
            throw new ArgumentException("JSON payload cannot be empty", nameof(jsonPayload));

        byte[] payloadBytes = Encoding.UTF8.GetBytes(jsonPayload);
        if (payloadBytes.Length > MaxPayloadSize)
            throw new ArgumentOutOfRangeException(nameof(jsonPayload), "Payload exceeds MaxPayloadSize");

        if (msgType == MsgType.CommandRequest && payloadBytes.Length > MaxCommandRequestPayloadSize)
            throw new ArgumentOutOfRangeException(nameof(jsonPayload), "CommandRequest exceeds 64 KiB cap");

        using var doc = JsonDocument.Parse(payloadBytes);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("DPCR payload must be a JSON object", nameof(jsonPayload));

        byte[] packet = new byte[HeaderSize + payloadBytes.Length];
        Magic.CopyTo(packet, 0);
        packet[4] = ProtocolVersion;
        packet[5] = (byte)msgType;
        packet[6] = 0; // flags
        packet[7] = 0; // reserved
        BinaryPrimitives.WriteUInt64LittleEndian(packet.AsSpan(8, 8), sequence);
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(16, 4), sessionTag);
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(20, 4), (uint)payloadBytes.Length);
        payloadBytes.CopyTo(packet, HeaderSize);
        return packet;
    }
}
