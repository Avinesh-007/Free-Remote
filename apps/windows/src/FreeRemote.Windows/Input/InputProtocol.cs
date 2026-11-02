using System;
using System.Buffers.Binary;

namespace FreeRemote.Windows.Input;

/// <summary>
/// FreeRemote Input Protocol (FRIN) Definitions and Binary Parser.
/// Header length is exactly 25 bytes.
/// All multi-byte numeric fields are encoded in Little-Endian.
/// 
/// Packet Layout:
///   Offset  Size  Type    Endianness  Field          Description
///   0..3    4B    ASCII   -           Magic          "FRIN" (0x46, 0x52, 0x49, 0x4E)
///   4..11   8B    UInt64  Little      Sequence       Monotonic sequence number
///   12..19  8B    UInt64  Little      TimestampMs    Sender Unix epoch timestamp in ms
///   20      1B    UInt8   -           EventType      Event type ID (1..5)
///   21..24  4B    UInt32  Little      PayloadLength  Payload byte count (2..4B)
///   25..N   Var   Bytes   Little      Payload        Event-specific payload
/// </summary>
public static class InputProtocol
{
    public const int HeaderSize = 25;
    public static readonly byte[] Magic = new byte[] { (byte)'F', (byte)'R', (byte)'I', (byte)'N' };

    public enum EventType : byte
    {
        MouseMoveAbsolute = 1,
        MouseMoveRelative = 2,
        MouseButton = 3,
        KeyboardChar = 4,
        KeyboardKey = 5
    }

    public enum MouseButtonId : byte
    {
        Left = 1,
        Right = 2,
        Middle = 3
    }

    public enum ButtonState : byte
    {
        Down = 1,
        Up = 2,
        Click = 3 // Down followed by Up
    }

    /// <summary>
    /// Whitelist of permitted basic Virtual Keys.
    /// Privileged or system shortcut keys (Win, Alt+Tab, Ctrl+Alt+Del) are strictly excluded.
    /// </summary>
    public static class AllowedVirtualKeys
    {
        public const byte VK_BACK = 0x08;
        public const byte VK_TAB = 0x09;
        public const byte VK_RETURN = 0x0D;
        public const byte VK_ESCAPE = 0x1B;
        public const byte VK_SPACE = 0x20;
        public const byte VK_LEFT = 0x25;
        public const byte VK_UP = 0x26;
        public const byte VK_RIGHT = 0x27;
        public const byte VK_DOWN = 0x28;

        public static bool IsAllowed(byte vk) => vk switch
        {
            VK_BACK or VK_TAB or VK_RETURN or VK_ESCAPE or VK_SPACE or
            VK_LEFT or VK_UP or VK_RIGHT or VK_DOWN => true,
            _ => false
        };
    }

    public readonly record struct InputHeader(
        ulong Sequence,
        ulong TimestampMs,
        EventType Type,
        uint PayloadLength
    );

    /// <summary>
    /// Attempts to parse and validate a 25-byte FRIN header.
    /// </summary>
    public static bool TryParseHeader(ReadOnlySpan<byte> buffer, out InputHeader header)
    {
        header = default;
        if (buffer.Length < HeaderSize)
            return false;

        // 1. Validate 4-byte Magic "FRIN"
        if (buffer[0] != Magic[0] || buffer[1] != Magic[1] ||
            buffer[2] != Magic[2] || buffer[3] != Magic[3])
        {
            return false;
        }

        // 2. Decode Little-Endian fields
        ulong sequence = BinaryPrimitives.ReadUInt64LittleEndian(buffer[4..12]);
        ulong timestampMs = BinaryPrimitives.ReadUInt64LittleEndian(buffer[12..20]);
        byte eventTypeRaw = buffer[20];
        uint payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer[21..25]);

        // 3. Validate EventType
        if (eventTypeRaw < 1 || eventTypeRaw > 5)
            return false;

        EventType type = (EventType)eventTypeRaw;

        // 4. Validate Expected Payload Length per EventType
        uint expectedLen = type switch
        {
            EventType.MouseMoveAbsolute => 4, // UInt16 normX (2) + UInt16 normY (2)
            EventType.MouseMoveRelative => 4, // Int16 deltaX (2) + Int16 deltaY (2)
            EventType.MouseButton => 2,       // UInt8 button (1) + UInt8 state (1)
            EventType.KeyboardChar => 2,      // UInt16 utf16Char (2)
            EventType.KeyboardKey => 2,       // UInt8 virtualKey (1) + UInt8 state (1)
            _ => 0
        };

        if (payloadLength != expectedLen)
            return false;

        header = new InputHeader(sequence, timestampMs, type, payloadLength);
        return true;
    }
}
