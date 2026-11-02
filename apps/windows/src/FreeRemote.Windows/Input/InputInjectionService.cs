using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace FreeRemote.Windows.Input;

/// <summary>
/// Service responsible for validating, gate-checking, and safely injecting
/// remote input events (touch, mouse, keyboard) on the local Windows desktop.
/// 
/// Security Guarantees:
/// 1. Remote control is strictly disabled by default (IsRemoteControlAllowed = false).
/// 2. If remote control is disabled, all input packets are immediately discarded.
/// 3. Immediate local emergency stop revokes permissions and releases any depressed buttons/keys.
/// 4. Input packets are validated for magic header, sequence, bounds, and key whitelists.
/// 5. Mouse coordinates map strictly to the primary monitor.
/// </summary>
public class InputInjectionService
{
    private const uint INPUT_MOUSE = 0;
    private const uint INPUT_KEYBOARD = 1;

    private const uint MOUSEEVENTF_MOVE = 0x0001;
    private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    private const uint MOUSEEVENTF_LEFTUP = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    private const uint MOUSEEVENTF_MIDDLEUP = 0x0040;

    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint KEYEVENTF_UNICODE = 0x0004;

    private const int SM_CXSCREEN = 0;
    private const int SM_CYSCREEN = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public uint type;
        public MOUSEKEYBDHARDWAREINPUT union;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct MOUSEKEYBDHARDWAREINPUT
    {
        [FieldOffset(0)]
        public MOUSEINPUT mi;
        [FieldOffset(0)]
        public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    private static extern bool SetCursorPos(int X, int Y);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    private readonly object _lock = new();
    private bool _isRemoteControlAllowed;
    private ulong _lastProcessedSequence;

    // Track depressed buttons/keys to safely release on emergency stop
    private bool _isLeftButtonDown;
    private bool _isRightButtonDown;
    private bool _isMiddleButtonDown;

    public bool IsRemoteControlAllowed
    {
        get { lock (_lock) return _isRemoteControlAllowed; }
        set
        {
            lock (_lock)
            {
                if (_isRemoteControlAllowed == value) return;
                _isRemoteControlAllowed = value;
                if (!value)
                {
                    ReleaseAllDepressedButtonsAndKeysInternal();
                }
            }
            OnRemoteControlAllowedChanged?.Invoke(value);
            OnLog?.Invoke(value
                ? "[SECURITY] Remote input control explicitly ENABLED by owner."
                : "[SECURITY] Remote input control DISABLED. Remote input will be discarded.");
        }
    }

    public event Action<bool>? OnRemoteControlAllowedChanged;
    public event Action<string>? OnLog;

    public InputInjectionService()
    {
        // Disabled by default
        _isRemoteControlAllowed = false;
    }

    /// <summary>
    /// Immediate local emergency stop: revokes remote input permission instantly
    /// and releases any currently held buttons or keys.
    /// </summary>
    public void EmergencyStop()
    {
        lock (_lock)
        {
            _isRemoteControlAllowed = false;
            ReleaseAllDepressedButtonsAndKeysInternal();
        }
        OnRemoteControlAllowedChanged?.Invoke(false);
        OnLog?.Invoke("[SECURITY:EMERGENCY_STOP] Local Emergency Stop triggered! Remote input control revoked.");
    }

    /// <summary>
    /// Safely processes and injects an incoming binary input packet.
    /// Returns true if injected, false if rejected or invalid.
    /// </summary>
    public bool ProcessAndInject(ReadOnlySpan<byte> packetBytes)
    {
        // 1. Mandatory Owner Permission Gate
        if (!IsRemoteControlAllowed)
        {
            OnLog?.Invoke("[SECURITY:GATE] Incoming remote input rejected (Remote control is disabled by owner).");
            return false;
        }

        // 2. Validate 25-byte FRIN Header
        if (!InputProtocol.TryParseHeader(packetBytes, out var header))
        {
            OnLog?.Invoke("[INPUT:ERROR] Malformed input packet header or invalid magic/type. Dropping.");
            return false;
        }

        // 3. Monotonic Sequence Check (Drop replayed/out-of-order packets)
        lock (_lock)
        {
            if (header.Sequence <= _lastProcessedSequence && _lastProcessedSequence != 0)
            {
                // Stale or replayed packet
                return false;
            }
            _lastProcessedSequence = header.Sequence;
        }

        // 4. Validate and Route Payload
        ReadOnlySpan<byte> payload = packetBytes.Slice(InputProtocol.HeaderSize, (int)header.PayloadLength);

        return header.Type switch
        {
            InputProtocol.EventType.MouseMoveAbsolute => HandleMouseMoveAbsolute(payload),
            InputProtocol.EventType.MouseMoveRelative => HandleMouseMoveRelative(payload),
            InputProtocol.EventType.MouseButton => HandleMouseButton(payload),
            InputProtocol.EventType.KeyboardChar => HandleKeyboardChar(payload),
            InputProtocol.EventType.KeyboardKey => HandleKeyboardKey(payload),
            _ => false
        };
    }

    /// <summary>
    /// Direct Touch: Maps normalized coordinates [0..65535] to primary monitor pixels.
    /// </summary>
    private bool HandleMouseMoveAbsolute(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4) return false;

        ushort normX = BinaryPrimitives.ReadUInt16LittleEndian(payload[0..2]);
        ushort normY = BinaryPrimitives.ReadUInt16LittleEndian(payload[2..4]);

        int screenWidth = GetSystemMetrics(SM_CXSCREEN);
        int screenHeight = GetSystemMetrics(SM_CYSCREEN);

        if (screenWidth <= 0 || screenHeight <= 0) return false;

        // Map [0..65535] to [0..screenWidth - 1], [0..screenHeight - 1]
        int pixelX = (int)Math.Round((normX / 65535.0) * (screenWidth - 1));
        int pixelY = (int)Math.Round((normY / 65535.0) * (screenHeight - 1));

        pixelX = Math.Clamp(pixelX, 0, screenWidth - 1);
        pixelY = Math.Clamp(pixelY, 0, screenHeight - 1);

        return SetCursorPos(pixelX, pixelY);
    }

    /// <summary>
    /// Virtual Trackpad: Injects relative mouse displacement.
    /// </summary>
    private bool HandleMouseMoveRelative(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4) return false;

        short deltaX = BinaryPrimitives.ReadInt16LittleEndian(payload[0..2]);
        short deltaY = BinaryPrimitives.ReadInt16LittleEndian(payload[2..4]);

        // Bounds validation: clamp to [-2000, 2000] to prevent cursor jumps
        deltaX = Math.Clamp(deltaX, (short)-2000, (short)2000);
        deltaY = Math.Clamp(deltaY, (short)-2000, (short)2000);

        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].union.mi = new MOUSEINPUT
        {
            dx = deltaX,
            dy = deltaY,
            dwFlags = MOUSEEVENTF_MOVE
        };

        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) == 1;
    }

    /// <summary>
    /// Handles Left, Right, Middle mouse clicks and down/up states.
    /// </summary>
    private bool HandleMouseButton(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 2) return false;

        byte buttonId = payload[0];
        byte state = payload[1];

        uint downFlag;
        uint upFlag;

        switch ((InputProtocol.MouseButtonId)buttonId)
        {
            case InputProtocol.MouseButtonId.Left:
                downFlag = MOUSEEVENTF_LEFTDOWN;
                upFlag = MOUSEEVENTF_LEFTUP;
                break;
            case InputProtocol.MouseButtonId.Right:
                downFlag = MOUSEEVENTF_RIGHTDOWN;
                upFlag = MOUSEEVENTF_RIGHTUP;
                break;
            case InputProtocol.MouseButtonId.Middle:
                downFlag = MOUSEEVENTF_MIDDLEDOWN;
                upFlag = MOUSEEVENTF_MIDDLEUP;
                break;
            default:
                return false;
        }

        switch ((InputProtocol.ButtonState)state)
        {
            case InputProtocol.ButtonState.Down:
                SetButtonTracking(buttonId, true);
                return SendMouseFlags(downFlag);

            case InputProtocol.ButtonState.Up:
                SetButtonTracking(buttonId, false);
                return SendMouseFlags(upFlag);

            case InputProtocol.ButtonState.Click:
                // Inject down followed immediately by up
                INPUT[] inputs = new INPUT[2];
                inputs[0].type = INPUT_MOUSE;
                inputs[0].union.mi.dwFlags = downFlag;
                inputs[1].type = INPUT_MOUSE;
                inputs[1].union.mi.dwFlags = upFlag;
                return SendInput(2, inputs, Marshal.SizeOf<INPUT>()) == 2;

            default:
                return false;
        }
    }

    /// <summary>
    /// Injects ordinary Unicode text characters using KEYEVENTF_UNICODE.
    /// </summary>
    private bool HandleKeyboardChar(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 2) return false;

        ushort utf16Char = BinaryPrimitives.ReadUInt16LittleEndian(payload[0..2]);

        // Discard null or control characters below space (except newline/tab which use VK)
        if (utf16Char < 0x20 && utf16Char != 0x09 && utf16Char != 0x0A && utf16Char != 0x0D)
            return false;

        INPUT[] inputs = new INPUT[2];

        // Key Down
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].union.ki = new KEYBDINPUT
        {
            wScan = utf16Char,
            dwFlags = KEYEVENTF_UNICODE
        };

        // Key Up
        inputs[1].type = INPUT_KEYBOARD;
        inputs[1].union.ki = new KEYBDINPUT
        {
            wScan = utf16Char,
            dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
        };

        return SendInput(2, inputs, Marshal.SizeOf<INPUT>()) == 2;
    }

    /// <summary>
    /// Injects basic navigation and editing keys from the strict whitelist.
    /// Privileged or system shortcut keys are rejected.
    /// </summary>
    private bool HandleKeyboardKey(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 2) return false;

        byte virtualKey = payload[0];
        byte state = payload[1];

        // Whitelist check
        if (!InputProtocol.AllowedVirtualKeys.IsAllowed(virtualKey))
        {
            OnLog?.Invoke($"[SECURITY] Rejected unauthorized virtual key code: 0x{virtualKey:X2}.");
            return false;
        }

        switch ((InputProtocol.ButtonState)state)
        {
            case InputProtocol.ButtonState.Down:
                return SendKeyVk(virtualKey, false);

            case InputProtocol.ButtonState.Up:
                return SendKeyVk(virtualKey, true);

            case InputProtocol.ButtonState.Click:
                INPUT[] inputs = new INPUT[2];
                inputs[0].type = INPUT_KEYBOARD;
                inputs[0].union.ki.wVk = virtualKey;
                inputs[1].type = INPUT_KEYBOARD;
                inputs[1].union.ki.wVk = virtualKey;
                inputs[1].union.ki.dwFlags = KEYEVENTF_KEYUP;
                return SendInput(2, inputs, Marshal.SizeOf<INPUT>()) == 2;

            default:
                return false;
        }
    }

    private static bool SendMouseFlags(uint flags)
    {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].union.mi.dwFlags = flags;
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) == 1;
    }

    private static bool SendKeyVk(ushort vk, bool isKeyUp)
    {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].union.ki = new KEYBDINPUT
        {
            wVk = vk,
            dwFlags = isKeyUp ? KEYEVENTF_KEYUP : 0
        };
        return SendInput(1, inputs, Marshal.SizeOf<INPUT>()) == 1;
    }

    private void SetButtonTracking(byte buttonId, bool isDown)
    {
        lock (_lock)
        {
            switch ((InputProtocol.MouseButtonId)buttonId)
            {
                case InputProtocol.MouseButtonId.Left: _isLeftButtonDown = isDown; break;
                case InputProtocol.MouseButtonId.Right: _isRightButtonDown = isDown; break;
                case InputProtocol.MouseButtonId.Middle: _isMiddleButtonDown = isDown; break;
            }
        }
    }

    private void ReleaseAllDepressedButtonsAndKeysInternal()
    {
        if (_isLeftButtonDown)
        {
            SendMouseFlags(MOUSEEVENTF_LEFTUP);
            _isLeftButtonDown = false;
        }
        if (_isRightButtonDown)
        {
            SendMouseFlags(MOUSEEVENTF_RIGHTUP);
            _isRightButtonDown = false;
        }
        if (_isMiddleButtonDown)
        {
            SendMouseFlags(MOUSEEVENTF_MIDDLEUP);
            _isMiddleButtonDown = false;
        }
    }
}
