using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FreeRemote.Windows.Network;

/// <summary>
/// Shared loopback TCP IPC authentication helper implementing the 36-byte FRAU -> 4-byte FRAK
/// handshake used across FreeRemote local IPC bridges (ports 49152 and 49154).
/// </summary>
public static class LoopbackIpcAuth
{
    public const int TokenLength = 32;
    public const int AuthPacketLength = 36; // 4 bytes "FRAU" + 32 bytes token
    public const int AuthTimeoutSeconds = 2;

    public static readonly byte[] AuthMagic = Encoding.ASCII.GetBytes("FRAU");
    public static readonly byte[] AuthAck = Encoding.ASCII.GetBytes("FRAK");

    /// <summary>
    /// Resolves %LOCALAPPDATA%\FreeRemote\&lt;tokenFileName&gt;.
    /// </summary>
    public static string GetTokenPath(string tokenFileName)
    {
        string? localAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            string? userProfile = Environment.GetEnvironmentVariable("USERPROFILE");
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                localAppData = Path.Combine(userProfile, "AppData", "Local");
            }
            else
            {
                localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            }
        }
        return Path.Combine(localAppData, "FreeRemote", tokenFileName);
    }

    /// <summary>
    /// Reads a 32-byte IPC token file safely and performs the FRAU -> FRAK handshake within 2 seconds.
    /// Throws on missing token, invalid size, timeout, or invalid host acknowledgment.
    /// </summary>
    public static async Task AuthenticateAsync(
        NetworkStream stream,
        string tokenPath,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(tokenPath))
        {
            throw new FileNotFoundException($"IPC authentication token not found at '{tokenPath}'.", tokenPath);
        }

        byte[] secretToken = await File.ReadAllBytesAsync(tokenPath, cancellationToken);
        byte[]? authPayload = null;
        try
        {
            if (secretToken.Length != TokenLength)
            {
                throw new InvalidDataException($"IPC token file has invalid size ({secretToken.Length} bytes, expected {TokenLength}).");
            }

            using var authCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            authCts.CancelAfter(TimeSpan.FromSeconds(AuthTimeoutSeconds));

            authPayload = new byte[AuthPacketLength];
            Buffer.BlockCopy(AuthMagic, 0, authPayload, 0, 4);
            Buffer.BlockCopy(secretToken, 0, authPayload, 4, TokenLength);

            await stream.WriteAsync(authPayload.AsMemory(0, AuthPacketLength), authCts.Token);
            await stream.FlushAsync(authCts.Token);

            byte[] ackBuffer = new byte[4];
            int ackRead = 0;
            while (ackRead < 4)
            {
                int read = await stream.ReadAsync(ackBuffer.AsMemory(ackRead, 4 - ackRead), authCts.Token);
                if (read == 0)
                {
                    throw new IOException("Rust Host closed connection during IPC authentication.");
                }
                ackRead += read;
            }

            if (ackBuffer[0] != AuthAck[0] || ackBuffer[1] != AuthAck[1] ||
                ackBuffer[2] != AuthAck[2] || ackBuffer[3] != AuthAck[3])
            {
                throw new InvalidDataException("Invalid IPC authentication response received from Rust Host.");
            }
        }
        finally
        {
            Array.Clear(secretToken, 0, secretToken.Length);
            if (authPayload != null)
            {
                Array.Clear(authPayload, 0, authPayload.Length);
            }
        }
    }
}
