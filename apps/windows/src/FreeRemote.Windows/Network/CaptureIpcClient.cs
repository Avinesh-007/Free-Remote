using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace FreeRemote.Windows.Network;

public class CaptureIpcClient : IDisposable
{
    private const string Host = "127.0.0.1";
    private const int Port = 49152;
    private const int ReconnectIntervalMs = 1500; // Continuous 1.5-second reconnect loop

    private readonly object _lock = new();
    private TcpClient? _tcpClient;
    private NetworkStream? _networkStream;
    private bool _isConnected;
    private CancellationTokenSource? _cts;
    private Task? _reconnectLoopTask;
    private int _consecutiveFailures;

    public bool IsConnected
    {
        get { lock (_lock) return _isConnected; }
    }

    public event Action<string>? OnLog;
    public event Action? OnConnected;
    public event Action? OnDisconnected;

    /// <summary>
    /// Starts the continuous background auto-reconnect loop on app startup.
    /// Probes 127.0.0.1:49152 every 1.5 seconds when not connected.
    /// </summary>
    public void StartAutoConnect()
    {
        lock (_lock)
        {
            if (_cts != null && !_cts.IsCancellationRequested) return;

            _cts = new CancellationTokenSource();
            _reconnectLoopTask = Task.Run(() => ReconnectLoopAsync(_cts.Token));
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken token)
    {
        OnLog?.Invoke($"[IPC:INIT] Continuous auto-reconnect active for {Host}:{Port} (1.5s interval)...");

        while (!token.IsCancellationRequested)
        {
            if (!IsConnected)
            {
                try
                {
                    var client = new TcpClient();
                    // Disable Nagle's algorithm for immediate frame packet transmission
                    client.NoDelay = true;

                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    connectCts.CancelAfter(1400);

                    await client.ConnectAsync(Host, Port, connectCts.Token);

                    lock (_lock)
                    {
                        _tcpClient = client;
                        _networkStream = client.GetStream();
                        _isConnected = true;
                        _consecutiveFailures = 0;
                    }

                    OnLog?.Invoke($"[IPC:CONNECTED] Successfully linked to local FreeRemote Rust Host on port {Port}.");
                    OnConnected?.Invoke();
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _consecutiveFailures++;
                    // Log connection failures instead of silently swallowing them
                    if (_consecutiveFailures == 1)
                    {
                        OnLog?.Invoke($"[IPC:WAIT] Rust Host not yet listening at {Host}:{Port} ({ex.Message}). Retrying every 1.5s...");
                    }
                    else if (_consecutiveFailures % 10 == 0)
                    {
                        // Periodically re-log status every ~15s so user knows it's actively trying
                        OnLog?.Invoke($"[IPC:RETRY] Probing {Host}:{Port}... ({_consecutiveFailures} attempts: {ex.Message})");
                    }
                }
            }
            else
            {
                // Socket health check: verify socket is still open and responsive
                bool isAlive = false;
                lock (_lock)
                {
                    if (_tcpClient?.Client != null)
                    {
                        try
                        {
                            isAlive = !(_tcpClient.Client.Poll(1000, SelectMode.SelectRead) && _tcpClient.Client.Available == 0);
                        }
                        catch
                        {
                            isAlive = false;
                        }
                    }
                }

                if (!isAlive)
                {
                    OnLog?.Invoke("[IPC:WARN] Local Rust Host closed socket or disconnected. Reconnecting...");
                    DisconnectInternal();
                }
            }

            try
            {
                await Task.Delay(ReconnectIntervalMs, token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Sends a frame packet (29-byte header + JPEG payload) across the local IPC link.
    /// </summary>
    public bool SendFrame(byte[] packet)
    {
        lock (_lock)
        {
            if (!_isConnected || _networkStream == null) return false;

            try
            {
                _networkStream.Write(packet, 0, packet.Length);
                return true;
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[IPC:SEND_ERROR] Frame transmission error: {ex.Message}. Dropping frame and reconnecting...");
                DisconnectInternal();
                return false;
            }
        }
    }

    private void DisconnectInternal()
    {
        lock (_lock)
        {
            if (!_isConnected) return;
            _isConnected = false;

            try { _networkStream?.Close(); } catch { }
            try { _tcpClient?.Close(); } catch { }

            _networkStream = null;
            _tcpClient = null;
        }

        OnLog?.Invoke("[IPC:DISCONNECTED] Disconnected from FreeRemote Rust Host.");
        OnDisconnected?.Invoke();
    }

    public void Stop()
    {
        lock (_lock)
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;
        }
        DisconnectInternal();
    }

    public void Dispose()
    {
        Stop();
        GC.SuppressFinalize(this);
    }
}
