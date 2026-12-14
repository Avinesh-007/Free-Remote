using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using FreeRemote.Windows.Capture;
using FreeRemote.Windows.DeskPilot;
using FreeRemote.Windows.FileTransfer;
using FreeRemote.Windows.Input;
using FreeRemote.Windows.Network;
using FreeRemote.Windows.Views;
using WFormScreen = System.Windows.Forms.Screen;

namespace FreeRemote.Windows;

public partial class MainWindow : Window
{
    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(POINT pt, uint dwFlags);

    private class MonitorItem
    {
        public IntPtr HMonitor { get; set; }
        public string DisplayName { get; set; } = string.Empty;
        public override string ToString() => DisplayName;
    }

    private readonly ScreenCaptureService _captureService;
    private readonly CaptureIpcClient _ipcClient;
    private readonly InputInjectionService _inputService;
    private readonly FileTransferIpcClient _fileIpcClient;
    private readonly FileReceiverService _fileReceiverService;
    private readonly DeskPilotIpcClient _deskPilotIpcClient;
    private readonly DeskPilotService _deskPilotService;

    private SharingIndicatorWindow? _indicatorWindow;
    private readonly DispatcherTimer _telemetryTimer;
    private readonly DispatcherTimer _hostStatusTimer;
    private string _latestConnectionHex = string.Empty;

    private ulong? _pendingOfferTransferId;
    private ulong? _activeTransferId;

    public MainWindow()
    {
        InitializeComponent();

        _captureService = new ScreenCaptureService();
        _ipcClient = new CaptureIpcClient();
        _inputService = new InputInjectionService();
        _fileIpcClient = new FileTransferIpcClient();
        _fileReceiverService = new FileReceiverService(_fileIpcClient);
        _deskPilotIpcClient = new DeskPilotIpcClient();
        _deskPilotService = new DeskPilotService(_deskPilotIpcClient, _inputService);

        _deskPilotIpcClient.OnLog += Log;
        _deskPilotService.OnLog += Log;
        _deskPilotService.OnCommandActivity += (op, detail) =>
        {
            Log($"[DESKPILOT] {op}: {detail}");
            Dispatcher.InvokeAsync(() =>
            {
                DeskPilotExecSummaryText.Text =
                    $"DeskPilot Executions: {_deskPilotService.CommandsExecuted} | Dedup Prevented: {_deskPilotService.DuplicatesPrevented} | Last: {op} ({detail})";
            });
        };
        _deskPilotIpcClient.OnConnected += () => Dispatcher.Invoke(() =>
        {
            DeskPilotStatusBadge.Text = "DeskPilot S6: Connected";
            DeskPilotStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x81, 0xC7, 0x84));
            DeskPilotStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1B, 0x38, 0x20));
        });
        _deskPilotIpcClient.OnDisconnected += () => Dispatcher.Invoke(() =>
        {
            DeskPilotStatusBadge.Text = "DeskPilot S6: Disconnected";
            DeskPilotStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26));
            DeskPilotStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
        });

        // Screen Capture & Input Wiring
        _captureService.OnLog += Log;
        _captureService.OnFrameReady += OnFrameReady;
        _captureService.OnCaptureStopped += OnCaptureStopped;

        _inputService.OnLog += Log;
        _inputService.OnRemoteControlAllowedChanged += OnRemoteControlAllowedChanged;

        _ipcClient.OnLog += Log;
        _ipcClient.OnConnected += () => Dispatcher.Invoke(() =>
        {
            IpcStatusBadge.Text = "Capture IPC: Connected";
            IpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x81, 0xC7, 0x84)); // Green
            IpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1B, 0x38, 0x20));
        });

        _ipcClient.OnDisconnected += () => Dispatcher.Invoke(() =>
        {
            IpcStatusBadge.Text = "Capture IPC: Disconnected";
            IpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26)); // Orange
            IpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
        });

        _ipcClient.OnInputPacketReceived += (packet) => _inputService.ProcessAndInject(packet);

        // File Transfer IPC & Service Wiring
        _fileIpcClient.OnLog += Log;
        _fileReceiverService.OnLog += Log;

        _fileIpcClient.OnConnected += () => Dispatcher.Invoke(() =>
        {
            FileIpcStatusBadge.Text = "File Bridge: Connected";
            FileIpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x81, 0xC7, 0x84)); // Green
            FileIpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1B, 0x38, 0x20));
        });

        _fileIpcClient.OnDisconnected += () => Dispatcher.Invoke(() =>
        {
            FileIpcStatusBadge.Text = "File Bridge: Disconnected";
            FileIpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26)); // Orange
            FileIpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
        });

        _fileReceiverService.OnTransferOffered += OnTransferOffered;
        _fileReceiverService.OnTransferProgress += OnTransferProgress;
        _fileReceiverService.OnTransferCompleted += OnTransferCompleted;
        _fileReceiverService.OnTransferFailed += OnTransferFailed;

        _telemetryTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _telemetryTimer.Tick += UpdateTelemetry;

        _hostStatusTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(1500)
        };
        _hostStatusTimer.Tick += (_, _) => RefreshHostStatusBanner();
        _hostStatusTimer.Start();

        PreviewKeyDown += OnPreviewKeyDown;
        Loaded += OnWindowLoaded;
        Closing += OnWindowClosing;
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        EnumerateMonitors();
        EnumerateFpsOptions();
        DestinationPathTextBox.Text = _fileReceiverService.DestinationDirectory;

        Log("[INIT] FreeRemote Windows Screen Capture, Remote Input & File Transfer Initialized.");

        // Start continuous background auto-reconnect loops
        _ipcClient.StartAutoConnect();
        _fileIpcClient.StartAutoConnect();
        _deskPilotIpcClient.StartAutoConnect();
        RefreshHostStatusBanner();
        Log($"[DESKPILOT] Demo Workspace ready at: {_deskPilotService.Tier1.DemoWorkspacePath}");
    }

    private void RefreshHostStatusBanner()
    {
        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string statusPath = Path.Combine(localAppData, "FreeRemote", "host_status.json");
            if (!File.Exists(statusPath))
            {
                HostEndpointIdText.Text = "Host Identity: Start Rust iroh-poc host to publish EndpointId";
                PairingStatusText.Text = "Pairing: Waiting for Rust core | Connected Android: None";
                CopyConnectStringButton.IsEnabled = false;
                return;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(statusPath));
            var root = doc.RootElement;
            bool online = root.TryGetProperty("online", out var onEl) && onEl.GetBoolean();
            string hostId = root.TryGetProperty("hostEndpointId", out var hEl) ? hEl.GetString() ?? "-" : "-";
            int paired = root.TryGetProperty("pairedPeersCount", out var pEl) ? pEl.GetInt32() : 0;
            _latestConnectionHex = root.TryGetProperty("connectionStringHex", out var cEl) ? cEl.GetString() ?? string.Empty : string.Empty;

            var activeList = new List<string>();
            if (root.TryGetProperty("activePeers", out var apEl) && apEl.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var item in apEl.EnumerateArray())
                {
                    string? s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) activeList.Add(s);
                }
            }

            HostEndpointIdText.Text = online
                ? $"Host Identity: {hostId} [ONLINE]"
                : $"Host Identity: {hostId} [OFFLINE]";
            PairingStatusText.Text = activeList.Count > 0
                ? $"Paired Devices: {paired} | Connected Android: {string.Join(", ", activeList.ConvertAll(id => id.Length > 14 ? id[..14] + "..." : id))}"
                : $"Paired Devices: {paired} | Connected Android: Waiting for connection";
            CopyConnectStringButton.IsEnabled = online && !string.IsNullOrWhiteSpace(_latestConnectionHex);
        }
        catch
        {
        }
    }

    private void CopyConnectStringButton_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(_latestConnectionHex))
        {
            System.Windows.Clipboard.SetText(_latestConnectionHex);
            Log("[CONFIG] Copied host connection string (Hex) to clipboard for Android DeskPilot.");
        }
    }

    private void ResetDemoWorkspaceButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string ws = DemoWorkspaceManager.PrepareCleanDemoWorkspace(_deskPilotService.Tier1.DemoWorkspacePath);
            Log($"[DEMO] Reset clean DeskPilot workspace at: {ws} (old consolidated PDFs removed).");
        }
        catch (Exception ex)
        {
            Log($"[DEMO:ERROR] Failed to reset demo workspace: {ex.Message}");
        }
    }

    private void EnumerateMonitors()
    {
        MonitorComboBox.Items.Clear();
        var screens = WFormScreen.AllScreens;

        for (int i = 0; i < screens.Length; i++)
        {
            var s = screens[i];
            var pt = new POINT { X = s.Bounds.Left + 10, Y = s.Bounds.Top + 10 };
            IntPtr hMon = MonitorFromPoint(pt, 2 /* MONITOR_DEFAULTTONEAREST */);

            string name = $"Display {i + 1} ({s.Bounds.Width}x{s.Bounds.Height}){(s.Primary ? " [Primary]" : "")}";
            var item = new MonitorItem
            {
                HMonitor = hMon,
                DisplayName = name
            };
            MonitorComboBox.Items.Add(item);
        }

        if (MonitorComboBox.Items.Count > 0)
            MonitorComboBox.SelectedIndex = 0;
    }

    private void EnumerateFpsOptions()
    {
        FpsComboBox.Items.Clear();
        FpsComboBox.Items.Add(10);
        FpsComboBox.Items.Add(15);
        FpsComboBox.Items.Add(30);
        FpsComboBox.SelectedIndex = 1; // Default 15 FPS
    }

    private void AllowRemoteControlCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        _inputService.IsRemoteControlAllowed = AllowRemoteControlCheckBox.IsChecked == true;
    }

    private void RevokeControlButton_Click(object sender, RoutedEventArgs e)
    {
        _deskPilotService.EmergencyStopAll();
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        // Local emergency stop shortcut: Escape or Pause immediately revokes remote input & cancels DeskPilot jobs
        if (e.Key == Key.Escape || e.Key == Key.Pause)
        {
            _deskPilotService.EmergencyStopAll();
            e.Handled = true;
        }
    }

    private void OnRemoteControlAllowedChanged(bool allowed)
    {
        Dispatcher.Invoke(() =>
        {
            AllowRemoteControlCheckBox.IsChecked = allowed;
            RevokeControlButton.IsEnabled = allowed;

            if (allowed)
            {
                RemoteControlStatusBadge.Text = "Remote Control: Active (Allowed)";
                RemoteControlStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0x91, 0x00)); // Amber
                RemoteControlStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x3E, 0x27, 0x00));
            }
            else
            {
                RemoteControlStatusBadge.Text = "Remote Control: Disabled";
                RemoteControlStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xAA, 0xAA, 0xAA));
                RemoteControlStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
            }

            _indicatorWindow?.SetRemoteControlActive(allowed);
        });
    }

    private void StartButton_Click(object sender, RoutedEventArgs e)
    {
        if (MonitorComboBox.SelectedItem is not MonitorItem selectedMon)
        {
            Log("[ERROR] No display monitor selected.");
            return;
        }

        int targetFps = FpsComboBox.SelectedItem is int fps ? fps : 15;

        StartButton.IsEnabled = false;
        MonitorComboBox.IsEnabled = false;
        FpsComboBox.IsEnabled = false;
        StopButton.IsEnabled = true;

        Log($"[START] Owner explicitly initiated screen sharing on '{selectedMon.DisplayName}' at {targetFps} FPS.");

        if (!_ipcClient.IsConnected)
        {
            Log("[WARN] Local Rust Host capture IPC is currently disconnected. Frames will forward automatically when connected.");
        }

        // 1. Show Persistent Topmost Sharing Indicator
        _indicatorWindow = new SharingIndicatorWindow();
        _indicatorWindow.OnStopRequested += () => Dispatcher.Invoke(StopSharing);
        _indicatorWindow.OnStopRemoteControlRequested += () => _inputService.EmergencyStop();
        _indicatorWindow.SetRemoteControlActive(_inputService.IsRemoteControlAllowed);
        _indicatorWindow.UpdateStatus($"Sharing '{selectedMon.DisplayName}' ({ScreenCaptureService.TargetWidth}x{ScreenCaptureService.TargetHeight} downscaled)");
        _indicatorWindow.Show();

        // 2. Start WGC Capture
        try
        {
            _captureService.StartCapture(selectedMon.HMonitor, targetFps);
            _telemetryTimer.Start();
        }
        catch (Exception ex)
        {
            Log($"[ERROR] Failed to start capture: {ex.Message}");
            StopSharing();
        }
    }

    private void StopButton_Click(object sender, RoutedEventArgs e)
    {
        StopSharing();
    }

    private void StopSharing()
    {
        if (!_captureService.IsCapturing) return;

        Log("[STOP] User requested stop screen sharing.");
        _telemetryTimer.Stop();

        _captureService.StopCapture();

        if (_indicatorWindow != null)
        {
            _indicatorWindow.Close();
            _indicatorWindow = null;
        }

        StartButton.IsEnabled = true;
        MonitorComboBox.IsEnabled = true;
        FpsComboBox.IsEnabled = true;
        StopButton.IsEnabled = false;

        FpsText.Text = "0.0";
        BandwidthText.Text = "0.0 KB/s";
    }

    private void OnFrameReady(byte[] packet)
    {
        _ipcClient.SendFrame(packet);
    }

    private void OnCaptureStopped()
    {
        Dispatcher.Invoke(() =>
        {
            StartButton.IsEnabled = true;
            MonitorComboBox.IsEnabled = true;
            FpsComboBox.IsEnabled = true;
            StopButton.IsEnabled = false;
        });
    }

    private void UpdateTelemetry(object? sender, EventArgs e)
    {
        FpsText.Text = _captureService.CurrentFps.ToString("F1");
        FrameSizeText.Text = $"{_captureService.AverageFrameSizeKb:F1} KB";
        BandwidthText.Text = $"{_captureService.BandwidthKbps / 8.0:F1} KB/s ({_captureService.BandwidthKbps / 1024.0:F2} Mbps)";
        FramesSentText.Text = _captureService.TotalFramesSent.ToString();
    }

    #region File Transfer Event Handlers & Actions

    private void ChangeFolderButton_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select destination directory for incoming files",
            UseDescriptionForTitle = true,
            SelectedPath = _fileReceiverService.DestinationDirectory
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            string chosenPath = dialog.SelectedPath;
            if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(chosenPath))
            {
                System.Windows.MessageBox.Show(
                    "The selected folder contains a symlink or junction reparse point. Please select a standard directory.",
                    "Security Warning",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning
                );
                return;
            }

            _fileReceiverService.DestinationDirectory = chosenPath;
            DestinationPathTextBox.Text = chosenPath;
            Log($"[CONFIG] File download destination set to: {chosenPath}");
        }
    }

    private void AcceptOfferButton_Click(object sender, RoutedEventArgs e)
    {
        if (_pendingOfferTransferId.HasValue)
        {
            ulong transferId = _pendingOfferTransferId.Value;
            _pendingOfferTransferId = null;
            IncomingOfferPanel.Visibility = Visibility.Collapsed;

            _activeTransferId = transferId;
            TransferProgressPanel.Visibility = Visibility.Visible;
            TransferProgressBar.Value = 0;
            TransferProgressStatsText.Text = "Starting transfer...";

            _ = _fileReceiverService.AcceptOfferAsync(transferId);
        }
    }

    private void RejectOfferButton_Click(object sender, RoutedEventArgs e)
    {
        if (_pendingOfferTransferId.HasValue)
        {
            ulong transferId = _pendingOfferTransferId.Value;
            _pendingOfferTransferId = null;
            IncomingOfferPanel.Visibility = Visibility.Collapsed;
            _ = _fileReceiverService.RejectOfferAsync(transferId);
        }
    }

    private void CancelTransferButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferId.HasValue)
        {
            ulong transferId = _activeTransferId.Value;
            _ = _fileReceiverService.CancelTransferAsync(transferId, FileTransferProtocol.CancelReason.UserCancelled);
        }
    }

    private void OnTransferOffered(FileTransferOfferEventArgs e)
    {
        Dispatcher.Invoke(() =>
        {
            _pendingOfferTransferId = e.TransferId;
            OfferDetailsTextBlock.Text = $"Filename: {e.SanitizedFileName} ({e.FormattedSize})";
            IncomingOfferPanel.Visibility = Visibility.Visible;
        });
    }

    private void OnTransferProgress(FileTransferProgressEventArgs e)
    {
        Dispatcher.Invoke(() =>
        {
            if (_activeTransferId == e.TransferId)
            {
                TransferProgressFileNameText.Text = $"Receiving: {e.FileName}";
                TransferProgressStatsText.Text = $"{FileReceiverService.FormatBytes(e.BytesReceived)} / {FileReceiverService.FormatBytes(e.TotalBytes)} ({e.ProgressPercentage:F1}%)";
                TransferProgressBar.Value = e.ProgressPercentage;
            }
        });
    }

    private void OnTransferCompleted(FileTransferCompletedEventArgs e)
    {
        Dispatcher.Invoke(() =>
        {
            if (_activeTransferId == e.TransferId)
            {
                _activeTransferId = null;
                TransferProgressPanel.Visibility = Visibility.Collapsed;
            }
            Log($"[TRANSFER:COMPLETE] File received successfully: {e.SavedFullPath} ({FileReceiverService.FormatBytes(e.FileSize)})");
        });
    }

    private void OnTransferFailed(FileTransferFailedEventArgs e)
    {
        Dispatcher.Invoke(() =>
        {
            if (_pendingOfferTransferId == e.TransferId)
            {
                _pendingOfferTransferId = null;
                IncomingOfferPanel.Visibility = Visibility.Collapsed;
            }
            if (_activeTransferId == e.TransferId)
            {
                _activeTransferId = null;
                TransferProgressPanel.Visibility = Visibility.Collapsed;
            }
            Log($"[TRANSFER:FAILED] Transfer failed for '{e.FileName}': {e.Reason}");
        });
    }

    #endregion

    private void Log(string message)
    {
        Dispatcher.InvokeAsync(() =>
        {
            string line = $"[{DateTime.Now:HH:mm:ss.fff}] {message}\r\n";
            LogTextBox.AppendText(line);
            LogTextBox.ScrollToEnd();
        });
    }

    private void OnWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _deskPilotService.EmergencyStopAll();
        StopSharing();
        _deskPilotService.Dispose();
        _deskPilotIpcClient.Dispose();
        _fileReceiverService.Dispose();
        _fileIpcClient.Dispose();
        _captureService.Dispose();
        _ipcClient.Dispose();
    }
}
