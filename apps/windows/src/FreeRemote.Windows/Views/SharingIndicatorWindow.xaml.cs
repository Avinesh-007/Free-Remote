using System;
using System.Windows;

namespace FreeRemote.Windows.Views;

public partial class SharingIndicatorWindow : Window
{
    public event Action? OnStopRequested;

    public SharingIndicatorWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        // Position at top-center of primary screen
        double screenWidth = SystemParameters.PrimaryScreenWidth;
        Left = (screenWidth - Width) / 2.0;
        Top = 16.0;
    }

    public void UpdateStatus(string message)
    {
        Dispatcher.Invoke(() =>
        {
            StatusText.Text = message;
        });
    }

    private void StopButton_Click(object sender, RoutedEventArgs e)
    {
        OnStopRequested?.Invoke();
    }
}
