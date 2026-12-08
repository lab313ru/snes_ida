using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;

// Test-only startup hook: deliver a file to the real Avalonia drop handler.
internal static class StartupHook
{
    public static void Initialize()
    {
        Window.WindowOpenedEvent.AddClassHandler<Window>((window, _) => {
            if(window.GetType().FullName != "Mesen.Windows.MainWindow") return;
            DispatcherTimer.RunOnce(async () => {
                string path = Environment.GetEnvironmentVariable("MESEN_TEST_DROP_ROM");
                var file = await window.StorageProvider.TryGetFileFromPathAsync(new Uri(path));
                using var data = new DataTransfer();
                data.Add(DataTransferItem.CreateFile(file));
                window.RaiseEvent(new DragEventArgs(DragDrop.DropEvent, data, window, default, KeyModifiers.None));
            }, TimeSpan.FromSeconds(2));
        });
    }
}
