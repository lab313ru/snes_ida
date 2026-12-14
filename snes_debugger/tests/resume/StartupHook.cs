using System;
using System.IO;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

// Invoke the same Pause shortcut as Esc inside the disposable Mesen instance.
internal static class StartupHook
{
    public static void Initialize()
    {
        Window.WindowOpenedEvent.AddClassHandler<Window>((window, _) => {
            if(window.GetType().FullName != "Mesen.Windows.MainWindow") return;
            var assembly = window.GetType().Assembly;
            var command = assembly.GetType("Mesen.Interop.EmuApi").GetMethod("ExecuteShortcut");
            var type = command.GetParameters()[0].ParameterType;
            var value = Activator.CreateInstance(type);
            var field = type.GetField("Shortcut");
            field.SetValue(value, Enum.Parse(field.FieldType, "Pause"));
            string signal = Environment.GetEnvironmentVariable("MESEN_ESC_SIGNAL");
            DispatcherTimer.Run(() => {
                if(File.Exists(signal)) {
                    File.Delete(signal);
                    command.Invoke(null, new object[] { value });
                }
                return true;
            }, TimeSpan.FromMilliseconds(30));
        });
    }
}
