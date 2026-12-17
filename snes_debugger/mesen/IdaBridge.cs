using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Mesen.Debugger;
using Mesen.Debugger.Utilities;
using Mesen.Debugger.Windows;
using Mesen.Debugger.ViewModels;
using Mesen.Interop;
using Mesen.Windows;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Mesen;

internal sealed class IdaBridge
{
    [DllImport(EmuApi.DllName)] private static extern int GetIdaOperand(uint pc, out uint address, out uint width, out uint value);
    [DllImport(EmuApi.DllName)] private static extern void SetIdaOpcodeMap(int enabled);
    [DllImport(EmuApi.DllName)] private static extern uint GetIdaOpcodes([Out] uint[] addresses, uint capacity);
    [DllImport(EmuApi.DllName)] private static extern uint GetIdaOpcodeWidths([Out] ulong[] records, uint capacity);
    [DllImport(EmuApi.DllName)] private static extern ulong GetIdaWidthAt(uint pc, byte opcode, byte flags);
    [DllImport(EmuApi.DllName)] private static extern uint GetIdaScreenshot([Out] byte[] output, uint capacity);
    [DllImport(EmuApi.DllName)] private static extern bool IsExecutionStopped();
    private readonly ulong[] widthBatch = new ulong[1024];
    private static IdaBridge? exitSession;
    private readonly object exitMapLock = new();
    private string? exitMap;
    private int lastWidthCount;
    private readonly uint[] opcodeBatch = new uint[1024];
    private const CpuType Cpu = CpuType.Snes;
    private static readonly string[] padButtons = { "b", "y", "select", "start", "up", "down", "left", "right", "a", "x", "l", "r" };
    private readonly int[] inputScripts = { -1, -1 };
    private readonly string inputMarker = "IDA input " + Guid.NewGuid().ToString("N");
    private int budgetScript = -1;

    private void ClearBudget()
    {
        if(budgetScript >= 0 && DebugApi.GetScriptLog(budgetScript).Contains(inputMarker))
            DebugApi.RemoveScript(budgetScript);
        budgetScript = -1;
    }

    private string ArmBudget(int polls)
    {
        if(polls <= 0 || !EmuApi.IsPaused()) throw new ArgumentException("Queue a positive poll budget while suspended");
        ClearBudget();
        string script = FormattableString.Invariant($@"
            local remaining = {polls}
            emu.addEventCallback(function()
                if remaining > 0 then
                    remaining = remaining - 1
                    if remaining == 0 then emu.log('poll budget reached'); emu.breakExecution() end
                end
            end, emu.eventType.inputPolled)
            emu.log('{inputMarker}')
        ");
        budgetScript = DebugApi.LoadScript("IDA poll budget", "", script);
        if(budgetScript < 0 || !DebugApi.GetScriptLog(budgetScript).Contains(inputMarker)) {
            if(budgetScript >= 0) DebugApi.RemoveScript(budgetScript);
            budgetScript = -1;
            throw new InvalidOperationException("Could not register the poll budget");
        }
        return " queued";
    }

    private void ClearInput(int port)
    {
        int id = inputScripts[port];
        if(id >= 0 && DebugApi.GetScriptLog(id).Contains(inputMarker)) DebugApi.RemoveScript(id);
        inputScripts[port] = -1;
    }

    private string QueueInput(string[] args)
    {
        if(args.Length != 4 || !int.TryParse(args[1], out int port) || port < 1 || port > 2
            || !int.TryParse(args[2], out int polls) || polls < 1
            || !uint.TryParse(args[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint mask)
            || mask == 0 || mask > 0xfff) throw new ArgumentException("Expected INPUT port polls button-mask");
        if(!EmuApi.IsPaused()) throw new InvalidOperationException("Suspend before queuing input");
        port--;
        // Only fixed button names and parsed integers enter the emulator-side callback.
        string fields = string.Join(",", padButtons.Where((_, i) => (mask & (1u << i)) != 0).Select(b => b + "=true"));
        string script = FormattableString.Invariant($@"
            assert(emu.getInput({port}).start ~= nil, 'No SNES pad on this port')
            local remaining = {polls}
            local buttons = {{{fields}}}
            emu.addEventCallback(function()
                if remaining > 0 then
                    emu.setInput(buttons, {port})
                    remaining = remaining - 1
                end
            end, emu.eventType.inputPolled)
            emu.log('{inputMarker}')
        ");
        int id = DebugApi.LoadScript("IDA controller input", "", script);
        if(id < 0 || !DebugApi.GetScriptLog(id).Contains(inputMarker)) {
            if(id >= 0) DebugApi.RemoveScript(id);
            throw new InvalidOperationException("Could not arm input; check that a SNES pad is connected");
        }
        ClearInput(port);
        inputScripts[port] = id;
        return " queued";
    }
    private static string? attachedRom;
    private sealed record Part(uint IdaStart, Breakpoint Bp);
    private readonly Dictionary<uint, List<Part>> owned = new();
    private IEnumerable<Breakpoint> OwnedBreakpoints => owned.Values.SelectMany(parts => parts.Select(part => part.Bp));
    private sealed record Region(uint Base, string Name, MemoryType Type, uint Size);
    private readonly List<Region> regions = new();
    private sealed record Stop(BreakEvent Event);
    private static Stop? lastStop;
    private bool resumed;
    private static long resumeEpoch;
    private long reportedEpoch;

    private void LoadRegions()
    {
        void Add(uint address, string name, MemoryType type)
        {
            int size = DebugApi.GetMemorySize(type);
            if(size <= 0) return;
            regions.Add(new(address, name, type, (uint)size));
        }
        Add(0, "CPU_BUS", MemoryType.SnesMemory);
        Add(0x1000000, "VRAM", MemoryType.SnesVideoRam);
        Add(0x1010000, "CGRAM", MemoryType.SnesCgRam);
        Add(0x1020000, "OAM", MemoryType.SnesSpriteRam);
        Add(0x1030000, "SPC_RAM", MemoryType.SpcRam);
    }

    private Region FindRegion(uint address, uint size)
    {
        return regions.Find(r => size > 0 && address >= r.Base && (ulong)address + size <= (ulong)r.Base + r.Size)
            ?? throw new ArgumentOutOfRangeException(nameof(address));
    }

    private static AddressInfo WatchAddress(uint ea)
    {
        var bus = new AddressInfo { Type = MemoryType.SnesMemory, Address = (int)ea };
        var mapped = DebugApi.GetAbsoluteAddress(bus);
        if(mapped.Address >= 0 && mapped.Type is MemoryType.SnesWorkRam or MemoryType.SnesSaveRam or MemoryType.SnesPrgRom)
            return mapped;
        return bus;
    }

    private static List<Part> MakeWatch(Region region, uint address, uint length, string access)
    {
        var parts = new List<Part>();
        void Append(uint ea, MemoryType type, uint offset, uint count)
        {
            if(parts.Count > 0) {
                var last = parts[^1].Bp;
                if(last.MemoryType == type && last.EndAddress + 1 == offset) {
                    last.EndAddress += count;
                    return;
                }
            }
            parts.Add(new Part(ea, new Breakpoint {
                CpuType = type == MemoryType.SpcRam ? CpuType.Spc : Cpu,
                MemoryType = type, StartAddress = offset, EndAddress = offset + count - 1,
                BreakOnRead = access.Contains('R'), BreakOnWrite = access.Contains('W')
            }));
        }
        void AddBusPage(uint ea, uint count)
        {
            var first = WatchAddress(ea);
            var last = count == 1 ? first : WatchAddress(ea + count - 1);
            if(first.Type == last.Type && last.Address - first.Address == count - 1) {
                Append(ea, first.Type, (uint)first.Address, count);
            } else {
                // Small SRAM chips can wrap inside one 4 KiB mapping page.
                uint half = count / 2;
                AddBusPage(ea, half);
                AddBusPage(ea + half, count - half);
            }
        }
        if(region.Type == MemoryType.SnesMemory) {
            for(uint ea = address; ea < address + length;) {
                uint count = Math.Min(address + length - ea, 0x1000u - (ea & 0xfff));
                AddBusPage(ea, count);
                ea += count;
            }
        } else {
            Append(address, region.Type, address - region.Base, length);
        }
        return parts;
    }

    private MesenWindow? lease;
    private string? rom;

    [STAThread]
    public static int Main(string[] args)
    {
        static bool IsStandalone(string arg) => arg.Equals("--no-ida", StringComparison.OrdinalIgnoreCase);
        if(args.Any(IsStandalone)) {
            Program.Standalone = true;
            return Program.Main(args.Where(arg => !IsStandalone(arg)).ToArray());
        }

        Window.WindowOpenedEvent.AddClassHandler<MainWindow>((window, opened) => {
            var notifications = new NotificationListener();
            notifications.OnNotification += PauseAtEntry;
            window.Closed += (_, _) => notifications.Dispose();
        });
        MainWindow.EmulatorReady += window => {
            int port = int.Parse(Environment.GetEnvironmentVariable("MESEN_IDA_PORT") ?? "6581", CultureInfo.InvariantCulture);
            var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try {
                // Reserve the port before publishing the token, but keep F9 clients from
                // opening the old token until the new one is ready.
                listener.Bind(new IPEndPoint(IPAddress.Loopback, port));
                string token = GetBridgeToken(port);
                listener.Listen();
                var lifetime = new CancellationTokenSource();
                window.Closed += (_, _) => lifetime.Cancel();
                _ = Task.Run(() => RunBridge(listener, token, port, lifetime.Token));
            } catch(Exception ex) when(ex is SocketException or IOException or UnauthorizedAccessException) {
                listener.Dispose();
                bool duplicate = ex is SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse };
                string reason = duplicate
                    ? $"The IDA bridge port {port} is already in use."
                    : $"Could not start the IDA bridge. {ex.Message}";
                EmuApi.DisplayMessage("IDA", reason);
                Dispatcher.UIThread.Post(async () => {
                    await Mesen.Utilities.MesenMsgBox.ShowException(new IOException(reason));
                    if(duplicate) window.Close();
                });
            }
        };
        return Program.Main(args);
    }

    private static string GetBridgeToken(int port)
    {
        string? configured = Environment.GetEnvironmentVariable("MESEN_IDA_TOKEN");
        if(!string.IsNullOrEmpty(configured)) return configured;

        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mesen-ida");
        string path = Path.Combine(dir, $"token-{port}");
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        byte[] bytes = Encoding.ASCII.GetBytes(token);
        if(OperatingSystem.IsWindows()) {
            Directory.CreateDirectory(dir);
            // A reader can allow writes but deny delete sharing, which prevents File.Move.
            // The listener accepts connections only after this handle has been closed.
            using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
            file.Write(bytes);
            file.SetLength(bytes.Length);
        } else {
            Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string temp = Path.Combine(dir, Path.GetRandomFileName());
            try {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite };
                using(var file = new FileStream(temp, options)) file.Write(bytes);
                File.Move(temp, path, true);
            } finally { File.Delete(temp); }
        }
        return token;
    }

    private static void PauseAtEntry(NotificationEventArgs e)
    {
        if(e.NotificationType == ConsoleNotificationType.BeforeEmulationStop) {
            // The emulation thread has joined. The map is still available even if
            // closing the main window has already closed the debugger windows.
            Volatile.Read(ref exitSession)?.PublishExitMap();
            return;
        }
        if(e.NotificationType == ConsoleNotificationType.DebuggerResumed && !EmuApi.IsPaused()) {
            // Esc can resume and hit the same breakpoint again before IDA polls.
            Volatile.Write(ref lastStop, null);
            Interlocked.Increment(ref resumeEpoch);
            return;
        }
        if(e.NotificationType == ConsoleNotificationType.CodeBreak) {
            var stop = new Stop(Marshal.PtrToStructure<BreakEvent>(e.Parameter));
            Volatile.Write(ref lastStop, stop);
            return;
        }
        if(e.NotificationType != ConsoleNotificationType.GameLoaded)
            return;
        var info = EmuApi.GetRomInfo();
        if(!info.CpuTypes.Contains(Cpu)) return;
        // GameLoaded is synchronous, before the core starts running this cartridge.
        // With the debugger initialized, Pause breaks on the next opcode fetch.
        DebugApi.InitializeDebugger();
        Mesen.ViewModels.MainWindowViewModel.Instance.MainMenu.AutoPaused = false;
        EmuApi.Pause();
        if(info.RomPath != Volatile.Read(ref attachedRom))
            EmuApi.DisplayMessage("IDA", "Waiting for IDA to attach...");
    }

    private static void RunBridge(Socket listener, string token, int port, CancellationToken closed)
    {
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mesen-ida");
        string idle = Path.Combine(directory, $"idle-{port}-{Environment.ProcessId}");
        try {
            while(!closed.IsCancellationRequested) {
                using(listener)
                using(closed.Register(listener.Dispose)) {
                    Serve(listener, token, closed, idle);
                    if(closed.IsCancellationRequested) return;
                }
                // The idle emulator owns no TCP socket. IDA removes this marker to reconnect.
                while(File.Exists(idle)) {
                    if(closed.WaitHandle.WaitOne(100)) return;
                }
                if(closed.IsCancellationRequested) return;
                listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                listener.Bind(new IPEndPoint(IPAddress.Loopback, port));
                token = GetBridgeToken(port);
                listener.Listen();
            }
        } catch(Exception ex) when(ex is SocketException or ObjectDisposedException or IOException or UnauthorizedAccessException) {
            if(!closed.IsCancellationRequested) Console.Error.WriteLine($"IDA bridge stopped: {ex.Message}");
        } finally {
            listener.Dispose();
            if(File.Exists(idle)) File.Delete(idle);
        }
    }

    private static void Serve(Socket listener, string token, CancellationToken closed, string idle)
    {
        while(true) {
            using Socket client = listener.Accept();
            using var closeClient = closed.Register(client.Dispose);
            var session = new IdaBridge();
            bool attached = false;
            try {
                client.NoDelay = true;
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using var stream = new NetworkStream(client);
                using var reader = new BinaryReader(stream, Encoding.UTF8, true);
                using var writer = new BinaryWriter(stream, Encoding.UTF8, true);
                string Read(int max) {
                    int size = reader.ReadInt32();
                    if(size < 1 || size > max) throw new IOException("Invalid message size");
                    byte[] data = reader.ReadBytes(size);
                    if(data.Length != size) throw new EndOfStreamException();
                    return Encoding.UTF8.GetString(data);
                }
                void Reply(string value) {
                    byte[] data = Encoding.UTF8.GetBytes(value);
                    writer.Write(data.Length);
                    writer.Write(data);
                }
                if(Read(1024) != "MESEN-IDA/1 " + token) { Reply("ERR Authentication failed"); continue; }
                Reply("OK");
                client.ReceiveTimeout = 0;
                while(true) {
                    string command = Read(2 * 4096 + 32);
                    try {
                        // This query only reads counters. Don't wait for the UI thread
                        // while a Mesen dialog is open or the main window is busy.
                        if(command == "RESUMED" && attached) {
                            bool yes = Interlocked.Read(ref resumeEpoch) != session.reportedEpoch;
                            Reply(yes ? "OK YES" : "OK NO");
                            continue;
                        }
                        if(Application.Current == null) throw new InvalidOperationException("Mesen GUI is starting");
                        if(command.StartsWith("START ", StringComparison.Ordinal)) {
                            if(session.lease != null) throw new InvalidOperationException("Already attached");
                            string path = Path.GetFullPath(command.Substring(6));
                            if(!File.Exists(path)) throw new FileNotFoundException("ROM file not found", path);
                            if(EmuApi.IsRunning()) {
                                var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                                if(!Path.GetFullPath(EmuApi.GetRomInfo().RomPath).Equals(path, comparison))
                                    throw new InvalidOperationException("A different cartridge is open in Mesen.");
                            } else if(!EmuApi.LoadRom(path)) {
                                throw new InvalidOperationException("Mesen could not load the cartridge.");
                            }
                            command = "ATTACH";
                        }
                        string result = Dispatcher.UIThread.Invoke(() => session.Command(command));
                        if(command == "ATTACH" && !attached) {
                            // Make an immediate detach/reattach possible even while the old
                            // session is still cleaning up on the UI thread.
                            Directory.CreateDirectory(Path.GetDirectoryName(idle)!);
                            File.WriteAllText(idle, "");
                            attached = true;
                            listener.Dispose(); // The established session owns the only remaining socket.
                        }
                        // Stop joins the emulation thread, which can dispatch UI notifications.
                        if(command == "STOP") {
                            EmuApi.Stop();
                            Dispatcher.UIThread.Invoke(session.Cleanup);
                        }
                        Reply("OK" + result);
                    } catch(Exception ex) {
                        Reply("ERR " + ex.Message);
                    }
                }
            } catch(IOException) {
                // The client closed its socket.
            } catch(SocketException) {
                // A connection can disappear while replying.
            } finally {
                if(!closed.IsCancellationRequested && session.lease != null) Dispatcher.UIThread.Invoke(session.Cleanup);
            }
            if(attached || closed.IsCancellationRequested) return;
        }
    }

    private void PublishExitMap()
    {
        lock(exitMapLock) {
            if(exitMap == null) return;
            string temp = exitMap + ".tmp";
            try {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if(!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using(var writer = new BinaryWriter(new FileStream(temp, options))) {
                    // A live reply may have been drained but not received when the window closes.
                    for(int i = 0; i < lastWidthCount; i++) writer.Write(widthBatch[i]);
                    int count;
                    do {
                        count = (int)GetIdaOpcodeWidths(widthBatch, (uint)widthBatch.Length);
                        for(int i = 0; i < count; i++) writer.Write(widthBatch[i]);
                    } while(count == widthBatch.Length);
                }
                File.Move(temp, exitMap);
                exitMap = null;
            } catch(Exception ex) when(ex is IOException or UnauthorizedAccessException) {
                Console.Error.WriteLine($"IDA could not publish the exit code map: {ex.Message}");
            }
        }
    }

    private void Cleanup()
    {
        ClearBudget();
        for(int p = 0; p < inputScripts.Length; p++) ClearInput(p);
        Interlocked.CompareExchange(ref exitSession, null, this);
        lock(exitMapLock) {
            exitMap = null;
            lastWidthCount = 0;
            SetIdaOpcodeMap(0);
        }
        Volatile.Write(ref attachedRom, null);
        BreakpointManager.RemoveBreakpoints(OwnedBreakpoints);
        owned.Clear();
        if(lease != null) {
            if(DebugWindowManager.GetDebugWindow<DebuggerWindow>(w => w.CpuType == Cpu) == null)
                BreakpointManager.RemoveCpuType(Cpu);
            if(DebugWindowManager.GetDebugWindow<DebuggerWindow>(w => w.CpuType == CpuType.Spc) == null)
                BreakpointManager.RemoveCpuType(CpuType.Spc);
            lease.Close();
            lease = null;
        }
    }

    private string Command(string command)
    {
        if(!EmuApi.IsRunning()) throw new InvalidOperationException("Open a SNES ROM in Mesen");
        RomInfo info = EmuApi.GetRomInfo();
        if(!info.CpuTypes.Contains(Cpu)) throw new InvalidOperationException("Select a SNES cartridge");
        if(command == "INFO") return " " + info.RomPath;
        if(command == "ATTACH") {
            if(lease != null) throw new InvalidOperationException("Already attached");
            // Keep the native debugger alive while SNES inspectors open and close.
            // CreateDebugWindow registers ownership without showing a window.
            DebugApi.InitializeDebugger();
            lease = DebugWindowManager.CreateDebugWindow(() => new MesenWindow());
            BreakpointManager.AddCpuType(Cpu);
            LoadRegions();
            SetIdaOpcodeMap(1);
            rom = info.RomPath;
            if(!EmuApi.IsPaused()) EmuApi.Pause();
            Volatile.Write(ref attachedRom, rom);
            return "";
        }
        if(lease == null || !DebugWindowManager.IsDebugWindow(lease) || info.RomPath != rom)
            throw new InvalidOperationException("The attached SNES session ended");
        string[] args = command.Split(' ');
        uint Address(int i) => uint.Parse(args[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        if(args[0] is "RUN" or "IN" or "OVER" or "OUT") {
            BreakpointManager.AddCpuType(Cpu);
            if(OwnedBreakpoints.Any(bp => bp.CpuType == CpuType.Spc)) BreakpointManager.AddCpuType(CpuType.Spc);
            resumed = true;
            Volatile.Write(ref lastStop, null);
        }
        switch(args[0]) {
            case "MAP":
                return " " + string.Join(" ", regions.Where(r => r.Base != 0).OrderBy(r => r.Base)
                    .Select(r => $"{r.Base:X} {r.Size:X} {r.Name}"));
            case "STATE": {
                long epoch = Interlocked.Read(ref resumeEpoch);
                var stop = Volatile.Read(ref lastStop);
                if(!EmuApi.IsPaused() || (resumed && stop == null)) return " RUN";
                reportedEpoch = epoch;
                string pc = $" {DebugApi.GetProgramCounter(Cpu, true):X}";
                if(stop?.Event.Source == BreakSource.Breakpoint) {
                    var hit = BreakpointManager.GetBreakpointById(stop.Event.BreakpointId);
                    foreach(var pair in owned) {
                        var part = pair.Value.Find(p => p.Bp == hit);
                        if(part == null || hit == null) continue;
                        uint effective = part.IdaStart;
                        if(!hit.BreakOnExec) {
                            var op = stop.Event.Operation;
                            var position = new AddressInfo { Type = op.MemType, Address = (int)op.Address };
                            if(position.Type != hit.MemoryType) position = DebugApi.GetAbsoluteAddress(position);
                            if(position.Type == hit.MemoryType && position.Address >= hit.StartAddress && position.Address <= hit.EndAddress)
                                effective += (uint)position.Address - hit.StartAddress;
                        }
                        return $"{pc} {pair.Key:X} {effective:X}";
                    }
                }
                return pc;
            }
            case "STATUS":
                return EmuApi.IsPaused() ? $" {DebugApi.GetProgramCounter(Cpu, true):X}" : " RUN";
            case "PAUSE": EmuApi.Pause(); break;
            case "RUN": DebugApi.ResumeExecution(); break;
            case "IN": DebugApi.Step(Cpu, 1); break;
            case "OVER": DebugApi.Step(Cpu, 1, StepType.StepOver); break;
            case "OUT": DebugApi.Step(Cpu, 1, StepType.StepOut); break;
            case "SETP":
            case "SETREG": {
                if(!EmuApi.IsPaused()) throw new InvalidOperationException("Pause the CPU before editing registers.");
                string name = args[0] == "SETP" ? "P" : args[1];
                uint value = Address(args[0] == "SETP" ? 1 : 2);
                var state = DebugApi.GetCpuState<SnesCpuState>(Cpu);
                const SnesCpuFlags widths = SnesCpuFlags.IndexMode8 | SnesCpuFlags.MemoryMode8;
                switch(name) {
                    case "PC":
                    case "BUS_PC":
                    case "PBR":
                        uint pc = name == "PBR"
                            ? ((uint)checked((byte)value) << 16) | (DebugApi.GetProgramCounter(Cpu, true) & 0xffff)
                            : value;
                        if(pc > 0xffffff) throw new ArgumentOutOfRangeException(nameof(value));
                        if(!DebugApi.GetDebuggerFeatures(Cpu).ChangeProgramCounter)
                            throw new InvalidOperationException("Step to an instruction boundary before changing the program counter.");
                        DebugApi.SetProgramCounter(Cpu, pc);
                        return "";
                    case "A": state.A = checked((ushort)value); break;
                    case "B": state.A = (ushort)((state.A & 0xff) | (checked((byte)value) << 8)); break;
                    case "X":
                    case "Y":
                        ushort index = (state.PS & SnesCpuFlags.IndexMode8) != 0 ? checked((byte)value) : checked((ushort)value);
                        if(name == "X") state.X = index; else state.Y = index;
                        break;
                    case "SP":
                        if(state.EmulationMode && (value & 0xff00) != 0x100)
                            throw new ArgumentException("SP must be in page one in emulation mode.");
                        state.SP = checked((ushort)value);
                        break;
                    case "D": state.D = checked((ushort)value); break;
                    case "DB": state.DBR = checked((byte)value); break;
                    case "E":
                        if(value > 1) throw new ArgumentOutOfRangeException(nameof(value));
                        state.EmulationMode = value != 0;
                        if(state.EmulationMode) {
                            state.PS |= widths;
                            state.SP = (ushort)(0x100 | (state.SP & 0xff));
                        }
                        break;
                    case "P":
                        var flags = (SnesCpuFlags)checked((byte)value);
                        if(state.EmulationMode && (flags & widths) != widths)
                            throw new ArgumentException("M and X must both be set in 65C816 emulation mode.");
                        state.PS = flags;
                        break;
                    default: throw new ArgumentException("Unknown CPU register");
                }
                if((state.PS & SnesCpuFlags.IndexMode8) != 0) {
                    state.X &= 0xff;
                    state.Y &= 0xff;
                }
                DebugApi.SetCpuState(state, Cpu);
                break;
            }
            case "WRITE": {
                if(!EmuApi.IsPaused()) throw new InvalidOperationException("Pause the CPU before editing memory.");
                uint address = Address(1);
                byte[] bytes = Convert.FromHexString(args[2]);
                if(bytes.Length > 4096) throw new ArgumentOutOfRangeException(nameof(bytes));
                var target = FindRegion(address, (uint)bytes.Length);
                if(target.Type == MemoryType.SnesMemory) {
                    // The native debugger silently skips unmapped bytes and hardware ports.
                    // Validate the entire chunk before changing any of its bytes.
                    for(uint i = 0; i < bytes.Length; ++i) {
                        var location = WatchAddress(address + i);
                        if(location.Type == MemoryType.SnesMemory)
                            throw new ArgumentException($"No editable backing memory at ${address + i:X6}.");
                    }
                }
                DebugApi.SetMemoryValues(target.Type, address - target.Base, bytes, bytes.Length);
                break;
            }
            case "WIDTH": {
                uint pc = DebugApi.GetProgramCounter(Cpu, true);
                var cpu = DebugApi.GetCpuState<SnesCpuState>(Cpu);
                byte flags = (byte)((byte)cpu.PS | (cpu.EmulationMode ? 0x30 : 0));
                byte opcode = DebugApi.GetMemoryValue(MemoryType.SnesMemory, pc);
                return $" {GetIdaWidthAt(pc, opcode, flags):X}";
            }
            case "EXITMAP": {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mesen-ida");
                if(OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
                else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                string id = Guid.NewGuid().ToString("N");
                lock(exitMapLock) { exitMap = Path.Combine(dir, $"exit-{id}.bin"); }
                Volatile.Write(ref exitSession, this);
                return " " + id;
            }
            case "CODEWIDTHS": {
                lock(exitMapLock) {
                    lastWidthCount = (int)GetIdaOpcodeWidths(widthBatch, (uint)widthBatch.Length);
                    return " " + string.Join(" ", widthBatch.Take(lastWidthCount).Select(record => record.ToString("X")));
                }
            }
            case "CODEMAP": {
                int count = (int)GetIdaOpcodes(opcodeBatch, (uint)opcodeBatch.Length);
                return " " + string.Join(" ", opcodeBatch.Take(count).Select(a => a.ToString("X")));
            }
            case "STACK": {
                var frames = DebugApi.GetCallstack(Cpu);
                uint location = DebugApi.GetProgramCounter(Cpu, true);
                var rows = new List<string>();
                foreach(var frame in frames.Reverse()) {
                    rows.Add($"{location:X} {frame.Target:X}");
                    location = frame.Source;
                }
                rows.Add($"{location:X} -");
                return " " + string.Join(" ", rows);
            }
            case "OPERAND": {
                uint pc = Address(1);
                return GetIdaOperand(pc, out uint address, out uint width, out uint value) != 0
                    ? $" {address:X} {width:X} {value:X}" : "";
            }
            case "DMA": {
                var dma = DebugApi.GetConsoleState<SnesState>(ConsoleType.Snes).Dma;
                return " " + string.Join(" ", dma.Channels.Select(ch =>
                    $"{((ch.SrcBank << 16) | ch.SrcAddress):X} {(0x2100 | ch.DestAddress):X} {ch.TransferSize:X}"));
            }
            case "PPU":
            case "SETPPU": {
                var p = DebugApi.GetPpuState<SnesPpuState>(Cpu);
                if(args[0] == "PPU")
                    return $" {(p.ForcedBlank ? 1 : 0):X} {p.ScreenBrightness:X} {p.BgMode:X} {p.MainScreenLayers:X} {p.SubScreenLayers:X} {p.VramAddress:X} {p.CgramAddress:X} {p.InternalOamRamAddress:X} {p.Scanline:X} {p.Cycle:X}";
                if(!EmuApi.IsPaused()) throw new InvalidOperationException("Pause before editing PPU registers.");
                uint value = Address(2);
                switch(args[1]) {
                    case "FORCED_BLANK" when value <= 1: p.ForcedBlank = value != 0; break;
                    case "BRIGHTNESS" when value <= 15: p.ScreenBrightness = (byte)value; break;
                    case "BG_MODE" when value <= 7: p.BgMode = (byte)value; break;
                    case "TM" when value <= 31: p.MainScreenLayers = (byte)value; break;
                    case "TS" when value <= 31: p.SubScreenLayers = (byte)value; break;
                    case "VRAM_ADDR" when value <= 0x7fff: p.VramAddress = (ushort)value; break;
                    case "CGRAM_ADDR" when value <= 0xff: p.CgramAddress = (byte)value; break;
                    default: throw new ArgumentException("Invalid PPU register or value");
                }
                DebugApi.SetPpuState(p, Cpu);
                break;
            }
            case "REGS":
                var s = DebugApi.GetCpuState<SnesCpuState>(Cpu);
                return $" {DebugApi.GetProgramCounter(Cpu, true):X} {s.SP:X} {s.A:X} {s.X:X} {s.Y:X} {s.D:X} {s.DBR:X} {(byte)s.PS:X} {(s.EmulationMode ? 1 : 0)}";
            case "READ":
                uint start = Address(1), size = Address(2);
                if(size == 0 || size > 4096) throw new ArgumentOutOfRangeException();
                var region = FindRegion(start, size);
                start -= region.Base;
                return " " + Convert.ToHexString(DebugApi.GetMemoryValues(region.Type, start, start + size - 1));
            case "WATCH": {
                uint address = Address(1), length = Address(2);
                var target = FindRegion(address, length);
                string access = args[3];
                if(access != "R" && access != "W" && access != "RW") throw new ArgumentException("Invalid access");
                if(owned.ContainsKey(address)) throw new InvalidOperationException("Duplicate watchpoint");
                var parts = MakeWatch(target, address, length, access);
                BreakpointManager.AddCpuType(parts[0].Bp.CpuType);
                BreakpointManager.AddBreakpoints(parts.Select(p => p.Bp).ToList());
                owned.Add(address, parts);
                break;
            }
            case "ADD":
            case "ADDMAPPED":
                uint addr = Address(1);
                if(addr > 0xffffff) throw new ArgumentOutOfRangeException();
                if(!owned.ContainsKey(addr)) {
                    var bp = new Breakpoint { CpuType = Cpu, MemoryType = MemoryType.SnesMemory,
                        StartAddress = addr, EndAddress = addr, BreakOnExec = true };
                    if(args[0] == "ADDMAPPED") {
                        var physical = DebugApi.GetAbsoluteAddress(new AddressInfo { Type = MemoryType.SnesMemory, Address = (int)addr });
                        if(physical.Address >= 0 && physical.Type == MemoryType.SnesPrgRom) {
                            bp.MemoryType = physical.Type;
                            bp.StartAddress = bp.EndAddress = (uint)physical.Address;
                        }
                    }
                    owned.Add(addr, new List<Part> { new Part(addr, bp) });
                    BreakpointManager.AddBreakpoints(new List<Breakpoint> { bp });
                }
                break;
            case "DEL":
                if(owned.Remove(Address(1), out var old)) BreakpointManager.RemoveBreakpoints(old.Select(part => part.Bp));
                break;
            case "VIEW":
                switch(args[1]) {
                    case "hardware": DebugWindowManager.GetOrOpenDebugWindow(() => new RegisterViewerWindow(new RegisterViewerWindowViewModel())); break;
                    case "tiles": DebugWindowManager.GetOrOpenDebugWindow(() => new TileViewerWindow(Cpu)); break;
                    case "tilemap": DebugWindowManager.GetOrOpenDebugWindow(() => new TilemapViewerWindow(Cpu)); break;
                    case "sprites": DebugWindowManager.GetOrOpenDebugWindow(() => new SpriteViewerWindow(Cpu)); break;
                    case "palette": DebugWindowManager.GetOrOpenDebugWindow(() => new PaletteViewerWindow(Cpu)); break;
                    case "events": EventViewerWindow.GetOrOpenWindow(Cpu); break;
                    default: throw new ArgumentException("Unknown SNES viewer");
                }
                break;
            case "INPUT": return QueueInput(args);
            case "POLLS": return ArmBudget(int.Parse(args[1], CultureInfo.InvariantCulture));
            case "POLLCLEAR": ClearBudget(); return "";
            case "POLLSTATUS":
                return budgetScript >= 0 && DebugApi.GetScriptLog(budgetScript).Contains("poll budget reached") ? " expired" : "";
            case "WRITEVALUE": {
                var hit = Volatile.Read(ref lastStop);
                if(hit?.Event.Source != BreakSource.Breakpoint) throw new InvalidOperationException("No breakpoint write");
                return $" value {hit.Event.Operation.Value & 0xff:X2}";
            }
            case "SCREENSHOT": {
                // Both bridge peers run on the same host. IDA supplies a private temporary directory.
                string path = string.Join(" ", args.Skip(1));
                if(!Path.IsPathFullyQualified(path) || Path.GetFileName(path) != "frame.png")
                    throw new ArgumentException("Expected an absolute path ending in frame.png");
                byte[] png = new byte[256 * 1024];
                while(true) {
                    uint pngLength = GetIdaScreenshot(png, (uint)png.Length);
                    if(pngLength == 0 || pngLength > 64 * 1024 * 1024)
                        throw new IOException("No rendered frame available or PNG exceeds 64 MiB");
                    if(pngLength <= png.Length) {
                        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
                        file.Write(png, 0, (int)pngLength);
                        return "";
                    }
                    png = new byte[pngLength];
                }
            }
            case "MOVIE": {
                // RecordApi.MoviePlay power-cycles the console and starts input replay from
                // boot, exactly like the GUI "Play Movie" menu. ROM breakpoints survive it.
                string moviePath = string.Join(" ", args.Skip(1));
                if(moviePath.Length == 0) throw new ArgumentException("Movie path required");
                if(!File.Exists(moviePath)) throw new FileNotFoundException("Movie file not found", moviePath);
                RecordApi.MoviePlay(moviePath);
                return RecordApi.MoviePlaying() ? " playing" : "";
            }
            case "MOVIESTOP":
                RecordApi.MovieStop();
                return RecordApi.MoviePlaying() ? " playing" : "";
            case "MOVIESTATUS":
                return RecordApi.MoviePlaying() ? " playing" : "";
            case "DETACH": Cleanup(); break;
            case "STOP": break; // Serve stops the core and then releases the session.
            default: throw new ArgumentException("Unknown command");
        }
        return "";
    }
}



