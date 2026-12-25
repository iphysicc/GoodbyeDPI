using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace GoodbyeDPI.Panel.Core
{
    /// <summary>
    /// Puts GoodbyeDPI into Program Files and runs it as the "GoodbyeDPI" Windows service
    /// (the name is fixed in goodbyedpi's service.c).
    /// </summary>
    public static class Installer
    {
        public const string ServiceName = "GoodbyeDPI";
        const string DriverService = "WinDivert";
        const string SettingsKey = @"SOFTWARE\GoodbyeDPI Panel";
        const string PanelExeName = "GoodbyeDPI-Panel.exe";
        static readonly string[] Payload = { "goodbyedpi.exe", "WinDivert.dll", "WinDivert64.sys" };

        public static readonly string Dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GoodbyeDPI");
        public static string EngineExe => Path.Combine(Dir, "goodbyedpi.exe");
        static string PanelExe => Path.Combine(Dir, PanelExeName);
        static string Shortcut => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "GoodbyeDPI.lnk");

        public static string CurrentExe => Assembly.GetExecutingAssembly().Location;
        public static bool RunningFromInstallDir =>
            string.Equals(Path.GetFullPath(CurrentExe), Path.GetFullPath(PanelExe), StringComparison.OrdinalIgnoreCase);

        // ---------- platform ----------

        /// <summary>Returns a reason when this PC can't run WinDivert, otherwise null.</summary>
        public static string Unsupported()
        {
            if (!Environment.Is64BitOperatingSystem)
                return "Bu sürüm yalnız 64 bit Windows'ta çalışır.";
            var arch = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture;
            if (arch == System.Runtime.InteropServices.Architecture.Arm64)
                return "ARM işlemcili Windows desteklenmiyor: WinDivert sürücüsü yalnız x64'te çalışır.";
            return null;
        }

        // ---------- files ----------

        static byte[] ReadPayload(string name)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload/" + name))
            using (var m = new MemoryStream())
            {
                if (s == null) throw new InvalidOperationException("Gömülü dosya eksik: " + name);
                s.CopyTo(m);
                return m.ToArray();
            }
        }

        static bool SameContent(string path, byte[] data)
        {
            if (!File.Exists(path) || new FileInfo(path).Length != data.Length) return false;
            using (var sha = SHA256.Create())
                return sha.ComputeHash(File.ReadAllBytes(path)).SequenceEqual(sha.ComputeHash(data));
        }

        public static bool FilesCurrent() =>
            Payload.All(n => SameContent(Path.Combine(Dir, n), ReadPayload(n)));

        /// <summary>Copies the engine and WinDivert, the panel itself and a Start menu shortcut.</summary>
        public static void InstallFiles()
        {
            Directory.CreateDirectory(Dir);

            // The setup owns the files it installed: an older panel copy must not put back
            // its own (older) engine. Only the portable panel installs and updates them.
            if (InstalledBySetup && Payload.All(n => File.Exists(Path.Combine(Dir, n))))
            {
                CreateShortcut();
                return;
            }

            var changed = Payload.Where(n => !SameContent(Path.Combine(Dir, n), ReadPayload(n))).ToList();
            if (changed.Count > 0)
            {
                // Files in use can't be replaced: stop the engine and unload the driver first.
                bool wasRunning = IsRunning();
                if (wasRunning) Stop();
                Sc("stop " + DriverService);
                foreach (var n in changed)
                    WriteWithRetry(Path.Combine(Dir, n), ReadPayload(n));
                if (wasRunning) Start();
            }

            if (!RunningFromInstallDir)
            {
                try { File.Copy(CurrentExe, PanelExe, true); }
                catch (IOException) { /* an older panel is open; the next start updates it */ }
            }
            CreateShortcut();
        }

        static void WriteWithRetry(string path, byte[] data)
        {
            for (int i = 0; ; i++)
            {
                try { File.WriteAllBytes(path, data); return; }
                catch (IOException) when (i < 10) { Thread.Sleep(300); }
            }
        }

        static void CreateShortcut()
        {
            if (File.Exists(Shortcut)) return;
            try
            {
                var type = Type.GetTypeFromProgID("WScript.Shell");
                dynamic shell = Activator.CreateInstance(type);
                dynamic link = shell.CreateShortcut(Shortcut);
                link.TargetPath = PanelExe;
                link.WorkingDirectory = Dir;
                link.Description = "GoodbyeDPI";
                link.Save();
            }
            catch { /* a missing shortcut is not worth an error */ }
        }

        // ---------- settings ----------

        public static Settings LoadSettings()
        {
            var s = new Settings();
            using (var k = Registry.LocalMachine.OpenSubKey(SettingsKey))
            {
                if (k != null)
                {
                    s.Mode = k.GetValue("Mode") as string ?? s.Mode;
                    s.Dns = k.GetValue("Dns") as string ?? s.Dns;
                }
            }
            if (!Settings.IsKnownMode(s.Mode)) s.Mode = "";
            if (!Settings.DnsOptions.Any(d => d.Arg == s.Dns)) s.Dns = Settings.DnsOptions[0].Arg;
            return s;
        }

        public static void SaveSettings(Settings s)
        {
            using (var k = Registry.LocalMachine.CreateSubKey(SettingsKey))
            {
                k.SetValue("Mode", s.Mode);
                k.SetValue("Dns", s.Dns);
            }
        }

        // ---------- service ----------

        public static ServiceControllerStatus? Status()
        {
            using (var s = new ServiceController(ServiceName))
            {
                try { return s.Status; }
                catch (InvalidOperationException) { return null; }
            }
        }

        public static bool IsRunning()
        {
            var st = Status();
            return st == ServiceControllerStatus.Running || st == ServiceControllerStatus.StartPending;
        }

        public static bool Autostart()
        {
            using (var s = new ServiceController(ServiceName))
            {
                try { return s.StartType == ServiceStartMode.Automatic; }
                catch (InvalidOperationException) { return false; }
            }
        }

        /// <summary>The method in the service's command line, null when there is none.</summary>
        public static string ActiveMode()
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName))
                return ModeFromImagePath(k?.GetValue("ImagePath") as string);
        }

        /// <summary>Reads the method out of "\"...\goodbyedpi.exe\" method [--doh servers]".</summary>
        internal static string ModeFromImagePath(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return null;
            int exe = imagePath.IndexOf("goodbyedpi.exe", StringComparison.OrdinalIgnoreCase);
            if (exe < 0) return null;
            string args = imagePath.Substring(exe + "goodbyedpi.exe".Length).TrimStart('"').Trim();
            int doh = args.IndexOf(" --doh ", StringComparison.Ordinal);
            if (doh >= 0) args = args.Substring(0, doh).Trim();
            return Settings.IsKnownMode(args) ? args : null;
        }

        /// <summary>
        /// The options with the method the running service really uses, so that
        /// reconfiguring it doesn't silently change it (e.g. nothing usable was found).
        /// </summary>
        public static Settings AsRunning(Settings s) =>
            new Settings { Mode = (IsRunning() ? ActiveMode() : null) ?? s.Mode, Dns = s.Dns };

        /// <summary>Creates the service or updates its command line and start type.</summary>
        public static void Configure(Settings s, bool autostart)
        {
            string bin = "\"\\\"" + EngineExe + "\\\" " + s.Arguments + "\"";
            string start = autostart ? "auto" : "demand";
            int rc = Status() == null
                ? Sc($"create {ServiceName} binPath= {bin} start= {start} DisplayName= \"GoodbyeDPI\"")
                : Sc($"config {ServiceName} binPath= {bin} start= {start}");
            if (rc != 0)
                throw new InvalidOperationException($"Servis ayarlanamadı (sc hata {rc}).");
            Sc($"description {ServiceName} \"DPI engellerini aşar, DNS sorgularını HTTPS üzerinden çözer.\"");
            RestartOnCrash(true);
            AllowDnsOverTcp();
        }

        /// <summary>Lets the service manager restart the engine by itself if it ever crashes.</summary>
        static void RestartOnCrash(bool on) =>
            Sc(on
                ? $"failure {ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000"
                : $"failure {ServiceName} reset= 0 actions= \"\"");

        public const string FirewallRule = "GoodbyeDPI DNS over TCP";

        /// <summary>
        /// The engine answers DNS over TCP (Chrome asks that way) through a local listener
        /// that receives the reflected connections as incoming ones. Windows Firewall
        /// blocks those on Public networks unless the engine is allowed in. The engine
        /// accepts only connections it reflected itself, so the rule opens nothing else.
        /// </summary>
        static void AllowDnsOverTcp()
        {
            if (Run(SystemTools.Path("netsh.exe"), $"advfirewall firewall show rule name=\"{FirewallRule}\"", 10000, out _) == 0)
                return;
            Run(SystemTools.Path("netsh.exe"), $"advfirewall firewall add rule name=\"{FirewallRule}\" dir=in action=allow " +
                $"protocol=TCP program=\"{EngineExe}\" profile=any", 10000, out _);
        }

        static void RemoveFirewallRule() =>
            Run(SystemTools.Path("netsh.exe"), $"advfirewall firewall delete rule name=\"{FirewallRule}\"", 10000, out _);

        /// <summary>
        /// Starts the service. Also returns when the engine stops again at once: the caller
        /// reads why from the log instead of getting a time-out.
        /// </summary>
        public static void Start()
        {
            using (var s = new ServiceController(ServiceName))
            {
                ServiceControllerStatus st;
                try { st = s.Status; }
                catch (InvalidOperationException) { throw new InvalidOperationException("Servis kurulu değil."); }
                if (st == ServiceControllerStatus.Running) return;
                if (st == ServiceControllerStatus.StopPending)
                    s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
                s.Start();
                DateTime end = DateTime.Now.AddSeconds(15);
                do
                {
                    s.Refresh();
                    if (s.Status == ServiceControllerStatus.Running || s.Status == ServiceControllerStatus.Stopped) return;
                    Thread.Sleep(100);
                }
                while (DateTime.Now < end);
            }
        }

        public static void Stop()
        {
            using (var s = new ServiceController(ServiceName))
            {
                ServiceControllerStatus st;
                try { st = s.Status; }
                catch (InvalidOperationException) { return; }
                if (st == ServiceControllerStatus.Stopped) return;
                if (st != ServiceControllerStatus.StopPending)
                {
                    try { s.Stop(); }
                    catch (InvalidOperationException) { /* it stopped by itself meanwhile */ }
                }
                s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
            }
            FlushDns();
        }

        public static void FlushDns() => Run(SystemTools.Path("ipconfig.exe"), "/flushdns", 5000, out _);

        /// <summary>
        /// Applies the options and (re)starts the service, then waits until goodbyedpi
        /// reports that its filter is active. Returns false if it did not get there.
        /// </summary>
        public static bool Restart(Settings s, bool autostart)
        {
            Configure(s, autostart);
            Stop();
            // an engine that can't start must stay stopped, not come back every few seconds
            RestartOnCrash(false);
            // the log is rewritten at every start: what is there now is the previous run's
            try { File.Delete(LogFile); } catch { }
            DateTime started = DateTime.Now;
            Start();
            bool active = WaitUntilActive(started, TimeSpan.FromSeconds(20));
            if (active) RestartOnCrash(true);
            return active;
        }

        const string ActiveLine = "GoodbyeDPI is now running";

        /// <summary>
        /// Whether the start succeeded; null while it is too early to say.
        /// <paramref name="log"/> is this run's log, null when there is none.
        /// </summary>
        internal static bool? StartResult(string log, bool running, bool timedOut)
        {
            if (!running) return false;   // it stopped, whatever happens to it later
            if (log != null && log.Contains(ActiveLine)) return true;
            if (!timedOut) return null;
            return log == null;           // an old engine without a log: trust the service state
        }

        static bool WaitUntilActive(DateTime since, TimeSpan timeout)
        {
            DateTime end = DateTime.Now + timeout;
            string log = null;
            while (true)
            {
                try
                {
                    var fi = new FileInfo(LogFile);
                    // if the old file could not be deleted, its time tells it apart
                    if (fi.Exists && fi.LastWriteTime >= since.AddSeconds(-1))
                    {
                        log = log ?? "";
                        log = ReadLog();
                    }
                }
                catch (IOException) { }
                bool? result = StartResult(log, IsRunning(), DateTime.Now >= end);
                if (result != null) return result.Value;
                Thread.Sleep(200);
            }
        }

        static string ReadLog()
        {
            using (var fs = new FileStream(LogFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs))
                return sr.ReadToEnd();
        }

        /// <summary>
        /// The service can't show why it stopped, so run the engine once in the foreground
        /// with the same options and return its error message.
        /// </summary>
        public static string Diagnose(Settings s)
        {
            // the service writes goodbyedpi.log; fall back to a foreground run
            string output = null;
            try { output = ReadLog(); }
            catch { }
            if (string.IsNullOrWhiteSpace(output) || ErrorLine(output) == null)
                Run(EngineExe, s.Arguments + " --debug-exit", 12000, out output);
            return ErrorLine(output);
        }

        public static string LogFile => Path.Combine(Dir, "goodbyedpi.log");

        internal static string ErrorLine(string output)
        {
            if (string.IsNullOrEmpty(output)) return null;
            var lines = output.Replace("\r", "").Split('\n')
                .Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            int i = lines.FindIndex(l => l.StartsWith("Error", StringComparison.OrdinalIgnoreCase));
            if (i < 0) i = lines.FindIndex(l => l.StartsWith("DoH:") || l.StartsWith("WARNING: no DNS"));
            if (i < 0) return null;
            return string.Join(" ", lines.Skip(i).Take(3));
        }

        // ---------- uninstall ----------

        static string SetupUninstaller => Path.Combine(Dir, "unins000.exe");

        /// <summary>True when the setup program installed it (it then owns the uninstall).</summary>
        public static bool InstalledBySetup => File.Exists(SetupUninstaller);

        public static void Uninstall()
        {
            if (InstalledBySetup)
            {
                // the setup's uninstaller stops the service and removes everything, also
                // the entry in Settings > Apps; it waits for this panel to exit
                Stop();
                // start it after this panel has exited, or its exe can't be deleted
                RunAfterExit($"\"{SetupUninstaller}\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART");
                return;
            }

            Stop();
            try { Startup.Disable(); } catch { }
            Sc($"delete {ServiceName}");
            Sc("stop " + DriverService);
            RemoveFirewallRule();
            try { File.Delete(Shortcut); } catch { }
            try { Registry.LocalMachine.DeleteSubKeyTree(SettingsKey, false); } catch { }

            foreach (var n in Payload)
                try { File.Delete(Path.Combine(Dir, n)); } catch { }

            // The panel can't delete itself while it runs: let cmd finish after we exit.
            RunAfterExit($"rmdir /s /q \"{Dir}\"");
        }

        /// <summary>A cmd that waits a moment (for this panel to exit) and then runs the command.</summary>
        internal static ProcessStartInfo AfterExit(string command) =>
            new ProcessStartInfo(SystemTools.Path("cmd.exe"),
                // /s strips exactly the outer quotes, the inner ones stay as written
                $"/s /c \"\"{SystemTools.Path("ping.exe")}\" 127.0.0.1 -n 3 >nul & {command}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                WindowStyle = ProcessWindowStyle.Hidden,
                // not the install folder: it could not be removed then
                WorkingDirectory = Environment.SystemDirectory,
            };

        static void RunAfterExit(string command) => Process.Start(AfterExit(command));

        // ---------- helpers ----------

        static int Sc(string args) => Run(SystemTools.Path("sc.exe"), args, 20000, out _);

        static int Run(string exe, string args, int timeoutMs, out string output)
        {
            var psi = new ProcessStartInfo(SystemTools.Rooted(exe), args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
            };
            var sb = new StringBuilder();
            using (var p = new Process { StartInfo = psi })
            {
                p.OutputDataReceived += (o, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.ErrorDataReceived += (o, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    p.WaitForExit(2000);
                    lock (sb) output = sb.ToString();
                    return -1;
                }
                p.WaitForExit();
                lock (sb) output = sb.ToString();
                return p.ExitCode;
            }
        }
    }
}
