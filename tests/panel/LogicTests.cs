using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using GoodbyeDPI.Panel.Core;
using Xunit;

namespace GoodbyeDPI.Panel.Tests
{
    public class LogicTests
    {
        static readonly DateTime Now = new DateTime(2026, 1, 1, 12, 0, 0);

        [Theory]
        [InlineData(10, 50)]
        [InlineData(59, 1)]
        [InlineData(60, 0)]
        [InlineData(3600, 0)]
        [InlineData(-3600, 60)]
        public void EarlyCheckIsPostponedForTheRemainingTime(int since, int wait) =>
            Assert.Equal(TimeSpan.FromSeconds(wait), CheckSchedule.Remaining(Now, Now.AddSeconds(-since)));

        [Fact]
        public void FirstCheckRunsAtOnceAndOfflineRetriesBackOff()
        {
            Assert.Equal(TimeSpan.Zero, CheckSchedule.Remaining(Now, DateTime.MinValue));
            Assert.Equal(TimeSpan.FromMinutes(1), CheckSchedule.Offline(1));
            Assert.Equal(TimeSpan.FromMinutes(2), CheckSchedule.Offline(2));
            Assert.Equal(TimeSpan.FromMinutes(15), CheckSchedule.Offline(1000));
        }

        const string Ok = "Filter activated, GoodbyeDPI is now running!";

        [Theory]
        [InlineData(Ok, true, false, true)]
        [InlineData(Ok, false, false, false)]        // ran, then stopped
        [InlineData("", true, false, null)]          // still starting
        [InlineData("Error x", true, true, false)]   // failed but not exited yet
        [InlineData(null, true, false, null)]
        [InlineData(null, true, true, true)]         // old engine without a log
        [InlineData(null, false, true, false)]
        public void StartIsJudgedByThisRunsLog(string log, bool running, bool timedOut, bool? expected) =>
            Assert.Equal(expected, Installer.StartResult(log, running, timedOut));

        [Fact]
        public void ErrorLinePrefersErrorsOverDohNotes()
        {
            Assert.StartsWith("ERROR: no fragment size",
                Installer.ErrorLine("DoH: falling back\r\nERROR: no fragment size\r\n"));
            Assert.StartsWith("Error opening filter", Installer.ErrorLine("x\nError opening filter: 5 denied"));
            Assert.StartsWith("DoH: no servers", Installer.ErrorLine("x\nDoH: no servers given"));
            Assert.Null(Installer.ErrorLine(Ok));
        }

        [Fact]
        public void MethodIsReadFromTheServiceCommandLine()
        {
            foreach (var mode in Settings.Candidates)
                foreach (var dns in Settings.DnsOptions)
                {
                    var s = new Settings { Mode = mode, Dns = dns.Arg };
                    Assert.Equal(mode, Installer.ModeFromImagePath(
                        "\"C:\\Program Files\\GoodbyeDPI\\goodbyedpi.exe\" " + s.Arguments));
                }
            Assert.Null(Installer.ModeFromImagePath("\"C:\\x\\goodbyedpi.exe\" -1"));
            Assert.Null(Installer.ModeFromImagePath(null));
        }

        [Fact]
        public void ToolsAreStartedWithTheirFullPath()
        {
            foreach (var n in new[] { "sc.exe", "netsh.exe", "ipconfig.exe", "schtasks.exe", "cmd.exe", "notepad.exe", "ping.exe" })
            {
                Assert.Equal(Path.Combine(Environment.SystemDirectory, n), SystemTools.Path(n));
                Assert.True(File.Exists(SystemTools.Path(n)), n);
            }
            Assert.Throws<ArgumentException>(() => SystemTools.Rooted("sc.exe"));
            Assert.Throws<ArgumentException>(() => SystemTools.Path("..\\sc.exe"));
        }

        [Fact]
        public void DelayedCommandKeepsItsQuoting()
        {
            using (var tmp = new TempDir())
            {
                string target = Path.Combine(tmp.Path, "a b & c");
                Directory.CreateDirectory(target);
                var psi = Installer.AfterExit($"rmdir /s /q \"{target}\"");
                Assert.Equal(SystemTools.Path("cmd.exe"), psi.FileName);
                using (var p = Process.Start(psi))
                    Assert.True(p.WaitForExit(20000));
                Assert.False(Directory.Exists(target));
            }
        }

        [Fact]
        public void TaskFileIsNotInTheUsersTemp() =>
            Assert.Equal(Installer.Dir, Path.GetDirectoryName(Startup.TaskFile));

        static string Hash(string file)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(file))).Replace("-", "").ToLowerInvariant();
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
        public void UnverifiedSetupIsDeletedAndNotStarted(string expected)
        {
            using (var tmp = new TempDir())
            {
                string file = Path.Combine(tmp.Path, "setup.exe");
                File.WriteAllText(file, "setup");
                bool started = false;

                Assert.Throws<InvalidOperationException>(() => Updater.StartVerified(file, expected, f => started = true));

                Assert.False(started);
                Assert.False(File.Exists(file));
            }
        }

        [Fact]
        public void VerifiedSetupStartsWhileItCannotBeChanged()
        {
            using (var tmp = new TempDir())
            {
                // a harmless real program: proves Windows runs a file that is held open
                string file = Path.Combine(tmp.Path, "setup.exe");
                File.Copy(SystemTools.Path("ping.exe"), file);
                int? exit = null;

                Updater.StartVerified(file, Hash(file), f =>
                {
                    Assert.Throws<IOException>(() => File.WriteAllText(f, "swapped"));
                    Assert.Throws<IOException>(() => File.Delete(f));
                    var psi = new ProcessStartInfo(f, "-n 1 127.0.0.1")
                    {
                        UseShellExecute = true,
                        WindowStyle = ProcessWindowStyle.Hidden,
                    };
                    using (var p = Process.Start(psi))
                    {
                        Assert.True(p.WaitForExit(20000));
                        exit = p.ExitCode;
                    }
                });

                Assert.NotNull(exit);
            }
        }

        [Fact]
        public void LeftoverDownloadsAreRemoved()
        {
            using (var tmp = new TempDir())
            {
                File.WriteAllText(Path.Combine(tmp.Path, "old.exe"), "x");
                Updater.RemoveFiles(tmp.Path);
                Assert.Empty(Directory.GetFiles(tmp.Path));
                Updater.RemoveFiles(Path.Combine(tmp.Path, "missing"));
            }
        }

        sealed class TempDir : IDisposable
        {
            public readonly string Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "gdpi-test-" + Guid.NewGuid().ToString("N"));
            public TempDir() => Directory.CreateDirectory(Path);
            public void Dispose()
            {
                // a just-exited program can still be locked for a moment
                for (int i = 0; i < 10; i++)
                {
                    try { Directory.Delete(Path, true); return; }
                    catch (Exception) { System.Threading.Thread.Sleep(200); }
                }
            }
        }
    }
}
