using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace GoodbyeDPI.Panel.Core
{
    /// <summary>What the search needs from the service and the checker; tests replace it.</summary>
    public interface IEngine
    {
        bool IsRunning();
        /// <summary>The method in the service's command line, null when unknown.</summary>
        string ActiveMode();
        bool Restart(Settings s, bool autostart);
        void Configure(Settings s, bool autostart);
        void Stop();
        string Diagnose(Settings s);
        void Save(Settings s);
        Task<Checker.Result> Check(int timeoutSeconds, CancellationToken ct);
        Task<bool> InternetWorks(CancellationToken ct);
        Task<List<string>> Failing(IEnumerable<string> sites, CancellationToken ct);
    }

    /// <summary>The real service and network.</summary>
    public sealed class SystemEngine : IEngine
    {
        public bool IsRunning() => Installer.IsRunning();
        public string ActiveMode() => Installer.ActiveMode();
        public bool Restart(Settings s, bool autostart) => Installer.Restart(s, autostart);
        public void Configure(Settings s, bool autostart) => Installer.Configure(s, autostart);
        public void Stop() => Installer.Stop();
        public string Diagnose(Settings s) => Installer.Diagnose(s);
        public void Save(Settings s) => Installer.SaveSettings(s);
        public Task<Checker.Result> Check(int timeoutSeconds, CancellationToken ct) => Checker.Run(timeoutSeconds, ct);
        public Task<bool> InternetWorks(CancellationToken ct) => Checker.InternetWorks(ct);
        public Task<List<string>> Failing(IEnumerable<string> sites, CancellationToken ct) => Checker.Failing(sites, ct);
    }
}
