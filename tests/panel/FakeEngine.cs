using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using GoodbyeDPI.Panel.Core;

namespace GoodbyeDPI.Panel.Tests
{
    /// <summary>A service and a network in memory.</summary>
    sealed class FakeEngine : IEngine
    {
        public bool Running;
        public string Mode;                      // the configured command line
        public string Saved;
        public bool Online = true;
        public bool Dead;                        // the engine can't start with any method
        public string Error = "Error opening filter: 5";
        public Func<string, Checker.Result> Result = m => Make(5);
        public Action<string> OnCheck;
        public HashSet<string> Down = new HashSet<string>();   // fail without protection too
        public int Baselines;
        public readonly List<string> Restarts = new List<string>();

        public static Checker.Result Make(int score, params string[] broken)
        {
            var r = new Checker.Result();
            for (int i = 0; i < Checker.SiteCount; i++)
            {
                if (i < score) r.Working.Add("site" + i);
                else r.Problems.Add("site" + i + ": no");
            }
            r.Broken.AddRange(broken);
            return r;
        }

        public bool IsRunning() => Running;
        public string ActiveMode() => Mode;
        public bool Restart(Settings s, bool autostart)
        {
            Restarts.Add(s.Mode);
            Mode = s.Mode;
            Running = !Dead;
            return Running;
        }
        public void Configure(Settings s, bool autostart) => Mode = s.Mode;
        public void Stop() => Running = false;
        public string Diagnose(Settings s) => Error;
        public void Save(Settings s) => Saved = s.Mode;
        public Task<Checker.Result> Check(int timeoutSeconds, CancellationToken ct)
        {
            OnCheck?.Invoke(Mode);
            ct.ThrowIfCancellationRequested();
            if (!Running) throw new InvalidOperationException("checked while stopped");
            return Task.FromResult(Result(Mode));
        }
        public Task<bool> InternetWorks(CancellationToken ct) => Task.FromResult(Online);
        public Task<List<string>> Failing(IEnumerable<string> sites, CancellationToken ct)
        {
            if (Running) throw new InvalidOperationException("baseline with protection on");
            Baselines++;
            return Task.FromResult(sites.Where(Down.Contains).ToList());
        }
    }
}
