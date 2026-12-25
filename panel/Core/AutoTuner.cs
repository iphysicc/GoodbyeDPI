using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace GoodbyeDPI.Panel.Core
{
    /// <summary>
    /// Which DPI trick works depends on the ISP (and even the city), so the user never
    /// picks one: the panel tries them in turn and keeps the one that opens the test sites.
    /// Measured on Türk Telekom (2026-11): TTL based methods opened 8/8 addresses,
    /// fake-packet ones (-6 … -9) only 3–7/8 and differently on every try.
    /// </summary>
    public static class AutoTuner
    {
        public sealed class Outcome
        {
            public string Mode;            // method in use, null when none worked well enough
            public Checker.Result Last;    // the test of that method
        }

        static int Total => Checker.SiteCount;
        // a single unlucky connection must not throw away a working method
        static int GoodEnough => Total - 1;
        // below this protection is kept on, but the user is told it is unreliable
        static int Usable => (Total * 3 + 3) / 4;

        /// <summary>
        /// Normal sites that failed without protection too at the last baseline: they are
        /// down or unreachable from here, so no method is blamed for them.
        /// </summary>
        static HashSet<string> ignored = new HashSet<string>();

        internal static void ResetBaseline() => ignored = new HashSet<string>();

        /// <summary>Removes the sites no method can be blamed for.</summary>
        public static Checker.Result Forgive(Checker.Result r)
        {
            r.Broken.RemoveAll(ignored.Contains);
            return r;
        }

        /// <summary>
        /// True when the method opens (nearly) every blocked address and breaks no normal site.
        /// </summary>
        public static bool IsGood(Checker.Result r) => r.Score >= GoodEnough && r.Broken.Count == 0;

        /// <summary>Not breaking normal sites comes first, then the number of blocked sites opened.</summary>
        static bool Better(Checker.Result a, Checker.Result b) =>
            b == null ||
            (a.Broken.Count == 0 && b.Broken.Count > 0) ||
            (a.Broken.Count == b.Broken.Count && a.Score > b.Score) ||
            (a.Broken.Count > 0 && b.Broken.Count > 0 && a.Broken.Count < b.Broken.Count);

        /// <summary>The engine itself does not come up (driver blocked, another DPI tool).</summary>
        sealed class EngineFailedException : InvalidOperationException
        {
            public EngineFailedException(string message) : base(message) { }
        }

        /// <summary>One start or search: what was tried and how things were before it.</summary>
        sealed class Session
        {
            public IEngine Engine;
            public Settings Settings;
            public bool Autostart;
            public CancellationToken Token;

            public bool Changed;          // the service was touched
            public string Current;        // the method the service runs now, null when stopped
            bool baselineDone;
            public readonly List<(string Mode, Checker.Result Result)> Tried =
                new List<(string, Checker.Result)>();

            public async Task<bool> Restart(Settings s)
            {
                Changed = true;
                Current = null;
                bool active = await Task.Run(() => Engine.Restart(s, Autostart));
                if (active) Current = s.Mode;
                return active;
            }

            public async Task<Exception> Failure(Settings s)
            {
                // stop first: the engine run for the diagnosis must be the only one
                await Task.Run(() => Engine.Stop());
                string why = await Task.Run(() => Engine.Diagnose(s));
                return new EngineFailedException("GoodbyeDPI başlatılamadı. " + (why ?? "Bilgisayarı yeniden başlatıp tekrar dene."));
            }

            public async Task<Checker.Result> Check(int timeoutSeconds)
            {
                var r = await Engine.Check(timeoutSeconds, Token);
                if (r.Broken.Count > 0 && !baselineDone)
                {
                    // is it the method, or is the site itself down? ask without protection
                    baselineDone = true;
                    Current = null;
                    await Task.Run(() => Engine.Stop());
                    ignored = new HashSet<string>(await Engine.Failing(r.Broken.ToArray(), Token));
                    foreach (var t in Tried) Forgive(t.Result);
                }
                return Forgive(r);
            }
        }

        /// <summary>Starts with the saved method and checks it; searches only if it fails.</summary>
        public static Task<Outcome> StartAndVerify(Settings s, bool autostart, Action<int, int> progress,
            CancellationToken ct = default, IEngine engine = null) =>
            Guarded(s, autostart, ct, engine, async session =>
            {
                string failedMode = null;
                if (!string.IsNullOrEmpty(s.Mode))
                {
                    ct.ThrowIfCancellationRequested();
                    if (await session.Restart(s))
                    {
                        var r = await session.Check(8);
                        if (IsGood(r))
                        {
                            // the baseline stops the service
                            if (session.Current == null && !await session.Restart(s))
                                throw await session.Failure(s);
                            return new Outcome { Mode = s.Mode, Last = r };
                        }
                        failedMode = s.Mode;
                        session.Tried.Add((s.Mode, r));
                    }
                }
                return await SearchCore(session, progress, failedMode);
            });

        /// <summary>Tries the methods; leaves the service running with the best one.</summary>
        public static Task<Outcome> Search(Settings s, bool autostart, Action<int, int> progress,
            CancellationToken ct = default, IEngine engine = null) =>
            Guarded(s, autostart, ct, engine, session => SearchCore(session, progress, null));

        /// <summary>
        /// A cancelled or failed run must not leave the last trial method behind: puts back
        /// the method that ran before, or stops the service when protection was off.
        /// </summary>
        static async Task<Outcome> Guarded(Settings s, bool autostart, CancellationToken ct, IEngine engine,
            Func<Session, Task<Outcome>> work)
        {
            engine = engine ?? new SystemEngine();
            bool wasRunning = engine.IsRunning();
            var previous = new Settings { Mode = engine.ActiveMode() ?? s.Mode, Dns = s.Dns };
            var session = new Session { Engine = engine, Settings = s, Autostart = autostart, Token = ct };
            try
            {
                return await work(session);
            }
            catch (Exception ex)
            {
                if (session.Changed)
                {
                    try
                    {
                        await Task.Run(() =>
                        {
                            // an engine that can't start now stays stopped
                            if (wasRunning && !(ex is EngineFailedException))
                            {
                                engine.Restart(previous, autostart);
                            }
                            else
                            {
                                engine.Stop();
                                engine.Configure(previous, autostart);
                            }
                        });
                    }
                    catch { /* the first error is the one to report */ }
                }
                throw;
            }
        }

        static async Task<Outcome> SearchCore(Session session, Action<int, int> progress, string skipMode)
        {
            var s = session.Settings;
            var ct = session.Token;
            if (!await session.Engine.InternetWorks(ct))
                throw new InvalidOperationException("İnternet bağlantısı yok gibi görünüyor. Bağlantını kontrol edip tekrar dene.");

            var order = new List<string>();
            if (Settings.IsKnownMode(s.Mode) && s.Mode != skipMode) order.Add(s.Mode);
            order.AddRange(Settings.Candidates.Where(c => c != s.Mode && c != skipMode));
            if (order.Count == 0) order.AddRange(Settings.Candidates);

            for (int i = 0; i < order.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                progress?.Invoke(i + 1, order.Count);
                var trial = new Settings { Mode = order[i], Dns = s.Dns };
                // the engine itself fails: no method will help
                if (!await session.Restart(trial))
                    throw await session.Failure(trial);
                var r = await session.Check(6);
                session.Tried.Add((order[i], r));
                if (r.Ok) break;   // everything opened: no need to try the rest
            }

            // picked at the end: a baseline may have changed how earlier results count
            var best = session.Tried[0];
            foreach (var t in session.Tried)
                if (Better(t.Result, best.Result)) best = t;

            bool usable = best.Result.Score >= Usable && best.Result.Broken.Count == 0;
            var chosen = new Settings { Mode = best.Mode, Dns = s.Dns };
            if (best.Mode != session.Current)   // the service runs another method, or none
            {
                if (!await session.Restart(chosen))
                    throw await session.Failure(chosen);
            }
            else
                await Task.Run(() => session.Engine.Configure(chosen, session.Autostart));
            if (usable)
            {
                s.Mode = best.Mode;
                session.Engine.Save(s);
            }
            // when nothing is usable protection stays on with the best method:
            // DNS over HTTPS still helps where only DNS is blocked
            return new Outcome { Mode = usable ? best.Mode : null, Last = best.Result };
        }
    }
}
