using System;
using System.Threading;
using System.Threading.Tasks;
using GoodbyeDPI.Panel.Core;
using Xunit;

namespace GoodbyeDPI.Panel.Tests
{
    // one class: AutoTuner keeps the baseline for the process, tests must not overlap
    public class AutoTunerTests
    {
        static readonly string A = Settings.Candidates[0];
        static readonly string B = Settings.Candidates[1];
        static readonly string C = Settings.Candidates[2];
        const string Bank = "www.isbank.com.tr";

        public AutoTunerTests() => AutoTuner.ResetBaseline();

        static FakeEngine Running(string mode) => new FakeEngine { Running = true, Mode = mode };

        [Fact]
        public async Task SavedMethodsResultCompetesWithTheOthers()
        {
            var engine = new FakeEngine { Result = m => FakeEngine.Make(m == B ? 6 : 5) };
            var s = new Settings { Mode = B };

            var o = await AutoTuner.StartAndVerify(s, false, null, default, engine);

            Assert.Equal(B, o.Mode);
            Assert.Equal(B, engine.Mode);
            Assert.True(engine.Running);
            Assert.Equal(B, s.Mode);
            // checked once, not tried again, and put back at the end
            Assert.Equal(Settings.Candidates.Length + 1, engine.Restarts.Count);
            Assert.Equal(B, engine.Restarts[engine.Restarts.Count - 1]);
        }

        [Fact]
        public async Task NothingUsableLeavesTheBestMethodRunningAndTheSavedOneUnchanged()
        {
            var engine = new FakeEngine { Result = m => FakeEngine.Make(m == C ? 4 : 2) };
            var s = new Settings { Mode = A };

            var o = await AutoTuner.Search(s, false, null, default, engine);

            Assert.Null(o.Mode);
            Assert.True(engine.Running);
            Assert.Equal(C, engine.Mode);
            Assert.Equal(A, s.Mode);
            Assert.Null(engine.Saved);
        }

        [Theory]
        [InlineData(true, true)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(false, false)]
        public async Task CancelOrErrorPutsThePreviousStateBack(bool wasRunning, bool cancel)
        {
            var cts = new CancellationTokenSource();
            var engine = new FakeEngine { Running = wasRunning, Mode = B };
            int checks = 0;
            engine.OnCheck = m =>
            {
                if (++checks < 3) return;
                if (cancel) cts.Cancel();
                else throw new InvalidOperationException("boom");
            };
            var s = new Settings { Mode = A };

            var ex = await Assert.ThrowsAnyAsync<Exception>(() => AutoTuner.Search(s, false, null, cts.Token, engine));

            Assert.Equal(cancel, ex is OperationCanceledException);
            Assert.Equal(wasRunning, engine.Running);
            Assert.Equal(B, engine.Mode);   // the method that ran, not the saved or the last tried one
        }

        [Fact]
        public async Task EngineThatCannotStartStaysStoppedAndShowsItsError()
        {
            var engine = Running(B);
            engine.Dead = true;

            var ex = await Assert.ThrowsAnyAsync<InvalidOperationException>(
                () => AutoTuner.StartAndVerify(new Settings { Mode = B }, false, null, default, engine));

            Assert.Contains(engine.Error, ex.Message);
            Assert.False(engine.Running);
            Assert.Equal(B, engine.Mode);
        }

        [Fact]
        public async Task OfflineSearchDoesNotTouchTheService()
        {
            var engine = Running(B);
            engine.Online = false;

            await Assert.ThrowsAsync<InvalidOperationException>(
                () => AutoTuner.Search(new Settings { Mode = A }, false, null, default, engine));

            Assert.Empty(engine.Restarts);
            Assert.True(engine.Running);
        }

        [Fact]
        public async Task SiteThatIsDownAnywayIsNotBlamedOnTheMethod()
        {
            var engine = new FakeEngine { Result = m => FakeEngine.Make(m == B ? 8 : 5, Bank) };
            engine.Down.Add(Bank);

            var o = await AutoTuner.Search(new Settings { Mode = A }, false, null, default, engine);

            Assert.Equal(B, o.Mode);
            Assert.Equal(1, engine.Baselines);
            Assert.True(engine.Running);
            Assert.Empty(o.Last.Broken);
            // later background checks forgive it too
            Assert.True(AutoTuner.IsGood(AutoTuner.Forgive(FakeEngine.Make(8, Bank))));
        }

        [Fact]
        public async Task SavedMethodIsKeptWhenOnlyADownSiteFailed()
        {
            var engine = new FakeEngine { Result = m => FakeEngine.Make(8, Bank) };
            engine.Down.Add(Bank);

            var o = await AutoTuner.StartAndVerify(new Settings { Mode = B }, false, null, default, engine);

            Assert.Equal(B, o.Mode);
            Assert.True(engine.Running);
            Assert.Equal(new[] { B, B }, engine.Restarts);
        }

        [Fact]
        public async Task SiteThatOpensWithoutProtectionStaysBrokenAndReplacesTheOldBaseline()
        {
            var engine = new FakeEngine { Result = m => FakeEngine.Make(8, Bank) };
            engine.Down.Add(Bank);
            await AutoTuner.Search(new Settings { Mode = A }, false, null, default, engine);

            engine.Down.Clear();   // the bank is back: the next search asks again
            var o = await AutoTuner.Search(new Settings { Mode = A }, false, null, default, engine);

            Assert.Null(o.Mode);
            Assert.Equal(2, engine.Baselines);
            Assert.Contains(Bank, AutoTuner.Forgive(FakeEngine.Make(8, Bank)).Broken);
        }
    }
}
