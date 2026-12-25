using System;

namespace GoodbyeDPI.Panel.Core
{
    /// <summary>When the quiet background check of the running protection may run.</summary>
    public static class CheckSchedule
    {
        /// <summary>A new address is not usable at once: wait a moment after a network change.</summary>
        public static readonly TimeSpan Settle = TimeSpan.FromSeconds(8);
        /// <summary>The least time between two real checks.</summary>
        public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(60);
        static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(15);

        /// <summary>How long a check has to be postponed; zero when it may run now.</summary>
        public static TimeSpan Remaining(DateTime now, DateTime lastCheck)
        {
            var left = MinInterval - (now - lastCheck);
            if (left <= TimeSpan.Zero) return TimeSpan.Zero;
            return left > MinInterval ? MinInterval : left;   // the clock was set back
        }

        /// <summary>Retry delay after the n-th check in a row that found no internet.</summary>
        public static TimeSpan Offline(int failures)
        {
            double seconds = MinInterval.TotalSeconds * Math.Pow(2, Math.Max(0, Math.Min(failures, 10) - 1));
            return TimeSpan.FromSeconds(Math.Min(seconds, MaxBackoff.TotalSeconds));
        }
    }
}
