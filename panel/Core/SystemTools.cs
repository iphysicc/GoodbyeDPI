using System;
using System.IO;

namespace GoodbyeDPI.Panel.Core
{
    /// <summary>
    /// Full paths of the Windows tools the panel runs. The panel is elevated and may sit in
    /// Downloads: started by bare name, a tool would be looked up next to the panel first.
    /// </summary>
    public static class SystemTools
    {
        public static string Path(string name)
        {
            if (string.IsNullOrEmpty(name) || name != System.IO.Path.GetFileName(name) ||
                name.IndexOf(':') >= 0)
                throw new ArgumentException("A plain file name is expected: " + name);
            return System.IO.Path.Combine(Environment.SystemDirectory, name);
        }

        /// <summary>Refuses to start anything that is not given with its full path.</summary>
        public static string Rooted(string exe)
        {
            if (!System.IO.Path.IsPathRooted(exe))
                throw new ArgumentException("A full path is expected: " + exe);
            return exe;
        }
    }
}
