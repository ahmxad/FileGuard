using System;
using System.Runtime.CompilerServices;
using System.ServiceProcess;
using System.Windows.Forms;

namespace FileGuard
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string command = args.Length > 0 ? args[0] : "";
            if (command == "--service")
            {
                ServiceBase.Run(new Service());
                return 0;
            }
            return RunWindow();
        }

        // Kept apart so that the service never loads the window libraries.
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunWindow()
        {
            MessageBox.Show("The FileGuard window is not available yet.", "FileGuard");
            return 0;
        }
    }
}
