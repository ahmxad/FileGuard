using System;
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
            MessageBox.Show("The FileGuard window is not available yet.", "FileGuard");
            return 0;
        }
    }
}
