using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Threading;
using NUnit.Framework;

namespace FileGuard.Tests
{
    /// <summary>Installs the real service and uses it as a standard user would.</summary>
    public class ServiceTests
    {
        private const string Secret = "correct horse";

        private readonly string drive = Path.GetPathRoot(Environment.SystemDirectory);
        private StandardUser user;
        private string program, area, root, film, album, photo, outside;

        [OneTimeSetUp]
        public void Install()
        {
            user = new StandardUser();
            program = Path.Combine(drive, "fgtest-program");
            Directory.CreateDirectory(program);
            string exe = typeof(Guard).Assembly.Location;
            File.Copy(exe, Path.Combine(program, "FileGuard.exe"), true);
            string config = exe + ".config";
            File.Copy(config, Path.Combine(program, "FileGuard.exe.config"), true);
            Run("sc create FileGuard binPath= \"\\\"" + program + "\\FileGuard.exe\\\" --service\" start= auto");
            Run("sc failure FileGuard reset= 86400 actions= restart/1000/restart/1000/restart/1000");
            Run("sc start FileGuard");
            Assert.That(Send(Operation.SetPassword, argument: "short").Ok, Is.False);
            Good(Send(Operation.SetPassword, argument: Secret));
            Memory("after start");
        }

        private static long Memory(string when)
        {
            using (Process service = Process.GetProcessesByName("FileGuard").Single(p => p.SessionId == 0))
            {
                TestContext.Progress.WriteLine("Service memory " + when + ": " + service.PrivateMemorySize64 / 1048576 + " MB private, "
                    + service.WorkingSet64 / 1048576 + " MB working set, " + service.Threads.Count + " threads");
                return service.WorkingSet64;
            }
        }

        [OneTimeTearDown]
        public void Uninstall()
        {
            Reply reply = Send(Operation.Recover);
            Run("sc stop FileGuard & sc delete FileGuard");
            user.Dispose();
            Assert.That(reply.Ok, reply.Message);
        }

        [SetUp]
        public void CreateFiles()
        {
            area = Path.Combine(drive, "fgtest-" + Guid.NewGuid().ToString("N"));
            OpenFolder(area);
            root = Path.Combine(area, "Videos");
            album = Path.Combine(root, "Album");
            film = Path.Combine(root, "film.mp4");
            photo = Path.Combine(album, "photo.jpg");
            outside = Path.Combine(area, "outside");
            user.Run(() =>
            {
                Directory.CreateDirectory(album);
                Directory.CreateDirectory(outside);
                File.WriteAllText(film, "film");
                File.WriteAllText(photo, "photo");
            });
            Good(AsUser(Operation.Protect, root));
        }

        [TearDown]
        public void DeleteFiles()
        {
            foreach (string line in Send(Operation.Status).Lines.Where(l => l.StartsWith("root\t")))
                Good(Send(Operation.Unprotect, line.Split('\t')[2]));
            Directory.Delete(area, true);
        }

        [Test]
        public void Status_shows_the_protected_folder_and_the_Windows_7_runtime()
        {
            List<string> lines = AsUser(Operation.Status).Lines;
            Assert.That(lines, Does.Contain("root\tProtected\t" + root));
            TestContext.Progress.WriteLine(string.Join(" | ", lines.Select(l => l.Replace('\t', '='))));
            Assert.That(lines.Single(l => l.StartsWith("runtime")), Does.StartWith("runtime\t2.0.50727"));
        }

        [Test]
        public void Wrong_password_changes_nothing()
        {
            foreach (Operation operation in new[] { Operation.Delete, Operation.Rename, Operation.Move, Operation.Unprotect, Operation.UnprotectAll, Operation.ChangePassword, Operation.SetPopup })
            {
                Reply reply = As(() => Client.Send(new Request { Operation = operation, Password = "wrong", Argument = outside, Paths = { film } }, null));
                Assert.That(reply.Ok, Is.False, operation.ToString());
                // The right password resets the counter that makes wrong ones wait.
                Good(Send(Operation.Check));
            }
            Assert.That(File.ReadAllText(film), Is.EqualTo("film"));
            StillProtected(film);
        }

        [Test]
        public void Repeated_wrong_passwords_must_wait()
        {
            for (int i = 0; i < 3; i++) Client.Send(new Request { Operation = Operation.Check, Password = "wrong" }, null);
            Assert.That(Send(Operation.Check).Message, Does.StartWith("Too many wrong passwords"));
            Thread.Sleep(5500);
            Good(Send(Operation.Check));
        }

        [Test]
        public void Delete_removes_the_chosen_items_and_nothing_else()
        {
            string other = Path.Combine(root, "other.txt");
            user.Run(() => File.WriteAllText(Path.Combine(outside, "other.txt"), "x"));
            Good(AsUser(Operation.Add, Path.Combine(outside, "other.txt"), root));
            Good(As(() => Client.Send(new Request { Operation = Operation.Delete, Password = Secret, Paths = { film, album } }, null)));
            Assert.That(File.Exists(film) || Directory.Exists(album), Is.False);
            StillProtected(other);
        }

        [Test]
        public void Deleting_the_protected_folder_itself_works()
        {
            Good(AsUser(Operation.Delete, root));
            Assert.That(Directory.Exists(root), Is.False);
            Assert.That(Send(Operation.Status).Lines.Any(l => l.StartsWith("root")), Is.False);
        }

        [Test]
        public void File_in_use_is_kept_and_reported()
        {
            using (new FileStream(photo, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                Reply reply = AsUser(Operation.Delete, root);
                Assert.That(reply.Ok, Is.False);
                Assert.That(reply.Lines.Single(), Does.Contain("photo.jpg"));
            }
            Assert.That(File.Exists(film), Is.False);
            StillProtected(photo);
        }

        [Test]
        public void Rename_keeps_protection()
        {
            Good(AsUser(Operation.Rename, album, "Holiday"));
            StillProtected(Path.Combine(root, "Holiday", "photo.jpg"));
            Good(AsUser(Operation.Rename, root, "Films"));
            StillProtected(Path.Combine(area, "Films", "film.mp4"));
            foreach (string name in new[] { "..", "a\\b", "CON", "x.", "", "a:b" })
                Assert.That(AsUser(Operation.Rename, Path.Combine(area, "Films", "film.mp4"), name).Ok, Is.False, name);
        }

        [Test]
        public void Move_on_the_same_drive_gives_the_user_a_normal_file()
        {
            Good(AsUser(Operation.Move, album, outside));
            string moved = Path.Combine(outside, "Album", "photo.jpg");
            Assert.That(Directory.Exists(album), Is.False);
            user.Run(() => { File.AppendAllText(moved, "!"); Directory.Delete(Path.Combine(outside, "Album"), true); });
        }

        [Test]
        public void Move_to_another_drive_copies_exactly_and_then_deletes()
        {
            string other = DriveInfo.GetDrives().FirstOrDefault(d => d.DriveType == DriveType.Fixed && d.Name != drive && d.IsReady)?.Name;
            Assume.That(other, Is.Not.Null, "This computer has one drive.");
            string target = Path.Combine(other, "fgtest-" + Guid.NewGuid().ToString("N"));
            OpenFolder(target);
            try
            {
                byte[] data = new byte[60 * 1024 * 1024 + 123];
                new Random(1).NextBytes(data);
                string big = Path.Combine(outside, "big.avi");
                File.WriteAllBytes(big, data);
                File.SetLastWriteTimeUtc(big, new DateTime(2010, 5, 6, 7, 8, 10, DateTimeKind.Utc));
                Good(AsUser(Operation.Add, big, root));
                Assert.That(File.Exists(big));
                Good(AsUser(Operation.Move, Path.Combine(root, "big.avi"), target));

                string moved = Path.Combine(target, "big.avi");
                Assert.That(SHA256.Create().ComputeHash(File.ReadAllBytes(moved)), Is.EqualTo(SHA256.Create().ComputeHash(data)));
                Assert.That(File.GetLastWriteTimeUtc(moved).Year, Is.EqualTo(2010));
                Assert.That(Directory.GetFileSystemEntries(target).Length, Is.EqualTo(1));
                Assert.That(File.Exists(Path.Combine(root, "big.avi")), Is.False);
                user.Run(() => File.Delete(moved));
                Assert.That(Memory("after copying a large file"), Is.LessThan(30 * 1048576));
            }
            finally
            {
                Directory.Delete(target, true);
            }
        }

        [Test]
        public void Existing_files_are_never_overwritten_by_move_add_or_rename()
        {
            string taken = Path.Combine(outside, "film.mp4");
            user.Run(() => File.WriteAllText(taken, "mine"));
            Assert.That(AsUser(Operation.Move, film, outside).Ok, Is.False);
            Assert.That(AsUser(Operation.Add, taken, root).Ok, Is.False);
            Assert.That(AsUser(Operation.Rename, film, "Album").Ok, Is.False);
            Assert.That(File.ReadAllText(taken), Is.EqualTo("mine"));
            Assert.That(File.ReadAllText(film), Is.EqualTo("film"));
        }

        [Test]
        public void Replace_swaps_contents_and_keeps_protection()
        {
            string edited = Path.Combine(outside, "edited.mp4");
            user.Run(() => File.WriteAllText(edited, "new film"));
            Good(AsUser(Operation.Replace, film, edited));
            Assert.That(File.ReadAllText(film), Is.EqualTo("new film"));
            Assert.That(File.Exists(edited));
            Assert.That(Directory.GetFileSystemEntries(root).Length, Is.EqualTo(2));
            StillProtected(film);

            using (new FileStream(film, FileMode.Open, FileAccess.Read, FileShare.Read))
                Assert.That(AsUser(Operation.Replace, film, photo).Ok, Is.False);
            Assert.That(File.ReadAllText(film), Is.EqualTo("new film"));
            Assert.That(Directory.GetFileSystemEntries(root).Length, Is.EqualTo(2));
        }

        [Test]
        public void Service_gives_no_access_the_user_did_not_have()
        {
            string secret = Path.Combine(area, "secret.txt");
            File.WriteAllText(secret, "private");
            FileSecurity adminsOnly = new FileSecurity();
            adminsOnly.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;BA)");
            File.SetAccessControl(secret, adminsOnly);

            Assert.That(AsUser(Operation.Add, secret, root).Ok, Is.False);
            Assert.That(AsUser(Operation.Replace, film, secret).Ok, Is.False);
            Assert.That(AsUser(Operation.Protect, secret).Ok, Is.False);
            Assert.That(AsUser(Operation.Move, film, Environment.SystemDirectory).Ok, Is.False);
            Assert.That(AsUser(Operation.Delete, secret).Ok, Is.False);
            Assert.That(AsUser(Operation.Recover).Ok, Is.False);
            Assert.That(File.ReadAllText(film), Is.EqualTo("film"));
            user.Run(() => Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFiles(Path.Combine(program, "Data"))));
        }

        [Test]
        public void Blocked_delete_appears_in_the_activity_log()
        {
            StillProtected(film);
            string entry = null;
            for (int i = 0; i < 50 && entry == null; i++)
            {
                Thread.Sleep(100);
                entry = AsUser(Operation.ReadLog).Lines.FirstOrDefault(l => l.Contains("\tBlocked\t") && l.EndsWith(film));
            }
            Assert.That(entry, Does.Contain(user.Name));
        }

        [Test]
        public void Blocked_delete_in_Explorer_opens_the_password_window()
        {
            Good(Send(Operation.SetPopup, argument: "1"));
            ExplorerDelete.Start(film);
            Process window = null;
            for (int i = 0; i < 200 && window == null; i++)
            {
                Thread.Sleep(100);
                window = Process.GetProcessesByName("FileGuard").FirstOrDefault(p => p.MainWindowTitle == "FileGuard");
            }
            Thread.Sleep(1000);
            System.Drawing.Rectangle screen = System.Windows.Forms.Screen.PrimaryScreen.Bounds;
            using (System.Drawing.Bitmap bitmap = new System.Drawing.Bitmap(screen.Width, screen.Height))
            using (System.Drawing.Graphics graphics = System.Drawing.Graphics.FromImage(bitmap))
            {
                graphics.CopyFromScreen(0, 0, 0, 0, bitmap.Size);
                string folder = Path.Combine(TestContext.CurrentContext.WorkDirectory, "screenshots");
                Directory.CreateDirectory(folder);
                bitmap.Save(Path.Combine(folder, "explorer.png"));
            }
            foreach (string line in Send(Operation.ReadLog).Lines.Take(4)) TestContext.Progress.WriteLine("NOTE " + line);
            Assert.That(window, Is.Not.Null, "No password window.");
            window.Kill();
            Assert.That(File.Exists(film));
        }

        [Test]
        public void Log_entries_cannot_be_forged()
        {
            const string fake = "2020-01-01 00:00:00\tDad\tDone\tDelete\tC:\\x";
            Assert.That(AsUser(Operation.Delete, "C:\\a\r\n" + fake).Ok, Is.False);
            Assert.That(Send(Operation.ReadLog).Lines, Has.None.StartsWith("2020"));
        }

        [Test]
        public void Administrator_cannot_delete_by_accident()
        {
            // Backup privileges skip permission checks. They are off in an ordinary administrator prompt.
            Native.SetPrivileges(false);
            Run("del /f /q \"" + film + "\"");
            Run("rd /s /q \"" + root + "\"");
            Assert.That(File.Exists(film) && File.Exists(photo));
        }

        [Test]
        public void Unprotect_returns_full_control_to_the_user()
        {
            Good(AsUser(Operation.Unprotect, root));
            user.Run(() => { File.AppendAllText(film, "x"); Directory.Delete(root, true); });
        }

        [Test]
        public void Files_stay_protected_when_the_service_is_killed()
        {
            Kill();
            StillProtected(film);
            StillProtected(photo);
            WaitForService();
            Good(AsUser(Operation.Delete, film));
        }

        [Test]
        public void Interrupted_protect_and_unprotect_are_finished_after_restart()
        {
            string many = Path.Combine(area, "many");
            user.Run(() =>
            {
                for (int i = 0; i < 3000; i++)
                {
                    string folder = Path.Combine(many, "f" + i / 100);
                    if (i % 100 == 0) Directory.CreateDirectory(folder);
                    File.WriteAllText(Path.Combine(folder, i + ".txt"), "x");
                }
            });
            string[] files = Directory.GetFiles(many, "*", SearchOption.AllDirectories);

            KillDuring(Operation.Protect, many, () => Locked(files) > 50);
            int locked = Locked(files);
            TestContext.Progress.WriteLine("Killed with " + locked + " of 3000 locked");
            WaitForService();
            Good(Send(Operation.Check));
            Assert.That(Locked(files), Is.EqualTo(3000));

            KillDuring(Operation.Unprotect, many, () => Locked(files) < 2950);
            TestContext.Progress.WriteLine("Killed with " + Locked(files) + " of 3000 locked");
            WaitForService();
            Good(Send(Operation.Check));
            Assert.That(Locked(files), Is.EqualTo(0));
            user.Run(() => Directory.Delete(many, true));
        }

        [Test]
        public void Nonsense_on_the_pipe_does_not_stop_the_service()
        {
            byte[][] messages = { new byte[] { 255, 255, 255, 255 }, new byte[] { 3, 0, 0, 0, 1, 2, 3 }, new byte[] { 8, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255 }, new byte[0] };
            foreach (byte[] message in messages)
            {
                using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", Messages.PipeName))
                {
                    pipe.Connect(5000);
                    pipe.Write(message, 0, message.Length);
                }
            }
            Assert.That(Send(Operation.Status).Ok);
        }

        private void KillDuring(Operation operation, string path, Func<bool> ready)
        {
            Thread request = new Thread(() => Send(operation, path));
            request.Start();
            for (int i = 0; i < 2000 && !ready(); i++) Thread.Sleep(1);
            Kill();
            request.Join();
        }

        private static int Locked(string[] files)
        {
            int count = 0;
            foreach (string file in files)
                if (File.GetAccessControl(file, AccessControlSections.Access).AreAccessRulesProtected) count++;
            return count;
        }

        private static void Kill()
        {
            foreach (Process process in Process.GetProcessesByName("FileGuard"))
            {
                process.Kill();
                process.WaitForExit();
            }
        }

        /// <summary>Windows restarts the service by itself after a crash.</summary>
        private static void WaitForService()
        {
            using (ServiceController service = new ServiceController("FileGuard"))
            {
                for (int i = 0; i < 100; i++)
                {
                    service.Refresh();
                    if (service.Status == ServiceControllerStatus.Running && Process.GetProcessesByName("FileGuard").Length > 0) return;
                    Thread.Sleep(100);
                }
            }
            Assert.Fail("Windows did not restart the service.");
        }

        private void StillProtected(string path)
        {
            Assert.That(File.Exists(path), path);
            Assert.Throws<UnauthorizedAccessException>(() => user.Run(() => File.Delete(path)));
        }

        private static void OpenFolder(string path)
        {
            DirectorySecurity open = new DirectorySecurity();
            open.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;WD)");
            Directory.CreateDirectory(path, open);
        }

        private static void Good(Reply reply)
        {
            Assert.That(reply.Ok, reply.Message + " " + string.Join(" ", reply.Lines));
        }

        private static Reply Send(Operation operation, string path = null, string argument = "")
        {
            Request request = new Request { Operation = operation, Password = Secret, Argument = argument };
            if (path != null) request.Paths.Add(path);
            return Client.Send(request, null);
        }

        private Reply AsUser(Operation operation, string path = null, string argument = "")
        {
            return As(() => Send(operation, path, argument));
        }

        private Reply As(Func<Reply> send)
        {
            Reply reply = null;
            user.Run(() => reply = send());
            return reply;
        }

        private static void Run(string command)
        {
            using (Process process = Process.Start(new ProcessStartInfo("cmd.exe", "/s /c \"" + command + "\"") { UseShellExecute = false, CreateNoWindow = true }))
                process.WaitForExit();
        }
    }
}
