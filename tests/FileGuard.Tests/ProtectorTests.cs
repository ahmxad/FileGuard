using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using NUnit.Framework;

namespace FileGuard.Tests
{
    /// <summary>
    /// Checks what Windows really allows a standard user to do. The parent folder gives that user full
    /// control, which is the worst case: it includes permission to delete anything inside.
    /// </summary>
    public class ProtectorTests
    {
        private StandardUser user;
        private string area, root, film, album, photo, sibling;
        private string saved;

        [OneTimeSetUp]
        public void CreateUser()
        {
            Native.EnablePrivileges();
            user = new StandardUser();
        }

        [OneTimeTearDown]
        public void DeleteUser()
        {
            user.Dispose();
        }

        [SetUp]
        public void CreateFiles()
        {
            area = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "fgtest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(area);
            DirectorySecurity open = new DirectorySecurity();
            open.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;WD)");
            Directory.SetAccessControl(area, open);

            root = Path.Combine(area, "Videos");
            album = Path.Combine(root, "Album");
            film = Path.Combine(root, "film.mp4");
            photo = Path.Combine(album, "photo.jpg");
            sibling = Path.Combine(area, "other.txt");
            // Created by the user, so the user starts out as the owner.
            user.Run(() =>
            {
                Directory.CreateDirectory(album);
                File.WriteAllText(film, "film");
                File.WriteAllText(photo, "photo");
                File.WriteAllText(sibling, "sibling");
            });
        }

        [TearDown]
        public void DeleteFiles()
        {
            Process.Start(new ProcessStartInfo("cmd.exe", "/c takeown /f \"" + area + "\" /r /d y >nul & icacls \"" + area + "\" /reset /t /q >nul & rd /s /q \"\\\\?\\" + area + "\"")
            { UseShellExecute = false, CreateNoWindow = true }).WaitForExit();
        }

        private void Protect()
        {
            StringWriter backup = new StringWriter();
            Protector.Save(root, backup);
            saved = backup.ToString();
            Protector.GuardParent(area);
            Protector.Lock(root);
        }

        private void Denied(Action action)
        {
            Exception error = null;
            try { user.Run(action); }
            catch (Exception e) { error = e; }
            Assert.That(error, Is.Not.Null, "Windows allowed this.");
            Assert.That(error, Is.InstanceOf<UnauthorizedAccessException>().Or.InstanceOf<IOException>()
                .Or.InstanceOf<Win32Exception>().With.Property("NativeErrorCode").EqualTo(5), error.ToString());
        }

        [Test]
        public void User_can_do_all_of_this_before_protection()
        {
            user.Run(() =>
            {
                File.AppendAllText(film, "x");
                File.Move(film, film + ".bak");
                File.Delete(film + ".bak");
                Directory.Move(root, root + "2");
                Directory.Delete(root + "2", true);
            });
        }

        [Test]
        public void User_can_open_list_and_copy()
        {
            Protect();
            string copy = Path.Combine(area, "copy.jpg");
            user.Run(() =>
            {
                Assert.That(File.ReadAllText(film), Is.EqualTo("film"));
                Assert.That(Directory.GetFileSystemEntries(root).Length, Is.EqualTo(2));
                File.Copy(photo, copy);
                // The copy is an ordinary file, not a protected one.
                File.AppendAllText(copy, "x");
                File.Delete(copy);
            });
        }

        [Test]
        public void User_cannot_delete()
        {
            Protect();
            Denied(() => File.Delete(film));
            Denied(() => File.Delete(photo));
            Denied(() => Directory.Delete(album));
            Denied(() => Directory.Delete(root, true));
            Assert.That(File.Exists(film) && File.Exists(photo));
        }

        [Test]
        public void User_cannot_rename_or_move()
        {
            Protect();
            Denied(() => File.Move(film, film + ".bak"));
            Denied(() => File.Move(film, Path.Combine(area, "film.mp4")));
            Denied(() => Directory.Move(album, album + "2"));
            Denied(() => Directory.Move(root, root + "2"));
        }

        [Test]
        public void User_cannot_change_contents()
        {
            Protect();
            Denied(() => File.WriteAllText(film, ""));
            Denied(() => File.AppendAllText(film, "x"));
            Denied(() => File.Copy(sibling, film, true));
            Denied(() => File.Replace(sibling, film, null));
            Denied(() => File.WriteAllText(Path.Combine(root, "new.txt"), "x"));
            Denied(() => Native.Open(film + ":stream", Native.WriteData, Native.ShareAll, Native.CreateNew, false).Dispose());
            Denied(() => File.SetAttributes(film, FileAttributes.Hidden));
            Denied(() => Native.Open(film, Native.Delete, Native.ShareAll).Dispose());
            Assert.That(File.ReadAllText(film), Is.EqualTo("film"));
        }

        [Test]
        public void User_cannot_take_the_protection_off()
        {
            Protect();
            foreach (string path in new[] { root, album, film })
            {
                Denied(() => Native.Open(path, Native.WriteDac, Native.ShareAll).Dispose());
                Denied(() => Native.Open(path, Native.WriteOwner, Native.ShareAll).Dispose());
            }
        }

        [Test]
        public void User_can_still_delete_other_files_next_to_the_protected_folder()
        {
            Protect();
            user.Run(() => File.Delete(sibling));
        }

        [Test]
        public void Protecting_one_file_works_too()
        {
            root = film;
            Protect();
            Protector.UnguardParent(area);
            Protector.GuardParent(Path.GetDirectoryName(film));
            Denied(() => File.Delete(film));
            Denied(() => File.Move(film, film + "2"));
            user.Run(() => File.Delete(photo));
        }

        [Test]
        public void Pinned_folder_keeps_its_parents_in_place()
        {
            Protect();
            string parent = Path.Combine(area, "outer");
            string inner = Path.Combine(parent, "inner");
            user.Run(() => Directory.CreateDirectory(inner));
            using (Protector.Pin(inner))
            {
                Denied(() => Directory.Move(parent, parent + "2"));
                Denied(() => Directory.Delete(inner));
            }
            user.Run(() => Directory.Move(parent, parent + "2"));
        }

        [Test]
        public void Restore_brings_back_the_exact_permissions()
        {
            FileSecurity special = File.GetAccessControl(film);
            special.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinGuestsSid, null), FileSystemRights.Read, AccessControlType.Deny));
            File.SetAccessControl(film, special);
            string[] before = Describe();

            Protect();
            Assert.That(Describe(), Is.Not.EqualTo(before));
            Protector.Restore(root, new StringReader(saved));
            Protector.UnguardParent(area);

            Assert.That(Describe(), Is.EqualTo(before));

            Protect();
            Protector.Restore(root, new StringReader(saved));
            Protector.UnguardParent(area);
            Assert.That(Describe(), Is.EqualTo(before), "second time");
            user.Run(() => Directory.Delete(root, true));
        }

        [Test]
        public void Items_added_while_protected_get_normal_permissions_on_restore()
        {
            Protect();
            string folder = Path.Combine(root, "Added");
            string file = Path.Combine(folder, "new.txt");
            Directory.CreateDirectory(folder);
            Native.Open(file, Native.WriteData, Native.ShareAll, Native.CreateNew, false).Dispose();
            Protector.Lock(root);
            Denied(() => File.Delete(file));

            Protector.Restore(root, new StringReader(saved));
            user.Run(() => Directory.Delete(folder, true));
        }

        [Test]
        public void Interrupted_lock_can_be_finished()
        {
            StringWriter backup = new StringWriter();
            Protector.Save(root, backup);
            Protector.Lock(album);
            Assert.That(Protector.IsLocked(root), Is.False);
            Protector.Lock(root);
            Assert.That(Protector.IsLocked(root) && Protector.IsLocked(film) && Protector.IsLocked(photo));
        }

        [Test]
        public void Lock_works_while_a_file_is_open_in_another_program()
        {
            using (new FileStream(film, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) Protect();
            Denied(() => File.Delete(film));
        }

        [Test]
        public void Paths_over_260_characters_are_protected()
        {
            string deep = root;
            for (int i = 0; i < 8; i++)
            {
                deep = Paths.Join(deep, new string((char)('a' + i), 50));
                Native.CreateFolder(deep);
            }
            Protect();
            Assert.That(deep.Length, Is.GreaterThan(260));
            Denied(() => Native.RemoveFolder(deep));
            Protector.Restore(root, new StringReader(saved));
            user.Run(() => Native.RemoveFolder(deep));
        }

        [Test]
        public void Folder_links_are_locked_but_not_followed()
        {
            string outside = Path.Combine(area, "outside");
            string link = Path.Combine(root, "link");
            Directory.CreateDirectory(outside);
            File.WriteAllText(Path.Combine(outside, "file.txt"), "x");
            Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /j \"" + link + "\" \"" + outside + "\"") { UseShellExecute = false, CreateNoWindow = true }).WaitForExit();
            Protect();
            user.Run(() => File.Delete(Path.Combine(outside, "file.txt")));
            Denied(() => Directory.Delete(link));
        }

        [Test]
        public void Hard_links_are_refused_before_anything_changes()
        {
            string[] before = Describe();
            Assert.That(CreateHardLinkW(Path.Combine(area, "second name.mp4"), film, IntPtr.Zero));
            Assert.Throws<GuardException>(Protect);
            Assert.That(Describe(), Is.EqualTo(before));
        }

        [Test]
        public void Windows_records_a_refused_delete()
        {
            Protect();
            bool wasOn = AuditPolicy.RecordFailures(true);
            try
            {
                Denied(() => File.Delete(film));
                string query = "*[System[EventID=4656]] and *[EventData[Data[@Name='ObjectName']='" + film + "']]";
                string xml = null;
                for (int i = 0; i < 50 && xml == null; i++)
                {
                    Thread.Sleep(100);
                    using (EventLogReader reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query)))
                    using (EventRecord record = reader.ReadEvent()) xml = record?.ToXml();
                }
                if (xml == null)
                {
                    Denied(() => Native.Open(film, Native.Delete, Native.ShareAll).Dispose());
                    Denied(() => File.AppendAllText(film, "x"));
                    Thread.Sleep(1000);
                    Process p = Process.Start(new ProcessStartInfo("cmd.exe", "/c auditpol /get /category:* | findstr /i \"file handle\" & wevtutil gl Security & wevtutil qe Security /c:12 /rd:true /f:xml & wevtutil qe Security /c:3 /rd:true /f:xml /q:\"*[System[EventID=4656]]\"") { UseShellExecute = false, RedirectStandardOutput = true });
                    TestContext.Progress.WriteLine(p.StandardOutput.ReadToEnd());
                }
                Assert.That(xml, Is.Not.Null, "No event for the refused delete.");
                TestContext.Progress.WriteLine(xml);
                Assert.That(xml, Does.Contain(user.Name));
            }
            finally
            {
                AuditPolicy.RecordFailures(wasOn);
            }
        }

        [Test]
        public void System_places_are_refused()
        {
            string drive = Path.GetPathRoot(Environment.SystemDirectory);
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            foreach (string path in new[]
            {
                drive, Path.GetDirectoryName(Environment.SystemDirectory), Environment.SystemDirectory, Environment.GetEnvironmentVariable("ProgramFiles"),
                Path.GetDirectoryName(profile), profile, Path.Combine(profile, "AppData"), Path.GetTempPath().TrimEnd('\\')
            })
                Assert.Throws<GuardException>(() => Paths.CheckCanProtect(Paths.Canonical(path)), path);
            Assert.DoesNotThrow(() => Paths.CheckCanProtect(root));
        }

        private string[] Describe()
        {
            List<string> paths = new List<string> { area, root, album, film, photo };
            return paths.Select(p =>
            {
                using (var handle = Native.Open(p, Native.ReadControl | Native.SystemSecurity, Native.ShareAll))
                    return p + " " + Native.GetSecurity(handle, 15, p).GetSddlForm(AccessControlSections.All).Replace("S:NO_ACCESS_CONTROL", "");
            }).ToArray();
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern bool CreateHardLinkW(string name, string existing, IntPtr security);
    }
}
