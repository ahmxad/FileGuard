using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using FileGuard.Ui;
using NUnit.Framework;

namespace FileGuard.Tests
{
    /// <summary>Opens every window with sample data. CI keeps the pictures so the layout can be checked.</summary>
    [Apartment(ApartmentState.STA)]
    public class WindowTests
    {
        private readonly string pictures = Path.Combine(TestContext.CurrentContext.WorkDirectory, "screenshots");

        [OneTimeSetUp]
        public void UseWindowsStyle()
        {
            Application.EnableVisualStyles();
        }

        private static Reply Sample(Request request)
        {
            Reply reply = new Reply { Ok = true };
            if (request.Operation == Operation.ReadLog)
            {
                reply.Lines.Add("2026-05-02 18:31:07\tHOME-PC\\Sara\tBlocked\tDelete, rename or move with explorer.exe\tD:\\Family videos\\Wedding.mp4");
                reply.Lines.Add("2026-05-02 18:30:12\tHOME-PC\\Dad\tDone\tRename\tD:\\Family videos\\clip1.avi -> Beach 2009.avi");
                reply.Lines.Add("2026-05-01 20:02:44\tHOME-PC\\Dad\tDone\tProtect\tD:\\Family videos");
                return reply;
            }
            reply.Lines.AddRange(new[] { "version\t0.1.0", "password\t1", "popup\t1", "root\tProtected\tD:\\Family videos", "root\tProtected\tD:\\Photos\\Originals" });
            return reply;
        }

        [Test]
        public void Every_section_opens()
        {
            using (MainForm form = new MainForm(Sample))
            {
                form.Show();
                for (int i = 0; i < MainForm.Sections.Length; i++)
                {
                    form.ShowSection(i);
                    Picture(form, MainForm.Sections[i].ToLowerInvariant().Replace(' ', '-'));
                }
            }
        }

        [Test]
        public void Main_window_opens_without_the_service()
        {
            using (MainForm form = new MainForm(r => new Reply { Message = "The FileGuard service is not running." }))
            {
                form.Show();
                for (int i = MainForm.Sections.Length - 1; i >= 0; i--) form.ShowSection(i);
                Picture(form, "no-service");
            }
        }

        [Test]
        public void Password_window_opens_after_a_blocked_delete()
        {
            using (ActionForm form = new ActionForm(new[] { @"D:\Family videos\Wedding.mp4" }, true))
            {
                form.Show();
                Picture(form, "blocked");
            }
        }

        private void Picture(Form form, string name)
        {
            Application.DoEvents();
            Directory.CreateDirectory(pictures);
            using (Bitmap bitmap = new Bitmap(form.Width, form.Height))
            {
                form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, form.Size));
                bitmap.Save(Path.Combine(pictures, name + ".png"), ImageFormat.Png);
            }
        }
    }
}
