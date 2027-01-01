using System;
using System.ComponentModel;
using System.Drawing;
using System.Windows.Forms;

namespace FileGuard.Ui
{
    /// <summary>Sends a request while showing a small progress window, so the screen never freezes.</summary>
    internal static class Worker
    {
        public static Reply Send(IWin32Window owner, Request request)
        {
            Reply reply = null;
            using (Form form = new Form
            {
                Text = "FileGuard", FormBorderStyle = FormBorderStyle.FixedDialog, ControlBox = false, ShowInTaskbar = false,
                StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(420, 84), Font = Theme.Body
            })
            using (BackgroundWorker worker = new BackgroundWorker { WorkerReportsProgress = true })
            {
                Label label = new Label { Text = "Working...", Location = new Point(16, 14), Size = new Size(388, 20), AutoEllipsis = true, UseMnemonic = false };
                form.Controls.Add(label);
                form.Controls.Add(new ProgressBar { Style = ProgressBarStyle.Marquee, Location = new Point(16, 42), Size = new Size(388, 20) });
                worker.DoWork += delegate { reply = Client.Send(request, delegate (string text) { worker.ReportProgress(0, text); }); };
                worker.ProgressChanged += delegate (object sender, ProgressChangedEventArgs e) { label.Text = (string)e.UserState; };
                worker.RunWorkerCompleted += delegate (object sender, RunWorkerCompletedEventArgs e)
                {
                    if (e.Error != null) reply = new Reply { Message = e.Error.Message };
                    form.Close();
                };
                form.Shown += delegate { worker.RunWorkerAsync(); };
                form.ShowDialog(owner);
            }
            return reply;
        }

        /// <summary>Shows what went wrong, if anything. Returns true if everything worked.</summary>
        public static bool Report(IWin32Window owner, Reply reply)
        {
            if (reply.Ok) return true;
            const int shown = 8;
            string details = string.Join(Environment.NewLine, reply.Lines.GetRange(0, Math.Min(shown, reply.Lines.Count)).ToArray());
            if (reply.Lines.Count > shown) details += Environment.NewLine + "... and " + (reply.Lines.Count - shown) + " more. See the activity log.";
            MessageBox.Show(owner, (reply.Message + Environment.NewLine + Environment.NewLine + details).Trim(), "FileGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }
    }
}
