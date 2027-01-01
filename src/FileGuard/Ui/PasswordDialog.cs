using System.Windows.Forms;

namespace FileGuard.Ui
{
    /// <summary>Asks for the password for one action.</summary>
    internal sealed class PasswordDialog : Form
    {
        private readonly TextBox password = Theme.PasswordBox("Password");

        private PasswordDialog(string action)
        {
            Text = "FileGuard";
            Font = Theme.Body;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(18);

            Button ok = Theme.Button("OK", true), cancel = Theme.Button("Cancel", false);
            ok.DialogResult = DialogResult.OK;
            cancel.DialogResult = DialogResult.Cancel;
            AcceptButton = ok;
            CancelButton = cancel;
            Controls.Add(Theme.Column(Theme.Text(action), Theme.Text("Password"), password, Theme.Row(ok, cancel)));
        }

        /// <summary>Returns null if the user cancels.</summary>
        public static string Ask(IWin32Window owner, string action)
        {
            using (PasswordDialog dialog = new PasswordDialog(action))
                return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.password.Text : null;
        }
    }
}
