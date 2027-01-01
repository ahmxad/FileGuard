using System.Drawing;
using System.Windows.Forms;

namespace FileGuard.Ui
{
    /// <summary>Shared colours, fonts and control shapes, so that all windows look the same.</summary>
    internal static class Theme
    {
        public static readonly Color Side = Color.FromArgb(31, 45, 61);
        public static readonly Color SideSelected = Color.FromArgb(52, 73, 94);
        public static readonly Color Accent = Color.FromArgb(30, 100, 170);
        public static readonly Color Good = Color.FromArgb(28, 120, 62);
        public static readonly Color Bad = Color.FromArgb(178, 40, 30);
        public static readonly Color Muted = Color.FromArgb(90, 98, 106);

        public static readonly Font Body = new Font("Segoe UI", 9.75f);
        public static readonly Font Strong = new Font("Segoe UI Semibold", 9.75f);
        public static readonly Font Title = new Font("Segoe UI", 17f);

        public static Label Text(string text, Font font, Color colour)
        {
            // MaximumSize makes long texts wrap instead of running out of the window.
            return new Label { Text = text, Font = font, ForeColor = colour, AutoSize = true, MaximumSize = new Size(540, 0), Margin = new Padding(0, 0, 0, 10), UseMnemonic = false };
        }

        public static Label Text(string text)
        {
            return Text(text, Body, SystemColors.ControlText);
        }

        public static Button Button(string text, bool primary)
        {
            Button button = new Button
            {
                Text = text, Font = Body, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, MinimumSize = new Size(96, 32),
                Padding = new Padding(8, 2, 8, 2), Margin = new Padding(0, 0, 8, 8), UseVisualStyleBackColor = !primary
            };
            if (primary)
            {
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderSize = 0;
                button.BackColor = Accent;
                button.ForeColor = Color.White;
            }
            return button;
        }

        public static TextBox PasswordBox(string name)
        {
            return new TextBox { UseSystemPasswordChar = true, Width = 280, Font = Body, AccessibleName = name, Margin = new Padding(0, 0, 0, 12) };
        }

        /// <summary>Fills a dialog that sizes itself to its contents, with an even margin.</summary>
        public static void SetContent(Form dialog, params Control[] controls)
        {
            FlowLayoutPanel column = Column(controls);
            column.Location = new Point(18, 16);
            column.Margin = Padding.Empty;
            dialog.AutoSize = true;
            dialog.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            dialog.Padding = new Padding(0, 0, 18, 10);
            dialog.Controls.Add(column);
        }

        public static FlowLayoutPanel Row(params Control[] controls)
        {
            FlowLayoutPanel row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Margin = new Padding(0, 4, 0, 4) };
            row.Controls.AddRange(controls);
            return row;
        }

        public static FlowLayoutPanel Column(params Control[] controls)
        {
            FlowLayoutPanel column = Row(controls);
            column.FlowDirection = FlowDirection.TopDown;
            column.WrapContents = false;
            return column;
        }
    }
}
