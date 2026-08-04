using DarkModeForms;
using System;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal partial class PasswordForm : Form
    {
        internal string Password { get; private set; } = string.Empty;
        private readonly DarkModeCS? DarkMode;

        internal PasswordForm()
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                this.DarkMode = new(this) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
            this.btnOK.Image = GlobalInstances.ApplyBtnIcon;
            this.btnCancel.Image = GlobalInstances.CancelBtnIcon;
        }

        private void btnOK_Click(object sender, EventArgs e)
        {
            Password = txtPassphrase.Text;
            txtPassphrase.Clear();
            this.DialogResult = System.Windows.Forms.DialogResult.OK;
        }

        private void btnCancel_Click(object sender, EventArgs e)
        {
            this.DialogResult = System.Windows.Forms.DialogResult.Cancel;
        }

        private void PasswordForm_Shown(object sender, EventArgs e)
        {
            txtPassphrase.Focus();
        }
    }
}
