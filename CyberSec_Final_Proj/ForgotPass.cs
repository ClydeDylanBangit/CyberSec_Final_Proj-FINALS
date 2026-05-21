using MySql.Data.MySqlClient;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using static System.Net.WebRequestMethods;

namespace CyberSec_Final_Proj
{
    public partial class ForgotPass : Form
    {

        public ForgotPass()
        {
            InitializeComponent();
        }

        private void button1_Click(object sender, EventArgs e)
        {
            string enteredEmail = txtEmail.Text.Trim();

            if (string.IsNullOrEmpty(enteredEmail))
            {
                MessageBox.Show("Please enter your email address first.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // Step A: I-verify muna kung registered ang user sa tbl_users
            string selectSql = "SELECT COUNT(*) FROM tbl_users WHERE email = @email";

            // Step B: I-save o i-overwrite ang OTP sa tamang column name (code)
            string saveOtpSql = "INSERT INTO tbl_otp_codes (email, code) VALUES (@email, @otp) ON DUPLICATE KEY UPDATE code = @otp";

            try
            {
                using (MySqlConnection conn = DbConfig.GetConnection())
                {
                    conn.Open();

                    // 1. Verify existence sa tbl_users
                    using (MySqlCommand checkCmd = new MySqlCommand(selectSql, conn))
                    {
                        checkCmd.Parameters.AddWithValue("@email", enteredEmail);
                        if (Convert.ToInt32(checkCmd.ExecuteScalar()) == 0)
                        {
                            MessageBox.Show("This email address is not registered in the system.", "Account Missing", MessageBoxButtons.OK, MessageBoxIcon.Stop);
                            return;
                        }
                    }

                    // 2. Email found! Generate a 6-digit random token
                    string otpCode = new Random().Next(100000, 999999).ToString();

                    // 3. I-save muna ang OTP sa database (tbl_otp_codes) bago mag-email
                    using (MySqlCommand saveOtpCmd = new MySqlCommand(saveOtpSql, conn))
                    {
                        saveOtpCmd.Parameters.AddWithValue("@otp", otpCode);
                        saveOtpCmd.Parameters.AddWithValue("@email", enteredEmail);
                        saveOtpCmd.ExecuteNonQuery();
                    }

                    // 4. Send the generated code via secure Google SMTP Relay
                    using (MailMessage mail = new MailMessage())
                    {
                        mail.From = new MailAddress("joshycarovlogs@gmail.com", "PacketVault Security");
                        mail.To.Add(enteredEmail);
                        mail.Subject = "PacketVault Password Reset Verification Code";
                        mail.Body = $"Your security verification OTP code is: <b>{otpCode}</b>";
                        mail.IsBodyHtml = true;

                        using (SmtpClient smtp = new SmtpClient("smtp.gmail.com", 587))
                        {
                            smtp.Credentials = new NetworkCredential("joshycarovlogs@gmail.com", "dndddcbqnhtvqnye");
                            smtp.EnableSsl = true;
                            smtp.Send(mail);
                        }
                    }

                    // 5. Success Notification (Standard format nang hindi mag-crash)
                    MessageBox.Show("Verification OTP code sent successfully!", "OTP Dispatched", MessageBoxButtons.OK, MessageBoxIcon.Information);

                    // 6. Pumunta na sa Verify Form at ipasa ang email
                    Verify verifyForm = new Verify(enteredEmail, "forgot");
                    verifyForm.Show();
                    this.Hide();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"System Error: {ex.Message}", "Processing Exception", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void lblBackToLogin_Click(object sender, EventArgs e)
        {
            Login log = new Login();
            log.Show();
            this.Hide();
        }

        private async void button3_Click(object sender, EventArgs e)
        {
            string clientId = "899855401900-eislvd1njk97bhma946mp9p6g15lqjob.apps.googleusercontent.com";
            string redirectUri = "http://localhost:5000/";

            HttpListener httpListener = new HttpListener();
            httpListener.Prefixes.Add(redirectUri);

            try
            {
                httpListener.Start();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"Failed to start local listening port: {ex.Message}", "System Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // Pag authorize sa account
            string authEndpoint = "https://accounts.google.com/o/oauth2/v2/auth";
            string oAuthUrl = $"{authEndpoint}?client_id={clientId}&redirect_uri={Uri.EscapeDataString(redirectUri)}&response_type=code&scope=openid%20profile%20email";

            try
            {
                Process.Start(new ProcessStartInfo { FileName = oAuthUrl, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"Unable to open web browser: {ex.Message}", "System Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                httpListener.Stop();
                return;
            }

            // Wait for the Google callback handshake response
            HttpListenerContext context = await httpListener.GetContextAsync();

            // Close window
            HttpListenerResponse response = context.Response;
            string closeScriptHtml = "<html><head><script type='text/javascript'>window.close();</script></head><body></body></html>";

            byte[] buffer = Encoding.UTF8.GetBytes(closeScriptHtml);
            response.ContentLength64 = buffer.Length;
            response.OutputStream.Write(buffer, 0, buffer.Length);
            response.OutputStream.Close();

            httpListener.Stop(); // Close connection sa url

            // Pakita kung gumana ba
            MessageBox.Show("Google Single Sign-On Authenticated Successfully!", "OAuth Handshake Complete",
            MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1, MessageBoxOptions.DefaultDesktopOnly);

            PacketVault packetVault = new PacketVault();
            packetVault.Show();
            this.Hide();
        }
    }
    
}
