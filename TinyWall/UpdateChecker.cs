using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Samples.TaskDialog;
using pylorak.Windows;

namespace pylorak.TinyWall
{

    internal class Updater
    {
        private enum UpdaterState
        {
            GettingDescriptor,
            DescriptorReady,
            DownloadingUpdate,
            UpdateDownloadReady
        }

        private UpdaterState State;
        private string ErrorMsg = string.Empty;
        private volatile int DownloadProgress;

        internal static void StartUpdate()
        {
            if (!UpdateChecker.UpdatesEnabled)
            {
                Utils.ShowMessageBox(
                    "Online updates are disabled in this build." + Environment.NewLine + Environment.NewLine +
                    "This is a fork of TinyWall and is not updated from tinywall.pados.hu. " +
                    "Rebuild and reinstall from source to update it.",
                    Resources.Messages.TinyWallUpdater,
                    TaskDialogCommonButtons.Ok,
                    TaskDialogIcon.Information);
                return;
            }

            var updater = new Updater();
            var descriptor = new UpdateDescriptor();
            updater.State = UpdaterState.GettingDescriptor;

            var TDialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.TinyWall,
                MainInstruction = Resources.Messages.TinyWallUpdater,
                Content = Resources.Messages.PleaseWaitWhileTinyWallChecksForUpdates,
                AllowDialogCancellation = false,
                CommonButtons = TaskDialogCommonButtons.Cancel,
                ShowMarqueeProgressBar = true,
                Callback = updater.DownloadTickCallback,
                CallbackData = updater,
                CallbackTimer = true
            };

            var UpdateThread = new Thread( () =>
            {
                try
                {
                    descriptor = UpdateChecker.GetDescriptor();
                    updater.State = UpdaterState.DescriptorReady;
                }
                catch
                {
                    updater.ErrorMsg = Resources.Messages.ErrorCheckingForUpdates;
                }
            });
            UpdateThread.Start();

            switch (TDialog.Show())
            {
                case (int)DialogResult.Cancel:
                    UpdateThread.Interrupt();
                    if (!UpdateThread.Join(500))
                        UpdateThread.Abort();
                    break;
                case (int)DialogResult.OK:
                    updater.CheckAppVersion(descriptor);
                    break;
                case (int)DialogResult.Abort:
                    Utils.ShowMessageBox(updater.ErrorMsg, Resources.Messages.TinyWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                    break;
            }
        }

        private void CheckAppVersion(UpdateDescriptor descriptor)
        {
            var UpdateModule = descriptor.GetModule(UpdateDescriptor.MODULE_NAME_MAINBIN);
            var oldVersion = new Version(Application.ProductVersion);
            var newVersion = new Version(UpdateModule?.ComponentVersion ?? Application.ProductVersion);

            bool win10v1903 = VersionInfo.Win10OrNewer && (Environment.OSVersion.Version.Build >= 18362);
            bool WindowsNew_AnyTwUpdate = win10v1903 && (newVersion > oldVersion);
            bool WindowsOld_TwMinorFixOnly = (newVersion > oldVersion) && (newVersion.Major == oldVersion.Major) && (newVersion.Minor == oldVersion.Minor);

            if (WindowsNew_AnyTwUpdate || WindowsOld_TwMinorFixOnly)
            {
                string prompt = string.Format(CultureInfo.CurrentCulture, Resources.Messages.UpdateAvailable, UpdateModule.ComponentVersion);
                if (Utils.ShowMessageBox(prompt, Resources.Messages.TinyWallUpdater, TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No, TaskDialogIcon.Warning) == DialogResult.Yes)
                    DownloadUpdate(UpdateModule);
            }
            else
            {
                string prompt = Resources.Messages.NoUpdateAvailable;
                Utils.ShowMessageBox(prompt, Resources.Messages.TinyWallUpdater, TaskDialogCommonButtons.Ok, TaskDialogIcon.Information);
            }
        }

        private void DownloadUpdate(UpdateModule mainModule)
        {
            ErrorMsg = string.Empty;
            var TDialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.TinyWall,
                MainInstruction = Resources.Messages.TinyWallUpdater,
                Content = Resources.Messages.DownloadingUpdate,
                AllowDialogCancellation = false,
                CommonButtons = TaskDialogCommonButtons.Cancel,
                ShowProgressBar = true,
                Callback = DownloadTickCallback,
                CallbackData = this,
                CallbackTimer = true,
                EnableHyperlinks = true
            };

            State = UpdaterState.DownloadingUpdate;

            Uri UpdateURL;
            try
            {
                UpdateURL = UpdateChecker.ValidateModuleUrl(mainModule.UpdateURL);
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_GUI);
                Utils.ShowMessageBox(Resources.Messages.ErrorCheckingForUpdates, Resources.Messages.TinyWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                return;
            }

            // Do not append to the name returned by GetTempFileName(): that file is created
            // atomically, but "<name>.msi" is a second, non-existent path that another process
            // could pre-create. Use a private directory instead.
            var tmpDir = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(tmpDir);
            var tmpFile = Path.Combine(tmpDir, "TinyWall-Update.msi");

            using var HTTPClient = new WebClient();
            HTTPClient.DownloadFileCompleted += new AsyncCompletedEventHandler(Updater_DownloadFinished);
            HTTPClient.DownloadProgressChanged += new DownloadProgressChangedEventHandler(Updater_DownloadProgressChanged);
            HTTPClient.DownloadFileAsync(UpdateURL, tmpFile, tmpFile);

            switch (TDialog.Show())
            {
                case (int)DialogResult.Cancel:
                    HTTPClient.CancelAsync();
                    break;
                case (int)DialogResult.OK:
                    try
                    {
                        InstallUpdate(tmpFile, mainModule);
                    }
                    catch (Exception e)
                    {
                        Utils.LogException(e, Utils.LOG_ID_GUI);
                        Utils.ShowMessageBox(Resources.Messages.ErrorCheckingForUpdates, Resources.Messages.TinyWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                    }
                    break;
                case (int)DialogResult.Abort:
                    Utils.ShowMessageBox(ErrorMsg, Resources.Messages.TinyWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                    break;
            }
        }

        private static void InstallUpdate(string localFilePath, UpdateModule module)
        {
            // The update descriptor is authenticated by nothing but TLS to a single host,
            // so it must not on its own be sufficient to make us execute a binary.

            // 1. If the descriptor carries a hash, it must match. (The service-side updater
            //    in TinyWallService already does this for the hosts and database modules.)
            if (!string.IsNullOrEmpty(module.DownloadHash)
                && !Hasher.HashFile(localFilePath).Equals(module.DownloadHash, StringComparison.OrdinalIgnoreCase))
            {
                throw new ApplicationException("Downloaded installer does not match the hash given in the update descriptor.");
            }

            // 2. The installer must carry a valid Authenticode signature.
            if (WinTrust.VerifyFileAuthenticode(localFilePath) != WinTrust.VerifyResult.SIGNATURE_VALID)
                throw new ApplicationException("Downloaded installer is not validly signed.");

            // 3. It must be signed by whoever signed the copy of TinyWall that is asking for
            //    the update. This pins the publisher without hardcoding a certificate subject,
            //    and it degrades gracefully for unsigned local/development builds.
            var expectedSigner = TryGetSignerSubject(Utils.ExecutablePath);
            if (expectedSigner is not null)
            {
                var actualSigner = TryGetSignerSubject(localFilePath);
                if (!string.Equals(expectedSigner, actualSigner, StringComparison.Ordinal))
                    throw new ApplicationException("Downloaded installer is signed by a different publisher than the installed application.");
            }

            Utils.StartProcess(localFilePath, string.Empty, false, false);
        }

        private static string? TryGetSignerSubject(string filePath)
        {
            try
            {
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
                return cert.Subject;
            }
            catch
            {
                // Not signed, or the signature could not be read.
                return null;
            }
        }

        private void Updater_DownloadFinished(object sender, AsyncCompletedEventArgs e)
        {
            if (e.Cancelled || (e.Error != null))
            {
                ErrorMsg = Resources.Messages.DownloadInterrupted;
                return;
            }

            State = UpdaterState.UpdateDownloadReady;
        }

        private void Updater_DownloadProgressChanged(object sender, DownloadProgressChangedEventArgs e)
        {
            DownloadProgress = e.ProgressPercentage;
        }

        private bool DownloadTickCallback(ActiveTaskDialog taskDialog, TaskDialogNotificationArgs args, object? callbackData)
        {
            switch (args.Notification)
            {
                case TaskDialogNotification.Created:
                    if (State == UpdaterState.GettingDescriptor)
                        taskDialog.SetProgressBarMarquee(true, 25);
                    break;
                case TaskDialogNotification.Timer:
                    if (!string.IsNullOrEmpty(ErrorMsg))
                        taskDialog.ClickButton((int)DialogResult.Abort);
                    switch (State)
                    {
                        case UpdaterState.DescriptorReady:
                        case UpdaterState.UpdateDownloadReady:
                            taskDialog.ClickButton((int)DialogResult.OK);
                            break;
                        case UpdaterState.DownloadingUpdate:
                        taskDialog.SetProgressBarPosition(DownloadProgress);
                            break;
                    }
                    break;
            }
            return false;
        }
    }

    internal static class UpdateChecker
    {
        /// <summary>
        /// Master switch for the whole online update mechanism.
        ///
        /// This is a fork. Its binaries are not the ones published at tinywall.pados.hu
        /// and are not signed by that publisher, so pulling updates from there is both
        /// wrong (it would replace this build with the upstream one) and an unnecessary
        /// remote trust dependency: the update descriptor is authenticated by nothing
        /// but TLS to a single host.
        ///
        /// Set to true only if this fork gains its own update infrastructure, in which
        /// case UPDATE_HOST and the publisher pin in Updater.InstallUpdate() must be
        /// pointed at it first.
        ///
        /// Not a const, so that the guarded code still compiles and is checked.
        /// </summary>
        internal static readonly bool UpdatesEnabled = false;

        private const int UPDATER_VERSION = 7;
        private const string UPDATE_HOST = @"tinywall.pados.hu";
        private const string URL_UPDATE_DESCRIPTOR = @"https://" + UPDATE_HOST + @"/updates/UpdVer{0}/update.json";

        /// <summary>
        /// The download URLs inside the update descriptor are attacker-controlled if the
        /// descriptor itself is ever tampered with. Constrain them to HTTPS on the update
        /// host so a modified descriptor cannot redirect downloads elsewhere.
        /// </summary>
        internal static Uri ValidateModuleUrl(string? url)
        {
            if (string.IsNullOrEmpty(url))
                throw new ApplicationException("Update descriptor contains no download URL.");

            var uri = new Uri(url);

            if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                throw new ApplicationException($"Refusing non-HTTPS update URL with scheme '{uri.Scheme}'.");

            if (!uri.Host.Equals(UPDATE_HOST, StringComparison.OrdinalIgnoreCase))
                throw new ApplicationException($"Refusing update URL pointing to unexpected host '{uri.Host}'.");

            return uri;
        }

        internal static UpdateDescriptor GetDescriptor()
        {
            // Belt and braces: no caller should reach this when updates are off, but make
            // it impossible for any code path to contact the update host regardless.
            if (!UpdatesEnabled)
                throw new InvalidOperationException("The online update mechanism is disabled in this build.");

            var url = string.Format(CultureInfo.InvariantCulture, URL_UPDATE_DESCRIPTOR, UPDATER_VERSION);
            var tmpFile = Path.GetTempFileName();

            try
            {
                using (var HTTPClient = new WebClient())
                {
                    HTTPClient.Headers.Add("TW-Version", Application.ProductVersion);
                    HTTPClient.DownloadFile(url, tmpFile);
                }

                var descriptor = SerializationHelper.DeserializeFromFile(tmpFile, new UpdateDescriptor());
                if (descriptor.MagicWord != "TinyWall Update Descriptor")
                    throw new ApplicationException("Bad update descriptor file.");

                return descriptor;
            }
            finally
            {
                File.Delete(tmpFile);
            }
        }
    }
}
