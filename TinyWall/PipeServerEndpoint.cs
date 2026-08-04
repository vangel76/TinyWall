using System;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using pylorak.Utilities;

namespace pylorak.TinyWall
{
    internal sealed class PipeClientIdentity
    {
        internal string UserSid { get; }
        internal int SessionId { get; }
        internal ulong ProcessId { get; }
        internal string SecurityKey => $"{UserSid}:{SessionId}:{ProcessId}";
        internal string RateLimitKey => $"{UserSid}:{SessionId}";

        internal PipeClientIdentity(string userSid, int sessionId, ulong processId)
        {
            UserSid = userSid;
            SessionId = sessionId;
            ProcessId = processId;
        }
    }

    internal delegate TwMessage PipeDataReceived(TwMessage req, PipeClientIdentity clientIdentity);

    internal class PipeServerEndpoint : Disposable
    {
        private const int WorkerCount = 4;
        private readonly Thread[] m_PipeWorkerThreads;
        private readonly PipeDataReceived m_RcvCallback;
        private readonly string m_PipeName;

        private volatile bool m_Run = true;

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            m_Run = false;

            // Create a dummy connection so that worker thread gets out of the infinite WaitForConnection()
            for (int i = 0; i < m_PipeWorkerThreads.Length; ++i)
            {
                try
                {
                    using var npcs = new NamedPipeClientStream(m_PipeName);
                    npcs.Connect(500);
                }
                catch { }
            }

            if (disposing)
            {
                // Release managed resources
                foreach (Thread worker in m_PipeWorkerThreads)
                    worker.Join(TimeSpan.FromMilliseconds(1000));
            }

            // Release unmanaged resources.
            // Set large fields to null.
            // Call Dispose on your base class.
            base.Dispose(disposing);
        }

        internal PipeServerEndpoint(PipeDataReceived recvCallback, string serverPipeName)
        {
            m_RcvCallback = recvCallback;
            m_PipeName = serverPipeName;

            m_PipeWorkerThreads = new Thread[WorkerCount];
            for (int i = 0; i < m_PipeWorkerThreads.Length; ++i)
            {
                m_PipeWorkerThreads[i] = new Thread(new ThreadStart(PipeServerWorker))
                {
                    Name = $"ServerPipeWorker-{i}",
                    IsBackground = true
                };
                m_PipeWorkerThreads[i].Start();
            }
        }

        private void PipeServerWorker()
        {
            PipeSecurity ps = new();
#if DEBUG
            SecurityIdentifier debugSid = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("Current process has no user SID.");
            ps.SetOwner(debugSid);
            ps.AddAccessRule(new PipeAccessRule(debugSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
#else
            SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier administratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier interactiveSid = new(WellKnownSidType.InteractiveSid, null);
            SecurityIdentifier networkSid = new(WellKnownSidType.NetworkSid, null);
            ps.SetOwner(systemSid);
            ps.AddAccessRule(new PipeAccessRule(networkSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(administratorsSid, PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(interactiveSid, PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions, System.Security.AccessControl.AccessControlType.Allow));
#endif

            while (m_Run)
            {
                try
                {
                    // Create pipe server
                    using var pipeServer = new NamedPipeServerStream(m_PipeName, PipeDirection.InOut, WorkerCount, PipeTransmissionMode.Message, PipeOptions.WriteThrough, 2048 * 10, 2048 * 10, ps);
                    if (!pipeServer.IsConnected)
                    {
                        pipeServer.WaitForConnection();
                        pipeServer.ReadMode = PipeTransmissionMode.Message;

                        PipeClientIdentity? clientIdentity = null;
                        var req = SerializationHelper.DeserializeFromPipe<TwMessage>(
                            pipeServer,
                            3000,
                            TwMessageComError.Instance,
                            () => clientIdentity = AuthAsServer(pipeServer));
                        if (clientIdentity is null)
                            throw new InvalidOperationException("Pipe client authentication did not complete.");
                        var resp = m_RcvCallback(req, clientIdentity);
                        SerializationHelper.SerializeToPipe(pipeServer, resp);
                    }
                }
                catch
                {
                    Thread.Sleep(200);
                }
            } //while
        }

        private static PipeClientIdentity AuthAsServer(NamedPipeServerStream stream)
        {
#if !DEBUG
            if (!Utils.SafeNativeMethods.GetNamedPipeClientProcessId(stream.SafePipeHandle.DangerousGetHandle(), out ulong clientPid))
                throw new InvalidOperationException("Could not query pipe client PID.");

            string clientFilePath = Utils.GetPathOfProcess((uint)clientPid);

            if (!clientFilePath.Equals(pylorak.Windows.ProcessManager.ExecutablePath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Pipe client executable path mismatch: {clientFilePath}");

            WindowsIdentity? identity = null;
            stream.RunAsClient(() => identity = WindowsIdentity.GetCurrent(true));
            if (identity?.User is null || !identity.IsAuthenticated)
                throw new InvalidOperationException("Pipe client does not have an authenticated Windows identity.");

            using Process process = Process.GetProcessById((int)clientPid);
            return new PipeClientIdentity(identity.User.Value, process.SessionId, clientPid);
#else
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            using Process process = Process.GetCurrentProcess();
            return new PipeClientIdentity(identity.User?.Value ?? "DEBUG", process.SessionId, (ulong)process.Id);
#endif
        }
    }
}
