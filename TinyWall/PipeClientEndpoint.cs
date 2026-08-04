using System;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using pylorak.Utilities;

namespace pylorak.TinyWall
{
    public class PipeClientEndpoint
    {
        private readonly object SenderSyncRoot = new();
        private readonly string m_PipeName;

        public PipeClientEndpoint(string clientPipeName)
        {
            m_PipeName = clientPipeName;
        }

        private void SendRequest(TwRequest req)
        {
            TwMessage ret = TwMessageComError.Instance;
            lock (SenderSyncRoot)
            {
                // In case of a communication error,
                // retry a small number of times.
                for (int i = 0; i < 2; ++i)
                {
                    var resp = SendRequest(req.Request);
                    if (resp.Type != MessageType.COM_ERROR)
                    {
                        ret = resp;
                        break;
                    }

                    Thread.Sleep(200);
                }
            }

            req.Response = ret;
        }

        private TwMessage SendRequest(TwMessage msg)
        {
            try
            {
                using var pipeClient = new NamedPipeClientStream (".", m_PipeName, PipeDirection.InOut, PipeOptions.WriteThrough);
                pipeClient.Connect(1000);
                pipeClient.ReadMode = PipeTransmissionMode.Message;

                AuthServer(pipeClient);

                // Send command
                SerializationHelper.SerializeToPipe<TwMessage>(pipeClient, msg);

                // Get response
                return SerializationHelper.DeserializeFromPipe<TwMessage>(pipeClient, 20000, TwMessageComError.Instance);
            }
            catch (Exception ex)
            {
                Utils.LogException(ex, Utils.LOG_ID_GUI);
                return TwMessageComError.Instance;
            }
        }

        private static void AuthServer(NamedPipeClientStream pipeClient)
        {
#if !DEBUG
            SecurityIdentifier expectedOwner = new(WellKnownSidType.LocalSystemSid, null);
            if (pipeClient.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !owner.Equals(expectedOwner))
                throw new InvalidOperationException("Pipe server owner is not LocalSystem.");
            if (!Utils.SafeNativeMethods.GetNamedPipeServerProcessId(pipeClient.SafePipeHandle.DangerousGetHandle(), out ulong serverPid))
                throw new InvalidOperationException("Could not query pipe server PID.");
            if (serverPid > uint.MaxValue)
                throw new InvalidOperationException("Pipe server PID is outside the supported range.");

            using var scm = new pylorak.Windows.Services.ServiceControlManager();
            uint? registeredServicePid = scm.GetServicePid(TinyWallService.SERVICE_NAME);
            if (!registeredServicePid.HasValue || registeredServicePid.Value != (uint)serverPid)
                throw new InvalidOperationException($"Pipe server PID {serverPid} does not match TinyWall service PID {registeredServicePid?.ToString() ?? "none"}.");

            // Process path queries for a SYSTEM service can be denied to a normal
            // interactive user. If Windows permits the query, retain it as an
            // additional identity check; SCM PID + SYSTEM pipe ownership remain
            // mandatory regardless.
            string serverFilePath = Utils.GetPathOfProcess((uint)serverPid);
            if (!string.IsNullOrEmpty(serverFilePath) &&
                !serverFilePath.Equals(pylorak.Windows.ProcessManager.ExecutablePath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Pipe server executable path mismatch: {serverFilePath}");
#else
            return;
#endif
        }

        public TwRequest QueueMessage(TwMessage msg)
        {
            var req = new TwRequest(msg);
            SendRequest(req);
            return req;
        }
    }
}
