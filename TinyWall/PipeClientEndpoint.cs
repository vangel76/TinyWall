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

                if (!AuthServer(pipeClient))
                    throw new InvalidOperationException("Server authentication failed.");

                // Send command
                SerializationHelper.SerializeToPipe<TwMessage>(pipeClient, msg);

                // Get response
                return SerializationHelper.DeserializeFromPipe<TwMessage>(pipeClient, 20000, TwMessageComError.Instance);
            }
            catch
            {
                return TwMessageComError.Instance;
            }
        }

        private static bool AuthServer(NamedPipeClientStream pipeClient)
        {
#if !DEBUG
            SecurityIdentifier expectedOwner = new(WellKnownSidType.LocalSystemSid, null);
            if (pipeClient.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !owner.Equals(expectedOwner))
                return false;
            if (!Utils.SafeNativeMethods.GetNamedPipeServerProcessId(pipeClient.SafePipeHandle.DangerousGetHandle(), out ulong serverPid))
                return false;

            string serverFilePath = Utils.GetPathOfProcess((uint)serverPid);
            return serverFilePath.Equals(pylorak.Windows.ProcessManager.ExecutablePath, StringComparison.OrdinalIgnoreCase);
#else
            return true;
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
