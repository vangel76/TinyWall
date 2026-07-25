using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;

namespace pylorak.Windows.WFP
{
    public struct NetEventData
    {
        public Interop.FWPM_NET_EVENT_TYPE EventType;
        public ulong? filterId;

        public DateTime timeStamp;
        public Interop.NetEventHeaderValidField flags;
        public IpProtocol? ipProtocol;
        public ushort? localPort;
        public ushort? remotePort;
        public string? appId;
        public SecurityIdentifier? userId;
        public Interop.FwpmDirection? direction;
        public string? packageId;

#if true    // would be easier to go over IPAdress, but this way a lot of object allocations are avoided
        public string? localAddr;
        public string? remoteAddr;
        private static string ToIpAddress(Interop.InternetworkAddr addr, bool isIpV6, StringBuilder sb)
        {
            sb.Length = 0;
            if (isIpV6)
            {
                // RFC 5952 canonical form. Callers compare the result against literals
                // such as "::1" (see auto-learn loopback filtering), so a non-canonical
                // rendering here silently breaks those comparisons.
                const int IPV6_GROUPS = 8;
                unsafe
                {
                    ushort* groups = stackalloc ushort[IPV6_GROUPS];
                    for (int i = 0; i < IPV6_GROUPS; ++i)
                        groups[i] = (ushort)((addr.AddrV6[i * 2] << 8) | addr.AddrV6[i * 2 + 1]);

                    // Find the leftmost longest run of zero groups.
                    int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
                    for (int i = 0; i < IPV6_GROUPS; ++i)
                    {
                        if (groups[i] == 0)
                        {
                            if (curStart < 0)
                            {
                                curStart = i;
                                curLen = 0;
                            }
                            ++curLen;
                            if (curLen > bestLen)
                            {
                                bestStart = curStart;
                                bestLen = curLen;
                            }
                        }
                        else
                        {
                            curStart = -1;
                            curLen = 0;
                        }
                    }

                    // "::" may only replace two or more groups.
                    if (bestLen < 2)
                    {
                        bestStart = -1;
                        bestLen = 0;
                    }

                    if (bestStart < 0)
                    {
                        for (int i = 0; i < IPV6_GROUPS; ++i)
                        {
                            if (i != 0)
                                sb.Append(':');
                            ToHexGroup(groups[i], sb);
                        }
                    }
                    else
                    {
                        for (int i = 0; i < bestStart; ++i)
                        {
                            if (i != 0)
                                sb.Append(':');
                            ToHexGroup(groups[i], sb);
                        }
                        sb.Append("::");
                        for (int i = bestStart + bestLen; i < IPV6_GROUPS; ++i)
                        {
                            if (i != bestStart + bestLen)
                                sb.Append(':');
                            ToHexGroup(groups[i], sb);
                        }
                    }
                }
            }
            else
            {
                unsafe
                {
                    byte* b = (byte*)&addr.AddrV4;

                    ToStringBuilder(b[3], sb);
                    sb.Append('.');
                    ToStringBuilder(b[2], sb);
                    sb.Append('.');
                    ToStringBuilder(b[1], sb);
                    sb.Append('.');
                    ToStringBuilder(b[0], sb);
                }
            }

            return sb.ToString();
        }

        // Lowercase hex, leading zeroes suppressed, as required by RFC 5952.
        private static void ToHexGroup(ushort group, StringBuilder sb)
        {
            bool started = false;
            for (int shift = 12; shift >= 0; shift -= 4)
            {
                int nibble = (group >> shift) & 0x0F;
                if (!started)
                {
                    if ((nibble == 0) && (shift != 0))
                        continue;
                    started = true;
                }
                sb.Append((char)(nibble > 9 ? nibble - 10 + 'a' : nibble + '0'));
            }
        }

        // The blob carries its own length. Never scan for a terminator, which would
        // read past the end of the buffer if one is not present.
        private static string? BlobToString(Interop.FWP_BYTE_BLOB blob)
        {
            if ((blob.data == IntPtr.Zero) || (blob.size < 2))
                return null;

            var str = Marshal.PtrToStringUni(blob.data, (int)(blob.size / 2));
            if (str is null)
                return null;

            // WFP counts the terminating null in the blob size for app IDs.
            int end = str.IndexOf('\0');
            return (end >= 0) ? str.Substring(0, end) : str;
        }

        private const string IntChars = "0123456789";
        private static void ToStringBuilder(uint a, StringBuilder sb)
        {
            if (a == 0)
            {
                sb.Append('0');
            }
            else
            {
                unsafe
                {
                    char* rev = stackalloc char[16];
                    int i = 15;
                    while (a > 0)
                    {
                        rev[i] = IntChars[(int)(a % 10)];
                        --i;
                        a /= 10;
                    }
                    ++i;
                    for (; i < 16; ++i)
                        sb.Append(rev[i]);
                }
            }
        }
#else
        public IPAddress localAddr;
        public IPAddress remoteAddr;
        private static IPAddress ToIpAddress(Interop.InternetworkAddr addr, bool isIpV6)
        {
            return isIpV6 ? addr.ToIpV6() : addr.ToIpV4();
        }
#endif

        public NetEventData(Interop.FWPM_NET_EVENT1 nativeEvent, StringBuilder sb) : this()
        {
            this.EventType = nativeEvent.type;
            this.timeStamp = nativeEvent.header.timeStamp.Local;
            this.flags = nativeEvent.header.flag;

            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0)
            {
                appId = BlobToString(nativeEvent.header.appId);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0)
            {
                ipProtocol = (IpProtocol)nativeEvent.header.ipProtocol;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0)
            { 
                localAddr = ToIpAddress(nativeEvent.header.localAddr, nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6, sb);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0)
            {
                localPort = nativeEvent.header.localPort;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0)
            {
                remoteAddr = ToIpAddress(nativeEvent.header.remoteAddr, nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6, sb);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0)
            {
                remotePort = nativeEvent.header.remotePort;
            }
#if false   // This works, but needs a lot of resources and is currently not needed. Enable when needed.
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_USER_ID_SET) != 0)
            {
                userId = PInvokeHelper.ConvertSidPtrToManaged(nativeEvent.header.userId);
            }
#endif

            if (nativeEvent.type == Interop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
            {
                Interop.FWPM_NET_EVENT_CLASSIFY_DROP1 classify = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT_CLASSIFY_DROP1>(nativeEvent.EventInfo);
                filterId = classify.filterId;
                direction = classify.msFwpDirection;
            }
        }

        public NetEventData(Interop.FWPM_NET_EVENT2 nativeEvent, StringBuilder sb) : this()
        {
            this.EventType = nativeEvent.type;
            this.timeStamp = nativeEvent.header.timeStamp.Local;
            this.flags = nativeEvent.header.flags;

            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0)
            {
                appId = BlobToString(nativeEvent.header.appId);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0)
            {
                ipProtocol = (IpProtocol)nativeEvent.header.ipProtocol;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0)
            {
                localAddr = ToIpAddress(nativeEvent.header.localAddr, nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6, sb);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0)
            {
                localPort = nativeEvent.header.localPort;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0)
            {
                remoteAddr = ToIpAddress(nativeEvent.header.remoteAddr, nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6, sb);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0)
            {
                remotePort = nativeEvent.header.remotePort;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET) != 0)
            {
                string? sid = PInvokeHelper.ConvertSidToStringSid(nativeEvent.header.packageSid);
                if ((sid != null) && sid.StartsWith("S-1-15-2-"))
                    packageId = sid;
            }
#if false   // This works, but needs a lot of resources and is currently not needed. Enable when needed.
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_USER_ID_SET) != 0)
            {
                userId = PInvokeHelper.ConvertSidPtrToManaged(nativeEvent.header.userId);
            }
#endif

            if (nativeEvent.type == Interop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
            {
                Interop.FWPM_NET_EVENT_CLASSIFY_DROP1 classify = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT_CLASSIFY_DROP1>(nativeEvent.EventInfo);
                filterId = classify.filterId;
                direction = classify.msFwpDirection;
            }
            if (nativeEvent.type == Interop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW)
            {
                Interop.FWPM_NET_EVENT_CLASSIFY_ALLOW0 classify = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT_CLASSIFY_ALLOW0>(nativeEvent.EventInfo);
                filterId = classify.filterId;
                direction = classify.msFwpDirection;
            }
        }

    }

    public delegate void NetEventCallback(NetEventData data);

    public abstract class NetEventSubscription : IDisposable
    {
        protected readonly NetEventCallback _callback;

        // WFP delivers net events on RPC worker threads and does not guarantee that
        // callbacks are serialized, so this scratch buffer must not be shared between
        // them. Kept per-thread rather than per-event to preserve the original intent
        // of avoiding an allocation on every single event.
        [ThreadStatic]
        private static StringBuilder? _sBuilder;
        protected static StringBuilder SBuilder => _sBuilder ??= new StringBuilder(40);


        public bool IsDisposed { get; private set; }

        protected NetEventSubscription(NetEventCallback callback)
        {
            _callback = callback;
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!IsDisposed)
            {
                if (disposing)
                { }

                IsDisposed = true;
            }
        }

        public void Dispose()
        {
            // Do not change this code. Put cleanup code in 'Dispose(bool disposing)' method
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }
    }

    public sealed class NetEventSubscription0 : NetEventSubscription
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class NativeMethods
        {
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            internal delegate void FWPM_NET_EVENT_CALLBACK0(IntPtr context, IntPtr netEvent1);

            [DllImport("FWPUClnt.dll")]
            internal static extern uint FwpmNetEventSubscribe0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] ref Interop.FWPM_NET_EVENT_SUBSCRIPTION0 subscription,
                [In] FWPM_NET_EVENT_CALLBACK0 callback,
                IntPtr context,
                out IntPtr changeHandle);
        }

        private readonly FwpmNetEventSubscriptionSafeHandle _changeHandle;
        private readonly NativeMethods.FWPM_NET_EVENT_CALLBACK0 _nativeCallbackDelegate0;

        internal NetEventSubscription0(Engine engine, NetEventCallback callback) : base(callback)
        {
            _nativeCallbackDelegate0 = new NativeMethods.FWPM_NET_EVENT_CALLBACK0(NativeCallbackHandler0);

            var subs0 = new Interop.FWPM_NET_EVENT_SUBSCRIPTION0
            {
                sessionKey = engine.SessionKey,
                enumTemplate = IntPtr.Zero
            };

            var err = NativeMethods.FwpmNetEventSubscribe0(engine.NativePtr, ref subs0, _nativeCallbackDelegate0, IntPtr.Zero, out IntPtr outHndl);
            if (0 == err)
                _changeHandle = new FwpmNetEventSubscriptionSafeHandle(outHndl, engine.NativePtr);
            else
                throw new WfpException(err, "FwpmNetEventSubscribe0");
        }

        private void NativeCallbackHandler0(IntPtr context, IntPtr netEvent1)
        {
            // This is invoked by native code. A managed exception escaping back into
            // FWPUClnt terminates the process, so nothing may propagate out of here.
            try
            {
                Interop.FWPM_NET_EVENT1 ev = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT1>(netEvent1);
                _callback(new NetEventData(ev, SBuilder));
            }
            catch { }
        }

        protected override void Dispose(bool disposing)
        {
            if (!IsDisposed)
            {
                if (disposing)
                {
                    _changeHandle.Dispose();
                }
            }

            base.Dispose(disposing);
        }
    }

    public sealed class NetEventSubscription1 : NetEventSubscription
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class NativeMethods
        {
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            internal delegate void FWPM_NET_EVENT_CALLBACK1(IntPtr context, IntPtr netEvent2);

            [DllImport("FWPUClnt.dll")]
            internal static extern uint FwpmNetEventSubscribe1(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] ref Interop.FWPM_NET_EVENT_SUBSCRIPTION0 subscription,
                [In] FWPM_NET_EVENT_CALLBACK1 callback,
                IntPtr context,
                out IntPtr changeHandle);

        }

        private readonly FwpmNetEventSubscriptionSafeHandle _changeHandle;
        private readonly NativeMethods.FWPM_NET_EVENT_CALLBACK1 _nativeCallbackDelegate1;

        internal NetEventSubscription1(Engine engine, NetEventCallback callback) : base(callback)
        {
            _nativeCallbackDelegate1 = new NativeMethods.FWPM_NET_EVENT_CALLBACK1(NativeCallbackHandler1);

            var subs0 = new Interop.FWPM_NET_EVENT_SUBSCRIPTION0
            {
                sessionKey = engine.SessionKey,
                enumTemplate = IntPtr.Zero
            };

            var err = NativeMethods.FwpmNetEventSubscribe1(engine.NativePtr, ref subs0, _nativeCallbackDelegate1, IntPtr.Zero, out IntPtr outHndl);
            if (0 == err)
                _changeHandle = new FwpmNetEventSubscriptionSafeHandle(outHndl, engine.NativePtr);
            else
                throw new WfpException(err, "FwpmNetEventSubscribe1");
        }

        private void NativeCallbackHandler1(IntPtr context, IntPtr netEvent1)
        {
            // This is invoked by native code. A managed exception escaping back into
            // FWPUClnt terminates the process, so nothing may propagate out of here.
            try
            {
                var ev = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT2>(netEvent1);
                _callback(new NetEventData(ev, SBuilder));
            }
            catch { }
        }

        protected override void Dispose(bool disposing)
        {
            if (!IsDisposed)
            {
                if (disposing)
                {
                    _changeHandle.Dispose();
                }
            }

            base.Dispose(disposing);
        }
    }

}
