using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Netimobiledevice;
using Netimobiledevice.Lockdown;
using Netimobiledevice.Lockdown.Pairing;
using Netimobiledevice.Plist;
using Netimobiledevice.Usbmuxd;

namespace NetimobiledeviceTest.Usbmuxd;

[TestClass]
public class UsbmuxPairingTests
{
    [TestMethod]
    [Timeout(30000)]
    public void WhenUsbmuxdDoesNotStoreAnAcceptedPairing_TheNextConnectionStillUsesIt()
    {
        using FakeMux mux = new() { SaveResult = 1 };
        PairingStates states = new();
        try {
            using (LockdownClient client = mux.Open(states)) {
                Assert.IsTrue(client.IsPaired);
            }
            CollectionAssert.AreEqual(new[] { PairingState.Unpaired, PairingState.PairRecordNotSaved, PairingState.Paired }, states);

            mux.SessionHostId = null;
            using LockdownClient again = mux.Open(new PairingStates(), autopair: false);

            Assert.IsNotNull(mux.AcceptedHostId);
            Assert.AreEqual(mux.AcceptedHostId, mux.SessionHostId, "the accepted pairing must be reused");
        }
        finally {
            File.Delete(Path.Combine(PairRecords.GetHomeFolder().FullName, $"{mux.Udid}.plist"));
        }
    }

    [TestMethod]
    [Timeout(30000)]
    [DataRow("")]
    [DataRow("<?xml version=\"1.0\"?><plist><dict><key>Host")]
    public void ADamagedLocalCopy_DoesNotStopTheDeviceFromPairing(string contents)
    {
        using FakeMux mux = new();
        string copy = Path.Combine(PairRecords.GetHomeFolder().FullName, $"{mux.Udid}.plist");
        try {
            File.WriteAllText(copy, contents);

            using LockdownClient client = mux.Open(new PairingStates());

            Assert.IsTrue(client.IsPaired);
        }
        finally {
            File.Delete(copy);
        }
    }

    [TestMethod]
    [Timeout(30000)]
    public void WhenUsbmuxdKeepsAnOldRecord_TheAcceptedPairingIsUsedUntilUsbmuxdStoresOne()
    {
        using FakeMux mux = new() { SaveResult = 1, StoredHostId = "OLD-HOST" };
        string copy = Path.Combine(PairRecords.HomeFolder, $"{mux.Udid}.plist");
        try {
            mux.RejectedHostId = "OLD-HOST";
            mux.Open(new PairingStates()).Dispose();
            DictionaryNode accepted = PropertyList.LoadFromByteArray(File.ReadAllBytes(copy)).AsDictionaryNode();

            DictionaryNode next = PairRecords.GetPreferredPairRecord(mux.Udid, null, mux.Address);

            CollectionAssert.AreEqual(accepted["HostCertificate"].AsDataNode().Value, next["HostCertificate"].AsDataNode().Value);

            mux.SaveResult = 0;
            mux.RejectedHostId = "OLD-HOST";
            mux.Open(new PairingStates()).Dispose();

            Assert.IsFalse(File.Exists(copy), "a pairing usbmuxd stored replaces the copy");
        }
        finally {
            File.Delete(copy);
        }
    }

    [TestMethod]
    [Timeout(30000)]
    public void WhenUsbmuxdStoresThePairing_NoLocalCopyIsKept()
    {
        using FakeMux mux = new();
        PairingStates states = new();

        using LockdownClient client = mux.Open(states);

        CollectionAssert.AreEqual(new[] { PairingState.Unpaired, PairingState.Paired }, states);
        Assert.IsFalse(File.Exists(Path.Combine(PairRecords.GetHomeFolder().FullName, $"{mux.Udid}.plist")));
    }

    [TestMethod]
    [Timeout(30000)]
    public void AReplySentInPieces_IsReadToTheEnd()
    {
        using FakeMux mux = new() { PieceSize = 7 };
        using UsbmuxConnection connection = UsbmuxConnection.Create(mux.Address);

        connection.UpdateDeviceList();

        Assert.AreEqual(mux.Udid, connection.Devices.Single().Serial);
    }

    [TestMethod]
    [Timeout(30000)]
    public async Task AReplySentInPieces_IsReadToTheEndAsync()
    {
        using FakeMux mux = new() { PieceSize = 7 };
        using UsbmuxConnection connection = UsbmuxConnection.Create(mux.Address);

        await connection.UpdateDeviceListAsync();

        Assert.AreEqual(mux.Udid, connection.Devices.Single().Serial);
    }

    [TestMethod]
    [Timeout(30000)]
    public async Task AReplyCutOffPartWay_IsAShortReply()
    {
        using FakeMux mux = new() { CutOff = "ListDevices" };
        using UsbmuxConnection connection = UsbmuxConnection.Create(mux.Address);
        using UsbmuxConnection second = UsbmuxConnection.Create(mux.Address);

        Assert.AreEqual(UsbmuxFailure.ShortReply, Assert.ThrowsExactly<UsbmuxException>(() => connection.UpdateDeviceList()).Failure);
        Assert.AreEqual(UsbmuxFailure.ShortReply, (await Assert.ThrowsExactlyAsync<UsbmuxException>(() => second.UpdateDeviceListAsync())).Failure);
    }

    [TestMethod]
    [Timeout(30000)]
    [DataRow("ListDevices", "", ConnectionStep.UsbService)]
    [DataRow("Connect", "", ConnectionStep.Connect)]
    [DataRow("", "QueryType", ConnectionStep.Details)]
    [DataRow("", "Pair", ConnectionStep.Trust)]
    [DataRow("", "StartSession", ConnectionStep.Session)]
    public void AFailedConnection_NamesTheStepThatFailed(string cutOff, string hangUpOn, ConnectionStep step)
    {
        using FakeMux mux = new() { CutOff = cutOff, HangUpOn = hangUpOn };

        Exception? failure = null;
        try {
            mux.Open(new PairingStates()).Dispose();
        }
        catch (Exception ex) {
            failure = ex;
        }

        Assert.AreEqual(step, failure?.FailedStep());
    }

    [TestMethod]
    public void WhenUsbmuxdIsNotRunning_TheFailedStepIsTheUsbService()
    {
        string address;
        using (FakeMux mux = new()) {
            address = mux.Address;
        }

        UsbmuxConnectionException failure = Assert.ThrowsExactly<UsbmuxConnectionException>(() => MobileDevice.CreateUsingUsbmux(serial: "TEST", usbmuxAddress: address));

        Assert.AreEqual(ConnectionStep.UsbService, failure.FailedStep());
    }

    private sealed class PairingStates : List<PairingState>, IProgress<PairingState>
    {
        public void Report(PairingState value) => Add(value);
    }

    private sealed class FakeMux : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public FakeMux()
        {
            _listener.Start();
            _ = AcceptAsync();
        }

        public string Udid { get; } = $"TEST-{Guid.NewGuid():N}";

        public string Address => $"127.0.0.1:{((IPEndPoint) _listener.LocalEndpoint).Port}";

        public int SaveResult { get; set; }

        public string? StoredHostId { get; init; }

        public string? RejectedHostId { get; set; }

        public int PieceSize { get; init; } = int.MaxValue;

        public string? CutOff { get; init; }

        public string? HangUpOn { get; init; }

        public string? AcceptedHostId { get; private set; }

        public string? SessionHostId { get; set; }

        public LockdownClient Open(IProgress<PairingState> states, bool autopair = true) =>
            MobileDevice.CreateUsingUsbmux(serial: Udid, autopair: autopair, pairTimeout: 5, usbmuxAddress: Address, pairingProgress: states);

        public void Dispose() => _listener.Dispose();

        private async Task AcceptAsync()
        {
            try {
                while (true) {
                    Socket socket = await _listener.AcceptSocketAsync();
                    socket.NoDelay = true;
                    new Thread(() => Serve(socket)) { IsBackground = true }.Start();
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) {
            }
        }

        private void Serve(Socket socket)
        {
            try {
                while (Read(socket, 16) is { } header) {
                    byte[] body = Read(socket, BinaryPrimitives.ReadInt32LittleEndian(header) - 16)!;
                    string type = PropertyList.LoadFromByteArray(body).AsDictionaryNode()["MessageType"].AsStringNode().Value;
                    byte[] reply = Frame(header, Answer(type));
                    if (type == CutOff) {
                        socket.Send(reply.AsSpan(0, reply.Length - 5));
                        socket.Dispose();
                        return;
                    }
                    for (int sent = 0; sent < reply.Length; sent += Math.Min(PieceSize, reply.Length)) {
                        socket.Send(reply.AsSpan(sent, Math.Min(PieceSize, reply.Length - sent)));
                        Thread.Sleep(1);
                    }
                    if (type == "Connect") {
                        ServeLockdown(socket);
                        return;
                    }
                }
            }
            catch (Exception) {
            }
        }

        private DictionaryNode Answer(string type) => type switch {
            "ReadBUID" => new() { { "BUID", new StringNode("TEST-BUID") } },
            "ListDevices" => new() { { "DeviceList", new ArrayNode { new DictionaryNode {
                { "MessageType", new StringNode("Attached") }, { "DeviceID", new IntegerNode(1) },
                { "Properties", new DictionaryNode { { "SerialNumber", new StringNode(Udid) }, { "ConnectionType", new StringNode("USB") } } } } } } },
            "ReadPairRecord" when StoredHostId is not null => new() { { "PairRecordData", new DataNode(PropertyList.SaveAsByteArray(
                new DictionaryNode { { "HostID", new StringNode(StoredHostId) }, { "SystemBUID", new StringNode("TEST-BUID") }, { "HostCertificate", new DataNode([1]) } }, PlistFormat.Xml)) } },
            "ReadPairRecord" => Result(2),
            "SavePairRecord" => Result(SaveResult),
            _ => Result(0),
        };

        private static DictionaryNode Result(int number) => new() { { "MessageType", new StringNode("Result") }, { "Number", new IntegerNode(number) } };

        private static byte[] Frame(byte[] request, DictionaryNode reply)
        {
            byte[] body = PropertyList.SaveAsByteArray(reply, PlistFormat.Xml);
            byte[] frame = [.. request, .. body];
            BinaryPrimitives.WriteInt32LittleEndian(frame, frame.Length);
            return frame;
        }

        private static byte[]? Read(Socket socket, int size)
        {
            byte[] buffer = new byte[size];
            for (int read = 0; read < size;) {
                int got = socket.Receive(buffer, read, size - read, SocketFlags.None);
                if (got == 0) {
                    return null;
                }
                read += got;
            }
            return buffer;
        }

        private void ServeLockdown(Socket socket)
        {
            using RSA deviceKey = RSA.Create(2048);
            byte[] publicKey = Encoding.UTF8.GetBytes(deviceKey.ExportRSAPublicKeyPem());
            ConstructorInfo ctor = typeof(ServiceConnection).GetConstructor(BindingFlags.NonPublic | BindingFlags.Instance,
                [typeof(Socket), typeof(int), typeof(Microsoft.Extensions.Logging.ILogger), typeof(UsbmuxdDevice)])!;
            var connection = (ServiceConnection) ctor.Invoke([socket, 10_000, NullLogger.Instance, null]);
            while (connection.ReceivePlist() is DictionaryNode request) {
                string name = request["Request"].AsStringNode().Value;
                if (name == HangUpOn) {
                    socket.Dispose();
                    return;
                }
                DictionaryNode reply = new() { { "Request", new StringNode(name) } };
                if (name == "QueryType") {
                    reply.Add("Type", new StringNode("com.apple.mobile.lockdown"));
                }
                else if (name == "Pair") {
                    AcceptedHostId = request["PairRecord"].AsDictionaryNode()["HostID"].AsStringNode().Value;
                    RejectedHostId = null;
                }
                else if (name == "StartSession") {
                    SessionHostId = request["HostID"].AsStringNode().Value;
                    if (SessionHostId == RejectedHostId) {
                        reply.Add("Error", new StringNode("InvalidHostID"));
                    }
                    reply.Add("EnableSessionSSL", new BooleanNode(false));
                }
                else if (request.TryGetValue("Key", out PropertyNode? key)) {
                    reply.Add("Value", key.AsStringNode().Value == "DevicePublicKey" ? new DataNode(publicKey) : new StringNode("00:11:22:33:44:55"));
                }
                else {
                    reply.Add("Value", new DictionaryNode {
                        { "ProductType", new StringNode("iPhone15,2") }, { "ProductVersion", new StringNode("18.0") },
                        { "UniqueDeviceID", new StringNode(Udid) }, { "DevicePublicKey", new DataNode(publicKey) } });
                }
                connection.SendPlist(reply);
            }
        }
    }
}
