using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Netimobiledevice.Backup;
using Netimobiledevice.Lockdown;
using Netimobiledevice.Plist;

namespace NetimobiledeviceTest.DeviceLink;

[TestClass]
public class DeviceLinkHandlerReplyTests
{
    private string _root = string.Empty;

    [TestInitialize]
    public void CreateRoot()
    {
        _root = Path.Combine(Path.GetTempPath(), "dl-reply-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    [TestCleanup]
    public void DeleteRoot() => Directory.Delete(_root, recursive: true);

    [TestMethod]
    [Timeout(15000)]
    public async Task PurgeDiskSpace_RepliesOnceWithFailedToPurge()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);

        await InvokeHandler(dl, DeviceLinkMessage.PurgeDiskSpace,
            [new StringNode(DeviceLinkMessage.PurgeDiskSpace), new IntegerNode(0x80000000L), new IntegerNode(0)]);

        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.AreEqual("DLMessageStatusResponse", status[0].AsStringNode().Value);
        Assert.AreEqual(-1L, status[1].AsIntegerNode().SignedValue);
        Assert.AreEqual("DLMessagePurgeDiskSpace failed to purge", status[2].AsStringNode().Value);
        Assert.IsFalse(pair.Server.Poll(200_000, SelectMode.SelectRead), "PurgeDiskSpace must send exactly one response.");
    }

    [TestMethod]
    [Timeout(15000)]
    [DataRow("missing.bin", "missing", "No such file or directory.", -6L)]
    [DataRow("folder", "directory", "Is a directory.", -9L)]
    [DataRow("locked.bin", "locked", "Input/output error.", -11L)]
    public async Task DownloadFiles_ReportsTheMatchingErrno(string name, string kind, string expectedMessage, long expectedCode)
    {
        string path = Path.Combine(_root, name);
        FileStream? lockHolder = null;
        if (kind == "directory") {
            Directory.CreateDirectory(path);
        }
        else if (kind == "locked") {
            File.WriteAllBytes(path, [1, 2, 3]);
            lockHolder = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }

        try {
            using SocketPair pair = SocketPair.CreateConnected();
            using DeviceLinkService dl = CreateService(pair, new FileLockRetry(NullLogger.Instance, ShortLimit));

            await InvokeHandler(dl, DeviceLinkMessage.DownloadFiles,
                [new StringNode(DeviceLinkMessage.DownloadFiles), new ArrayNode { new StringNode(name) }]);

            Assert.AreEqual(name, Encoding.UTF8.GetString(ReadFrame(pair.Server)));
            byte[] fileFrame = ReadFrame(pair.Server);
            Assert.AreEqual((byte)ResultCode.LocalError, fileFrame[0]);
            Assert.AreEqual(expectedMessage, Encoding.UTF8.GetString(fileFrame, 1, fileFrame.Length - 1));
            Assert.AreEqual(0, ReadFrame(pair.Server).Length, "The file-transfer terminator must follow the per-file frame.");

            ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
            DictionaryNode fileError = status[3].AsDictionaryNode()[name].AsDictionaryNode();
            Assert.AreEqual(expectedCode, fileError["DLFileErrorCode"].AsIntegerNode().SignedValue);
            Assert.AreEqual(expectedMessage, fileError["DLFileErrorString"].AsStringNode().Value);
        }
        finally {
            lockHolder?.Dispose();
        }
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task DownloadFiles_StreamsAReadableFileThenSuccess()
    {
        File.WriteAllBytes(Path.Combine(_root, "ok.bin"), [1, 2, 3]);
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);

        await InvokeHandler(dl, DeviceLinkMessage.DownloadFiles,
            [new StringNode(DeviceLinkMessage.DownloadFiles), new ArrayNode { new StringNode("ok.bin") }]);

        Assert.AreEqual("ok.bin", Encoding.UTF8.GetString(ReadFrame(pair.Server)));
        CollectionAssert.AreEqual(new byte[] { (byte)ResultCode.FileData, 1, 2, 3 }, ReadFrame(pair.Server));
        CollectionAssert.AreEqual(new byte[] { (byte)ResultCode.Success }, ReadFrame(pair.Server));
        Assert.AreEqual(0, ReadFrame(pair.Server).Length);
        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.AreEqual(0L, status[1].AsIntegerNode().SignedValue);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task DownloadFiles_BeforeTransfer_ReportsEachFileAndOurAnswer()
    {
        File.WriteAllBytes(Path.Combine(_root, "Status.plist"), [1, 2, 3]);
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);
        List<string> requests = [];
        dl.PreTransferRequest += (_, request) => requests.Add(request);

        await InvokeHandler(dl, DeviceLinkMessage.DownloadFiles,
            [new StringNode(DeviceLinkMessage.DownloadFiles), new ArrayNode { new StringNode("Status.plist"), new StringNode("Manifest.db") }]);

        CollectionAssert.AreEqual(new[] {
            "DownloadFiles Status.plist: sent 3 bytes",
            "DownloadFiles Manifest.db: answered ENOENT (2)"
        }, requests);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task DirectoryAndFreeSpaceRequests_BeforeTransfer_ReportOurAnswer()
    {
        Directory.CreateDirectory(Path.Combine(_root, "Snapshot"));
        File.WriteAllBytes(Path.Combine(_root, "Snapshot", "a"), [1]);
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = new(CreateServiceConnection(pair.Client), _root, new Version(17, 0),
            performBackupSizeCheck: false, logger: NullLogger.Instance);
        List<string> requests = [];
        dl.PreTransferRequest += (_, request) => requests.Add(request);

        await InvokeHandler(dl, DeviceLinkMessage.ContentsOfDirectory,
            [new StringNode(DeviceLinkMessage.ContentsOfDirectory), new StringNode("Snapshot")]);
        await InvokeHandler(dl, DeviceLinkMessage.GetFreeDiskSpace,
            [new StringNode(DeviceLinkMessage.GetFreeDiskSpace), new StringNode(_root)]);

        CollectionAssert.AreEqual(new[] {
            "ContentsOfDirectory Snapshot: 1 entries",
            $"GetFreeDiskSpace: answered {long.MaxValue} bytes"
        }, requests);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task DownloadFiles_AfterTransferStarted_ReportsNothing()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);
        typeof(DeviceLinkService).GetField("_realTransferStarted", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(dl, true);
        List<string> requests = [];
        dl.PreTransferRequest += (_, request) => requests.Add(request);

        await InvokeHandler(dl, DeviceLinkMessage.DownloadFiles,
            [new StringNode(DeviceLinkMessage.DownloadFiles), new ArrayNode { new StringNode("Manifest.db") }]);

        Assert.AreEqual(0, requests.Count);
    }

    [TestMethod]
    [Timeout(15000)]
    [DataRow(new byte[] { (byte)ResultCode.LocalError }, DisplayName = "unexpected code")]
    [DataRow(new byte[] { (byte)ResultCode.FileData }, DisplayName = "zero-length FileData")]
    public async Task UploadFiles_UnexpectedFrameMidFile_ThrowsAndLeavesTheFileClosedAndUnappended(byte[] badFrame)
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);
        pair.Server.Send([
            .. Frame(Encoding.UTF8.GetBytes("dev/a")), .. Frame(Encoding.UTF8.GetBytes("a.bin")),
            .. Frame([(byte)ResultCode.FileData, 1, 2, 3]), .. Frame(badFrame),
            .. Frame(Encoding.UTF8.GetBytes("dev/b")), .. Frame(Encoding.UTF8.GetBytes("b.bin")),
            .. Frame([(byte)ResultCode.FileData, 9, 9]), .. Frame([(byte)ResultCode.Success]),
            .. BigEndian(0)]);

        await Assert.ThrowsExactlyAsync<DeviceLinkException>(() => InvokeHandler(dl, DeviceLinkMessage.UploadFiles,
            [new StringNode(DeviceLinkMessage.UploadFiles), new DictionaryNode(), new IntegerNode(0), new IntegerNode(0)]));

        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.IsTrue(status[1].AsIntegerNode().SignedValue < 0, "A failed UploadFiles must reply with an error status.");
        Assert.IsFalse(pair.Server.Poll(200_000, SelectMode.SelectRead), "UploadFiles must send exactly one response.");
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, File.ReadAllBytes(Path.Combine(_root, "a.bin")));
        Assert.IsFalse(File.Exists(Path.Combine(_root, "b.bin")));
    }

    [TestMethod]
    [Timeout(15000)]
    [DataRow(false, DisplayName = "error before any data")]
    [DataRow(true, DisplayName = "error after data")]
    public async Task UploadFiles_DiscardedFileEndingInRemoteError_LeavesAnEmptyFile(bool dataBeforeError)
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);
        dl.ShouldDiscardFile = _ => true;
        byte[] data = dataBeforeError ? Frame([(byte)ResultCode.FileData, 1, 2, 3]) : [];
        pair.Server.Send([
            .. Frame(Encoding.UTF8.GetBytes("dev/a")), .. Frame(Encoding.UTF8.GetBytes("a.bin")),
            .. data, .. Frame([(byte)ResultCode.RemoteError, .. Encoding.UTF8.GetBytes("No such file")]),
            .. BigEndian(0)]);

        await InvokeHandler(dl, DeviceLinkMessage.UploadFiles,
            [new StringNode(DeviceLinkMessage.UploadFiles), new DictionaryNode(), new IntegerNode(0), new IntegerNode(0)]);

        Assert.AreEqual(0L, new FileInfo(Path.Combine(_root, "a.bin")).Length);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task UploadFiles_KeptFileEndingInRemoteError_KeepsItsBytes_ClosesIt_AndTheNextFileGetsItsOwnPath()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = new(CreateServiceConnection(pair.Client), _root, new Version(17, 0),
            ignoreTransferErrors: false, logger: NullLogger.Instance);
        List<string> errors = [];
        dl.FileTransferError += (_, e) => errors.Add(e.Details);
        pair.Server.Send([
            .. Frame(Encoding.UTF8.GetBytes("dev/a")), .. Frame(Encoding.UTF8.GetBytes("a.bin")),
            .. Frame([(byte)ResultCode.FileData, 1, 2, 3]),
            .. Frame([(byte)ResultCode.RemoteError, .. Encoding.UTF8.GetBytes("Input/output error")]),
            .. Frame(Encoding.UTF8.GetBytes("dev/b")), .. Frame(Encoding.UTF8.GetBytes("b.bin")),
            .. Frame([(byte)ResultCode.FileData, 9, 9]), .. Frame([(byte)ResultCode.Success]),
            .. BigEndian(0)]);

        await InvokeHandler(dl, DeviceLinkMessage.UploadFiles,
            [new StringNode(DeviceLinkMessage.UploadFiles), new DictionaryNode(), new IntegerNode(0), new IntegerNode(0)]);

        string a = Path.Combine(_root, "a.bin");
        using (new FileStream(a, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, File.ReadAllBytes(a));
        CollectionAssert.AreEqual(new byte[] { 9, 9 }, File.ReadAllBytes(Path.Combine(_root, "b.bin")));
        StringAssert.Contains(Assert.ContainsSingle(errors), "Input/output error");
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task ProcessMessage_WithADeviceErrorCode_ThrowsCarryingTheCode()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using DeviceLinkService dl = CreateService(pair);
        ServiceConnection device = CreateServiceConnection(pair.Server);
        Task<ResultCode> loop = dl.DlLoop();

        await device.SendPlistAsync(new ArrayNode {
            new StringNode(DeviceLinkMessage.ProcessMessage),
            new DictionaryNode {
                { "ErrorCode", new IntegerNode(205) },
                { "ErrorDescription", new StringNode("Manifest references files not in backup") }
            }
        }, PlistFormat.Binary);

        DeviceLinkException ex = await Assert.ThrowsExactlyAsync<DeviceLinkException>(() => loop);
        Assert.AreEqual(205UL, ex.DeviceErrorCode);
    }

    private static readonly TimeSpan ShortLimit = TimeSpan.FromMilliseconds(250);

    private static ArrayNode LockableRequest(string command) => command switch {
        DeviceLinkMessage.MoveItems => [new StringNode(command), new DictionaryNode { { "src", new StringNode("dest") } }],
        DeviceLinkMessage.CopyItem => [new StringNode(command), new StringNode("src"), new StringNode("dest")],
        DeviceLinkMessage.RemoveItems => [new StringNode(command), new ArrayNode { new StringNode("src") }],
        DeviceLinkMessage.UploadFiles => [new StringNode(command), new DictionaryNode(), new IntegerNode(0), new IntegerNode(0)],
        _ => throw new ArgumentOutOfRangeException(nameof(command))
    };

    // Puts "new" at src and "old" at dest, and queues an upload of "new" to dest.
    private FileStream PrepareLocked(string command, string locked, SocketPair pair)
    {
        string lockedPath = Path.Combine(_root, locked);
        Directory.CreateDirectory(Path.GetDirectoryName(lockedPath)!);
        foreach ((string name, string content) in new[] { ("src", "new"), ("dest", "old") }) {
            if (!Directory.Exists(Path.Combine(_root, name))) {
                File.WriteAllText(Path.Combine(_root, name), content);
            }
        }
        if (locked != "src" && locked != "dest") {
            File.WriteAllText(lockedPath, "new");
        }
        if (command == DeviceLinkMessage.UploadFiles) {
            pair.Server.Send([
                .. Frame(Encoding.UTF8.GetBytes("dev/a")), .. Frame(Encoding.UTF8.GetBytes("dest")),
                .. Frame([(byte)ResultCode.FileData, .. Encoding.UTF8.GetBytes("new")]), .. Frame([(byte)ResultCode.Success]),
                .. BigEndian(0)]);
        }
        return new FileStream(lockedPath, FileMode.Open, FileAccess.Read, FileShare.None);
    }

    [TestMethod]
    [Timeout(15000)]
    [DataRow(DeviceLinkMessage.MoveItems, "src", "dest")]
    [DataRow(DeviceLinkMessage.MoveItems, "dest", "dest")]
    [DataRow(DeviceLinkMessage.MoveItems, "src/sub/a", "dest/sub/a", DisplayName = "MoveItems, open file inside the moved folder")]
    [DataRow(DeviceLinkMessage.CopyItem, "src", "dest")]
    [DataRow(DeviceLinkMessage.CopyItem, "src/sub/a", "dest/sub/a", DisplayName = "CopyItem, open file inside the copied folder")]
    [DataRow(DeviceLinkMessage.RemoveItems, "src", null)]
    [DataRow(DeviceLinkMessage.RemoveItems, "src/sub/a", null, DisplayName = "RemoveItems, open file inside the removed folder")]
    [DataRow(DeviceLinkMessage.UploadFiles, "dest", "dest")]
    public async Task FileReleasedDuringTheWait_CompletesTheRequest(string command, string locked, string? expectedNew)
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using FileStream holder = PrepareLocked(command, locked, pair);
        using DeviceLinkService dl = CreateService(pair, new FileLockRetry(new OnWarning(holder.Dispose), FileLockRetry.DefaultLimit));

        await InvokeHandler(dl, command, LockableRequest(command));

        Assert.IsTrue(holder.SafeFileHandle.IsClosed, "The request must have met the lock.");
        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.AreEqual(0L, status[1].AsIntegerNode().SignedValue);
        if (expectedNew is null) {
            Assert.IsFalse(Path.Exists(Path.Combine(_root, "src")));
        }
        else {
            Assert.AreEqual("new", File.ReadAllText(Path.Combine(_root, expectedNew)));
        }
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task UploadFiles_DiscardedFileReleasedDuringTheWait_IsEmptied()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using FileStream holder = PrepareLocked(DeviceLinkMessage.UploadFiles, "dest", pair);
        using DeviceLinkService dl = CreateService(pair, new FileLockRetry(new OnWarning(holder.Dispose), FileLockRetry.DefaultLimit));
        dl.ShouldDiscardFile = _ => true;

        await InvokeHandler(dl, DeviceLinkMessage.UploadFiles, LockableRequest(DeviceLinkMessage.UploadFiles));

        Assert.AreEqual(0L, new FileInfo(Path.Combine(_root, "dest")).Length);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task DownloadFiles_FileReleasedDuringTheWait_IsSent()
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using FileStream holder = PrepareLocked(DeviceLinkMessage.DownloadFiles, "src", pair);
        using DeviceLinkService dl = CreateService(pair, new FileLockRetry(new OnWarning(holder.Dispose), FileLockRetry.DefaultLimit));

        await InvokeHandler(dl, DeviceLinkMessage.DownloadFiles,
            [new StringNode(DeviceLinkMessage.DownloadFiles), new ArrayNode { new StringNode("src") }]);

        Assert.AreEqual("src", Encoding.UTF8.GetString(ReadFrame(pair.Server)));
        CollectionAssert.AreEqual((byte[])[(byte)ResultCode.FileData, .. "new"u8], ReadFrame(pair.Server));
    }

    [TestMethod]
    [Timeout(15000)]
    [DataRow(DeviceLinkMessage.MoveItems, "src", 0x80070020)]
    [DataRow(DeviceLinkMessage.MoveItems, "src/sub/a", 0x80070005)]
    [DataRow(DeviceLinkMessage.CopyItem, "src", 0x80070020)]
    [DataRow(DeviceLinkMessage.RemoveItems, "src", 0x80070020)]
    [DataRow(DeviceLinkMessage.UploadFiles, "dest", 0x80070020)]
    public async Task FileThatStaysLocked_FailsWithTheWindowsErrorAndAnErrorStatus(string command, string locked, uint hresult)
    {
        using SocketPair pair = SocketPair.CreateConnected();
        using FileStream holder = PrepareLocked(command, locked, pair);
        using DeviceLinkService dl = CreateService(pair, new FileLockRetry(NullLogger.Instance, ShortLimit));

        IOException ex = await Assert.ThrowsExactlyAsync<IOException>(() => InvokeHandler(dl, command, LockableRequest(command)));

        Assert.AreEqual(unchecked((int)hresult), ex.HResult);
        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.IsTrue(status[1].AsIntegerNode().SignedValue < 0, "The device must be told the request failed.");
        Assert.IsTrue(File.Exists(Path.Combine(_root, locked)));
    }

    [TestMethod]
    [Timeout(5000)]
    public async Task CancellingDuringTheWait_EndsItAndSendsAnErrorStatus()
    {
        using var cts = new CancellationTokenSource();
        using SocketPair pair = SocketPair.CreateConnected();
        using FileStream holder = PrepareLocked(DeviceLinkMessage.MoveItems, "src", pair);
        using DeviceLinkService dl = CreateService(pair, new FileLockRetry(new OnWarning(cts.Cancel), TimeSpan.FromMinutes(1)));

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            InvokeHandler(dl, DeviceLinkMessage.MoveItems, LockableRequest(DeviceLinkMessage.MoveItems), cts.Token));

        ArrayNode status = PropertyList.LoadFromByteArray(ReadFrame(pair.Server)).AsArrayNode();
        Assert.IsTrue(status[1].AsIntegerNode().SignedValue < 0);
    }

    [TestMethod]
    [DataRow(0x80070070, DisplayName = "disk full")]
    [DataRow(0x80070005, DisplayName = "access denied")]
    public async Task OtherErrors_AreNotRetried(uint hresult)
    {
        int calls = 0;
        await Assert.ThrowsExactlyAsync<IOException>(() => new FileLockRetry(NullLogger.Instance, TimeSpan.FromMinutes(1)).RunAsync(
            () => { calls++; throw new IOException("x", unchecked((int)hresult)); }, CancellationToken.None));

        Assert.AreEqual(1, calls);
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task ReplacingAnOpenFileByRename_WaitsForItsRelease()
    {
        string path = Path.Combine(_root, "Status.plist");
        File.WriteAllText(path, "old");
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        await new FileLockRetry(new OnWarning(holder.Dispose), FileLockRetry.DefaultLimit).RunAsync(
            () => AtomicFile.WriteAllBytes(path, "new"u8.ToArray()), CancellationToken.None, accessDeniedMeansInUse: true);

        Assert.AreEqual("new", File.ReadAllText(path));
        Assert.AreEqual(1, Directory.GetFiles(_root).Length, "No temp file may be left behind.");
    }

    [TestMethod]
    [Timeout(15000)]
    public async Task ValidStatusPlistReleasedDuringTheWait_IsNotTakenForDamaged()
    {
        string path = Path.Combine(_root, "Status.plist");
        File.WriteAllBytes(path, PropertyList.SaveAsByteArray(new BackupStatus().ToPlist(), PlistFormat.Binary));
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);

        Assert.IsTrue(await new FileLockRetry(new OnWarning(holder.Dispose), FileLockRetry.DefaultLimit).RunAsync(
            () => Mobilebackup2Service.IsStatusPlistReadable(path, NullLogger.Instance), CancellationToken.None));

        File.WriteAllBytes(path, [1, 2, 3]);
        Assert.IsFalse(Mobilebackup2Service.IsStatusPlistReadable(path, NullLogger.Instance));
    }

    private sealed class OnWarning(Action action) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => action();
    }

    private static byte[] Frame(byte[] payload) => [.. BigEndian(payload.Length), .. payload];

    private static byte[] BigEndian(int value)
    {
        byte[] bytes = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        return bytes;
    }

    private DeviceLinkService CreateService(SocketPair pair, FileLockRetry? fileLocks = null) =>
        new(CreateServiceConnection(pair.Client), _root, new Version(17, 0), logger: NullLogger.Instance) {
            FileLocks = fileLocks ?? new FileLockRetry(NullLogger.Instance, FileLockRetry.DefaultLimit)
        };

    private static Task InvokeHandler(DeviceLinkService dl, string command, ArrayNode message, CancellationToken cancellationToken = default)
    {
        var handlers = (Dictionary<string, Func<ArrayNode, CancellationToken, Task>>)typeof(DeviceLinkService)
            .GetProperty("DeviceLinkHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(dl)!;
        return handlers[command](message, cancellationToken);
    }

    private static byte[] ReadFrame(Socket socket)
    {
        byte[] length = ReadExactly(socket, 4);
        return ReadExactly(socket, BinaryPrimitives.ReadInt32BigEndian(length));
    }

    private static byte[] ReadExactly(Socket socket, int count)
    {
        byte[] buffer = new byte[count];
        int read = 0;
        while (read < count) {
            int n = socket.Receive(buffer, read, count - read, SocketFlags.None);
            if (n == 0) {
                throw new AssertFailedException("The connection closed before the expected bytes arrived.");
            }
            read += n;
        }
        return buffer;
    }

    private static ServiceConnection CreateServiceConnection(Socket connectedSocket)
    {
        ConstructorInfo ctor = typeof(ServiceConnection).GetConstructor(
            BindingFlags.NonPublic | BindingFlags.Instance,
            binder: null,
            types: [typeof(Socket), typeof(int), typeof(Microsoft.Extensions.Logging.ILogger), typeof(Netimobiledevice.Usbmuxd.UsbmuxdDevice)],
            modifiers: null)
            ?? throw new AssertFailedException("ServiceConnection(Socket, int, ILogger, UsbmuxdDevice?) constructor must exist for this test.");

        return (ServiceConnection)ctor.Invoke([connectedSocket, 5000, NullLogger.Instance, null]);
    }

    private sealed class SocketPair : IDisposable
    {
        public required Socket Client { get; init; }
        public required Socket Server { get; init; }

        public static SocketPair CreateConnected()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<Socket> acceptTask = listener.AcceptSocketAsync();
            var client = new Socket(SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);
            return new SocketPair { Client = client, Server = acceptTask.GetAwaiter().GetResult() };
        }

        public void Dispose()
        {
            try { Client.Dispose(); } catch (SocketException) { }
            try { Server.Dispose(); } catch (SocketException) { }
        }
    }
}
