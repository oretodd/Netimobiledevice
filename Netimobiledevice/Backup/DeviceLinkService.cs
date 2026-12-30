using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Netimobiledevice.Backup;
using Netimobiledevice.Lockdown;
using Netimobiledevice.Plist;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Netimobiledevice.Backup;

public delegate void SendFileErrorEventHandler(DictionaryNode errorNode, string fileName);

/// <summary>
/// ScribeHold fork (#2181): raised when the DlLoop inter-message silence bound trips — the device
/// went silent BETWEEN mb2 messages for longer than the (transport-aware, USB-tight) bound. This is a
/// BOUNDED, CLASSIFIABLE transport-drop signal that FEEDS reconnect-and-resume, NOT a terminal
/// failure. It derives from <see cref="TimeoutException"/> so any existing generic timeout handling
/// still catches it, while the dedicated type lets the coordinator classify it as a transient drop
/// (the same class as a USB socket bump) rather than a genuine device failure. It is raised only for
/// USB (WiFi keeps its loose behavior); it fires in SECONDS instead of waiting the ~10-minute
/// <c>SERVICE_READ_TIMEOUT_MS</c> stream read.
/// </summary>
public sealed class DeviceLinkInterMessageTimeoutException : TimeoutException
{
    public DeviceLinkInterMessageTimeoutException(TimeSpan bound)
        : base($"Device went silent between DeviceLink messages for longer than the inter-message bound ({bound.TotalSeconds:0.###}s)")
    {
        Bound = bound;
    }

    /// <summary>
    /// ScribeHold fork (#2198, P1-2): a custom-message overload for the OTHER wedge shape that must
    /// classify identically — the peer-FIN empty-message spin. On a peer FIN every length-prefix read
    /// RETURNS 0 bytes instantly, so <c>ReceiveMessage</c> yields an empty message and NO read/CTS bound
    /// can ever fire; the DlLoop previously logged "no elements", slept 100 ms and looped forever. The
    /// spin now raises THIS same classifiable transport-drop signal so it rides the same
    /// reconnect-and-resume path as the inter-message bound.
    /// </summary>
    public DeviceLinkInterMessageTimeoutException(string message, TimeSpan bound)
        : base(message)
    {
        Bound = bound;
    }

    /// <summary>The inter-message silence bound that was exceeded.</summary>
    public TimeSpan Bound { get; }
}

/// <summary>
/// ScribeHold fork (#2197, P0-D): raised when one of the pre-DlLoop version-exchange reads — the
/// DLMessageVersionExchange read, the DLMessageDeviceReady read, or the mb2 <c>Hello</c> response read —
/// stays silent longer than the (transport-aware, USB-tight) version-exchange bound. Before this bound
/// existed, a RESUMED session's version exchange went straight to the coarse ~10-minute stream read: a
/// busy <c>backupd</c> still unwinding a cancelled diff left the resume waiting the full 10 minutes and
/// then dead-ending as a bare <see cref="TimeoutException"/> → generic catch → fatal on attempt 1/3.
///
/// It derives from <see cref="TimeoutException"/> — exactly like
/// <see cref="DeviceLinkInterMessageTimeoutException"/> — so the host's inner <c>catch (TimeoutException)</c>
/// ladder still captures it, while the dedicated type lets the coordinator classify it as a recoverable
/// transport drop (reconnect-and-resume with escalating backoff sized for backupd's release) rather than
/// a terminal failure. Raised only for USB; WiFi keeps its loose behavior and never applies the bound.
/// </summary>
public sealed class DeviceLinkVersionExchangeTimeoutException : TimeoutException
{
    public DeviceLinkVersionExchangeTimeoutException(TimeSpan bound)
        : base($"Device went silent during the DeviceLink version exchange for longer than the version-exchange bound ({bound.TotalSeconds:0.###}s)")
    {
        Bound = bound;
    }

    /// <summary>The version-exchange bound that was exceeded.</summary>
    public TimeSpan Bound { get; }
}

/// <summary>
/// ScribeHold fork (#2197, P0-B): an optional host-supplied presence probe. Given the loop's
/// cancellation token, returns <c>true</c> when the device is still present (e.g. via usbmux presence),
/// <c>false</c> when it is known gone. The DlLoop consults it — in addition to the passive socket probe —
/// when the generous <c>Preparing</c> silence bound trips, so a healthy multi-minute on-device diff keeps
/// waiting rather than being torn down. Optional and default-null: when null the DlLoop uses the
/// socket-level probe alone (the host wires usbmux presence in a follow-up wave).
/// </summary>
/// <param name="cancellationToken">The loop's cancellation token.</param>
/// <returns>A task yielding <c>true</c> if the device is still present, <c>false</c> if known gone.</returns>
public delegate Task<bool> DevicePresenceProbe(CancellationToken cancellationToken);

internal sealed class DeviceLinkService : IDisposable {
    private const int BULK_OPERATION_ERROR = -13;
    // #2199 (P2-3): the DeviceLink status-response error code for an unsupported/unknown command
    // (negated Darwin/iOS ENOTSUP errno), mirroring how CreateErrorReport negates errno codes.
    private const int OPERATION_NOT_SUPPORTED_ERROR = -(int) ErrNo.ENOTSUP;
    // #2199 (P2-5): the DownloadFiles per-read chunk size rented from ArrayPool<byte>.Shared. ~4 MiB
    // keeps the buffer off the LOH (< 85KB threshold does not apply here, but a pooled 4 MiB buffer is
    // reused rather than freshly LOH-allocated per file) and bounds a single chunk's payload well under
    // the old fresh 128 MiB allocation while keeping throughput high.
    private const int FILE_DATA_CHUNK_SIZE = 4 * 1024 * 1024;
    // #2199 (P2-5): the single ResultCode.FileData code byte, sent as its own write in the three-write
    // chunk framing (length prefix, THIS byte, then the payload) — a one-element buffer so SendFileData-
    // ChunkAsync never rebuilds it per chunk.
    private static readonly byte[] FileDataCodeByte = [(byte) ResultCode.FileData];
    // #2198 (P1-6): the FILE_TRANSFER_TERMINATOR (empty dword) now lives on DownloadFilesObligation,
    // which owns the composite terminator+status obligation.
    // ScribeHold fork: bumped 5 → 10 minutes. iOS's "build incremental diff" prep window on
    // large devices (iPhone 16 Pro Max heavy users, iOS 26.x) regularly takes 5–6 minutes
    // between passcode-accepted and the first PROGRESS-TICK. The original 5-minute value was
    // on the wrong side of that variance and produced spurious TimeoutException failures.
    private const int SERVICE_READ_TIMEOUT_MS = 10 * 60 * 1000;
    // ScribeHold fork (#2081): once the device has reported SnapshotState=Finished (the terminal
    // backup state), the DlLoop switches its next ReceiveMessage from the long SERVICE_READ_TIMEOUT_MS
    // block to this short bound. On a healthy session the device immediately sends the terminating
    // DLMessageProcessMessage and this read returns it well inside 5 s; on the desync this fix targets
    // (device Finished but holds the TCP connection OPEN — no FIN, no final message — observed live on
    // WiFi, #2081) the read instead times out quickly and the loop completes gracefully as success
    // rather than blocking ~10 min and then failing. Kept short so a stuck-but-finished session is
    // released promptly without risking a premature exit on a still-arriving final message.
    private const int FINISHED_FINAL_READ_TIMEOUT_MS = 5 * 1000;

    // ScribeHold fork (#2181): the USB-tight inter-message silence bound the DlLoop applies BETWEEN
    // messages. A gap longer than this — the device going silent between mb2 messages — is a wedge
    // signal that trips in SECONDS and FEEDS reconnect-and-resume, instead of relying on the coarse
    // ~10-minute SERVICE_READ_TIMEOUT_MS stream read. This is the library-carried USB-tight fallback
    // (matches BackupConfiguration.UsbInterMessageSilenceBoundSec = 30 default, Task 3); the host may
    // override it via SetUsbInterMessageSilenceBound so the real threshold originates in config.
    // WiFi keeps its loose behavior (the bound is applied only when the transport is USB).
    private static readonly TimeSpan DefaultUsbInterMessageSilenceBound = TimeSpan.FromSeconds(30);

    // ScribeHold fork (#2193): the generous PRE-first-file Preparing-phase silence bound. During
    // Backup_Preparing the device legitimately goes silent for MINUTES while it builds its on-device
    // manifest diff — the tight inter-message bound above must NOT interrupt that healthy diff. Until
    // the first real FileReceiving event fires (real backup-file content flowing), DlLoop applies THIS
    // generous bound; after it, the tight in-transfer bound governs. Library default matches the host
    // BackupConfiguration.UsbPreparingStallThresholdSec default (4 min); the host overrides it via the
    // connection's TransportTimeoutPolicy.PreparingSilenceBound.
    private static readonly TimeSpan DefaultUsbPreparingSilenceBound = TimeSpan.FromMinutes(4);

    // ScribeHold fork (#2197, P0-D): the per-read version-exchange bound the pre-DlLoop reads apply on
    // USB. A resumed session's version exchange that goes silent longer than this — a busy backupd still
    // unwinding a cancelled diff — trips a bounded DeviceLinkVersionExchangeTimeoutException in seconds
    // and feeds reconnect-and-resume, instead of waiting the coarse ~10-minute stream read and then
    // dead-ending as fatal. Library default matches the host BackupConfiguration.UsbVersionExchangeBoundSec
    // (35s); the host overrides it via the connection's TransportTimeoutPolicy.VersionExchangeBound.
    private static readonly TimeSpan DefaultUsbVersionExchangeBound = TimeSpan.FromSeconds(35);

    // ScribeHold fork (#2197, P0-B): the hard cap on TOTAL continuous Preparing-phase silence. When the
    // generous Preparing bound trips the DlLoop probes the transport and, if healthy, keeps waiting; this
    // caps that probe-and-wait so a genuinely wedged Preparing window can never hang forever even when
    // the socket probe keeps reporting healthy. Library default matches the host default (20 min).
    private static readonly TimeSpan DefaultUsbPreparingHardCap = TimeSpan.FromMinutes(20);

    // ScribeHold fork (#2200, P0): the hard cap on TOTAL continuous IN-TRANSFER (post-first-file)
    // silence. The in-transfer twin of DefaultUsbPreparingHardCap. Once real transfer starts the tight
    // inter-message bound governs — but the FINALIZING/commit tail (device quietly committing a large
    // snapshot near 99%) legitimately exceeds it. Rather than tear a healthy session down on the first
    // 30s gap (a self-inflicted 10053 seconds from completion), the DlLoop now PROBES the same way it
    // does in Preparing and keeps waiting under this cap while the transport probes healthy. Library
    // default matches the host default (5 min).
    private static readonly TimeSpan DefaultUsbInTransferHardCap = TimeSpan.FromMinutes(5);

    private readonly ServiceConnection _service;
    private readonly string _rootPath;
    private readonly ILogger _logger;
    private readonly Version _iosVersion;
    private readonly bool _ignoreTransferErrors;
    private readonly bool _performBackupSizeCheck;
    private FileStream? _fileStream;
    private bool _discarding;
    private CancellationTokenSource _internalCancellationTokenSource;

    // ScribeHold fork (#2081): set true once the device reports SnapshotState=Finished — the terminal
    // backup state. Consulted by DlLoop to switch its next ReceiveMessage from the long
    // SERVICE_READ_TIMEOUT_MS block to a short FINISHED_FINAL_READ_TIMEOUT_MS bound, so a device that
    // finishes but holds the connection open (no FIN, no terminating DLMessageProcessMessage — observed
    // live on WiFi, #2081) completes gracefully as success instead of hanging at 100% for ~10 min and
    // then failing. Only ever transitions false→true (a backup never un-finishes), so the early-exit
    // can engage ONLY after the terminal state was genuinely observed — a still-transferring backup is
    // structurally unaffected.
    private bool _finishedObserved;

    // ScribeHold fork: throughput instrumentation — accumulates time spent in the USB/network
    // receive call vs. the disk write call during UploadFiles. Used to diagnose whether backup
    // speed is transfer-bound or disk-bound. Read/reset via GetAndResetThroughputStats().
    private long _rxBytes;
    private long _rxTicks;
    private long _wxBytes;
    private long _wxTicks;

    // ScribeHold fork (#2181): the response-guarantee owner. Hands each handled message a fresh
    // IDeviceLinkResponseGuarantee bound to SendStatusReport, so exactly-one-terminating-response
    // (even under mid-handler cancellation) lives in one testable place instead of scattered
    // if (!IsCancellationRequested) { send } guards.
    private readonly DeviceLinkResponseGuarantees _responseGuarantees;

    internal FileLockRetry FileLocks { get; init; }

    // ScribeHold fork (#2181/#2190): the active USB inter-message silence bound the DlLoop applies.
    // Seeded in the ctor from the connection's TransportTimeoutPolicy so the value the host derived
    // from BackupConfiguration.UsbInterMessageSilenceBoundSec (assigned onto the ServiceConnection by
    // LockdownClient, #2190) flows down through the SAME single policy that carries the SSL-handshake
    // watchdog — no separate host call. SetUsbInterMessageSilenceBound remains an explicit override.
    private TimeSpan _usbInterMessageSilenceBound = DefaultUsbInterMessageSilenceBound;

    // ScribeHold fork (#2193): the active generous Preparing-phase silence bound, seeded in the ctor
    // from the connection's TransportTimeoutPolicy (host key UsbPreparingStallThresholdSec) so a normal
    // multi-minute manifest diff is never interrupted. Falls back to DefaultUsbPreparingSilenceBound.
    private TimeSpan _usbPreparingSilenceBound = DefaultUsbPreparingSilenceBound;

    // ScribeHold fork (#2193): latched true on the FIRST real FileReceiving event — the moment the
    // device begins pushing real backup-file content (mb2 UploadFiles). Preparing-phase messages are
    // DownloadFiles/ContentsOfDirectory and never raise FileReceiving, so this flips false→true exactly
    // at the Preparing→in-transfer boundary. DlLoop reads it to select the generous Preparing bound (pre)
    // vs the tight inter-message bound (post). Mirrors the host's RealTransferStarted signal (first
    // FileReceiving), so both ends agree on where Preparing ends. Latch-once: a backup never un-starts.
    private bool _realTransferStarted;

    // ScribeHold fork (#2197, P0-D): the active per-read version-exchange bound, seeded in the ctor from
    // the connection's TransportTimeoutPolicy (host key UsbVersionExchangeBoundSec). Falls back to the
    // library default so a standalone consumer is safe.
    private TimeSpan _usbVersionExchangeBound = DefaultUsbVersionExchangeBound;

    // ScribeHold fork (#2197, P0-B): the active Preparing hard cap, seeded in the ctor from the same
    // policy (host key UsbPreparingHardCapSec). Falls back to the library default.
    private TimeSpan _usbPreparingHardCap = DefaultUsbPreparingHardCap;

    // ScribeHold fork (#2200, P0): the active in-transfer hard cap, seeded in the ctor from the same
    // policy (host key UsbInTransferHardCapSec). Falls back to the library default. Bounds the
    // probe-and-wait loop when a post-first-file (in-transfer/finalizing) inter-message silence trips
    // and the transport probes healthy.
    private TimeSpan _usbInTransferHardCap = DefaultUsbInTransferHardCap;

    /// <summary>
    /// ScribeHold fork (#2197, P0-B): optional host-supplied presence probe consulted — alongside the
    /// passive socket-level probe — when the generous Preparing silence bound trips, so a healthy
    /// multi-minute on-device manifest diff keeps waiting instead of being torn down. Null (default) →
    /// the DlLoop uses the socket probe alone. The host wires usbmux presence here in a follow-up wave.
    /// </summary>
    public DevicePresenceProbe? PresenceProbe { get; set; }

    /// <summary>
    /// ScribeHold fork: optional delegate to classify whether a file should be discarded (bytes
    /// drained but not written to disk). When null, all files are written normally. When set,
    /// called once per file at the start of the first chunk using the device-side path.
    /// Returns true = discard.
    /// </summary>
    public Func<string, bool>? ShouldDiscardFile { get; set; }

    private Dictionary<string, Func<ArrayNode, CancellationToken, Task>> DeviceLinkHandlers { get; }
    /// <summary>
    /// A list of the files whose transfer failed due to a device error.
    /// </summary>
    private List<BackupFile> FailedFiles { get; } = [];

    public long BytesRead { get; private set; }

    // ScribeHold fork (#3081): msg[3] of DLMessageUploadFiles is read fresh on every invocation, and
    // DlLoop dispatches that message many times per session — so whether it is a whole-backup total or
    // a per-batch size is unsettled, and no log has ever recorded it. These record the series so one
    // real backup decides it: a constant FirstDeclaredTotalSize == MaxDeclaredTotalSize across a
    // DeclaredTotalSizeObservations > 1 run means whole-backup; a varying one means per-batch.
    public long FirstDeclaredTotalSize { get; private set; }
    public long MaxDeclaredTotalSize { get; private set; }
    public int DeclaredTotalSizeObservations { get; private set; }
    public bool DeclaredTotalSizeVaried { get; private set; }

    /// <summary>
    /// Event raised when a file is about to be transferred from the device.
    /// </summary>
    public event EventHandler<BackupFileEventArgs>? BeforeReceivingFile;
    /// <summary>
    /// Event raised when the backup finishes.
    /// </summary>
    public event EventHandler<BackupResultEventArgs>? Completed;
    /// <summary>
    /// Event raised when there is a non-fatal error during the backup
    /// </summary>
    public event EventHandler<DetailedErrorEventArgs>? Warning;
    /// <summary>
    /// Event raised when a file is received from the device.
    /// </summary>
    public event EventHandler<BackupFileEventArgs>? FileReceived;
    /// <summary>
    /// Event raised when a part of a file has been received from the device.
    /// </summary>
    public event EventHandler<BackupFileEventArgs>? FileReceiving;
    // The device decides between incremental and full from what these requests return.
    public event EventHandler<string>? PreTransferRequest;
    /// <summary>
    /// Event raised when a file transfer has failed due an internal device error.
    /// </summary>
    public event EventHandler<BackupFileErrorEventArgs>? FileTransferError;
    /// <summary>
    /// Event raised for signaling the backup progress.
    /// </summary>
    public event ProgressChangedEventHandler? Progress;
    /// <summary>
    /// Event raised when the backup started.
    /// </summary>
    public event EventHandler<BackupStartedEventArgs>? Started;
    /// <summary>
    /// Event raised for signaling different kinds of the backup status.
    /// </summary>
    public event EventHandler<StatusEventArgs>? Status;
    /// <summary>
    /// Event raised when a file send to the device has failed due to errors on the application side
    /// </summary>
    public event SendFileErrorEventHandler? SendFileError;

    public DeviceLinkService(ServiceConnection service, string backupDirectory, Version iosVersion, bool ignoreTransferErrors = true, bool performBackupSizeCheck = true, ILogger? logger = null) {
        _service = service;
        _rootPath = backupDirectory;
        _iosVersion = iosVersion;
        _ignoreTransferErrors = ignoreTransferErrors;
        _performBackupSizeCheck = performBackupSizeCheck;
        _logger = logger ?? NullLogger.Instance;
        FileLocks = new FileLockRetry(_logger, FileLockRetry.DefaultLimit);

        // #2190: seed the DlLoop inter-message silence bound from the connection's transport policy so
        // the host-configured UsbInterMessageSilenceBoundSec (carried on the ServiceConnection via
        // LockdownClient.TimeoutPolicy) takes effect. Falls back to the USB-tight policy default when
        // the host has not overridden the policy. Only applied when the transport is USB (IsUsbTransport).
        _usbInterMessageSilenceBound = service.TimeoutPolicy.InterMessageSilenceBound;

        // #2193: seed the generous Preparing-phase bound from the SAME transport policy so the host key
        // UsbPreparingStallThresholdSec (carried on the ServiceConnection via LockdownClient.TimeoutPolicy)
        // takes effect. Applied only on USB, only until the first real FileReceiving.
        _usbPreparingSilenceBound = service.TimeoutPolicy.PreparingSilenceBound;

        // #2197 (P0-D/P0-B): seed the version-exchange bound and the Preparing hard cap from the same
        // policy so the host keys UsbVersionExchangeBoundSec / UsbPreparingHardCapSec take effect.
        _usbVersionExchangeBound = service.TimeoutPolicy.VersionExchangeBound;
        _usbPreparingHardCap = service.TimeoutPolicy.PreparingHardCap;

        // #2200 (P0): seed the in-transfer hard cap from the same policy (host key UsbInTransferHardCapSec)
        // so a healthy finalizing/commit tail is never torn down on the first tight-bound trip.
        _usbInTransferHardCap = service.TimeoutPolicy.InTransferHardCap;

        // #2197 (P0-E): one Info line of the EFFECTIVE transport policy at construction so any recurrence
        // is diagnosable in a single run without enabling Debug. Volume is one line per connection open.
        TransportTimeoutPolicy policy = service.TimeoutPolicy;
        _logger.LogInformation(
            "DeviceLink transport policy (usb={IsUsb}): sslWatchdog={SslSec}s interMsg={InterMsgSec}s preparing={PreparingSec}s preparingHardCap={HardCapSec}s versionExchange={VerSec}s read={ReadMs}ms",
            IsUsbTransport, policy.SslHandshakeWatchdogSec, policy.InterMessageSilenceBoundSec,
            policy.PreparingSilenceBoundSec, policy.PreparingHardCapSec, policy.VersionExchangeBoundSec,
            policy.ReadTimeoutMs);

        _internalCancellationTokenSource = new CancellationTokenSource();

        // ScribeHold fork (#2181): bind the response-guarantee owner to SendStatusReport. Every
        // handler that owes a DLMessageStatusResponse gets its terminating send through this single
        // path, so exactly-one-response (even under mid-handler cancellation) is enforced in one place.
        _responseGuarantees = new DeviceLinkResponseGuarantees(SendStatusReport);

        // Adjust the timeout to be long enough to handle device with a large amount of data
        _service.SetTimeout(SERVICE_READ_TIMEOUT_MS);

        DeviceLinkHandlers = new Dictionary<string, Func<ArrayNode, CancellationToken, Task>>() {
            { DeviceLinkMessage.ContentsOfDirectory, ContentsOfDirectory },
            { DeviceLinkMessage.CopyItem, CopyItem },
            { DeviceLinkMessage.CreateDirectory, CreateDirectory },
            { DeviceLinkMessage.Disconnect, DisconnectAsync },
            { DeviceLinkMessage.DownloadFiles, DownloadFiles },
            { DeviceLinkMessage.GetFreeDiskSpace, GetFreeDiskSpace },
            { DeviceLinkMessage.PurgeDiskSpace, PurgeDiskSpace },
            { DeviceLinkMessage.MoveFiles, MoveItems },
            { DeviceLinkMessage.MoveItems, MoveItems },
            { DeviceLinkMessage.RemoveFiles, RemoveItems },
            { DeviceLinkMessage.RemoveItems, RemoveItems },
            { DeviceLinkMessage.UploadFiles, UploadFiles }
        };
    }

    /// <summary>
    /// ScribeHold fork (#2181): override the USB inter-message silence bound from the host
    /// configuration (BackupConfiguration.UsbInterMessageSilenceBoundSec, Task 3). The library carries
    /// a USB-tight default so it is safe standalone; when hosted, the real threshold originates in
    /// config and is applied here. A non-positive value is ignored (the library default is kept) so a
    /// misconfigured host can never disable the bound. Only affects USB transport; WiFi stays loose.
    /// </summary>
    public void SetUsbInterMessageSilenceBound(TimeSpan bound) {
        if (bound > TimeSpan.Zero) {
            _usbInterMessageSilenceBound = bound;
        }
    }

    /// <summary>
    /// ScribeHold fork (#2181): true when this device-link session runs over USB (usbmux), false for
    /// WiFi/network (TCP lockdown). The inter-message silence bound is applied ONLY on USB so the
    /// tight, feed-recovery behavior never regresses the loose WiFi loop timing. A pure-TCP connection
    /// (no MuxDevice) is treated as WiFi; a usbmux Network connection is likewise WiFi.
    /// </summary>
    private bool IsUsbTransport => _service.MuxDevice?.ConnectionType == Usbmuxd.UsbmuxdConnectionType.Usb;

    private void CloseFileStream() {
        try {
            _fileStream?.Flush();
        }
        catch (Exception fex) {
            _logger.LogError("Error flushing backup file: {message}", fex.Message);
        }
        _fileStream?.Close();
        _fileStream = null;
    }

    /// <summary>
    /// Manages the ListDirectory device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    /// <returns>Always 0.</returns>
    private async Task ContentsOfDirectory(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): the response-guarantee ensures exactly one terminating
        // DLMessageStatusResponse is sent even if cancellation trips mid-enumeration. The loop body
        // honors cancellation (ThrowIfCancellationRequested), and if that throws before the explicit
        // send below, the guarantee's DisposeAsync discharges an error response
        // before the OperationCanceledException propagates — the device is never left blocking.
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        string path = Path.Combine(_rootPath, msg[1].AsStringNode().Value);
        DictionaryNode dirList = [];
        DirectoryInfo dir = new DirectoryInfo(path);
        if (dir.Exists) {
            foreach (FileSystemInfo entry in dir.EnumerateFileSystemInfos()) {
                cancellationToken.ThrowIfCancellationRequested();
                DictionaryNode entryDict = new DictionaryNode {
                    { "DLFileModificationDate", new DateNode(entry.LastWriteTime) },
                    { "DLFileSize", new IntegerNode(entry is FileInfo fileInfo ? fileInfo.Length : 0L) },
                    { "DLFileType", new StringNode(entry is DirectoryInfo ? "DLFileTypeDirectory" : "DLFileTypeRegular") }
                };
                dirList.Add(entry.Name, entryDict);
            }
        }

        OnPreTransferRequest($"ContentsOfDirectory {msg[1].AsStringNode().Value}: {dirList.Count} entries");
        await guard.SendTerminatingStatusAsync(0, null, dirList, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Manages the CopyItem device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    private async Task CopyItem(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): route the terminating response through the guarantee so a throw
        // mid-copy still discharges exactly one DLMessageStatusResponse before propagating.
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        string source = Path.Combine(_rootPath, msg[1].AsStringNode().Value);
        string dest = Path.Combine(_rootPath, msg[2].AsStringNode().Value);
        if (Path.Exists(source) && !IsSamePath(source, dest)) {
            await DeletePath(dest, cancellationToken).ConfigureAwait(false);
            await CopyPath(source, dest, cancellationToken).ConfigureAwait(false);
        }
        await guard.SendTerminatingStatusAsync(0, string.Empty, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task CopyPath(string source, string dest, CancellationToken cancellationToken) {
        if (!Directory.Exists(source)) {
            await FileLocks.RunAsync(() => File.Copy(source, dest), cancellationToken).ConfigureAwait(false);
            return;
        }
        Directory.CreateDirectory(dest);
        foreach (string entry in Directory.EnumerateFileSystemEntries(source)) {
            await CopyPath(entry, Path.Combine(dest, Path.GetFileName(entry)), cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool IsSamePath(string a, string b) =>
        string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);

    private Task DeletePath(string path, CancellationToken cancellationToken) => FileLocks.RunAsync(() => {
        if (File.Exists(path)) {
            File.Delete(path);
        }
        else if (Directory.Exists(path)) {
            Directory.Delete(path, true);
        }
    }, cancellationToken);

    /// <summary>
    /// Manages the CreateDirectory device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    /// <returns>The errno result of the operation.</returns>
    private async Task CreateDirectory(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): terminating response through the guarantee (exactly-once even on throw).
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        string newDirPath = Path.Combine(_rootPath, msg[1].AsStringNode().Value);
        Directory.CreateDirectory(newDirPath);
        await guard.SendTerminatingStatusAsync(0, string.Empty, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Creates a dictionary plist instance of the required error report for the device.
    /// </summary>
    /// <param name="errorNo">The errno code.</param>
    private static DictionaryNode CreateErrorReport(ErrNo errorNo) {
        (int errCode, string errMsg) = errorNo switch {
            ErrNo.ENOENT => (-6, "No such file or directory."),
            ErrNo.EEXIST => (-7, "File or directory already exists."),
            ErrNo.EISDIR => (-9, "Is a directory."),
            ErrNo.EIO => (-11, "Input/output error."),
            _ => (-(int) errorNo, $"Unspecified error: ({errorNo})")
        };

        DictionaryNode dict = new DictionaryNode() {
            { "DLFileErrorString", new StringNode(errMsg) },
            { "DLFileErrorCode", new IntegerNode(errCode) }
        };
        return dict;
    }

    private void Disconnect() {
        ArrayNode message = [
            new StringNode("DLMessageDisconnect"),
            new StringNode("___EmptyParameterString___")
        ];
        try {
            // #2199 (P2-2): 5s-bounded disconnect send (mirrors the CancelBackup teardown bound). The
            // prior SYNC SendPlist was capped only by Stream.WriteTimeout (~600s) — a wedged socket parked
            // Dispose (and the resume behind it) for up to ten minutes. Route through the async send under
            // a 5s CTS so a stalled peer never holds teardown hostage; the socket close in Dispose's
            // finally is what actually releases the transport.
            using CancellationTokenSource disconnectCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            _service.SendPlistAsync(message, PlistFormat.Binary, disconnectCts.Token).GetAwaiter().GetResult();
        }
        catch (ObjectDisposedException) {
            _logger.LogWarning("Trying to send disconnect from disposed service");
        }
        catch (OperationCanceledException) {
            // #2199 (P2-2): the 5s disconnect bound elapsed on a wedged peer — stop waiting and let the
            // socket close release the transport. The device invalidates the session on the FIN anyway.
            _logger.LogDebug("Disconnect send timed out after 5s on a wedged peer (ignored) (#2199 P2-2)");
        }
        catch (IOException ex) {
            // #2197 (P0-C): a broken/closed peer during the disconnect send is expected (the device may
            // have already FIN'd). Swallow it so Dispose stays unreachable-proof — the socket close in the
            // Dispose finally is what actually releases the transport.
            _logger.LogDebug(ex, "Disconnect send failed on a broken peer (ignored)");
        }
    }

    private async Task DisconnectAsync(ArrayNode msg, CancellationToken cancellationToken) {
        ArrayNode message = [
            new StringNode("DLMessageDisconnect"),
            new StringNode("___EmptyParameterString___")
        ];
        try {
            await _service.SendPlistAsync(message, PlistFormat.Binary, cancellationToken).ConfigureAwait(false);
        }
        catch (ObjectDisposedException) {
            _logger.LogWarning("Trying to send disconnect from disposed service");
        }
    }

    /// <summary>
    /// Manages the DownloadFiles device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    private async Task DownloadFiles(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181/#2198 P1-6): DownloadFiles owes a COMPOSITE obligation — per-file
        // framing completion, then the FILE_TRANSFER_TERMINATOR (empty dword), then exactly one
        // terminating DLMessageStatusResponse, IN THAT ORDER. The #2181 guarantee alone covered only
        // the status: a cancellation mid-file-loop made its dispose fallback send a status PLIST while
        // the device was still in file-data framing — protocol desync on the very session the host then
        // resumes. The obligation wraps terminator+status (plus any open file framing) as one
        // exactly-once composite, discharged explicitly below or — bounded, in order — by its dispose.
        await using DownloadFilesObligation obligation = new DownloadFilesObligation(
            (data, ct) => _service.SendAsync(data, ct).AsTask(), SendPrefixed, _responseGuarantees.Create(), _logger);

        DictionaryNode errList = [];
        ArrayNode files = msg[1].AsArrayNode();
        foreach (StringNode filename in files.Cast<StringNode>()) {
            _logger.LogDebug("Sending file: {filename}", filename);
            cancellationToken.ThrowIfCancellationRequested();
            // From the path send onward the device is in file-data framing for this file; the
            // obligation's fallback must complete it with a per-file error code if we are interrupted.
            obligation.BeginFileFraming(filename.Value);
            await SendPath(filename.Value, cancellationToken).ConfigureAwait(false);

            string filePath = Path.Combine(_rootPath, filename.Value);
            ErrNo errorCode = Directory.Exists(filePath) ? ErrNo.EISDIR : File.Exists(filePath) ? ErrNo.ENOERR : ErrNo.ENOENT;
            if (errorCode == ErrNo.ENOERR) {
                errorCode = await SendFileContentsAsync(filePath, cancellationToken).ConfigureAwait(false);
            }

            if (errorCode == ErrNo.ENOERR) {
                byte[] buffer = [(byte) ResultCode.Success];
                await SendPrefixed(buffer, buffer.Length, cancellationToken).ConfigureAwait(false);
                obligation.EndFileFraming();
                OnPreTransferRequest($"DownloadFiles {filename.Value}: sent {new FileInfo(filePath).Length} bytes");
            }
            else {
                _logger.LogDebug("Sending Error Code: {code}", errorCode);
                OnPreTransferRequest($"DownloadFiles {filename.Value}: answered {errorCode} ({(int) errorCode})");
                DictionaryNode errReport = CreateErrorReport(errorCode);
                errList.Add(filename.Value, errReport);
                await SendError(errReport, cancellationToken).ConfigureAwait(false);
                OnSendFileError(errReport, filename.Value);
                obligation.EndFileFraming();
            }
        }

        await obligation.SendTerminatorAsync(cancellationToken).ConfigureAwait(false);
        if (errList.Count == 0) {
            await obligation.SendTerminatingStatusAsync(0, null, null, cancellationToken).ConfigureAwait(false);
        }
        else {
            await obligation.SendTerminatingStatusAsync(BULK_OPERATION_ERROR, "Multi status", errList, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<ErrNo> SendFileContentsAsync(string filePath, CancellationToken cancellationToken) {
        FileStream? fs = null;
        byte[] chunk = ArrayPool<byte>.Shared.Rent(FILE_DATA_CHUNK_SIZE);
        try {
            while (true) {
                int bytesRead;
                try {
                    fs ??= await FileLocks.RunAsync(() => File.OpenRead(filePath), cancellationToken).ConfigureAwait(false);
                    bytesRead = await fs.ReadAsync(chunk.AsMemory(0, FILE_DATA_CHUNK_SIZE), cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
                    _logger.LogWarning(ex, "Could not read {filePath} for the device", filePath);
                    return ErrNo.EIO;
                }
                if (bytesRead == 0) {
                    return ErrNo.ENOERR;
                }
                await SendFileDataChunkAsync(chunk, bytesRead, cancellationToken).ConfigureAwait(false);
            }
        }
        finally {
            fs?.Dispose();
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    /// <summary>
    /// Manages the GetFreeDiskSpace device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    /// <param name="respectFreeSpaceValue">Whether the device should abide by the freeSpace value passed or ignore it</param>
    /// <returns>0 on success, -1 on error.</returns>
    private async Task GetFreeDiskSpace(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): terminating response through the guarantee (exactly-once even on throw).
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        IntegerNode spaceItem = new IntegerNode(long.MaxValue);
        if (_performBackupSizeCheck) {
            long freeSpace = 0;
            DirectoryInfo dir = new DirectoryInfo(_rootPath);
            foreach (DriveInfo drive in DriveInfo.GetDrives()) {
                try {
                    if (drive.IsReady && drive.Name == dir.Root.FullName) {
                        freeSpace = drive.AvailableFreeSpace;
                        break;
                    }
                }
                catch (Exception ex) {
                    _logger.LogError(ex, "Issue getting space from drive");
                    Warning?.Invoke(this, new DetailedErrorEventArgs(ex, _rootPath));
                }
            }
            spaceItem = new IntegerNode(freeSpace);
        }
        OnPreTransferRequest($"GetFreeDiskSpace: answered {spaceItem.Value} bytes");
        await guard.SendTerminatingStatusAsync(0, null, spaceItem, cancellationToken).ConfigureAwait(false);
    }

    private async Task PurgeDiskSpace(ArrayNode msg, CancellationToken cancellationToken) {
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        _logger.LogInformation("Device asked the host to purge disk space at {rootPath}; the host cannot purge, so the device decides how to proceed", _rootPath);
        await guard.SendTerminatingStatusAsync(-1, $"{DeviceLinkMessage.PurgeDiskSpace} failed to purge", new IntegerNode(0), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Manages the MoveItems device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    private async Task MoveItems(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): the terminating DLMessageStatusResponse is guaranteed even if
        // cancellation trips mid-move — the loop body throws on cancel, and DisposeAsync discharges an
        // error response before propagating. Eliminates the wedge-source
        // if (!IsCancellationRequested) { send } ... break shape (device left blocking on cancel).
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        foreach (KeyValuePair<string, PropertyNode> move in msg[1].AsDictionaryNode()) {
            cancellationToken.ThrowIfCancellationRequested();

            string newPath = move.Value.AsStringNode().Value;
            string source = Path.Combine(_rootPath, move.Key);
            if (string.IsNullOrEmpty(newPath) || !Path.Exists(source)) {
                continue;
            }

            string dest = Path.Combine(_rootPath, newPath);
            if (!IsSamePath(source, dest)) {
                await DeletePath(dest, cancellationToken).ConfigureAwait(false);
            }
            if (Directory.Exists(source)) {
                await FileLocks.RunAsync(() => Directory.Move(source, dest), cancellationToken, accessDeniedMeansInUse: true).ConfigureAwait(false);
            }
            else {
                await FileLocks.RunAsync(() => File.Move(source, dest), cancellationToken).ConfigureAwait(false);
            }
        }

        await guard.SendTerminatingStatusAsync(0, string.Empty, null, cancellationToken).ConfigureAwait(false);
    }

    private void OnPreTransferRequest(string description) {
        if (!_realTransferStarted) {
            PreTransferRequest?.Invoke(this, description);
        }
    }

    private void OnSendFileError(DictionaryNode errorReport, string fileName) {
        SendFileError?.Invoke(errorReport, fileName);
    }

    /// <summary>
    /// Event handler called after a file has been received from the device.
    /// </summary>
    /// <param name="file">The file received.</param>
    private void OnFileReceived(BackupFile file) {
        if (_fileStream != null && Path.GetFileName(_fileStream.Name) == Path.GetFileName(file.LocalPath)) {
            try {
                CloseFileStream();
            }
            catch (Exception ex) {
                BackupFileErrorEventArgs e = new BackupFileErrorEventArgs(file, $"{ex.Message} : {ex.StackTrace}");
                FileTransferError?.Invoke(this, e);
            }
            finally {
                _fileStream = null;
            }
        }
        FileReceived?.Invoke(this, new BackupFileEventArgs(file));
    }

    /// <summary>
    /// Event handler called after a part (or all of) a file has been sent from the device from the device.
    /// </summary>
    /// <param name="file">The file received.</param>
    /// <param name="fileData">The file contents received</param>
    private void OnFileReceiving(BackupFile file, byte[] fileData) {
        // ScribeHold fork (#2193): latch the Preparing→in-transfer boundary. The FIRST FileReceiving is
        // the device beginning to push real backup-file content (mb2 UploadFiles); the Preparing-phase
        // manifest diff sends only DownloadFiles/ContentsOfDirectory, which never reach here. Once
        // latched, DlLoop switches from the generous Preparing bound to the tight inter-message bound.
        // Latch-once (never un-set) so a healthy in-transfer read never reverts to the generous bound.
        // #2197 (P0-E): log the transition exactly once — the moment real transfer begins is a key
        // diagnostic boundary (Preparing bound / hard-cap probe path ends here; the tight bound takes over).
        if (!_realTransferStarted) {
            _logger.LogInformation(
                "Preparing→Transfer: first real file transfer observed ({File}) — switching from the generous " +
                "Preparing bound to the tight in-transfer inter-message bound (#2197 P0-E)",
                Path.GetFileName(file.LocalPath));
        }
        _realTransferStarted = true;

        if (string.Equals("Status.plist", Path.GetFileName(file.LocalPath), StringComparison.OrdinalIgnoreCase)) {
            try {
                DictionaryNode statusPlist = PropertyList.LoadFromByteArray(fileData).AsDictionaryNode();
                OnStatusReceived(BackupStatus.ParsePlist(statusPlist, _logger));
            }
            catch (Exception ex) {
                BackupFileErrorEventArgs e = new BackupFileErrorEventArgs(file, $"{ex.Message} : {ex.StackTrace}");
                FileTransferError?.Invoke(this, e);
            }
        }
        FileReceiving?.Invoke(this, new BackupFileEventArgs(file, fileData));
    }

    /// <summary>
    /// Event handler called after a file transfer failed due to a device error.
    /// </summary>
    /// <param name="file">The file whose tranfer failed.</param>
    private void OnFileTransferError(BackupFile file, string details) {
        CloseFileStream();
        FailedFiles.Add(file);
        if (!_ignoreTransferErrors) {
            BackupFileErrorEventArgs e = new BackupFileErrorEventArgs(file, details);
            FileTransferError?.Invoke(this, e);
            _internalCancellationTokenSource.Cancel();
        }
    }

    /// <summary>
    /// Event handler called each time the backup service sends a status report.
    /// </summary>
    /// <param name="status">The status report sent from the backup service.</param>
    private void OnStatusReceived(BackupStatus status) {
        string snapshotState = $"{status.SnapshotState}";
        Status?.Invoke(this, new StatusEventArgs(snapshotState, status));
        _logger.LogDebug("OnStatus: {message}", snapshotState);

        // ScribeHold fork (#2081): latch the terminal Finished state. The device sends this in the
        // Status.plist transfer right before it expects the host to tear the connection down. When the
        // device instead holds the connection open (no FIN, no terminating DLMessageProcessMessage),
        // DlLoop consults this latch to do one short-timeout final read and complete gracefully rather
        // than blocking on the long read until it times out and fails (#2081). Latch-once: a backup
        // never transitions out of Finished, so this can only enable the short-read AFTER the terminal
        // state was actually observed.
        if (status.SnapshotState == SnapshotState.Finished) {
            _finishedObserved = true;
        }
    }

    private async Task<ResultCode> ReadCode(CancellationToken cancellationToken) {
        byte[] buffer = await _service.ReceiveAsync(1, cancellationToken).ConfigureAwait(false);
        byte code = buffer[0];
        if (!Enum.IsDefined(typeof(ResultCode), code)) {
            _logger.LogWarning("New backup code found: {code}", code);
        }
        return (ResultCode) code;
    }

    private async Task<int> ReadInt32(CancellationToken cancellationToken) {
        byte[] buffer = await _service.ReceiveAsync(sizeof(int), cancellationToken).ConfigureAwait(false);
        return BinaryPrimitives.ReadInt32BigEndian(buffer);
    }

    /// <summary>
    /// Reads the information of the next file that the backup service will send.
    /// </summary>
    /// <returns>Returns the file information of the next file to download, or null if there are no more files to download.</returns>
    private async Task<BackupFile?> ReceiveBackupFile(CancellationToken cancellationToken) {
        string devicePath = await ReceiveFilename(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(devicePath)) {
            return null;
        }
        string backupPath = await ReceiveFilename(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(backupPath)) {
            _logger.LogWarning("Error reading backup file path.");
        }
        return new BackupFile(devicePath, backupPath, _rootPath);
    }

    /// <summary>
    /// Reads a filename from the backup service stream.
    /// </summary>>
    /// <returns>The filename read from the backup stream, or NULL if there are no more files.</returns>
    private async Task<string> ReceiveFilename(CancellationToken cancellationToken) {
        int len = await ReadInt32(cancellationToken).ConfigureAwait(false);
        if (len == 0) {
            // A zero length means no more files to receive.
            return string.Empty;
        }
        byte[] buffer = await _service.ReceiveAsync(len, cancellationToken).ConfigureAwait(false);
        return Encoding.UTF8.GetString(buffer);
    }

    /// <summary>
    /// Removes any pre-existing file at the given local path so the upcoming whole-file transfer 
    /// replaces it instead of potentially appending onto an expired file left by an interrupted 
    /// prior backup session.
    /// </summary>
    internal static void RemoveExpiredFile(string path) {
        if (!string.IsNullOrEmpty(path) && File.Exists(path)) {
            File.Delete(path);
        }
    }

    /// <summary>
    /// Manages the RemoveItems device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    /// <returns>The number of items removed.</returns>
    private async Task RemoveItems(ArrayNode message, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): a single DLMessageRemoveItems/RemoveFiles message owes exactly ONE
        // terminating DLMessageStatusResponse (as in libimobiledevice's mb2_handle_remove_files, which
        // removes every item then sends one status at the end). The prior fork shape sent one status
        // PER item and, worse, break-ed out of the loop on cancellation WITHOUT sending the final
        // response — leaving the device blocked forever (the silent wedge). Route the single
        // terminating response through the guarantee: the loop body honors cancellation (throws), and
        // DisposeAsync discharges an error response before the cancellation
        // propagates, so exactly one response is always sent.
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        ArrayNode removes = message[1].AsArrayNode();
        foreach (StringNode filename in removes.Cast<StringNode>()) {
            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrEmpty(filename.Value)) {
                _logger.LogWarning("Empty file to remove.");
            }
            else {
                await DeletePath(Path.Combine(_rootPath, filename.Value), cancellationToken).ConfigureAwait(false);
            }
        }

        await guard.SendTerminatingStatusAsync(0, string.Empty, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends the specified error report to the backup service.
    /// </summary>
    /// <param name="error">The error report to send.</param>
    public async Task SendError(DictionaryNode errorReport, CancellationToken cancellationToken) {
        byte[] errBytes = Encoding.UTF8.GetBytes(errorReport["DLFileErrorString"].AsStringNode().Value);
        List<byte> buffer = [
            (byte) ResultCode.LocalError, .. errBytes
        ];
        await SendPrefixed([.. buffer], buffer.Count, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends a filename to the backup service stream.
    /// </summary>
    /// <param name="filename">The filename to send.</param>
    private async Task SendPath(string filename, CancellationToken cancellationToken) {
        byte[] path = Encoding.UTF8.GetBytes(filename);
        await SendPrefixed(path, path.Length, cancellationToken).ConfigureAwait(false);
    }

    private static byte[] BigEndianBytes(int value) {
        byte[] bytes = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        return bytes;
    }

    private async Task SendPrefixed(byte[] data, int length, CancellationToken cancellationToken) {
        await _service.SendAsync(BigEndianBytes(length), cancellationToken).ConfigureAwait(false);
        await _service.SendAsync(data, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// #2199 (P2-5): send one file-data chunk as a length-prefixed frame WITHOUT the prior per-chunk
    /// allocation. The wire bytes are byte-identical to the old
    /// <c>SendPrefixed([FileData, ..payload], 1 + bytesRead)</c>: a 4-byte big-endian length of
    /// <c>1 + bytesRead</c>, then the single <see cref="ResultCode.FileData"/> code byte, then the
    /// <paramref name="bytesRead"/> payload bytes streamed directly from the rented <paramref name="chunk"/>
    /// (which may be larger than <paramref name="bytesRead"/>). Three writes, zero copy, no protocol change.
    /// </summary>
    private async Task SendFileDataChunkAsync(byte[] chunk, int bytesRead, CancellationToken cancellationToken) {
        await _service.SendAsync(BigEndianBytes(1 + bytesRead), cancellationToken).ConfigureAwait(false);
        await _service.SendAsync(FileDataCodeByte, cancellationToken).ConfigureAwait(false);
        await _service.SendAsync(chunk.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends a status report to the backup service.
    /// </summary>
    /// <param name="errorCode">The error code to send (as errno value).</param>
    /// <param name="errorMessage">The error message to send.</param>
    /// <param name="errorList">A PropertyNode with additional value(s).</param>
    private async Task SendStatusReport(int errorCode, string? errorMessage = null, PropertyNode? errorList = null, CancellationToken cancellationToken = default) {
        ArrayNode array = [
            new StringNode("DLMessageStatusResponse"),
            new IntegerNode(errorCode),
            !string.IsNullOrEmpty(errorMessage) ? new StringNode(errorMessage) : new StringNode("___EmptyParameterString___"),
            errorList ?? new DictionaryNode(),
        ];

        await _service.SendPlistAsync(array, PlistFormat.Binary, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Updates the progress as signaled by the backup service message.
    /// </summary>
    /// <param name="msg">The message received containing the progress information.</param>
    /// <param name="index">The index of the element in the array that contains the progress value.</param>
    private void UpdateProgressForMessage(RealNode progressNode) {
        if (progressNode.Value > 0.0) {
            Progress?.Invoke(this, new ProgressChangedEventArgs((int) progressNode.Value, BytesRead));
        }
    }

    /// <summary>
    /// Manages the UploadFiles device message.
    /// </summary>
    /// <param name="msg">The message received from the device.</param>
    /// <returns>The number of files processed.</returns>
    // Logs at Information deliberately: the Netimobiledevice category is floored at Warning unless
    // EnableDiagnosticLogging is on, so the LogDebug this replaced never once reached a log file —
    // which is why the value is still unobserved. Emitted only on the first observation and on each
    // change, so a many-batch backup adds a handful of lines, not one per message.
    internal void RecordDeclaredTotalSize(long declaredTotalSize) {
        DeclaredTotalSizeObservations++;

        bool isFirst = DeclaredTotalSizeObservations == 1;
        if (isFirst) {
            FirstDeclaredTotalSize = declaredTotalSize;
        }
        else if (declaredTotalSize != FirstDeclaredTotalSize) {
            DeclaredTotalSizeVaried = true;
        }

        bool changed = declaredTotalSize != MaxDeclaredTotalSize;
        if (declaredTotalSize > MaxDeclaredTotalSize) {
            MaxDeclaredTotalSize = declaredTotalSize;
        }

        if (isFirst || changed) {
            _logger.LogInformation(
                "[DECLARED-TOTAL] UploadFiles#{Observation} declared={Declared} first={First} max={Max} varied={Varied}",
                DeclaredTotalSizeObservations, declaredTotalSize, FirstDeclaredTotalSize, MaxDeclaredTotalSize, DeclaredTotalSizeVaried);
        }
    }

    private async Task UploadFiles(ArrayNode msg, CancellationToken cancellationToken) {
        // ScribeHold fork (#2181): the terminating DLMessageStatusResponse after the transfer loop is
        // what the device blocks on. Route it through the guarantee so a cancellation that trips while
        // receiving files still discharges exactly one terminating response (an error status
        // via DisposeAsync) before propagating — the device is never left blocking.
        await using IDeviceLinkResponseGuarantee guard = _responseGuarantees.Create();

        long backupTotalSize = (long) msg[3].AsIntegerNode().Value;
        if (backupTotalSize > 0) {
            RecordDeclaredTotalSize(backupTotalSize);
        }

        while (!cancellationToken.IsCancellationRequested) {
            BackupFile? backupFile = await ReceiveBackupFile(cancellationToken).ConfigureAwait(false);
            if (backupFile != null) {
                // Ensure the directory requested exists before writing to it.
                string? pathDir = Path.GetDirectoryName(backupFile.LocalPath);
                if (!string.IsNullOrWhiteSpace(pathDir) && !Directory.Exists(pathDir)) {
                    Directory.CreateDirectory(pathDir);
                }

                backupFile.ExpectedFileSize = backupTotalSize;
                _logger.LogDebug("Receiving file {BackupPath}", backupFile.BackupPath);
                BeforeReceivingFile?.Invoke(this, new BackupFileEventArgs(backupFile));

                int size = await ReadInt32(cancellationToken).ConfigureAwait(false);
                ResultCode code = await ReadCode(cancellationToken).ConfigureAwait(false);
                size -= sizeof(ResultCode);

                // ScribeHold fork: classify once per file (at first chunk). A discarded file is created
                // empty up front, as libimobiledevice does, then its chunks are drained unwritten.
                if (_fileStream is null && !_discarding) {
                    _discarding = ShouldDiscardFile?.Invoke(backupFile.DevicePath) ?? false;
                    if (_discarding) {
                        using (await FileLocks.RunAsync(() => File.Create(backupFile.LocalPath), cancellationToken).ConfigureAwait(false)) { }
                    }
                    else {
                        _fileStream = await FileLocks.RunAsync(() => {
                            RemoveExpiredFile(backupFile.LocalPath);
                            return File.OpenWrite(backupFile.LocalPath);
                        }, cancellationToken).ConfigureAwait(false);
                        _fileStream.Seek(0, SeekOrigin.End);
                    }
                }
                else if (_fileStream is not null) {
                    _fileStream.Seek(0, SeekOrigin.End);
                }

                while (size > 0 && code == ResultCode.FileData) {
                    // ScribeHold fork: time the transfer receive and disk write separately so the
                    // caller can diagnose whether the backup is transfer-bound or disk-bound. We
                    // measure only the buffer-sized chunk transfers here (the dominant path);
                    // metadata ReadInt32/ReadCode calls are excluded as they are negligible.
                    long rxStart = Stopwatch.GetTimestamp();
                    byte[] buffer = await _service.ReceiveAsync(size, cancellationToken).ConfigureAwait(false);
                    long rxElapsed = Stopwatch.GetTimestamp() - rxStart;
                    Interlocked.Add(ref _rxBytes, buffer.Length);
                    Interlocked.Add(ref _rxTicks, rxElapsed);

                    if (!_discarding) {
                        long wxStart = Stopwatch.GetTimestamp();
                        await _fileStream!.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
                        long wxElapsed = Stopwatch.GetTimestamp() - wxStart;
                        Interlocked.Add(ref _wxBytes, buffer.Length);
                        Interlocked.Add(ref _wxTicks, wxElapsed);
                    }

                    backupFile.FileSize += buffer.Length;
                    OnFileReceiving(backupFile, buffer);

                    size = await ReadInt32(cancellationToken).ConfigureAwait(false);
                    code = await ReadCode(cancellationToken).ConfigureAwait(false);
                    size -= sizeof(ResultCode);
                }

                if (code == ResultCode.RemoteError) {
                    byte[] msgBuffer = await _service.ReceiveAsync(size, cancellationToken).ConfigureAwait(false);
                    string errorMessage = Encoding.UTF8.GetString(msgBuffer);

                    _logger.LogWarning("Failed to fully upload {localPath}. Device file name {devicePath}. Reason: {errorMessage}", backupFile.LocalPath, backupFile.DevicePath, errorMessage);
                    OnFileTransferError(backupFile, $"{code}: {errorMessage} [ExpectedSize: {backupFile.ExpectedFileSize}, ActualReceived: {backupFile.FileSize} ]");
                    _discarding = false;

                    continue;
                }

                if (code != ResultCode.Success) {
                    CloseFileStream();
                    _discarding = false;
                    throw new DeviceLinkException($"Unexpected code {code} (size {size}) while receiving {backupFile.DevicePath}");
                }

                _discarding = false;
                OnFileReceived(backupFile);
            }
            else if (_service.IsConnected) {
                break;
            }
            else {
                throw new DeviceDisconnectedException();
            }
        }

        await guard.SendTerminatingStatusAsync(0, null, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// ScribeHold fork: returns cumulative receive/write throughput counters and resets them to
    /// zero. Intended for diagnostic logging at the end of a backup session to determine whether
    /// transfer time is dominated by the transfer receive or the disk write.
    /// </summary>
    public (long rxBytes, TimeSpan rxTime, long wxBytes, TimeSpan wxTime) GetAndResetThroughputStats() {
        long rxBytes = Interlocked.Exchange(ref _rxBytes, 0);
        long rxTicks = Interlocked.Exchange(ref _rxTicks, 0);
        long wxBytes = Interlocked.Exchange(ref _wxBytes, 0);
        long wxTicks = Interlocked.Exchange(ref _wxTicks, 0);
        var rxTime = TimeSpan.FromSeconds((double) rxTicks / Stopwatch.Frequency);
        var wxTime = TimeSpan.FromSeconds((double) wxTicks / Stopwatch.Frequency);
        return (rxBytes, rxTime, wxBytes, wxTime);
    }

    public void Dispose() {
        // #2197 (P0-C): wrap Disconnect in try/finally so _service.Close() ALWAYS runs even if the
        // DLMessageDisconnect send throws (previously a throwing Disconnect skipped Close and leaked the
        // socket). The socket close is the deterministic FIN and must be unreachable-proof.
        try {
            Disconnect();
        }
        finally {
            CloseAndDisposeCore();
        }
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-C): dispose WITHOUT sending DLMessageDisconnect — the quiet-abandon
    /// path. When we are unwinding on a drop-class the host will RESUME, sending Disconnect tells the busy
    /// device to tear down the very session we are about to resume; we must only close the socket
    /// (deterministic FIN) so backupd keeps holding the in-progress snapshot. The socket close and CTS
    /// dispose always run.
    /// </summary>
    public void DisposeQuietly() {
        CloseAndDisposeCore();
    }

    private void CloseAndDisposeCore() {
        try {
            _service.Close();
        }
        finally {
            _internalCancellationTokenSource.Dispose();
            GC.SuppressFinalize(this);
            CloseFileStream();
        }
    }

    public async Task<ResultCode> DlLoop(CancellationToken cancellationToken = default) {
        Started?.Invoke(this, new BackupStartedEventArgs(_iosVersion));
        FailedFiles.Clear();
        // ScribeHold fork (#2081): reset the Finished latch per loop so a reused service instance never
        // carries a prior session's terminal state into a new backup.
        _finishedObserved = false;
        // ScribeHold fork (#2193): reset the real-transfer latch per loop for the same reason — a resumed
        // session starts back in the Preparing window (generous bound) until it re-observes real transfer.
        _realTransferStarted = false;

        _internalCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        // ScribeHold fork (#2197, P0-E): per-exchange sequence counter for the DlLoop trace so a live run
        // is diagnosable in a single pass — each read is logged with seq#, command, elapsed and bytes.
        long dlLoopSeq = 0;
        // ScribeHold fork (#2198, P1-2): consecutive-empty-message counter. On a peer FIN every read
        // RETURNS (0 bytes → empty message) so no read bound or inter-message CTS can ever fire — the
        // loop previously spun log/delay-100ms forever. A second consecutive empty message, or a single
        // empty message with the socket probing dead (EOF/RST), raises the same classifiable
        // transport-drop signal as the inter-message bound so it feeds reconnect-and-resume.
        int consecutiveEmptyMessages = 0;
        while (!cancellationToken.IsCancellationRequested) {
            ArrayNode message;
            long readStartTicks = Stopwatch.GetTimestamp();
            if (_finishedObserved) {
                // ScribeHold fork (#2081): once SnapshotState=Finished has been observed, bound the next
                // read to a short timeout instead of the long SERVICE_READ_TIMEOUT_MS block. If the device
                // sends its terminating DLMessageProcessMessage it arrives well inside the bound and is
                // handled normally by the switch below; if the device instead holds the connection open
                // after finishing (no FIN, no final message — the desync this fixes), the short read times
                // out / returns empty and we complete gracefully as success. Finished is terminal, so this
                // can never prematurely complete a still-transferring backup.
                (message, bool finishedTimedOut) =
                    await ReceiveFinalMessageAfterFinished(_internalCancellationTokenSource.Token).ConfigureAwait(false);
                if (ShouldCompleteAfterFinished(finishedTimedOut, message.Count)) {
                    _logger.LogInformation(
                        "Backup reported SnapshotState=Finished and the connection was held open with no terminating message; completing gracefully (#2081)");
                    Completed?.Invoke(this, new BackupResultEventArgs(FailedFiles, false, false));
                    return ResultCode.Success;
                }
            }
            else {
                // ScribeHold fork (#2181/#2197): on USB, bound the wait for the next inter-message read to
                // a tight silence bound (seconds) instead of only the coarse ~10-minute
                // SERVICE_READ_TIMEOUT_MS. A device going silent BETWEEN messages then trips a bounded,
                // classifiable transport-drop signal (DeviceLinkInterMessageTimeoutException) that FEEDS
                // reconnect-and-resume, rather than wedging until the long read finally times out. WiFi
                // keeps its loose behavior (the bound is applied only on USB).
                //
                // #2197 (P0-B) / #2200 (P0): a silence-bound trip is PROBED, not obeyed blindly, in BOTH
                // phases. Pre-first-file (Preparing) a healthy multi-minute on-device manifest diff must
                // not be torn down; post-first-file (in-transfer/finalizing) a healthy device quietly
                // committing a large snapshot near 99% must not be torn down either (the #2200 bug — a 30s
                // gap killed a session seconds from completion). When the phase-appropriate bound trips
                // and the transport probes HEALTHY we keep waiting under the phase-appropriate hard cap
                // (Preparing hard cap pre-first-file, in-transfer hard cap after); we tear down only on
                // transport evidence (probe says dead) or hard-cap exhaustion.
                message = await ReceiveMessageWithSilenceProbeAsync(_internalCancellationTokenSource.Token).ConfigureAwait(false);
                if (message.Count == 0) {
                    // ScribeHold fork (#2198, P1-2): an empty message is a 0-byte length-prefix read — the
                    // signature of a peer FIN. Because the read RETURNED, no timeout can ever fire, so the
                    // old log/delay/continue shape spun forever. A second consecutive empty message, or a
                    // single one with the socket probing dead, is transport evidence: surface the bounded
                    // transport-drop signal so the coordinator reconnects-and-resumes.
                    consecutiveEmptyMessages++;
                    bool transportDead = !_service.IsTransportHealthy();
                    if (ShouldTreatEmptyMessagesAsTransportDrop(consecutiveEmptyMessages, transportDead)) {
                        _logger.LogWarning(
                            "Received {Count} consecutive empty DeviceLink message(s) (transportDead={TransportDead}) — peer FIN/EOF; surfacing a bounded transport-drop signal for reconnect-and-resume (#2198 P1-2)",
                            consecutiveEmptyMessages, transportDead);
                        throw new DeviceLinkInterMessageTimeoutException(
                            $"Device link peer closed the connection (consecutive empty messages: {consecutiveEmptyMessages}, transportDead: {transportDead}) — classifying as a transport drop",
                            _usbInterMessageSilenceBound);
                    }
                    _logger.LogWarning("Received array node with no elements");
                    await Task.Delay(100, cancellationToken).ConfigureAwait(false);
                    continue;
                }
                consecutiveEmptyMessages = 0;
            }

            string command = message[0].AsStringNode().Value;
            _logger.LogDebug("Command recieved: {command}", command);

            // ScribeHold fork (#2197, P0-E): one Info line per DlLoop exchange — seq#, command, response
            // status code (when the message carries one), element count and elapsed ms. Observed max
            // ~8 msg/s, so the volume is fine and a live wedge is diagnosable in a single run.
            double dlLoopElapsedMs = Stopwatch.GetElapsedTime(readStartTicks).TotalMilliseconds;
            long dlLoopStatus = ExtractStatusCode(command, message);
            _logger.LogInformation(
                "DlLoop exchange #{Seq}: command={Command} status={Status} elements={Count} elapsedMs={ElapsedMs:0.#}",
                ++dlLoopSeq, command, dlLoopStatus, message.Count, dlLoopElapsedMs);
            OnPreTransferRequest(DescribePlist(message));

            // #2199 (P2-3): future-iOS resilience. An unknown command (a new/renamed DeviceLink message a
            // future iOS introduces) must NOT kill the whole backup. The old code fell into the default
            // switch arm, dereferenced message[3] unguarded (a short message → IndexOutOfRange) and then
            // indexed DeviceLinkHandlers[command] (unknown key → KeyNotFoundException) — both generic-fatal.
            // Now: resolve the handler with TryGetValue FIRST; on a miss, WARN + send an unsupported-
            // operation error status through the guarantee (exactly-once, so the device is never left
            // blocking) and continue the loop, exactly as libimobiledevice replies to unhandled types.
            //
            // ProcessMessage is the ONE known command handled entirely by the switch below (it detects a
            // device-side error and completes/returns the backup) and is deliberately NOT a DeviceLinkHandlers
            // key — the old code never indexed the dictionary for it because the switch case returns first.
            // It must therefore be treated as KNOWN here, or every backup's terminal completion message would
            // be misclassified as unsupported and the loop would never return Success. Recognize it explicitly.
            bool commandHasHandler = DeviceLinkHandlers.TryGetValue(command, out Func<ArrayNode, CancellationToken, Task>? handler);
            if (IsUnsupportedDeviceLinkCommand(command, commandHasHandler)) {
                _logger.LogWarning(
                    "DlLoop received an unsupported command '{Command}' ({Count} elements) — replying with an unsupported-operation error status and continuing (future-iOS resilience) (#2199 P2-3)",
                    command, message.Count);
                await using IDeviceLinkResponseGuarantee unsupportedGuard = _responseGuarantees.Create();
                await unsupportedGuard.SendTerminatingStatusAsync(
                    OPERATION_NOT_SUPPORTED_ERROR, $"Unsupported operation: {command}", null, _internalCancellationTokenSource.Token).ConfigureAwait(false);
                continue;
            }

            switch (command) {
                case DeviceLinkMessage.ProcessMessage: {
                    ulong deviceErrorCode = message[1].AsDictionaryNode()["ErrorCode"].AsIntegerNode().Value;
                    if (deviceErrorCode != (ulong) ResultCode.Success) {
                        throw new DeviceLinkException($"Device link error: {PropertyList.SaveAsString(message[1], PlistFormat.Xml)}") {
                            DeviceErrorCode = deviceErrorCode
                        };
                    }
                    Completed?.Invoke(this, new BackupResultEventArgs(FailedFiles, false, false));
                    return ResultCode.Success;
                }

                case DeviceLinkMessage.UploadFiles: {
                    UpdateProgressForMessage(message[2].AsRealNode());
                    break;
                }

                case DeviceLinkMessage.GetFreeDiskSpace: {
                    // We don't do anything specific for this, so just skip
                    break;
                }

                default: {
                    if (message.Count > 3) {
                        UpdateProgressForMessage(message[3].AsRealNode());
                    }
                    break;
                }
            }

            // #2199 (P2-3): the only command that reaches here with a null handler is ProcessMessage, whose
            // switch case above always returns/throws first — every other command that passes the miss-guard
            // has a non-null DeviceLinkHandlers entry. The null-forgiving is safe by that control flow.
            await handler!(message, _internalCancellationTokenSource.Token).ConfigureAwait(false);
        }
        return ResultCode.Skipped;
    }

    public async Task<ArrayNode> ReceiveMessage(CancellationToken cancellationToken) {
        try {
            PropertyNode? message = await _service.ReceivePlistAsync(cancellationToken).ConfigureAwait(false);
            return message?.AsArrayNode() ?? [];
        }
        catch (EndOfStreamException) {
            // The #2081 Finished completion and #2198 P1-2 drop classification key on [] at peer FIN.
            return [];
        }
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-D): read a pre-DlLoop version-exchange message with the USB version-
    /// exchange bound applied. Used for the DLMessageVersionExchange read, the DLMessageDeviceReady read
    /// and the mb2 <c>Hello</c> response read — the three reads that, before this bound existed, went
    /// straight to the coarse ~10-minute stream read on a RESUMED session and let a busy-but-silent
    /// <c>backupd</c> dead-end the resume as fatal. On USB, if the device stays silent longer than
    /// <see cref="_usbVersionExchangeBound"/> this raises a
    /// <see cref="DeviceLinkVersionExchangeTimeoutException"/> (a bounded, classifiable transport-drop
    /// signal that FEEDS reconnect-and-resume) in seconds. On WiFi (or a non-positive bound) it defers to
    /// the plain <see cref="ReceiveMessage"/> with no added bound. A caller cancellation is always
    /// propagated, never reclassified.
    /// </summary>
    public Task<ArrayNode> ReceiveVersionExchangeMessage(CancellationToken cancellationToken) {
        return ReceiveWithVersionExchangeBoundAsync(
            IsUsbTransport, _usbVersionExchangeBound, ReceiveMessage, _logger, cancellationToken);
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-D): the transport-aware version-exchange bounded read, static with the
    /// read function injected so the TIMING behavior is unit-testable without a live socket. Mirrors
    /// <see cref="ReceiveWithInterMessageBoundAsync"/>: when the bound does not apply (WiFi, or a
    /// non-positive bound) it defers to <paramref name="read"/> with no added bound; when it applies (USB,
    /// positive bound) it raises a bounded <see cref="DeviceLinkVersionExchangeTimeoutException"/> if the
    /// bound elapses before a message arrives and the caller did NOT request cancellation. A genuine
    /// caller cancellation is always propagated as-is.
    /// </summary>
    internal static async Task<ArrayNode> ReceiveWithVersionExchangeBoundAsync(
        bool isUsbTransport,
        TimeSpan bound,
        Func<CancellationToken, Task<ArrayNode>> read,
        ILogger logger,
        CancellationToken cancellationToken) {
        if (!ShouldApplyInterMessageBound(isUsbTransport, bound)) {
            return await read(cancellationToken).ConfigureAwait(false);
        }

        using CancellationTokenSource versionExchangeCts = new CancellationTokenSource(bound);
        using CancellationTokenSource linkedCts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, versionExchangeCts.Token);
        try {
            return await read(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (versionExchangeCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested) {
            // The USB version-exchange bound elapsed (not a caller cancellation): a busy-but-silent
            // backupd (typically a resumed session) never answered. Surface the bounded transport-drop
            // signal so the coordinator can reconnect-and-resume rather than wait out the long read.
            logger.LogWarning(
                "USB version-exchange bound ({BoundSec}s) tripped waiting on a device reply; surfacing a bounded transport-drop signal for reconnect-and-resume (#2197 P0-D)",
                bound.TotalSeconds);
            throw new DeviceLinkVersionExchangeTimeoutException(bound);
        }
    }

    /// <summary>
    /// ScribeHold fork (#2181): read the next inter-message DeviceLink message, applying the USB-tight
    /// inter-message silence bound. On USB, if the device stays silent between messages longer than
    /// <see cref="_usbInterMessageSilenceBound"/>, this raises a
    /// <see cref="DeviceLinkInterMessageTimeoutException"/> — a bounded, classifiable transport-drop
    /// signal that FEEDS reconnect-and-resume — in seconds, instead of blocking on the coarse
    /// ~10-minute stream read. On WiFi (or when the bound is non-positive) it defers to the plain
    /// <see cref="ReceiveMessage"/> path with no added bound, preserving loose WiFi loop timing. A
    /// genuine caller-requested cancellation is always propagated, never reclassified as an
    /// inter-message timeout.
    /// </summary>
    private Task<ArrayNode> ReceiveMessageWithInterMessageBound(CancellationToken cancellationToken) {
        // #2193: pre-first-file (Preparing) uses the generous bound so a healthy multi-minute manifest
        // diff finishes uninterrupted; once real transfer has started, the tight in-transfer bound governs.
        TimeSpan bound = SelectInterMessageBound(
            _realTransferStarted, _usbPreparingSilenceBound, _usbInterMessageSilenceBound);
        return ReceiveWithInterMessageBoundAsync(
            IsUsbTransport, bound, ReceiveMessage, _logger, cancellationToken);
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-B / #2200, P0): read the next DlLoop message with the phase-appropriate
    /// inter-message silence bound, PROBING rather than tearing down blindly on a trip — in BOTH phases.
    /// When the bound trips we run a passive transport health check — the socket-level poll plus the
    /// optional host-supplied <see cref="PresenceProbe"/>. If the transport is HEALTHY the device is still
    /// working (building its on-device manifest diff in <c>Preparing</c>, or committing a large snapshot
    /// in the in-transfer/finalizing tail), so we log Info and KEEP WAITING, re-entering the bounded read,
    /// until the TOTAL continuous silence exceeds the phase-appropriate hard cap — the generous Preparing
    /// hard cap (<see cref="_usbPreparingHardCap"/>) pre-first-file, or the in-transfer hard cap
    /// (<see cref="_usbInTransferHardCap"/>) after real transfer has started. We tear down (rethrow the
    /// bounded transport-drop signal) ONLY on transport evidence (probe says dead) or hard-cap exhaustion.
    /// TCP keepalive remains the true dead-peer detector; this adds a device-still-working tolerance on top.
    ///
    /// <para>#2200: before this, the in-transfer trip rethrew immediately — a 30s gap during the healthy
    /// finalizing/commit tail (device quietly committing a 1.9 GB snapshot near 99%) cancelled the backup
    /// token, aborted an in-flight write into a self-inflicted 10053, and killed a session seconds from
    /// completion. Probing in-transfer too closes that second manufactured-drop window (the Preparing
    /// window was closed by #2197). WiFi never applies the bound, so this whole path is USB-only.</para>
    /// </summary>
    private async Task<ArrayNode> ReceiveMessageWithSilenceProbeAsync(CancellationToken cancellationToken) {
        // The total continuous silence measured across probe iterations (the hard cap bounds this, not a
        // single probe interval). Started at the first trip and never reset while we keep waiting.
        long silenceStartTicks = 0;
        while (true) {
            try {
                return await ReceiveMessageWithInterMessageBound(cancellationToken).ConfigureAwait(false);
            }
            catch (DeviceLinkInterMessageTimeoutException interMessageTimeout) {
                // Only PROBE on USB — a WiFi path never applies the bound and must surface the signal
                // immediately (unchanged behavior). _realTransferStarted may latch between reads, so
                // re-read it here and select the phase-appropriate hard cap precisely at this trip.
                if (!IsUsbTransport) {
                    throw;
                }

                bool inTransfer = _realTransferStarted;
                TimeSpan hardCap = SelectSilenceHardCap(inTransfer, _usbPreparingHardCap, _usbInTransferHardCap);
                string phase = inTransfer ? "in-transfer (device committing snapshot)" : "preparing (device diffing)";

                if (silenceStartTicks == 0) {
                    silenceStartTicks = Stopwatch.GetTimestamp();
                }
                TimeSpan totalSilence = Stopwatch.GetElapsedTime(silenceStartTicks) + interMessageTimeout.Bound;

                bool transportHealthy = await IsPreparingTransportHealthyAsync(cancellationToken).ConfigureAwait(false);
                if (ShouldContinueSilenceWait(transportHealthy, totalSilence, hardCap)) {
                    _logger.LogInformation(
                        "Still {Phase}, transport healthy — continuing to wait (#2197 P0-B / #2200 P0). " +
                        "totalSilence={SilenceSec:0.#}s hardCap={HardCapSec:0.#}s",
                        phase, totalSilence.TotalSeconds, hardCap.TotalSeconds);
                    continue;
                }

                // Tear down: either the transport probe reported a dead peer, or the hard cap is exhausted.
                if (!transportHealthy) {
                    _logger.LogWarning(
                        "Silence bound tripped while {Phase} and the transport probed DEAD — surfacing the bounded " +
                        "transport-drop signal for reconnect-and-resume (#2197 P0-B / #2200 P0). totalSilence={SilenceSec:0.#}s",
                        phase, totalSilence.TotalSeconds);
                }
                else {
                    _logger.LogWarning(
                        "Silence hard cap exhausted ({HardCapSec:0.#}s) while {Phase} and the transport still probed healthy — " +
                        "surfacing the bounded transport-drop signal for reconnect-and-resume (#2197 P0-B / #2200 P0). " +
                        "totalSilence={SilenceSec:0.#}s",
                        hardCap.TotalSeconds, phase, totalSilence.TotalSeconds);
                }
                throw;
            }
        }
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-B / #2200, P0): the pure decision for whether the DlLoop keeps waiting
    /// on a silence-bound trip. Keep waiting only when the transport is healthy AND the total continuous
    /// silence is still within the (phase-appropriate) hard cap. A dead transport, or an exhausted hard
    /// cap, both stop the wait so the bounded transport-drop signal surfaces. Pure + internal so the fork
    /// regression test exercises the boundary without a live socket or clock.
    /// </summary>
    internal static bool ShouldContinueSilenceWait(bool transportHealthy, TimeSpan totalSilence, TimeSpan hardCap) {
        return transportHealthy && totalSilence < hardCap;
    }

    /// <summary>
    /// ScribeHold fork (#2200, P0): the pure phase-selection for which HARD CAP bounds the probe-and-wait
    /// loop. Before real transfer (<paramref name="realTransferStarted"/> == false) a healthy device is
    /// in the <c>Preparing</c> window (multi-minute on-device manifest diff), so the generous
    /// <paramref name="preparingHardCap"/> applies. After real transfer has started a healthy device may
    /// still be quietly committing a large snapshot (the finalizing/commit tail near 99%), so the
    /// <paramref name="inTransferHardCap"/> applies. Mirrors <see cref="SelectInterMessageBound"/> (which
    /// selects the per-trip bound); this selects the total-continuous-silence cap for the same phase.
    /// Pure + internal so the fork regression test exercises the boundary without a live socket or clock.
    /// </summary>
    internal static TimeSpan SelectSilenceHardCap(bool realTransferStarted, TimeSpan preparingHardCap, TimeSpan inTransferHardCap) {
        return realTransferStarted ? inTransferHardCap : preparingHardCap;
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-B): the composite Preparing-phase transport health check — the passive
    /// socket-level probe AND (when the host has wired one) the optional <see cref="PresenceProbe"/>. The
    /// device is considered present only when BOTH agree it is alive; a socket-dead or presence-gone
    /// verdict means tear down. When no presence probe is supplied the socket probe alone decides. The
    /// presence probe is best-effort: if it throws, we treat presence as UNKNOWN and defer to the socket
    /// probe rather than letting a probe error fail the backup.
    /// </summary>
    private async Task<bool> IsPreparingTransportHealthyAsync(CancellationToken cancellationToken) {
        bool socketHealthy = _service.IsTransportHealthy();
        if (!socketHealthy) {
            return false;
        }

        DevicePresenceProbe? probe = PresenceProbe;
        if (probe == null) {
            return true;
        }
        try {
            return await probe(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) {
            throw;
        }
        catch (Exception ex) {
            // A presence-probe error must not fail the backup — defer to the socket probe (healthy here).
            _logger.LogWarning(ex, "Preparing presence probe threw; deferring to the socket probe (healthy) (#2197 P0-B)");
            return true;
        }
    }

    /// <summary>
    /// ScribeHold fork (#2193): the pure phase-selection for which silence bound the DlLoop applies to
    /// the next inter-message read. Before the first real backup-file transfer
    /// (<paramref name="realTransferStarted"/> == false) the device is in the <c>Preparing</c> window —
    /// building its on-device manifest diff — and is legitimately silent for MINUTES, so the generous
    /// <paramref name="preparingBound"/> applies. Once real transfer has begun a between-message gap is
    /// genuinely anomalous, so the tight <paramref name="inTransferBound"/> applies and a wedge is caught
    /// in seconds. Pure + internal so the fork regression test exercises the boundary without a live
    /// socket or clock.
    /// </summary>
    internal static TimeSpan SelectInterMessageBound(bool realTransferStarted, TimeSpan preparingBound, TimeSpan inTransferBound) {
        return realTransferStarted ? inTransferBound : preparingBound;
    }

    /// <summary>
    /// ScribeHold fork (#2181): the transport-aware inter-message bounded read, static with the read
    /// function injected so the TIMING behavior is unit-testable without a live socket. When the bound
    /// does not apply (WiFi, or a non-positive bound), it defers to <paramref name="read"/> with no
    /// added bound (loose WiFi loop timing preserved). When it applies (USB, positive bound), it bounds
    /// the wait: if the bound elapses before a message arrives — and the caller did NOT request
    /// cancellation — it raises a bounded <see cref="DeviceLinkInterMessageTimeoutException"/> in
    /// seconds (feeding reconnect-and-resume) instead of blocking on the coarse ~10-minute stream read.
    /// A genuine caller cancellation is always propagated as-is, never reclassified.
    /// </summary>
    internal static async Task<ArrayNode> ReceiveWithInterMessageBoundAsync(
        bool isUsbTransport,
        TimeSpan bound,
        Func<CancellationToken, Task<ArrayNode>> read,
        ILogger logger,
        CancellationToken cancellationToken) {
        if (!ShouldApplyInterMessageBound(isUsbTransport, bound)) {
            return await read(cancellationToken).ConfigureAwait(false);
        }

        using CancellationTokenSource interMessageCts = new CancellationTokenSource(bound);
        using CancellationTokenSource linkedCts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, interMessageCts.Token);
        try {
            return await read(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (interMessageCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested) {
            // The USB inter-message bound elapsed (not a caller cancellation): the device went silent
            // between messages. Surface the bounded transport-drop signal so the coordinator can
            // reconnect-and-resume rather than wait out the long read.
            logger.LogWarning(
                "USB inter-message silence bound ({BoundSec}s) tripped between DeviceLink messages; surfacing a bounded transport-drop signal for reconnect-and-resume (#2181)",
                bound.TotalSeconds);
            throw new DeviceLinkInterMessageTimeoutException(bound);
        }
    }

    /// <summary>
    /// ScribeHold fork (#2181): the pure decision for whether the USB inter-message silence bound
    /// applies — true only on USB transport with a positive bound. WiFi (loose) and a non-positive
    /// (disabled) bound both return false so the plain read path with no added bound is used. Pure +
    /// internal so the fork regression test exercises the transport/bound gating without a live socket.
    /// </summary>
    internal static bool ShouldApplyInterMessageBound(bool isUsbTransport, TimeSpan bound) {
        return isUsbTransport && bound > TimeSpan.Zero;
    }

    /// <summary>
    /// ScribeHold fork (#2198, P1-2): the pure decision for whether the DlLoop treats empty messages as
    /// a transport drop instead of spinning. TRUE on the SECOND consecutive empty message (a peer FIN
    /// makes every read return 0 bytes instantly, so a repeat is deterministic evidence, not a fluke),
    /// or on the FIRST when the socket probe already reports the peer dead (EOF/RST). A single empty
    /// message on a healthy transport is tolerated (the historical benign shape) — the counter resets on
    /// any non-empty message. Pure + internal so the fork regression test exercises the boundary without
    /// a live socket.
    /// </summary>
    internal static bool ShouldTreatEmptyMessagesAsTransportDrop(int consecutiveEmptyMessages, bool transportDead) {
        return consecutiveEmptyMessages >= 2 || (consecutiveEmptyMessages >= 1 && transportDead);
    }

    /// <summary>
    /// ScribeHold fork (#2197, P0-E): extract the response status code carried by a DlLoop message for
    /// the per-exchange trace. Only DLMessageProcessMessage carries an <c>ErrorCode</c> dictionary entry;
    /// every other command has no status field, so <see cref="long.MinValue"/> is returned as a sentinel
    /// ("n/a"). Best-effort and exception-safe — a diagnostic trace must never throw into the loop. Pure +
    /// internal so the fork regression test can exercise it without a live socket.
    /// </summary>
    internal static long ExtractStatusCode(string command, ArrayNode message) {
        const long noStatus = long.MinValue;
        if (command != DeviceLinkMessage.ProcessMessage || message.Count < 2) {
            return noStatus;
        }
        try {
            DictionaryNode body = message[1].AsDictionaryNode();
            if (body.TryGetValue("ErrorCode", out PropertyNode? errorCode)) {
                return (long) errorCode.AsIntegerNode().Value;
            }
        }
        catch (Exception) {
            // A malformed body must not break the trace — fall through to the sentinel.
        }
        return noStatus;
    }

    /// <summary>
    /// ScribeHold fork (#2081): the pure decision for the post-Finished read — complete the backup
    /// gracefully as success when the short final read either timed out (<paramref name="finishedTimedOut"/>)
    /// or returned an empty message (<paramref name="messageCount"/> == 0). Both mean the device reported
    /// the terminal Finished state and then sent nothing more on the held-open connection. A non-empty
    /// message (<paramref name="messageCount"/> &gt; 0) within the bound is a real terminating message and
    /// is handled by the normal switch instead. Pure + internal so the fork regression test exercises the
    /// exact branch logic without a live socket.
    /// </summary>
    internal static bool ShouldCompleteAfterFinished(bool finishedTimedOut, int messageCount) {
        return finishedTimedOut || messageCount == 0;
    }

    /// <summary>
    /// ScribeHold fork (#2199 P2-3): the pure decision for the DlLoop dispatch guard — a command is
    /// UNSUPPORTED (reply with an unsupported-operation status and continue, rather than dispatch) iff it
    /// has no <c>DeviceLinkHandlers</c> entry AND is not <see cref="DeviceLinkMessage.ProcessMessage"/>.
    /// ProcessMessage is the ONE known command deliberately absent from the handler dictionary — it is
    /// handled entirely by the DlLoop switch (it detects a device-side error and completes the backup with
    /// Success), so it must be treated as KNOWN here even though it has no handler. Without this exception a
    /// backup's terminal completion message would be misclassified as unsupported and the loop would never
    /// return Success. Pure + internal so the regression is pinned without a live socket.
    /// </summary>
    internal static bool IsUnsupportedDeviceLinkCommand(string command, bool hasHandler) {
        return !hasHandler && command != DeviceLinkMessage.ProcessMessage;
    }

    /// <summary>
    /// ScribeHold fork (#2081): the post-Finished final read. Reads the next DeviceLink message with a
    /// short <see cref="FINISHED_FINAL_READ_TIMEOUT_MS"/> bound rather than the long
    /// <see cref="SERVICE_READ_TIMEOUT_MS"/> stream block, so a device that has already reported the
    /// terminal Finished state but holds the connection open (no FIN, no terminating message) releases
    /// the loop in ~5 s instead of blocking ~10 min and then failing.
    /// </summary>
    /// <param name="cancellationToken">The loop's (internal-linked) cancellation token.</param>
    /// <returns>
    /// The received message and a flag: <c>finishedTimedOut == true</c> when the short bound elapsed
    /// (or the stream itself surfaced a timeout / a 0-byte FIN with no plist) — i.e. the device finished
    /// but sent nothing more, so the loop should complete gracefully. When a real message arrives within
    /// the bound the flag is <c>false</c> and the message is handled normally (e.g. the terminating
    /// DLMessageProcessMessage). A genuine caller-requested cancellation is rethrown, never swallowed.
    /// </returns>
    private async Task<(ArrayNode message, bool finishedTimedOut)> ReceiveFinalMessageAfterFinished(CancellationToken cancellationToken) {
        using CancellationTokenSource finalReadTimeoutCts = new CancellationTokenSource(FINISHED_FINAL_READ_TIMEOUT_MS);
        using CancellationTokenSource linkedCts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, finalReadTimeoutCts.Token);
        try {
            ArrayNode message = await ReceiveMessage(linkedCts.Token).ConfigureAwait(false);
            return (message, false);
        }
        catch (OperationCanceledException) when (finalReadTimeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested) {
            // Short bound elapsed: the device finished but sent nothing more on the held-open connection.
            return ([], true);
        }
        catch (TimeoutException) {
            // The underlying ServiceConnection stream read timed out (the device finished and went silent
            // without closing) — same conclusion as the short bound elapsing.
            return ([], true);
        }
    }

    public async Task SendProcessMessage(PropertyNode message, CancellationToken cancellationToken) {
        await _service.SendPlistAsync(
            new ArrayNode() {
                new StringNode("DLMessageProcessMessage"),
                message
            },
            PlistFormat.Binary,
            cancellationToken
        ).ConfigureAwait(false);
    }

    /// <summary>
    /// Performs the DLMessageVersionExchange with the connected device. 
    /// This should be the first operation to be executed by an implemented
    /// device link service client.
    /// </summary>
    /// <param name="versionMajor">The major version number to check.</param>
    /// <param name="versionMinor">The minor version number to check.</param>
    public async Task VersionExchange(ulong versionMajor, ulong versionMinor, CancellationToken cancellationToken) {
        // ScribeHold fork (#2068): this is the exact step where the "empty-reply-FIN" wedge bites.
        // Trace each sub-step with elapsed-ms timing (Debug-gated, free when off) so a live failure
        // self-explains: FIN-before-reply vs partial vs malformed plist, and WHERE the ~1s wedge
        // diverges from a healthy ~fast handshake.
        bool diag = _logger.IsEnabled(LogLevel.Debug);
        Stopwatch stopwatch = diag ? Stopwatch.StartNew() : new Stopwatch();

        // ScribeHold fork (#2077): arm the service-channel plaintext dump for the version-exchange
        // window ONLY. While armed, a 0-byte/short read on the mb2 channel (the FIN point) dumps the
        // decrypted partial bytes + classifies close_notify-vs-RST. We disarm in the finally below the
        // moment version exchange ends, BEFORE the transfer phase carries user content on the same SSL
        // stream. We also log the host's DLVersionExchange offer (the supported version the host WOULD
        // send in DLVersionsOk) so a USB-vs-WiFi diff can compare what each transport offers (AC4).
        _service.BeginVersionExchangeWindow();
        if (diag) {
            _logger.LogDebug(
                "DeviceLink VersionExchange: host DLVersionExchange offer (would send DLVersionsOk {Major}.{Minor}); hostBytesSentBeforeFirstRead={HostBytesSent}",
                versionMajor, versionMinor, _service.HostBytesSent);
        }
        try {
            await VersionExchangeCore(versionMajor, versionMinor, diag, stopwatch, cancellationToken).ConfigureAwait(false);
        }
        finally {
            // ScribeHold fork (#2077): close the dump window — the transfer phase that follows carries
            // user message content and must never be dumped.
            _service.EndVersionExchangeWindow();
        }
    }

    /// <summary>
    /// ScribeHold fork (#2077): the body of <see cref="VersionExchange"/>, extracted so the
    /// version-exchange plaintext-dump window can be opened/closed around it with a try/finally
    /// without nesting the whole flow. Behavior is identical to the prior inline body.
    /// </summary>
    private async Task VersionExchangeCore(ulong versionMajor, ulong versionMinor, bool diag, Stopwatch stopwatch, CancellationToken cancellationToken) {
        if (diag) {
            _logger.LogDebug("DeviceLink VersionExchange: awaiting DLMessageVersionExchange from device (expect {Major}.{Minor})", versionMajor, versionMinor);
        }

        // Get DLMessageVersionExchange from device
        // #2197 (P0-D): bounded read — a busy-but-silent backupd on a resumed session must feed reconnect
        // in seconds, not wait the coarse ~10-minute stream read and then dead-end as fatal.
        ArrayNode versionExchangeMessage = await ReceiveVersionExchangeMessage(cancellationToken);
        if (diag) {
            _logger.LogDebug(
                "DeviceLink VersionExchange: received {Count}-element message after {ElapsedMs}ms: {Message}",
                versionExchangeMessage.Count, stopwatch.ElapsedMilliseconds, DescribePlist(versionExchangeMessage));
        }
        if (versionExchangeMessage.Count < 3) {
            // FIN-before-reply / malformed: ReceiveMessage returns [] when ReceivePlistAsync read 0 bytes.
            throw new DeviceLinkException("DLMessageVersionExchange has unexpected format (size < 3)");
        }

        string dlMessage = versionExchangeMessage[0].AsStringNode().Value;
        if (string.IsNullOrEmpty(dlMessage) || dlMessage != "DLMessageVersionExchange") {
            throw new DeviceLinkException("Didn't receive DLMessageVersionExchange from device");
        }

        // Get major and minor version number
        ulong vMajor = versionExchangeMessage[1].AsIntegerNode().Value;
        ulong vMinor = versionExchangeMessage[2].AsIntegerNode().Value;
        if (vMajor > versionMajor) {
            throw new DeviceLinkException($"Version mismatch detected received {vMajor}.{vMinor}, expected {versionMajor}.{versionMinor}");
        }
        else if (vMajor == versionMajor && vMinor > versionMinor) {
            throw new DeviceLinkException($"Version mismatch detected received {vMajor}.{vMinor}, expected {versionMajor}.{versionMinor}");
        }

        // The version is ok so send reply
        if (diag) {
            _logger.LogDebug("DeviceLink VersionExchange: device offered {Major}.{Minor}; sending DLVersionsOk at {ElapsedMs}ms", vMajor, vMinor, stopwatch.ElapsedMilliseconds);
        }
        _service.SendPlist(new ArrayNode {
            new StringNode("DLMessageVersionExchange"),
            new StringNode("DLVersionsOk"),
            new IntegerNode(versionMajor)
        }, PlistFormat.Binary);

        // Receive DeviceReady message
        if (diag) {
            _logger.LogDebug("DeviceLink VersionExchange: awaiting DLMessageDeviceReady at {ElapsedMs}ms", stopwatch.ElapsedMilliseconds);
        }
        // #2197 (P0-D): bounded read for the same reason as the DLMessageVersionExchange read above.
        ArrayNode messageDeviceReady = await ReceiveVersionExchangeMessage(cancellationToken);
        if (diag) {
            _logger.LogDebug(
                "DeviceLink VersionExchange: received {Count}-element reply after {ElapsedMs}ms: {Message}",
                messageDeviceReady.Count, stopwatch.ElapsedMilliseconds, DescribePlist(messageDeviceReady));
        }
        if (messageDeviceReady.Count == 0) {
            // FIN after our DLVersionsOk reply but before DeviceReady — the device accepted the
            // version but tore down the connection (distinct from the pre-reply FIN above).
            throw new DeviceLinkException("Device link didn't return ready state (DLMessageDeviceReady); received empty reply");
        }
        dlMessage = messageDeviceReady[0].AsStringNode().Value;
        if (string.IsNullOrEmpty(dlMessage) || dlMessage != "DLMessageDeviceReady") {
            throw new DeviceLinkException("Device link didn't return ready state (DLMessageDeviceReady)");
        }
        if (diag) {
            _logger.LogDebug("DeviceLink VersionExchange: completed (DeviceReady) in {ElapsedMs}ms", stopwatch.ElapsedMilliseconds);
        }
    }

    /// <summary>
    /// ScribeHold fork (#2068): render a DeviceLink array message as a compact, log-safe string for
    /// the diagnostic trace. The first element (the DLMessage* type tag) is the discriminator we care
    /// about; an empty array means a 0-byte/FIN read returned nothing.
    /// </summary>
    private static string DescribePlist(ArrayNode message) {
        if (message.Count == 0) {
            return "<empty / 0-byte read>";
        }
        try {
            return string.Join(", ", message.Select(static n => n switch {
                StringNode s => $"\"{s.Value}\"",
                IntegerNode i => i.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                _ => n.GetType().Name
            }));
        }
        catch (Exception) {
            return $"<{message.Count} elements>";
        }
    }
}
