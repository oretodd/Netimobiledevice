using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Netimobiledevice.Plist;
using Netimobiledevice.Usbmuxd;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace Netimobiledevice.Lockdown.Pairing;

public static class PairRecords
{
    public static string HomeFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".Netimobiledevice"
    );

    /// <summary>
    /// Ensure the home folder exists and return its DirectoryInfo.
    /// </summary>
    public static DirectoryInfo GetHomeFolder() {
        var dir = new DirectoryInfo(HomeFolder);
        if (!dir.Exists) {
            dir.Create();
        }
        return dir;
    }

    private static string GetItunesPairingRecordPath(string identifier)
    {
        string filePath = $"{identifier}.plist";
        if (OperatingSystem.IsMacOS()) {
            filePath = Path.Combine("/var/db/lockdown/", filePath);
        }
        else if (OperatingSystem.IsLinux()) {
            filePath = Path.Combine("/var/lib/lockdown/", filePath);
        }
        else if (OperatingSystem.IsWindows()) {
            filePath = Path.Combine(@"C:\ProgramData\Apple\Lockdown", filePath);
        }
        else {
            throw new NotSupportedException("Getting paring record for this OS is not supported.");
        }
        return filePath;
    }

    // A copy newer than the system record is a pairing the device accepted that usbmuxd could not store.
    private static bool IsLocalRecordNewest(string identifier, DirectoryInfo? pairingRecordsCacheDirectory)
    {
        string localPath = GetLocalPairingRecordPath(identifier, pairingRecordsCacheDirectory);
        return File.Exists(localPath) && File.GetLastWriteTimeUtc(localPath) > File.GetLastWriteTimeUtc(GetItunesPairingRecordPath(identifier));
    }

    private static string GetLocalPairingRecordPath(string identifier, DirectoryInfo? pairingRecordsCacheDirectory) =>
        Path.Combine(pairingRecordsCacheDirectory?.FullName ?? HomeFolder, $"{identifier}.plist");

    private static DictionaryNode? GetItunesPairingRecord(string identifier, ILogger logger)
    {
        string filePath = GetItunesPairingRecordPath(identifier);
        try {
            if (File.Exists(filePath)) {
                using (FileStream fs = File.OpenRead(filePath)) {
                    return PropertyList.Load(fs).AsDictionaryNode();
                }
            }
        }
        catch (UnauthorizedAccessException ex) {
            logger.LogWarning(ex, "Warning unauthorised access excpetion when trying to access itunes plist");
        }
        return null;
    }

    /// <summary>
    /// Iterate over the remote pairing record files in the home folder.
    /// </summary>
    private static IEnumerable<FileInfo> IterRemotePairRecords() {
        DirectoryInfo homeDir = GetHomeFolder();
        foreach (FileInfo file in homeDir.EnumerateFiles("remote_*")) {
            yield return file;
        }
    }

    public static DirectoryInfo? GetPairingRecordsCacheFolder(string pairingRecordsCacheFolder = "")
    {
        if (string.IsNullOrEmpty(pairingRecordsCacheFolder)) {
            return null;
        }
        return new DirectoryInfo(pairingRecordsCacheFolder);
    }

    public static string GenerateHostId(string hostname = "")
    {
        if (string.IsNullOrEmpty(hostname)) {
            hostname = Dns.GetHostName();
        }

        bool success = Guid.TryParse(hostname, out Guid result);
        if (success) {
            return result.ToString().ToUpperInvariant();
        }
        return Guid.NewGuid().ToString().ToUpperInvariant();
    }

    public static DictionaryNode? GetLocalPairingRecord(string identifier, DirectoryInfo? pairingRecordsCacheDirectory, ILogger logger)
    {
        logger.LogDebug("Looking for Netimobiledevice pairing record");
        string filePath = GetLocalPairingRecordPath(identifier, pairingRecordsCacheDirectory);

        if (File.Exists(filePath)) {
            byte[] record = File.ReadAllBytes(filePath);
            try {
                return PropertyList.LoadFromByteArray(record).AsDictionaryNode();
            }
            catch (Exception ex) {
                logger.LogWarning(ex, "The local pair record could not be read; ignoring it");
                return null;
            }
        }
        else {
            logger.LogDebug("No Netimobiledevice pairing record found for device {identifier}", identifier);
            return null;
        }
    }

    /// <summary>
    /// Looks for an existing pair record for the connected device in the following order:
    ///  - Local Storage, when it is newer than the iTunes record
    ///  - Usbmuxd
    ///  - iTunes
    ///  - Local Storage
    /// </summary>
    public static DictionaryNode GetPreferredPairRecord(string identifier, DirectoryInfo? pairingRecordsCacheDirectory, string usbmuxAddress = "", ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        DictionaryNode? pairRecord = null;

        if (IsLocalRecordNewest(identifier, pairingRecordsCacheDirectory)
            && GetLocalPairingRecord(identifier, pairingRecordsCacheDirectory, logger) is { Count: > 0 } newest) {
            logger.LogDebug("Using the local pair record, which is newer than the iTunes one");
            return newest;
        }

        // First look for the usbmuxd pair record
        try {
            using (UsbmuxConnection muxConnection = UsbmuxConnection.Create(usbmuxAddress, logger)) {
                if (muxConnection is PlistMuxConnection plistMuxConnection) {
                    pairRecord = plistMuxConnection.GetPairRecord(identifier);
                    if (pairRecord != null && pairRecord.Count > 0) {
                        logger.LogDebug("Using usbmuxd pair record for identifier: {identifier}", identifier);
                        return pairRecord;
                    }
                }
            }
        }
        catch (Exception ex) {
            // These are expected and if we get them can be ignored
            // UsbmuxConnectionException (no mux running) is not a UsbmuxException; the on-disk records below still apply.
            if (ex is not NotPairedException && ex is not UsbmuxException && ex is not UsbmuxConnectionException) {
                throw;
            }
        }

        // Second look for an iTunes pair record
        pairRecord = GetItunesPairingRecord(identifier, logger);
        if (pairRecord != null && pairRecord.Count > 0) {
            logger.LogDebug("Using iTunes pair record");
            return pairRecord;
        }

        // Lastly look for a local pair record
        pairRecord = GetLocalPairingRecord(identifier, pairingRecordsCacheDirectory, logger);
        if (pairRecord != null && pairRecord.Count > 0) {
            logger.LogDebug("Using local pair record: {identifier}.plist", identifier);
            return pairRecord;
        }

        // We didn't find any records so throw a not paired exception
        throw new NotPairedException();
    }

    public static string GetRemotePairingRecordFilename(string identifier)
    {
        return $"remote_{identifier}";
    }

    /// <summary>
    /// Iterate over the identifiers of the remote paired devices.
    /// </summary>
    public static IEnumerable<string> IterateRemotePairedIdentifiers() {
        foreach (FileInfo file in IterRemotePairRecords()) {
            string fileName = file.Name;
            if (fileName.StartsWith("remote_", StringComparison.InvariantCulture)) {
                string identifier = Path.GetFileNameWithoutExtension(fileName.Substring("remote_".Length));
                yield return identifier;
            }
        }
    }
}
