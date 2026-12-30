using Microsoft.Extensions.Logging;
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace Netimobiledevice.Backup;

internal sealed class FileLockRetry(ILogger logger, TimeSpan limit) {
    internal const int SharingViolation = unchecked((int) 0x80070020);
    private const int AccessDenied = unchecked((int) 0x80070005);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(100);

    internal static readonly TimeSpan DefaultLimit = TimeSpan.FromSeconds(10);

    // Windows reports an open file as access denied, not a sharing violation, when the operation moves its
    // parent folder or replaces it by rename; accessDeniedMeansInUse is for those two.
    public async Task<T> RunAsync<T>(Func<T> operation, CancellationToken cancellationToken, bool accessDeniedMeansInUse = false) {
        long start = Stopwatch.GetTimestamp();
        for (int attempt = 1; ; attempt++) {
            try {
                return operation();
            }
            catch (Exception ex) when (
                (ex.HResult == SharingViolation || (accessDeniedMeansInUse && ex.HResult == AccessDenied))
                && Stopwatch.GetElapsedTime(start) < limit) {
                if (attempt == 1) {
                    logger.LogWarning("A backup file is in use; retrying for up to {Limit}: {Message}", limit, ex.Message);
                }
            }
            await Task.Delay(PollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    public Task RunAsync(Action operation, CancellationToken cancellationToken, bool accessDeniedMeansInUse = false) =>
        RunAsync(() => { operation(); return true; }, cancellationToken, accessDeniedMeansInUse);
}
