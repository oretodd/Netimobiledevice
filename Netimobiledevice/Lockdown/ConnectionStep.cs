using System;

namespace Netimobiledevice.Lockdown;

public enum ConnectionStep { UsbService, Connect, Details, Trust, Session }

public static class ConnectionSteps
{
    public const string DataKey = "Netimobiledevice.ConnectionStep";

    public static ConnectionStep? FailedStep(this Exception exception)
    {
        for (Exception? cursor = exception; cursor != null; cursor = cursor.InnerException) {
            if (cursor.Data[DataKey] is ConnectionStep step) {
                return step;
            }
        }
        return null;
    }

    // An exception filter: it always returns false, and the innermost step wins.
    internal static bool Mark(Exception exception, ConnectionStep step)
    {
        if (exception.FailedStep() is null) {
            exception.Data[DataKey] = step;
        }
        return false;
    }

    internal static T During<T>(ConnectionStep step, Func<T> action)
    {
        try {
            return action();
        }
        catch (Exception ex) when (Mark(ex, step)) {
            throw;
        }
    }
}
