using System;

namespace Netimobiledevice.Usbmuxd;

public enum UsbmuxFailure { Unspecified, ShortReply, BadReply, SendFailed }

public class UsbmuxException : NetimobiledeviceException
{
    public int? ResultCode { get; init; }

    public UsbmuxFailure Failure { get; init; }

    public UsbmuxException() : base() { }

    public UsbmuxException(string message) : base(message) { }

    public UsbmuxException(string message, Exception innerException) : base(message, innerException) { }
}
