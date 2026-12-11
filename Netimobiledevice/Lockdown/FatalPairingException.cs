using System;

namespace Netimobiledevice.Lockdown;

public class FatalPairingException : NetimobiledeviceException
{
    public FatalPairingException() : base() { }

    public FatalPairingException(string message) : base(message) { }

    public FatalPairingException(string message, Exception inner) : base(message, inner) { }
}
