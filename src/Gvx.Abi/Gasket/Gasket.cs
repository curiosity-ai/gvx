// Port of the hand-written part of pkg/abi/gasket/gasket.go: ioctl numbers,
// struct sizes, and Ioctl.String. Constants and structs are generated.

using System.Globalization;
using Gvx.Marshalling;

namespace Gvx.Abi.Gasket;

public static partial class Gasket
{
    /// <summary>The ioctl type byte of Gasket devices.</summary>
    public static readonly uint GASKET_IOCTL_BASE = 0xDC;

    /// <summary>Size of struct gasket_interrupt_eventfd.</summary>
    public static readonly uint SizeofGasketInterruptEventFd = (uint)Marshaller.SizeBytes<GasketInterruptEventFd>();

    /// <summary>Size of struct gasket_page_table_ioctl.</summary>
    public static readonly uint SizeofGasketPageTableIoctl = (uint)Marshaller.SizeBytes<GasketPageTableIoctl>();

    /// <summary>Size of struct gasket_interrupt_mapping.</summary>
    public static readonly uint SizeofGasketInterruptMapping = (uint)Marshaller.SizeBytes<GasketInterruptMapping>();

    /// <summary>Size of struct gasket_page_table_ioctl_dmabuf (packed, 20 bytes).</summary>
    public static readonly uint SizeofGasketPageTableDmaBufIoctl = (uint)Marshaller.SizeBytes<GasketPageTableDmaBufIoctl>();

    /// <summary>Size of the C unsigned long argument of some ioctls.</summary>
    public static readonly uint SizeOfUnsignedLong = 8;

    /// <summary>Gasket ioctl commands, from gasket.h.</summary>
    public static readonly Ioctl
        GASKET_IOCTL_RESET = Linux.IOW(GASKET_IOCTL_BASE, 0, SizeOfUnsignedLong),
        GASKET_IOCTL_SET_EVENTFD = Linux.IOW(GASKET_IOCTL_BASE, 1, SizeofGasketInterruptEventFd),
        GASKET_IOCTL_CLEAR_EVENTFD = Linux.IOW(GASKET_IOCTL_BASE, 2, SizeOfUnsignedLong),
        GASKET_IOCTL_NUMBER_PAGE_TABLES = Linux.IOR(GASKET_IOCTL_BASE, 4, SizeOfUnsignedLong),
        GASKET_IOCTL_PAGE_TABLE_SIZE = Linux.IOWR(GASKET_IOCTL_BASE, 5, SizeofGasketPageTableIoctl),
        GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE = Linux.IOWR(GASKET_IOCTL_BASE, 6, SizeofGasketPageTableIoctl),
        GASKET_IOCTL_PARTITION_PAGE_TABLE = Linux.IOW(GASKET_IOCTL_BASE, 7, SizeofGasketPageTableIoctl),
        GASKET_IOCTL_MAP_BUFFER = Linux.IOW(GASKET_IOCTL_BASE, 8, SizeofGasketPageTableIoctl),
        GASKET_IOCTL_UNMAP_BUFFER = Linux.IOW(GASKET_IOCTL_BASE, 9, SizeofGasketPageTableIoctl),
        GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS = Linux.IO(GASKET_IOCTL_BASE, 10),
        GASKET_IOCTL_REGISTER_INTERRUPT = Linux.IOW(GASKET_IOCTL_BASE, 11, SizeofGasketInterruptMapping),
        GASKET_IOCTL_UNREGISTER_INTERRUPT = Linux.IOW(GASKET_IOCTL_BASE, 12, SizeOfUnsignedLong),
        GASKET_IOCTL_MAP_DMA_BUF = Linux.IOW(GASKET_IOCTL_BASE, 13, SizeofGasketPageTableDmaBufIoctl);
}

public readonly partial record struct Ioctl
{
    /// <summary>Returns the command name (Go: Ioctl.String).</summary>
    public override string ToString()
    {
        // Go switches over package variables, so the cases are checked in order.
        if (this == Gasket.GASKET_IOCTL_RESET) return "GASKET_IOCTL_RESET";
        if (this == Gasket.GASKET_IOCTL_SET_EVENTFD) return "GASKET_IOCTL_SET_EVENTFD";
        if (this == Gasket.GASKET_IOCTL_CLEAR_EVENTFD) return "GASKET_IOCTL_CLEAR_EVENTFD";
        if (this == Gasket.GASKET_IOCTL_NUMBER_PAGE_TABLES) return "GASKET_IOCTL_NUMBER_PAGE_TABLES";
        if (this == Gasket.GASKET_IOCTL_PAGE_TABLE_SIZE) return "GASKET_IOCTL_PAGE_TABLE_SIZE";
        if (this == Gasket.GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE) return "GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE";
        if (this == Gasket.GASKET_IOCTL_PARTITION_PAGE_TABLE) return "GASKET_IOCTL_PARTITION_PAGE_TABLE";
        if (this == Gasket.GASKET_IOCTL_MAP_BUFFER) return "GASKET_IOCTL_MAP_BUFFER";
        if (this == Gasket.GASKET_IOCTL_UNMAP_BUFFER) return "GASKET_IOCTL_UNMAP_BUFFER";
        if (this == Gasket.GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS) return "GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS";
        if (this == Gasket.GASKET_IOCTL_REGISTER_INTERRUPT) return "GASKET_IOCTL_REGISTER_INTERRUPT";
        if (this == Gasket.GASKET_IOCTL_UNREGISTER_INTERRUPT) return "GASKET_IOCTL_UNREGISTER_INTERRUPT";
        if (this == Gasket.GASKET_IOCTL_MAP_DMA_BUF) return "GASKET_IOCTL_MAP_DMA_BUF";
        return "UNKNOWN GASKET COMMAND " + Value.ToString(CultureInfo.InvariantCulture);
    }
}
