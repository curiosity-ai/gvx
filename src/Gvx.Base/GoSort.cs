// Port of Go's sort.Slice (sort/slice.go and sort/zsortfunc.go, Go 1.27).
//
// sort.Slice is not stable. pkg/timing sorts events with ties, and the order
// of tied events shows in its output, so the port reproduces Go's
// pattern-defeating quicksort exactly.

using System.Numerics;

namespace Gvx;

/// <summary>Go's unstable sort.Slice.</summary>
public static class GoSort
{
    private enum SortedHint
    {
        Unknown,
        Increasing,
        Decreasing,
    }

    /// <summary>Sorts data in place with Go's sort.Slice algorithm.</summary>
    public static void Slice<T>(List<T> data, Func<T, T, bool> less)
    {
        var ls = new LessSwap<T>(data, less, null);
        int length = data.Count;
        int limit = 64 - BitOperations.LeadingZeroCount((ulong)length);
        Pdqsort(ls, 0, length, limit);
    }

    /// <summary>
    /// Sorts data in place with Go's sort.Slice algorithm, with a less
    /// function over the current indexes, as Go's closures over the slice see them.
    /// </summary>
    public static void SliceByIndex<T>(List<T> data, Func<int, int, bool> less)
    {
        var ls = new LessSwap<T>(data, null, less);
        int length = data.Count;
        int limit = 64 - BitOperations.LeadingZeroCount((ulong)length);
        Pdqsort(ls, 0, length, limit);
    }

    private readonly struct LessSwap<T>(List<T> data, Func<T, T, bool>? less, Func<int, int, bool>? lessIndex)
    {
        public bool Less(int i, int j) => lessIndex is not null ? lessIndex(i, j) : less!(data[i], data[j]);

        public void Swap(int i, int j) => (data[i], data[j]) = (data[j], data[i]);
    }

    private static void InsertionSort<T>(LessSwap<T> data, int a, int b)
    {
        for (int i = a + 1; i < b; i++)
        {
            for (int j = i; j > a && data.Less(j, j - 1); j--)
            {
                data.Swap(j, j - 1);
            }
        }
    }

    private static void SiftDown<T>(LessSwap<T> data, int lo, int hi, int first)
    {
        int root = lo;
        while (true)
        {
            int child = (2 * root) + 1;
            if (child >= hi)
            {
                break;
            }
            if (child + 1 < hi && data.Less(first + child, first + child + 1))
            {
                child++;
            }
            if (!data.Less(first + root, first + child))
            {
                return;
            }
            data.Swap(first + root, first + child);
            root = child;
        }
    }

    private static void HeapSort<T>(LessSwap<T> data, int a, int b)
    {
        int first = a;
        int lo = 0;
        int hi = b - a;
        for (int i = (hi - 1) / 2; i >= 0; i--)
        {
            SiftDown(data, i, hi, first);
        }
        for (int i = hi - 1; i >= 0; i--)
        {
            data.Swap(first, first + i);
            SiftDown(data, lo, i, first);
        }
    }

    private static void Pdqsort<T>(LessSwap<T> data, int a, int b, int limit)
    {
        const int maxInsertion = 12;
        bool wasBalanced = true;
        bool wasPartitioned = true;
        while (true)
        {
            int length = b - a;
            if (length <= maxInsertion)
            {
                InsertionSort(data, a, b);
                return;
            }
            if (limit == 0)
            {
                HeapSort(data, a, b);
                return;
            }
            if (!wasBalanced)
            {
                BreakPatterns(data, a, b);
                limit--;
            }
            (int pivot, SortedHint hint) = ChoosePivot(data, a, b);
            if (hint == SortedHint.Decreasing)
            {
                ReverseRange(data, a, b);
                pivot = b - 1 - (pivot - a);
                hint = SortedHint.Increasing;
            }
            if (wasBalanced && wasPartitioned && hint == SortedHint.Increasing)
            {
                if (PartialInsertionSort(data, a, b))
                {
                    return;
                }
            }
            if (a > 0 && !data.Less(a - 1, pivot))
            {
                int m = PartitionEqual(data, a, b, pivot);
                a = m;
                continue;
            }
            (int mid, bool alreadyPartitioned) = Partition(data, a, b, pivot);
            wasPartitioned = alreadyPartitioned;
            int leftLen = mid - a, rightLen = b - mid;
            int balanceThreshold = length / 8;
            if (leftLen < rightLen)
            {
                wasBalanced = leftLen >= balanceThreshold;
                Pdqsort(data, a, mid, limit);
                a = mid + 1;
            }
            else
            {
                wasBalanced = rightLen >= balanceThreshold;
                Pdqsort(data, mid + 1, b, limit);
                b = mid;
            }
        }
    }

    private static (int, bool) Partition<T>(LessSwap<T> data, int a, int b, int pivot)
    {
        data.Swap(a, pivot);
        int i = a + 1, j = b - 1;
        while (i <= j && data.Less(i, a))
        {
            i++;
        }
        while (i <= j && !data.Less(j, a))
        {
            j--;
        }
        if (i > j)
        {
            data.Swap(j, a);
            return (j, true);
        }
        data.Swap(i, j);
        i++;
        j--;
        while (true)
        {
            while (i <= j && data.Less(i, a))
            {
                i++;
            }
            while (i <= j && !data.Less(j, a))
            {
                j--;
            }
            if (i > j)
            {
                break;
            }
            data.Swap(i, j);
            i++;
            j--;
        }
        data.Swap(j, a);
        return (j, false);
    }

    private static int PartitionEqual<T>(LessSwap<T> data, int a, int b, int pivot)
    {
        data.Swap(a, pivot);
        int i = a + 1, j = b - 1;
        while (true)
        {
            while (i <= j && !data.Less(a, i))
            {
                i++;
            }
            while (i <= j && data.Less(a, j))
            {
                j--;
            }
            if (i > j)
            {
                break;
            }
            data.Swap(i, j);
            i++;
            j--;
        }
        return i;
    }

    private static bool PartialInsertionSort<T>(LessSwap<T> data, int a, int b)
    {
        const int maxSteps = 5, shortestShifting = 50;
        int i = a + 1;
        for (int step = 0; step < maxSteps; step++)
        {
            while (i < b && !data.Less(i, i - 1))
            {
                i++;
            }
            if (i == b)
            {
                return true;
            }
            if (b - a < shortestShifting)
            {
                return false;
            }
            data.Swap(i, i - 1);
            if (i - a >= 2)
            {
                for (int j = i - 1; j >= 1; j--)
                {
                    if (!data.Less(j, j - 1))
                    {
                        break;
                    }
                    data.Swap(j, j - 1);
                }
            }
            if (b - i >= 2)
            {
                for (int j = i + 1; j < b; j++)
                {
                    if (!data.Less(j, j - 1))
                    {
                        break;
                    }
                    data.Swap(j, j - 1);
                }
            }
        }
        return false;
    }

    private static void BreakPatterns<T>(LessSwap<T> data, int a, int b)
    {
        int length = b - a;
        if (length >= 8)
        {
            ulong random = (ulong)length;
            ulong modulus = 1UL << (64 - BitOperations.LeadingZeroCount((ulong)length));
            for (int idx = a + (length / 4 * 2) - 1; idx <= a + (length / 4 * 2) + 1; idx++)
            {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                int other = (int)(random & (modulus - 1));
                if (other >= length)
                {
                    other -= length;
                }
                data.Swap(idx, a + other);
            }
        }
    }

    private static (int, SortedHint) ChoosePivot<T>(LessSwap<T> data, int a, int b)
    {
        const int shortestNinther = 50, maxSwaps = 4 * 3;
        int l = b - a;
        int swaps = 0;
        int i = a + (l / 4 * 1);
        int j = a + (l / 4 * 2);
        int k = a + (l / 4 * 3);
        if (l >= 8)
        {
            if (l >= shortestNinther)
            {
                i = MedianAdjacent(data, i, ref swaps);
                j = MedianAdjacent(data, j, ref swaps);
                k = MedianAdjacent(data, k, ref swaps);
            }
            j = Median(data, i, j, k, ref swaps);
        }
        return swaps switch
        {
            0 => (j, SortedHint.Increasing),
            maxSwaps => (j, SortedHint.Decreasing),
            _ => (j, SortedHint.Unknown),
        };
    }

    private static (int, int) Order2<T>(LessSwap<T> data, int a, int b, ref int swaps)
    {
        if (data.Less(b, a))
        {
            swaps++;
            return (b, a);
        }
        return (a, b);
    }

    private static int Median<T>(LessSwap<T> data, int a, int b, int c, ref int swaps)
    {
        (a, b) = Order2(data, a, b, ref swaps);
        (b, c) = Order2(data, b, c, ref swaps);
        (_, b) = Order2(data, a, b, ref swaps);
        return b;
    }

    private static int MedianAdjacent<T>(LessSwap<T> data, int a, ref int swaps) => Median(data, a - 1, a, a + 1, ref swaps);

    private static void ReverseRange<T>(LessSwap<T> data, int a, int b)
    {
        int i = a, j = b - 1;
        while (i < j)
        {
            data.Swap(i, j);
            i++;
            j--;
        }
    }
}
