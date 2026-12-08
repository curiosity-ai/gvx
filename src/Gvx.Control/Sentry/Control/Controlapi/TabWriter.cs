// Port of the parts of Go's text/tabwriter (tabwriter.go) that
// ProcessListToTable and runsc list use: left alignment, a non-tab pad character, and no
// flags. Escapes (0xff) are not handled; UTF-8 text from .NET strings never
// contains that byte.

using System.Text;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>A tab-separated cell aligner with Go's text/tabwriter layout.</summary>
public sealed class TabWriter(int minwidth, int padding, byte padchar)
{
    private struct Cell
    {
        public int Size;
        public int Width;
        public bool Htab;
    }

    private readonly List<byte> _buf = [];
    private int _pos;
    private Cell _cell;
    private readonly List<List<Cell>> _lines = [[]];
    private readonly List<int> _widths = [];
    private readonly List<byte> _out = [];

    /// <summary>Appends text.</summary>
    public void Write(string text)
    {
        byte[] buf = Encoding.UTF8.GetBytes(text);
        int n = 0;
        for (int i = 0; i < buf.Length; i++)
        {
            byte ch = buf[i];
            if (ch is (byte)'\t' or (byte)'\v' or (byte)'\n' or (byte)'\f')
            {
                Append(buf.AsSpan(n, i - n));
                UpdateWidth();
                n = i + 1;
                int ncells = TerminateCell(ch == '\t');
                if (ch is (byte)'\n' or (byte)'\f')
                {
                    _lines.Add([]);
                    if (ch == '\f' || ncells == 1)
                    {
                        FlushNoDefers();
                    }
                }
            }
        }
        Append(buf.AsSpan(n));
    }

    /// <summary>Formats everything written and returns the output so far.</summary>
    public string Flush()
    {
        FlushNoDefers();
        return Encoding.UTF8.GetString(_out.ToArray());
    }

    private void Append(ReadOnlySpan<byte> text)
    {
        foreach (byte b in text)
        {
            _buf.Add(b);
        }
        _cell.Size += text.Length;
    }

    // utf8.RuneCount: an invalid byte counts as one rune.
    private void UpdateWidth()
    {
        ReadOnlySpan<byte> s = _buf.ToArray().AsSpan(_pos);
        int count = 0;
        while (!s.IsEmpty)
        {
            var status = Rune.DecodeFromUtf8(s, out _, out int consumed);
            s = s[(status == System.Buffers.OperationStatus.Done ? consumed : 1)..];
            count++;
        }
        _cell.Width += count;
        _pos = _buf.Count;
    }

    private int TerminateCell(bool htab)
    {
        _cell.Htab = htab;
        List<Cell> line = _lines[^1];
        line.Add(_cell);
        _cell = default;
        return line.Count;
    }

    private void FlushNoDefers()
    {
        if (_cell.Size > 0)
        {
            TerminateCell(false);
        }
        Format(0, 0, _lines.Count);
        _buf.Clear();
        _pos = 0;
        _cell = default;
        _lines.Clear();
        _widths.Clear();
        _lines.Add([]);
    }

    private int Format(int pos0, int line0, int line1)
    {
        int pos = pos0;
        int column = _widths.Count;
        for (int @this = line0; @this < line1; @this++)
        {
            List<Cell> line = _lines[@this];
            if (column >= line.Count - 1)
            {
                continue;
            }
            // This line has more cells than the previous one: a column block starts.
            pos = WriteLines(pos, line0, @this);
            line0 = @this;
            int width = minwidth;
            for (; @this < line1; @this++)
            {
                line = _lines[@this];
                if (column >= line.Count - 1)
                {
                    break;
                }
                int w = line[column].Width + padding;
                if (w > width)
                {
                    width = w;
                }
            }
            _widths.Add(width);
            pos = Format(pos, line0, @this);
            _widths.RemoveAt(_widths.Count - 1);
            line0 = @this;
        }
        return WriteLines(pos, line0, line1);
    }

    private int WriteLines(int pos0, int line0, int line1)
    {
        int pos = pos0;
        for (int i = line0; i < line1; i++)
        {
            List<Cell> line = _lines[i];
            for (int j = 0; j < line.Count; j++)
            {
                Cell c = line[j];
                if (c.Size > 0)
                {
                    for (int k = 0; k < c.Size; k++)
                    {
                        _out.Add(_buf[pos + k]);
                    }
                    pos += c.Size;
                }
                if (j < _widths.Count)
                {
                    for (int k = c.Width; k < _widths[j]; k++)
                    {
                        _out.Add(padchar);
                    }
                }
            }
            if (i + 1 == _lines.Count)
            {
                // The last buffered line has no newline; write the pending cell.
                for (int k = 0; k < _cell.Size; k++)
                {
                    _out.Add(_buf[pos + k]);
                }
                pos += _cell.Size;
            }
            else
            {
                _out.Add((byte)'\n');
            }
        }
        return pos;
    }
}
