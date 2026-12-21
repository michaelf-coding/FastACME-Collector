using System.Globalization;
using System.Text;

namespace FastACME.Collector;

// A QR code encoder (ISO/IEC 18004) for the authenticator setup page: byte mode, error correction
// level M, versions 1 to 13. This holds up to 331 bytes, which is more than a setup link needs.
internal static class QrCode
{
    // For each version: error correction codewords in a block, then count and data codewords of the
    // blocks in the first and second group.
    private static readonly (int Correction, int Blocks1, int Data1, int Blocks2, int Data2)[] Layouts =
    [
        (10, 1, 16, 0, 0), (16, 1, 28, 0, 0), (26, 1, 44, 0, 0), (18, 2, 32, 0, 0), (24, 2, 43, 0, 0),
        (16, 4, 27, 0, 0), (18, 4, 31, 0, 0), (22, 2, 38, 2, 39), (22, 3, 36, 2, 37), (26, 4, 43, 1, 44),
        (30, 1, 50, 4, 51), (22, 6, 36, 2, 37), (22, 8, 37, 1, 38)
    ];

    private static readonly int[][] Alignment =
    [
        [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
        [6, 30, 54], [6, 32, 58], [6, 34, 62]
    ];

    // Returns the modules as [row, column], where true is dark.
    public static bool[,] Encode(string text)
    {
        byte[] content = Encoding.UTF8.GetBytes(text);
        int version = 1;
        while (version <= Layouts.Length && Capacity(version) < content.Length)
            ++version;
        if (version > Layouts.Length)
            throw new ArgumentException("The text is too long for a QR code.", nameof(text));

        byte[] codewords = Interleave(version, DataCodewords(version, content));
        bool[,]? best = null;
        int lowest = int.MaxValue;
        for (int mask = 0; mask < 8; ++mask)
        {
            var modules = Draw(version, codewords, mask);
            int penalty = Penalty(modules);
            if (penalty < lowest)
                (best, lowest) = (modules, penalty);
        }
        return best!;
    }

    // An SVG image with the quiet zone of four modules. It stays dark on light in every color scheme.
    public static string Svg(string text, string label)
    {
        var modules = Encode(text);
        int size = modules.GetLength(0);
        var path = new StringBuilder();
        for (int row = 0; row < size; ++row)
            for (int column = 0; column < size; ++column)
            {
                if (!modules[row, column])
                    continue;
                int start = column;
                while (column + 1 < size && modules[row, column + 1])
                    ++column;
                path.Append(CultureInfo.InvariantCulture, $"M{start + 4} {row + 4}h{column - start + 1}v1H{start + 4}z");
            }
        return string.Create(CultureInfo.InvariantCulture,
            $"""<svg class=qr role=img aria-label="{Dashboard.E(label)}" viewBox="0 0 {size + 8} {size + 8}" shape-rendering=crispEdges><path fill="#fff" d="M0 0h{size + 8}v{size + 8}H0z"/><path fill="#000" d="{path}"/></svg>""");
    }

    private static int DataLength(int version)
    {
        var (_, blocks1, data1, blocks2, data2) = Layouts[version - 1];
        return blocks1 * data1 + blocks2 * data2;
    }

    // The mode takes 4 bits and the length 8 bits, or 16 bits from version 10.
    private static int Capacity(int version) => DataLength(version) - (version < 10 ? 2 : 3);

    private static byte[] DataCodewords(int version, byte[] content)
    {
        byte[] data = new byte[DataLength(version)];
        int position = 0;
        void Append(int value, int bits)
        {
            for (int bit = bits - 1; bit >= 0; --bit, ++position)
                data[position / 8] |= (byte)((value >> bit & 1) << (7 - position % 8));
        }
        Append(4, 4);
        Append(content.Length, version < 10 ? 8 : 16);
        foreach (byte value in content)
            Append(value, 8);
        // The terminator is 4 zero bits, which also completes the last byte. The rest is filled with fixed bytes.
        position += 4;
        for (int index = position / 8, pad = 0xEC; index < data.Length; ++index, pad ^= 0xEC ^ 0x11)
            data[index] = (byte)pad;
        return data;
    }

    // Splits the data into blocks, adds the error correction of each and interleaves both.
    private static byte[] Interleave(int version, byte[] data)
    {
        var (correction, blocks1, data1, blocks2, data2) = Layouts[version - 1];
        var blocks = new List<byte[]>();
        for (int block = 0, start = 0; block < blocks1 + blocks2; ++block)
        {
            int length = block < blocks1 ? data1 : data2;
            blocks.Add(data[start..(start + length)]);
            start += length;
        }
        byte[] generator = Generator(correction);
        var corrections = blocks.ConvertAll(block => Remainder(block, generator));
        var result = new List<byte>();
        for (int i = 0; i < Math.Max(data1, data2); ++i)
            result.AddRange(blocks.Where(block => i < block.Length).Select(block => block[i]));
        for (int i = 0; i < correction; ++i)
            result.AddRange(corrections.Select(block => block[i]));
        return [.. result];
    }

    // Reed-Solomon arithmetic in GF(256) with the polynomial 0x11D.
    private static byte Multiply(int x, int y)
    {
        int product = 0;
        for (int bit = 7; bit >= 0; --bit)
        {
            product = product << 1 ^ (product >> 7) * 0x11D;
            product ^= (y >> bit & 1) * x;
        }
        return (byte)product;
    }

    private static byte[] Generator(int degree)
    {
        byte[] result = new byte[degree];
        result[^1] = 1;
        byte root = 1;
        for (int i = 0; i < degree; ++i, root = Multiply(root, 2))
            for (int j = 0; j < degree; ++j)
                result[j] = (byte)(Multiply(result[j], root) ^ (j + 1 < degree ? result[j + 1] : 0));
        return result;
    }

    private static byte[] Remainder(byte[] data, byte[] generator)
    {
        byte[] result = new byte[generator.Length];
        foreach (byte value in data)
        {
            byte factor = (byte)(value ^ result[0]);
            Array.Copy(result, 1, result, 0, result.Length - 1);
            result[^1] = 0;
            for (int i = 0; i < result.Length; ++i)
                result[i] ^= Multiply(generator[i], factor);
        }
        return result;
    }

    private static bool[,] Draw(int version, byte[] codewords, int mask)
    {
        int size = 17 + 4 * version;
        var modules = new bool[size, size];
        var reserved = new bool[size, size];
        void Set(int row, int column, bool dark) => (modules[row, column], reserved[row, column]) = (dark, true);

        for (int i = 0; i < size; ++i)
        {
            Set(6, i, i % 2 == 0);
            Set(i, 6, i % 2 == 0);
        }
        foreach (var (top, left) in new[] { (0, 0), (0, size - 7), (size - 7, 0) })
            for (int row = -1; row <= 7; ++row)
                for (int column = -1; column <= 7; ++column)
                {
                    if (top + row < 0 || top + row >= size || left + column < 0 || left + column >= size)
                        continue;
                    int ring = Math.Max(Math.Abs(row - 3), Math.Abs(column - 3));
                    Set(top + row, left + column, ring is not (2 or 4));
                }
        int[] centers = Alignment[version - 1];
        foreach (int y in centers)
            foreach (int x in centers)
            {
                // The three corners with finder patterns have no alignment pattern.
                if ((y == 6 && x == 6) || (y == 6 && x == size - 7) || (y == size - 7 && x == 6))
                    continue;
                for (int row = -2; row <= 2; ++row)
                    for (int column = -2; column <= 2; ++column)
                        Set(y + row, x + column, Math.Max(Math.Abs(row), Math.Abs(column)) != 1);
            }
        DrawFormat(size, mask, Set);
        DrawVersion(version, size, Set);

        // Codewords run in two-column strips from the right, alternating upward and downward.
        int bit = 0;
        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
                right = 5;
            for (int step = 0; step < size; ++step)
                for (int side = 0; side < 2; ++side)
                {
                    int column = right - side;
                    int row = (right + 1 & 2) == 0 ? size - 1 - step : step;
                    if (reserved[row, column])
                        continue;
                    bool dark = bit < codewords.Length * 8 && (codewords[bit / 8] >> (7 - bit % 8) & 1) == 1;
                    ++bit;
                    modules[row, column] = dark ^ Masked(mask, row, column);
                }
        }
        return modules;
    }

    private static bool Masked(int mask, int row, int column) => mask switch
    {
        0 => (row + column) % 2 == 0,
        1 => row % 2 == 0,
        2 => column % 3 == 0,
        3 => (row + column) % 3 == 0,
        4 => (row / 2 + column / 3) % 2 == 0,
        5 => row * column % 2 + row * column % 3 == 0,
        6 => (row * column % 2 + row * column % 3) % 2 == 0,
        _ => ((row + column) % 2 + row * column % 3) % 2 == 0
    };

    // Level M has the format indicator 0, so the 5 data bits are the mask alone.
    private static void DrawFormat(int size, int mask, Action<int, int, bool> set)
    {
        int remainder = mask;
        for (int i = 0; i < 10; ++i)
            remainder = remainder << 1 ^ (remainder >> 9) * 0x537;
        int bits = (mask << 10 | remainder) ^ 0x5412;
        for (int i = 0; i < 15; ++i)
        {
            bool dark = (bits >> i & 1) == 1;
            // Around the top left finder pattern, skipping the timing patterns.
            if (i < 6) set(i, 8, dark);
            else if (i < 8) set(i + 1, 8, dark);
            else if (i == 8) set(8, 7, dark);
            else set(8, 14 - i, dark);
            // Beside the other two finder patterns.
            if (i < 8) set(8, size - 1 - i, dark);
            else set(size - 15 + i, 8, dark);
        }
        set(size - 8, 8, true);
    }

    private static void DrawVersion(int version, int size, Action<int, int, bool> set)
    {
        if (version < 7)
            return;
        int remainder = version;
        for (int i = 0; i < 12; ++i)
            remainder = remainder << 1 ^ (remainder >> 11) * 0x1F25;
        int bits = version << 12 | remainder;
        for (int i = 0; i < 18; ++i)
        {
            bool dark = (bits >> i & 1) == 1;
            set(size - 11 + i % 3, i / 3, dark);
            set(i / 3, size - 11 + i % 3, dark);
        }
    }

    // The four penalty rules of the standard. The mask with the lowest sum is the easiest to scan.
    private static int Penalty(bool[,] modules)
    {
        int size = modules.GetLength(0), penalty = 0, dark = 0;
        for (int line = 0; line < size; ++line)
            foreach (bool horizontal in new[] { true, false })
            {
                bool At(int i) => i >= 0 && i < size && (horizontal ? modules[line, i] : modules[i, line]);
                int run = 1;
                for (int i = 1; i <= size; ++i)
                {
                    if (i < size && At(i) == At(i - 1))
                    {
                        ++run;
                        continue;
                    }
                    if (run >= 5)
                        penalty += run - 2;
                    run = 1;
                }
                // A finder-like sequence 1011101 with four light modules on one side.
                for (int i = 0; i + 7 <= size; ++i)
                    if (At(i) && !At(i + 1) && At(i + 2) && At(i + 3) && At(i + 4) && !At(i + 5) && At(i + 6) &&
                        ((!At(i - 1) && !At(i - 2) && !At(i - 3) && !At(i - 4)) ||
                         (!At(i + 7) && !At(i + 8) && !At(i + 9) && !At(i + 10))))
                        penalty += 40;
            }
        for (int row = 0; row < size; ++row)
            for (int column = 0; column < size; ++column)
            {
                dark += modules[row, column] ? 1 : 0;
                if (row + 1 < size && column + 1 < size && modules[row, column] == modules[row, column + 1] &&
                    modules[row, column] == modules[row + 1, column] && modules[row, column] == modules[row + 1, column + 1])
                    penalty += 3;
            }
        return penalty + Math.Abs(dark * 20 - size * size * 10) / (size * size) * 10;
    }
}
