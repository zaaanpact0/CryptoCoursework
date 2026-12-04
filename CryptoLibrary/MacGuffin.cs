using System.Buffers.Binary;

namespace CryptoLibrary;

public sealed class MacGuffin : IBlockCipher
{
    private const int Rounds = 32;
    private readonly ushort[,] _subkeys = new ushort[Rounds, 3];

    public int BlockSize => 8;
    public int KeySize => 16;

    private static readonly int[,] InputBits =
    {
        { 2, 5, 6, 9, 11, 13 },
        { 1, 4, 7, 10, 8, 14 },
        { 3, 6, 8, 13, 0, 15 },
        { 12, 14, 1, 2, 4, 10 },
        { 0, 10, 3, 14, 6, 12 },
        { 7, 8, 12, 15, 1, 5 },
        { 9, 15, 5, 11, 2, 7 },
        { 11, 13, 0, 4, 3, 9 },
    };

    private static readonly byte[][] SBoxes =
    {
        new byte[]
        {
            2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1, 1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
            0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1, 3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3
        },
        new byte[]
        {
            3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2, 3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
            0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0, 1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3
        },
        new byte[]
        {
            2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2, 1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
            3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1, 3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2
        },
        new byte[]
        {
            1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1, 1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
            2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2, 3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2
        },
        new byte[]
        {
            0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1, 2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
            0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3, 3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1
        },
        new byte[]
        {
            2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1, 0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
            3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2, 1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3
        },
        new byte[]
        {
            0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2, 1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
            1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1, 2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2
        },
        new byte[]
        {
            3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0, 2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
            1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3, 0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3
        },
    };

    public MacGuffin(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
            throw new ArgumentException("Ключ MacGuffin должен содержать 16 байт.", nameof(key));

        ExpandKey(key);
    }

    private static ushort RoundFunction(ushort a, ushort b, ushort c)
    {
        int result = 0;
        for (int i = 0; i < 8; i++)
        {
            int index = 0;
            for (int j = 0; j < 6; j++)
            {
                int word = j < 2 ? a : j < 4 ? b : c;
                int bit = (word >> InputBits[i, j]) & 1;
                index |= bit << j;
            }
            result |= SBoxes[i][index] << (2 * i);
        }
        return (ushort)result;
    }

    private void ExpandKey(ReadOnlySpan<byte> key)
    {
        Span<byte> block = stackalloc byte[8];
        for (int half = 0; half < 2; half++)
        {
            key.Slice(half * 8, 8).CopyTo(block);
            for (int i = 0; i < Rounds; i++)
            {
                EncryptBlock(block, block);
                for (int j = 0; j < 3; j++)
                    _subkeys[i, j] ^= BinaryPrimitives.ReadUInt16LittleEndian(block[(j * 2)..]);
            }
        }
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        ushort left = BinaryPrimitives.ReadUInt16LittleEndian(input);
        ushort a = BinaryPrimitives.ReadUInt16LittleEndian(input[2..]);
        ushort b = BinaryPrimitives.ReadUInt16LittleEndian(input[4..]);
        ushort c = BinaryPrimitives.ReadUInt16LittleEndian(input[6..]);

        for (int i = 0; i < Rounds; i++)
        {
            ushort t = RoundFunction((ushort)(a ^ _subkeys[i, 0]),
                                     (ushort)(b ^ _subkeys[i, 1]),
                                     (ushort)(c ^ _subkeys[i, 2]));
            left ^= t;
            (left, a, b, c) = (a, b, c, left);
        }

        WriteBlock(output, left, a, b, c);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        ushort left = BinaryPrimitives.ReadUInt16LittleEndian(input);
        ushort a = BinaryPrimitives.ReadUInt16LittleEndian(input[2..]);
        ushort b = BinaryPrimitives.ReadUInt16LittleEndian(input[4..]);
        ushort c = BinaryPrimitives.ReadUInt16LittleEndian(input[6..]);

        for (int i = Rounds - 1; i >= 0; i--)
        {
            (left, a, b, c) = (c, left, a, b);
            ushort t = RoundFunction((ushort)(a ^ _subkeys[i, 0]),
                                     (ushort)(b ^ _subkeys[i, 1]),
                                     (ushort)(c ^ _subkeys[i, 2]));
            left ^= t;
        }

        WriteBlock(output, left, a, b, c);
    }

    private static void WriteBlock(Span<byte> output, ushort left, ushort a, ushort b, ushort c)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(output, left);
        BinaryPrimitives.WriteUInt16LittleEndian(output[2..], a);
        BinaryPrimitives.WriteUInt16LittleEndian(output[4..], b);
        BinaryPrimitives.WriteUInt16LittleEndian(output[6..], c);
    }

    private void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize)
            throw new ArgumentException("Входной блок должен содержать 8 байт.", nameof(input));
        if (output.Length != BlockSize)
            throw new ArgumentException("Выходной блок должен содержать 8 байт.", nameof(output));
    }
}
