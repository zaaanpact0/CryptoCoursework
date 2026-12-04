using System.Buffers.Binary;
using System.Numerics;

namespace CryptoLibrary;

public sealed class RC5 : IBlockCipher
{
    private const int Rounds = 12;
    private const int WordSize = 4;
    private const int SubkeyCount = 2 * (Rounds + 1);
    private const uint P = 0xB7E15163;
    private const uint Q = 0x9E3779B9;

    private readonly uint[] _subkeys;

    public int BlockSize => 8;
    public int KeySize => 16;

    public RC5(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
            throw new ArgumentException("Ключ RC5 должен содержать 16 байт", nameof(key));

        _subkeys = ExpandKey(key);
    }

    private static uint[] ExpandKey(ReadOnlySpan<byte> key)
    {
        uint[] l = new uint[key.Length / WordSize];
        for (int i = 0; i < l.Length; i++)
            l[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * WordSize, WordSize));

        uint[] s = new uint[SubkeyCount];
        unchecked
        {
            s[0] = P;
            for (int i = 1; i < s.Length; i++)
                s[i] = s[i - 1] + Q;

            uint a = 0, b = 0;
            int si = 0, li = 0;
            for (int k = 0; k < 3 * Math.Max(s.Length, l.Length); k++)
            {
                a = s[si] = BitOperations.RotateLeft(s[si] + a + b, 3);
                b = l[li] = BitOperations.RotateLeft(l[li] + a + b, (int)((a + b) & 31u));
                si = (si + 1) % s.Length;
                li = (li + 1) % l.Length;
            }
        }
        return s;
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(input);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[WordSize..]);

        unchecked
        {
            a += _subkeys[0];
            b += _subkeys[1];

            for (int i = 1; i <= Rounds; i++)
            {
                a = BitOperations.RotateLeft(a ^ b, (int)(b & 31u)) + _subkeys[2 * i];
                b = BitOperations.RotateLeft(b ^ a, (int)(a & 31u)) + _subkeys[2 * i + 1];
            }
        }

        BinaryPrimitives.WriteUInt32LittleEndian(output, a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[WordSize..], b);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(input);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[WordSize..]);

        unchecked
        {
            for (int i = Rounds; i >= 1; i--)
            {
                b = BitOperations.RotateRight(b - _subkeys[2 * i + 1], (int)(a & 31u)) ^ a;
                a = BitOperations.RotateRight(a - _subkeys[2 * i], (int)(b & 31u)) ^ b;
            }

            b -= _subkeys[1];
            a -= _subkeys[0];
        }

        BinaryPrimitives.WriteUInt32LittleEndian(output, a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[WordSize..], b);
    }

    private void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize)
            throw new ArgumentException("Входной блок должен содержать 8 байт.", nameof(input));
        if (output.Length != BlockSize)
            throw new ArgumentException("Выходной блок должен содержать 8 байт.", nameof(output));
    }
}
