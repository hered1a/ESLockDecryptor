using System.Buffers.Binary;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace ESLockDecryptor.Tests.Support;

/// <summary>
/// Produces .eslock files in the layout ES File Explorer writes:
/// encrypted content (fully, or only the first/last N bytes), followed by a footer of
/// [flag/block size][name length][encrypted name][0x10][key][0x00][4 zero bytes][CRC32][footer length].
/// </summary>
internal static class EslockFileBuilder
{
    public static readonly byte[] Iv = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    public static byte[] KeyFromPassword(string password) => MD5.HashData(Encoding.UTF8.GetBytes(password));

    /// <summary>AES-128-CFB128 with the fixed IV; any length (pads internally and trims).</summary>
    public static byte[] Encrypt(byte[] plain, byte[] key)
    {
        var padded = new byte[(plain.Length + 15) / 16 * 16];
        plain.CopyTo(padded, 0);
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCfb(padded, Iv, PaddingMode.None, 128)[..plain.Length];
    }

    /// <summary>Encrypts the content only (no footer), as a truncated file would look.</summary>
    public static byte[] EncryptContent(byte[] plain, byte[] key, int? partialBlockSize)
    {
        if (partialBlockSize is not int block)
            return Encrypt(plain, key);

        var result = new byte[plain.Length];
        Encrypt(plain[..block], key).CopyTo(result, 0);
        plain.AsSpan(block, plain.Length - 2 * block).CopyTo(result.AsSpan(block));
        Encrypt(plain[^block..], key).CopyTo(result, plain.Length - block);
        return result;
    }

    public static byte[] BuildFooter(byte[] key, int? partialBlockSize, string? originalName, bool corruptCrc = false)
    {
        var footer = new MemoryStream();
        var int32 = new byte[4];

        if (partialBlockSize is int block)
        {
            footer.WriteByte(0x04);
            BinaryPrimitives.WriteInt32BigEndian(int32, block);
            footer.Write(int32);
        }
        else
        {
            footer.WriteByte(0xFF);
        }

        if (originalName is null)
        {
            footer.WriteByte(0xFF);
        }
        else
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(originalName);
            footer.WriteByte((byte)nameBytes.Length);
            footer.Write(Encrypt(nameBytes, key));
        }

        footer.WriteByte(0x10);
        footer.Write(key);
        footer.WriteByte(0x00);

        uint crc = Crc32.HashToUInt32(footer.ToArray());
        if (corruptCrc) crc ^= 0xDEADBEEF;

        footer.Write(new byte[4]);
        BinaryPrimitives.WriteUInt32BigEndian(int32, crc);
        footer.Write(int32);
        BinaryPrimitives.WriteInt32BigEndian(int32, (int)footer.Length + 4);
        footer.Write(int32);

        return footer.ToArray();
    }

    public static byte[] Build(byte[] plain, byte[] key, int? partialBlockSize, string? originalName, bool corruptCrc = false) =>
        [.. EncryptContent(plain, key, partialBlockSize), .. BuildFooter(key, partialBlockSize, originalName, corruptCrc)];

    public static byte[] RandomBytes(int length, int seed = 42)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }
}
