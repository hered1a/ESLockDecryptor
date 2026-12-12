using System.Security.Cryptography;
using System.Text;
using ESLockDecryptor.Core.Configuration;
using ESLockDecryptor.Core.Extensions;

namespace ESLockDecryptor.Core.Cryptography;

/// <summary>Provides low-level AES operations for ESLock content.</summary>
public static class EslockDecryptor
{
    /// <summary>Decrypts encrypted content from one stream into another.</summary>
    /// <param name="inputStream">The encrypted input stream.</param>
    /// <param name="outputStream">The destination stream.</param>
    /// <param name="config">The decryption configuration.</param>
    public static void DecryptStream(Stream inputStream, Stream outputStream, DecryptionConfig config)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(config);

        using var aes = CreateAes(config.Key);

        long originalFileLength = config.OriginalFileLength;

        if (config.IsPartialEncryption)
        {
            int firstBlockLength = config.EncryptedBlockSize ?? 1024;
            int lastBlockLength = config.IsFileTruncated ? 0 : firstBlockLength;
            long middlePartLength = originalFileLength - (firstBlockLength + lastBlockLength);

            if (firstBlockLength + lastBlockLength > originalFileLength)
            {
                throw new InvalidOperationException("Encrypted blocks are larger than the file length.");
            }

            DecryptCfb(aes, inputStream, outputStream, firstBlockLength);

            if (middlePartLength > 0)
            {
                inputStream.CopyTo(outputStream, count: middlePartLength);
            }

            if (lastBlockLength > 0)
            {
                DecryptCfb(aes, inputStream, outputStream, lastBlockLength);
            }
        }
        else
        {
            DecryptCfb(aes, inputStream, outputStream, originalFileLength);
        }
    }

    /// <summary>Decrypts an encrypted original file name.</summary>
    /// <param name="encryptedName">The encrypted name bytes.</param>
    /// <param name="key">The 16-byte AES key.</param>
    /// <returns>The decrypted UTF-8 file name.</returns>
    public static string DecryptFileName(byte[] encryptedName, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(encryptedName);
        ArgumentNullException.ThrowIfNull(key);

        using var aes = CreateAes(key);
        using var decryptor = aes.CreateDecryptor();

        int nameLength = encryptedName.Length;
        int normalizedLength = ((nameLength - 1 >> 4) + 1) << 4;

        byte[] buffer = new byte[normalizedLength];
        Array.Copy(encryptedName, buffer, nameLength);

        var decrypted = decryptor.TransformFinalBlock(buffer, 0, normalizedLength);

        return Encoding.UTF8.GetString(decrypted, 0, nameLength);
    }

    /// <summary>
    /// Decrypts up to <paramref name="count"/> bytes as one CFB segment starting from the IV.
    /// The final chunk is zero-padded to the AES block size and the result trimmed, because
    /// .NET rejects incomplete blocks with <see cref="PaddingMode.None"/>. Stops early if the
    /// input ends (truncated files).
    /// </summary>
    private static void DecryptCfb(Aes aes, Stream input, Stream output, long count)
    {
        const int blockSize = 16;
        byte[] buffer = new byte[81920]; // multiple of blockSize
        byte[] decrypted = new byte[buffer.Length];

        using var decryptor = aes.CreateDecryptor();
        long remaining = count;

        while (remaining > 0)
        {
            int toRead = (int)Math.Min(buffer.Length, remaining);
            int read = input.ReadAtLeast(buffer.AsSpan(0, toRead), toRead, throwOnEndOfStream: false);
            if (read == 0)
                break;

            bool isLastChunk = read < buffer.Length || read == remaining;
            if (!isLastChunk)
            {
                int written = decryptor.TransformBlock(buffer, 0, read, decrypted, 0);
                output.Write(decrypted, 0, written);
                remaining -= read;
                continue;
            }

            int paddedLength = (read + blockSize - 1) / blockSize * blockSize;
            Array.Clear(buffer, read, paddedLength - read);
            byte[] finalBlock = decryptor.TransformFinalBlock(buffer, 0, paddedLength);
            output.Write(finalBlock, 0, read);
            break;
        }
    }

    private static Aes CreateAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        aes.IV = IV;
        aes.Mode = CipherMode.CFB;
        aes.Padding = PaddingMode.None;
        aes.FeedbackSize = 128;
        return aes;
    }

    private static byte[] IV { get; } = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
}