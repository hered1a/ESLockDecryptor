using System.Buffers.Binary;
using ESLockDecryptor.Core.Configuration;
using ESLockDecryptor.Core.Processing;
using ESLockDecryptor.Tests.Support;

namespace ESLockDecryptor.Tests;

public class DecryptionTests
{
    private static readonly byte[] Key = EslockFileBuilder.KeyFromPassword("12345678");

    private static byte[] Decrypt(byte[] file, DecryptionOptions options, out DecryptionPlan plan)
    {
        using var input = new MemoryStream(file);
        using var output = new MemoryStream();
        plan = EslockFileDecryptor.Prepare(input, options);
        EslockFileDecryptor.Decrypt(input, output, plan);
        return output.ToArray();
    }

    private static byte[] Decrypt(byte[] file, DecryptionOptions? options = null) =>
        Decrypt(file, options ?? new DecryptionOptions(), out _);

    [Theory]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(4096)]
    [InlineData(5001)]
    [InlineData(200_003)] // spans several internal read chunks, unaligned tail
    public void FullEncryption_RoundTrips(int length)
    {
        var plain = EslockFileBuilder.RandomBytes(length);
        var file = EslockFileBuilder.Build(plain, Key, partialBlockSize: null, originalName: "photo.jpg");

        Assert.Equal(plain, Decrypt(file));
    }

    [Theory]
    [InlineData(2048, 1024)]   // no middle part
    [InlineData(5000, 1024)]   // typical
    [InlineData(300_000, 133_120)] // block size seen in mp3 files
    public void PartialEncryption_RoundTrips(int length, int blockSize)
    {
        var plain = EslockFileBuilder.RandomBytes(length);
        var file = EslockFileBuilder.Build(plain, Key, blockSize, originalName: "song.mp3");

        Assert.Equal(plain, Decrypt(file));
    }

    [Theory]
    [InlineData("a")]
    [InlineData("IMG_20240101_120000.jpg")]
    [InlineData("документ — ünïcödé.pdf")]
    public void OriginalFileName_IsDecrypted(string name)
    {
        var file = EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, name);

        Decrypt(file, new DecryptionOptions(), out var plan);

        Assert.Equal(name, plan.OriginalFileName);
    }

    [Fact]
    public void MissingOriginalFileName_GivesNullName()
    {
        var file = EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, originalName: null);

        Decrypt(file, new DecryptionOptions(), out var plan);

        Assert.Null(plan.OriginalFileName);
    }

    [Fact]
    public void Password_DerivesSameKeyAsFooter()
    {
        var plain = EslockFileBuilder.RandomBytes(5000);
        var file = EslockFileBuilder.Build(plain, Key, 1024, "x.bin");

        Assert.Equal(plain, Decrypt(file, new DecryptionOptions { Password = "12345678", IgnoreCrc = true }));
    }

    [Fact]
    public void CorruptCrc_Throws_UnlessIgnored()
    {
        var plain = EslockFileBuilder.RandomBytes(5000);
        var file = EslockFileBuilder.Build(plain, Key, 1024, "x.bin", corruptCrc: true);

        Assert.Throws<InvalidDataException>(() => Decrypt(file));
        Assert.Equal(plain, Decrypt(file, new DecryptionOptions { IgnoreCrc = true }));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(20)]
    [InlineData(31)]
    public void DeclaredFooterLengthBelowMinimum_ReportsHeuristicHint(int declaredLength)
    {
        var file = EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(5000), Key, 1024, "x.bin");
        BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(file.Length - 4), declaredLength);

        var ex = Assert.Throws<InvalidDataException>(() => Decrypt(file));
        Assert.Contains("--heuristic", ex.Message);
    }

    [Fact]
    public void Heuristic_FindsFooterFollowedByGarbage()
    {
        var plain = EslockFileBuilder.RandomBytes(5000);
        byte[] file = [.. EslockFileBuilder.Build(plain, Key, 1024, "x.bin"), .. EslockFileBuilder.RandomBytes(37, seed: 7)];

        Assert.Equal(plain, Decrypt(file, new DecryptionOptions { Heuristic = true }));
    }

    [Theory]
    [InlineData(5000, 1000)] // block size not a multiple of 16
    [InlineData(5000, 1024)]
    public void RawPartial_TruncatedFile_DecryptsFirstBlockAndKeepsRest(int length, int blockSize)
    {
        var plain = EslockFileBuilder.RandomBytes(length);
        // A truncated file: no footer, and the encrypted tail block is treated as lost.
        var content = EslockFileBuilder.EncryptContent(plain, Key, blockSize);
        var options = new DecryptionOptions
        {
            Key = Key,
            RawDecrypt = new RawDecryptConfig(RawDecryptMode.Partial, blockSize)
        };

        var output = Decrypt(content, options);

        Assert.Equal(length, output.Length);
        Assert.Equal(plain[..^blockSize], output[..^blockSize]);
    }

    [Theory]
    [InlineData(5001)]
    [InlineData(200_003)]
    [InlineData(4096)]
    public void RawFull_TruncatedFile_Decrypts(int length)
    {
        var plain = EslockFileBuilder.RandomBytes(length);
        var content = EslockFileBuilder.EncryptContent(plain, Key, partialBlockSize: null);
        var options = new DecryptionOptions
        {
            Key = Key,
            RawDecrypt = new RawDecryptConfig(RawDecryptMode.Full)
        };

        Assert.Equal(plain, Decrypt(content, options));
    }
}
