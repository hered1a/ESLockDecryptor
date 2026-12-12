using ESLockDecryptor.Application.Configuration;
using ESLockDecryptor.Application.Processing;
using ESLockDecryptor.Tests.Support;

namespace ESLockDecryptor.Tests;

public class ProcessorTests
{
    private static readonly byte[] Key = EslockFileBuilder.KeyFromPassword("pw");

    private static ProcessingSummary Run(FileSystemInfo input, string output, bool overwrite = false) =>
        new EslockProcessor(new ProcessingConfig(
            InputPath: input,
            OutputPath: new DirectoryInfo(output),
            Verbose: false,
            Overwrite: overwrite,
            ReadOnly: false,
            IgnoreCrc: false,
            Password: null,
            Key: null,
            Heuristic: false,
            RawDecryptConfig: null)).Execute();

    [Theory]
    [InlineData("../../escaped.txt")]
    [InlineData("../escaped.txt")]
    [InlineData("..\\..\\escaped.txt")]
    [InlineData("/tmp/escaped.txt")]
    [InlineData("sub/dir/escaped.txt")]
    public void MaliciousOriginalName_StaysInsideOutputDirectory(string storedName)
    {
        using var temp = new TempDirectory();
        var outDir = temp.Combine("a", "b", "out");
        var plain = EslockFileBuilder.RandomBytes(5000);
        var input = temp.Combine("evil.eslock");
        File.WriteAllBytes(input, EslockFileBuilder.Build(plain, Key, 1024, storedName));

        var summary = Run(new FileInfo(input), outDir);

        Assert.Equal(1, summary.FilesDecrypted);
        Assert.Equal(1, summary.Warnings);
        var written = Assert.Single(Directory.GetFiles(temp.Root, "*", SearchOption.AllDirectories),
            f => !f.EndsWith(".eslock"));
        Assert.Equal(Path.Combine(outDir, "escaped.txt"), written);
        Assert.Equal(plain, File.ReadAllBytes(written));
    }

    [Theory]
    [InlineData("photo.jpg", "photo.jpg")]
    [InlineData("../../x.txt", "x.txt")]
    [InlineData("a\\b\\c.txt", "c.txt")]
    [InlineData("..", "input")]
    [InlineData(".", "input")]
    [InlineData("", "input")]
    [InlineData("   ", "input")]
    [InlineData("dir/", "input")]
    [InlineData("bad\0name\u0001.txt", "bad_name_.txt")]
    [InlineData(null, "input")]
    public void OutputFileName_IsSanitized(string? stored, string expected)
    {
        Assert.Equal(expected, OutputFileName.Resolve(stored, "input.eslock"));
    }

    [Fact]
    public void Directory_FindsFilesCaseInsensitivelyAndMirrorsStructure()
    {
        using var temp = new TempDirectory();
        var inDir = temp.Combine("in");
        Directory.CreateDirectory(Path.Combine(inDir, "nested"));
        var plainA = EslockFileBuilder.RandomBytes(3000, seed: 1);
        var plainB = EslockFileBuilder.RandomBytes(3000, seed: 2);
        File.WriteAllBytes(Path.Combine(inDir, "a.eslock"), EslockFileBuilder.Build(plainA, Key, 1024, "a.bin"));
        File.WriteAllBytes(Path.Combine(inDir, "nested", "B.ESLOCK"), EslockFileBuilder.Build(plainB, Key, null, "b.bin"));
        var outDir = temp.Combine("out");

        var summary = Run(new DirectoryInfo(inDir), outDir);

        Assert.Equal(2, summary.FilesDecrypted);
        Assert.False(summary.HasErrors);
        Assert.Equal(plainA, File.ReadAllBytes(Path.Combine(outDir, "a.bin")));
        Assert.Equal(plainB, File.ReadAllBytes(Path.Combine(outDir, "nested", "b.bin")));
    }

    [Fact]
    public void FailedFile_IsReportedInSummary()
    {
        using var temp = new TempDirectory();
        var inDir = temp.Combine("in");
        Directory.CreateDirectory(inDir);
        File.WriteAllBytes(Path.Combine(inDir, "good.eslock"),
            EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, "good.bin"));
        File.WriteAllBytes(Path.Combine(inDir, "bad.eslock"), EslockFileBuilder.RandomBytes(500));

        var summary = Run(new DirectoryInfo(inDir), temp.Combine("out"));

        Assert.True(summary.HasErrors);
        Assert.Equal(1, summary.Errors);
        Assert.Equal(1, summary.FilesDecrypted);
        Assert.Equal(1, summary.FilesSkipped);
    }

    [Fact]
    public void DecryptionFailure_RemovesPartialOutputFile()
    {
        using var temp = new TempDirectory();
        // Block size passes plan validation (<= content length) but first + last blocks
        // overlap, so decryption fails after the output file has been created.
        var input = temp.Combine("overlap.eslock");
        var content = EslockFileBuilder.RandomBytes(5000);
        File.WriteAllBytes(input, [.. content, .. EslockFileBuilder.BuildFooter(Key, 3000, "overlap.bin")]);
        var outDir = temp.Combine("out");

        var summary = Run(new FileInfo(input), outDir);

        Assert.Equal(1, summary.Errors);
        Assert.False(File.Exists(Path.Combine(outDir, "overlap.bin")));
    }

    [Fact]
    public void ExistingOutput_IsNotDeletedWhenOverwriteIsOff()
    {
        using var temp = new TempDirectory();
        var input = temp.Combine("f.eslock");
        File.WriteAllBytes(input, EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, "f.bin"));
        var outDir = temp.Combine("out");
        Directory.CreateDirectory(outDir);
        var existing = Path.Combine(outDir, "f.bin");
        File.WriteAllText(existing, "keep me");

        var summary = Run(new FileInfo(input), outDir);

        Assert.Equal(1, summary.Errors);
        Assert.Equal("keep me", File.ReadAllText(existing));
    }
}
