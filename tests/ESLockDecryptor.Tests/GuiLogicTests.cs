using ESLockDecryptor.Application.Processing;
using ESLockDecryptor.Core.Configuration;
using ESLockDecryptor.Gui.Services;
using ESLockDecryptor.Tests.Support;

namespace ESLockDecryptor.Tests;

public class GuiLogicTests
{
    private static readonly byte[] Key = EslockFileBuilder.KeyFromPassword("1234");

    [Fact]
    public void Validate_RequiresInput()
    {
        Assert.NotNull(JobPlanner.Validate([], new DecryptionSettings()));
    }

    [Fact]
    public void Validate_RejectsMissingPath()
    {
        Assert.Contains("Not found", JobPlanner.Validate(["/no/such/file.eslock"], new DecryptionSettings()));
    }

    [Theory]
    [InlineData(KeySource.Password, "", RawMode.Off, false)]
    [InlineData(KeySource.Password, "secret", RawMode.Off, true)]
    [InlineData(KeySource.HexKey, "25D55AD283AA400AF464C76D713C07AD", RawMode.Off, true)]
    [InlineData(KeySource.HexKey, " 25d55ad283aa400af464c76d713c07ad ", RawMode.Off, true)]
    [InlineData(KeySource.HexKey, "25D55AD283AA400AF464C76D713C07A", RawMode.Off, false)]
    [InlineData(KeySource.HexKey, "ZZD55AD283AA400AF464C76D713C07AD", RawMode.Off, false)]
    [InlineData(KeySource.FromFile, null, RawMode.Off, true)]
    [InlineData(KeySource.FromFile, null, RawMode.Auto, false)]
    [InlineData(KeySource.Password, "secret", RawMode.Full, true)]
    public void Validate_ChecksKeyAndRawMode(KeySource source, string? secret, RawMode raw, bool valid)
    {
        using var temp = new TempDirectory();
        var settings = new DecryptionSettings { KeySource = source, Secret = secret, RawMode = raw };

        Assert.Equal(valid, JobPlanner.Validate([temp.Root], settings) is null);
    }

    [Fact]
    public void DefaultOutputDirectory_IsNextToFirstInput()
    {
        using var temp = new TempDirectory();
        var file = temp.Combine("a.eslock");
        File.WriteAllBytes(file, [1]);
        var folder = temp.Combine("Phone");
        Directory.CreateDirectory(folder);
        var now = new DateTime(2026, 1, 2, 3, 4, 5);

        Assert.Equal(temp.Combine("decrypted-20260102-030405"), JobPlanner.DefaultOutputDirectory([file], now));
        Assert.Equal(temp.Combine("decrypted-20260102-030405"), JobPlanner.DefaultOutputDirectory([folder + Path.DirectorySeparatorChar], now));
    }

    [Fact]
    public void CreateConfigs_MapsSettings()
    {
        using var temp = new TempDirectory();
        var file = temp.Combine("a.eslock");
        File.WriteAllBytes(file, [1]);
        var folder = temp.Combine("Phone");
        Directory.CreateDirectory(folder);
        var output = temp.Combine("out");
        var settings = new DecryptionSettings
        {
            KeySource = KeySource.HexKey,
            Secret = "25D55AD283AA400AF464C76D713C07AD",
            Overwrite = true,
            Heuristic = true,
            RawMode = RawMode.Partial,
            PartialBlockSize = 2048
        };

        var configs = JobPlanner.CreateConfigs([file, folder], output, settings);

        Assert.Equal(output, configs[0].OutputPath!.FullName);
        Assert.Equal(Path.Combine(output, "Phone"), configs[1].OutputPath!.FullName);
        Assert.All(configs, c =>
        {
            Assert.Equal(Convert.FromHexString(settings.Secret), c.Key);
            Assert.Null(c.Password);
            Assert.True(c.IgnoreCrc); // implied by an explicit key, like the CLI
            Assert.True(c.Overwrite);
            Assert.True(c.Heuristic);
            Assert.Equal(RawDecryptMode.Partial, c.RawDecryptConfig!.Mode);
            Assert.Equal(2048, c.RawDecryptConfig.EncryptedBlockSize);
        });
    }

    [Fact]
    public void Reporter_ProducesOneResultPerFile_WithGuiWording()
    {
        using var temp = new TempDirectory();
        var inDir = temp.Combine("in");
        Directory.CreateDirectory(inDir);
        File.WriteAllBytes(Path.Combine(inDir, "good.eslock"),
            EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, "photo.jpg"));
        File.WriteAllBytes(Path.Combine(inDir, "crc.eslock"),
            EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, "x.bin", corruptCrc: true));
        File.WriteAllBytes(Path.Combine(inDir, "junk.eslock"), EslockFileBuilder.RandomBytes(600));
        File.WriteAllBytes(Path.Combine(inDir, "unsafe.eslock"),
            EslockFileBuilder.Build(EslockFileBuilder.RandomBytes(3000), Key, 1024, "../evil.txt"));

        var results = new List<FileResult>();
        var reporter = new GuiReporter(r => { lock (results) results.Add(r); });
        var config = JobPlanner.CreateConfigs([inDir], temp.Combine("out"), new DecryptionSettings())[0];
        new EslockProcessor(config, reporter).Execute();

        Assert.Equal(4, results.Count);
        var byName = results.ToDictionary(r => r.FileName);

        Assert.Equal(FileStatus.Decrypted, byName["good.eslock"].Status);
        Assert.Equal("Saved as photo.jpg", byName["good.eslock"].Message);

        Assert.Equal(FileStatus.Failed, byName["crc.eslock"].Status);
        Assert.Contains("Ignore CRC errors", byName["crc.eslock"].Message);

        Assert.Equal(FileStatus.Failed, byName["junk.eslock"].Status);
        Assert.Contains("Search for damaged metadata", byName["junk.eslock"].Message);
        Assert.DoesNotContain("--", byName["junk.eslock"].Message);

        Assert.Equal(FileStatus.DecryptedWithWarnings, byName["unsafe.eslock"].Status);
        Assert.Contains("evil.txt", byName["unsafe.eslock"].Message);
    }
}
