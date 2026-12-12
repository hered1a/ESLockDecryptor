using System.Text.RegularExpressions;
using ESLockDecryptor.Application.Configuration;
using ESLockDecryptor.Core.Configuration;

namespace ESLockDecryptor.Gui.Services;

/// <summary>Turns the user's selection into processor configurations. Contains no UI code.</summary>
public static partial class JobPlanner
{
    private static readonly EnumerationOptions EslockSearch = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        MatchCasing = MatchCasing.CaseInsensitive,
        AttributesToSkip = FileAttributes.None
    };

    /// <summary>Returns a message describing what is wrong, or null when the job can start.</summary>
    public static string? Validate(IReadOnlyCollection<string> inputs, DecryptionSettings settings)
    {
        if (inputs.Count == 0)
            return "Add at least one .eslock file or folder.";

        var missing = inputs.FirstOrDefault(p => !File.Exists(p) && !Directory.Exists(p));
        if (missing is not null)
            return $"Not found: {missing}";

        switch (settings.KeySource)
        {
            case KeySource.Password when string.IsNullOrEmpty(settings.Secret):
                return "Enter the password, or choose \"Key stored in file\".";
            case KeySource.HexKey when !IsValidHexKey(settings.Secret):
                return "The key must be 32 hexadecimal characters (0-9, A-F).";
        }

        if (settings.RawMode != RawMode.Off && settings.KeySource == KeySource.FromFile)
            return "Raw decryption ignores file metadata, so it needs a password or key.";

        if (settings.RawMode == RawMode.Partial && settings.PartialBlockSize <= 0)
            return "The encrypted block size must be a positive number.";

        return null;
    }

    public static bool IsValidHexKey(string? key) =>
        key is not null && HexKey().IsMatch(key.Trim());

    /// <summary>A new timestamped folder next to the first input, like the command-line tool.</summary>
    public static string DefaultOutputDirectory(IReadOnlyList<string> inputs, DateTime now)
    {
        string first = Path.GetFullPath(inputs[0]);
        string baseDir = (File.Exists(first)
            ? Path.GetDirectoryName(first)
            : Path.GetDirectoryName(first.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)))
            ?? first;
        return Path.Combine(baseDir, $"decrypted-{now:yyyyMMdd-HHmmss}");
    }

    /// <summary>
    /// One configuration per input. Files go straight into the output folder; each folder gets
    /// its own subfolder so that several folders can't collide.
    /// </summary>
    public static IReadOnlyList<ProcessingConfig> CreateConfigs(
        IReadOnlyList<string> inputs, string outputDirectory, DecryptionSettings settings)
    {
        string? password = settings.KeySource == KeySource.Password ? settings.Secret : null;
        byte[]? key = settings.KeySource == KeySource.HexKey ? Convert.FromHexString(settings.Secret!.Trim()) : null;

        RawDecryptConfig? raw = settings.RawMode switch
        {
            RawMode.Auto => new RawDecryptConfig(RawDecryptMode.Auto),
            RawMode.Full => new RawDecryptConfig(RawDecryptMode.Full),
            RawMode.Partial => new RawDecryptConfig(RawDecryptMode.Partial, settings.PartialBlockSize),
            _ => null
        };

        return inputs.Select(input =>
        {
            FileSystemInfo inputInfo = Directory.Exists(input) ? new DirectoryInfo(input) : new FileInfo(input);
            string target = inputInfo is DirectoryInfo dir
                ? Path.Combine(outputDirectory, dir.Name)
                : outputDirectory;

            return new ProcessingConfig(
                InputPath: inputInfo,
                OutputPath: new DirectoryInfo(target),
                Verbose: false,
                Overwrite: settings.Overwrite,
                ReadOnly: false,
                // Same rule as the command-line tool: an explicit key or password implies the
                // stored metadata may be damaged, so a CRC mismatch shouldn't stop the attempt.
                IgnoreCrc: settings.IgnoreCrc || password is not null || key is not null,
                Password: password,
                Key: key,
                Heuristic: settings.Heuristic,
                RawDecryptConfig: raw);
        }).ToList();
    }

    /// <summary>Counts the .eslock files the job will process, for the progress bar.</summary>
    public static int CountFiles(IEnumerable<string> inputs) =>
        inputs.Sum(input => Directory.Exists(input)
            ? Directory.EnumerateFiles(input, "*.eslock", EslockSearch).Count()
            : 1);

    [GeneratedRegex(@"\A[0-9a-fA-F]{32}\z")]
    private static partial Regex HexKey();
}
