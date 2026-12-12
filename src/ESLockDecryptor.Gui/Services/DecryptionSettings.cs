namespace ESLockDecryptor.Gui.Services;

public enum KeySource
{
    /// <summary>Use the key stored in each file's metadata (normal case).</summary>
    FromFile,
    Password,
    HexKey
}

public enum RawMode
{
    Off,
    Auto,
    Full,
    Partial
}

/// <summary>Everything the user chose in the window, independent of any UI control.</summary>
public sealed record DecryptionSettings
{
    public KeySource KeySource { get; init; } = KeySource.FromFile;
    public string? Secret { get; init; }
    public bool Overwrite { get; init; }
    public bool IgnoreCrc { get; init; }
    public bool Heuristic { get; init; }
    public RawMode RawMode { get; init; } = RawMode.Off;
    public int PartialBlockSize { get; init; } = 1024;
}
