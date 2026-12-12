namespace ESLockDecryptor.Gui.Services;

public enum FileStatus
{
    Decrypted,
    DecryptedWithWarnings,
    Failed
}

/// <summary>The outcome of one input file, shown as one row in the results list.</summary>
public sealed record FileResult(string FilePath, FileStatus Status, string Message, IReadOnlyList<string> Details)
{
    public string FileName => Path.GetFileName(FilePath);
    public bool IsDecrypted => Status == FileStatus.Decrypted;
    public bool HasWarnings => Status == FileStatus.DecryptedWithWarnings;
    public bool IsFailed => Status == FileStatus.Failed;
    public string ToolTip => string.Join(Environment.NewLine, [FilePath, "", .. Details]);
}
