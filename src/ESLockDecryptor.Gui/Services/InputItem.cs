namespace ESLockDecryptor.Gui.Services;

/// <summary>One file or folder the user added.</summary>
public sealed record InputItem(string Path, bool IsFolder, string Detail)
{
    public string Name => System.IO.Path.GetFileName(Path.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar)) is { Length: > 0 } name ? name : Path;
    public bool IsFile => !IsFolder;

    public static InputItem FromPath(string path)
    {
        if (Directory.Exists(path))
        {
            int count = JobPlanner.CountFiles([path]);
            return new InputItem(path, true, count == 1 ? "Folder · 1 .eslock file" : $"Folder · {count} .eslock files");
        }

        long length = new FileInfo(path).Length;
        return new InputItem(path, false, FormatSize(length));
    }

    internal static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB"
    };
}
