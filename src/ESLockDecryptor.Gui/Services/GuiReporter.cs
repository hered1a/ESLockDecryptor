using ESLockDecryptor.Application.Reporting;

namespace ESLockDecryptor.Gui.Services;

/// <summary>
/// Collects the processor's messages per file and raises one <see cref="FileResult"/> per file.
/// Called from worker threads; the callback must marshal to the UI thread itself.
/// </summary>
public sealed class GuiReporter(Action<FileResult> onFileCompleted) : IProcessingReporter
{
    // The core messages mention command-line flags; show the matching GUI wording instead.
    private static readonly (string Cli, string Gui)[] Wording =
    [
        ("'--overwrite'", "\"Overwrite existing files\""),
        ("'--heuristic'", "\"Search for damaged metadata\""),
        ("'--raw-decrypt'", "\"Raw decryption\""),
        ("Use IgnoreCrc to bypass this check.", "Turn on \"Ignore CRC errors\" to try anyway."),
    ];

    public IProcessingReportScope BeginScope() => new Scope(null, onFileCompleted);
    public IProcessingReportScope BeginScope(string filePath) => new Scope(filePath, onFileCompleted);

    // Run-level banners and totals: the window shows its own summary.
    public void Info(string message) { }
    public void Success(string message) { }
    public void Warning(string message) { }
    public void Error(string message) { }

    internal static string ToGuiWording(string message)
    {
        foreach (var (cli, gui) in Wording)
            message = message.Replace(cli, gui, StringComparison.Ordinal);
        return message.Trim();
    }

    private sealed class Scope(string? filePath, Action<FileResult> onCompleted) : IProcessingReportScope
    {
        private readonly List<string> _details = [];
        private readonly List<string> _warnings = [];
        private string? _error;
        private string? _outputPath;
        private bool _succeeded;

        public void Info(string message)
        {
            const string outputPrefix = "Output path: ";
            string text = ToGuiWording(message);
            if (text.StartsWith(outputPrefix, StringComparison.Ordinal))
                _outputPath = text[outputPrefix.Length..];
            _details.Add(text);
        }
        public void Success(string message) { _succeeded = true; _details.Add(ToGuiWording(message)); }
        public void Warning(string message) { _warnings.Add(ToGuiWording(message)); _details.Add("Warning: " + ToGuiWording(message)); }
        public void Error(string message) { _error = ToGuiWording(message); _details.Add("Error: " + _error); }

        public void Dispose()
        {
            if (filePath is null)
                return;

            var (status, text) = (_error, _warnings.Count, _succeeded) switch
            {
                (not null, _, _) => (FileStatus.Failed, _error),
                (null, > 0, true) => (FileStatus.DecryptedWithWarnings, _warnings[^1]),
                (null, _, true) => (FileStatus.Decrypted,
                    _outputPath is null ? "Decrypted" : $"Saved as {Path.GetFileName(_outputPath)}"),
                _ => (FileStatus.Failed, "Not decrypted")
            };

            onCompleted(new FileResult(filePath, status, text, _details));
        }
    }
}
