using System.Collections.ObjectModel;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using ESLockDecryptor.Application.Processing;
using ESLockDecryptor.Gui.Services;

namespace ESLockDecryptor.Gui;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<InputItem> _inputs = [];
    private readonly ObservableCollection<FileResult> _results = [];
    private string? _customOutputDirectory;
    private string? _lastOutputDirectory;
    private bool _isRunning;

    public MainWindow()
    {
        InitializeComponent();

        InputList.ItemsSource = _inputs;
        ResultList.ItemsSource = _results;
        _inputs.CollectionChanged += (_, _) => UpdateState();

        DropZone.AddHandler(DragDrop.DragEnterEvent, OnDragEnter);
        DropZone.AddHandler(DragDrop.DragOverEvent, OnDragOver);
        DropZone.AddHandler(DragDrop.DragLeaveEvent, OnDragLeave);
        DropZone.AddHandler(DragDrop.DropEvent, OnDrop);

        foreach (var check in new[] { OverwriteCheck, IgnoreCrcCheck, HeuristicCheck })
            check.IsCheckedChanged += (_, _) => UpdateState();
        BlockSizeBox.ValueChanged += (_, _) => UpdateState();

        UpdateState();
    }

    // ---- Inputs -------------------------------------------------------------------------

    public void AddInputs(IEnumerable<string> paths)
    {
        foreach (var path in paths)
        {
            string full = Path.GetFullPath(path);
            if (_inputs.Any(i => string.Equals(i.Path, full, StringComparison.OrdinalIgnoreCase)))
                continue;
            if (File.Exists(full) || Directory.Exists(full))
                _inputs.Add(InputItem.FromPath(full));
        }
    }

    private async void OnAddFiles(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose .eslock files",
            AllowMultiple = true,
            FileTypeFilter =
            [
                new FilePickerFileType("Encrypted files (*.eslock)") { Patterns = ["*.eslock"] },
                FilePickerFileTypes.All
            ]
        });
        AddInputs(files.Select(f => f.TryGetLocalPath()).OfType<string>());
    }

    private async void OnAddFolder(object? sender, RoutedEventArgs e)
    {
        var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose a folder with .eslock files",
            AllowMultiple = true
        });
        AddInputs(folders.Select(f => f.TryGetLocalPath()).OfType<string>());
    }

    private void OnRemoveInput(object? sender, RoutedEventArgs e)
    {
        if (sender is Control { DataContext: InputItem item })
            _inputs.Remove(item);
    }

    private void OnClearInputs(object? sender, RoutedEventArgs e) => _inputs.Clear();

    private void OnDragEnter(object? sender, DragEventArgs e)
    {
        OnDragOver(sender, e);
        if (e.DragEffects != DragDropEffects.None)
            SetDropHighlight(true);
    }

    private void OnDragOver(object? sender, DragEventArgs e) =>
        e.DragEffects = !_isRunning && e.DataTransfer.Contains(DataFormat.File)
            ? DragDropEffects.Copy
            : DragDropEffects.None;

    private void OnDragLeave(object? sender, DragEventArgs e) => SetDropHighlight(false);

    private void OnDrop(object? sender, DragEventArgs e)
    {
        SetDropHighlight(false);
        if (_isRunning)
            return;
        var items = e.DataTransfer.TryGetFiles() ?? [];
        AddInputs(items.Select(i => i.TryGetLocalPath()).OfType<string>());
    }

    private void SetDropHighlight(bool active)
    {
        DropZoneBackground.Background = Brush(active ? "DropZoneActive" : "DropZoneBackground");
        DropZoneOutline.Stroke = Brush(active ? "Brand" : "CardBorder");
    }

    private Avalonia.Media.IBrush? Brush(string key) =>
        this.TryFindResource(key, ActualThemeVariant, out var value) ? value as Avalonia.Media.IBrush : null;

    // ---- Output -------------------------------------------------------------------------

    private async void OnChooseOutput(object? sender, RoutedEventArgs e)
    {
        var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose where to save decrypted files"
        });
        if (folders.Count > 0 && folders[0].TryGetLocalPath() is { } path)
        {
            _customOutputDirectory = path;
            UpdateState();
        }
    }

    private void OnResetOutput(object? sender, RoutedEventArgs e)
    {
        _customOutputDirectory = null;
        UpdateState();
    }

    private async void OnOpenOutput(object? sender, RoutedEventArgs e)
    {
        if (_lastOutputDirectory is not null && Directory.Exists(_lastOutputDirectory))
            await Launcher.LaunchDirectoryInfoAsync(new DirectoryInfo(_lastOutputDirectory));
    }

    // ---- Settings -----------------------------------------------------------------------

    private void OnKeySourceChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (SecretBox is null) return; // fires during InitializeComponent
        var source = (KeySource)KeySourceBox.SelectedIndex;
        SecretBox.IsVisible = source != KeySource.FromFile;
        SecretBox.PasswordChar = source == KeySource.Password ? '•' : default;
        SecretBox.Classes.Set("revealPasswordButton", source == KeySource.Password);
        SecretBox.PlaceholderText = source switch
        {
            KeySource.Password => "Password used in ES File Explorer",
            KeySource.HexKey => "32 hex characters, e.g. 25D55AD283AA400AF464C76D713C07AD",
            _ => null
        };
        SecretBox.Text = string.Empty;
        UpdateState();
    }

    private void OnRawModeChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (BlockSizeBox is null) return;
        bool partial = (RawMode)RawModeBox.SelectedIndex == RawMode.Partial;
        BlockSizeBox.IsVisible = partial;
        BlockSizeLabel.IsVisible = partial;
        UpdateState();
    }

    private void OnSettingsChanged(object? sender, TextChangedEventArgs e) => UpdateState();

    private DecryptionSettings ReadSettings() => new()
    {
        KeySource = (KeySource)Math.Max(0, KeySourceBox.SelectedIndex),
        Secret = SecretBox.Text,
        Overwrite = OverwriteCheck.IsChecked == true,
        IgnoreCrc = IgnoreCrcCheck.IsChecked == true,
        Heuristic = HeuristicCheck.IsChecked == true,
        RawMode = (RawMode)Math.Max(0, RawModeBox.SelectedIndex),
        PartialBlockSize = (int)(BlockSizeBox.Value ?? 0)
    };

    private void UpdateState()
    {
        ClearInputsButton.IsVisible = _inputs.Count > 1 && !_isRunning;
        ResetOutputButton.IsVisible = _customOutputDirectory is not null && !_isRunning;

        if (_customOutputDirectory is not null)
            OutputText.Text = _customOutputDirectory;
        else if (_inputs.Count > 0)
            OutputText.Text = Path.Combine(
                Path.GetDirectoryName(JobPlanner.DefaultOutputDirectory(Paths(), DateTime.Now))!,
                "decrypted-<date-time>");
        else
            OutputText.Text = "A new \"decrypted-<date-time>\" folder next to your files";

        if (_isRunning)
            return;

        string? problem = JobPlanner.Validate(Paths(), ReadSettings());
        DecryptButton.IsEnabled = problem is null;
        StatusText.Text = problem ?? (TotalFiles() is var n && n == 1 ? "Ready to decrypt 1 file." : $"Ready to decrypt {TotalFiles()} files.");
    }

    private List<string> Paths() => _inputs.Select(i => i.Path).ToList();

    private int TotalFiles() => _inputs.Sum(i => i.IsFolder ? JobPlanner.CountFiles([i.Path]) : 1);

    // ---- Run ----------------------------------------------------------------------------

    private async void OnDecrypt(object? sender, RoutedEventArgs e)
    {
        var inputs = Paths();
        var settings = ReadSettings();
        if (JobPlanner.Validate(inputs, settings) is { } problem)
        {
            StatusText.Text = problem;
            return;
        }

        string outputDirectory = _customOutputDirectory ?? JobPlanner.DefaultOutputDirectory(inputs, DateTime.Now);
        var configs = JobPlanner.CreateConfigs(inputs, outputDirectory, settings);
        int total = JobPlanner.CountFiles(inputs);

        SetRunning(true);
        _results.Clear();
        ResultsCard.IsVisible = true;
        OpenOutputButton.IsVisible = false;
        SummaryText.Text = "Working…";
        Progress.Maximum = Math.Max(total, 1);
        Progress.Value = 0;
        StatusText.Text = $"Decrypting 0 of {total}…";

        var reporter = new GuiReporter(result => Dispatcher.UIThread.Post(() =>
        {
            _results.Add(result);
            Progress.Value = _results.Count;
            StatusText.Text = $"Decrypting {_results.Count} of {total}…";
        }));

        ProcessingSummary summary;
        try
        {
            summary = await Task.Run(() => configs
                .Select(config => new EslockProcessor(config, reporter).Execute())
                .Aggregate(new ProcessingSummary(0, 0, 0, 0, 0), (a, b) => new ProcessingSummary(
                    a.FilesProcessed + b.FilesProcessed,
                    a.FilesDecrypted + b.FilesDecrypted,
                    a.FilesSkipped + b.FilesSkipped,
                    a.Warnings + b.Warnings,
                    a.Errors + b.Errors)));
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() => { }); // flush queued result rows
            SetRunning(false);
            SummaryText.Text = "The run stopped unexpectedly.";
            StatusText.Text = ex.Message;
            return;
        }

        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Background); // flush queued result rows

        _lastOutputDirectory = outputDirectory;
        OpenOutputButton.IsVisible = summary.FilesDecrypted > 0 && Directory.Exists(outputDirectory);
        SummaryText.Text = DescribeSummary(summary);
        SetRunning(false);
        StatusText.Text = summary.FilesDecrypted > 0 ? $"Saved to {outputDirectory}" : SummaryText.Text;
        ResultsCard.BringIntoView();
    }

    internal static string DescribeSummary(ProcessingSummary s)
    {
        var parts = new List<string> { s.FilesDecrypted == 1 ? "1 file decrypted" : $"{s.FilesDecrypted} files decrypted" };
        if (s.Errors > 0) parts.Add(s.Errors == 1 ? "1 failed" : $"{s.Errors} failed");
        if (s.Warnings > 0) parts.Add(s.Warnings == 1 ? "1 warning" : $"{s.Warnings} warnings");
        if (s.FilesProcessed == 0) return "No .eslock files were found.";
        return string.Join(" · ", parts);
    }

    private void SetRunning(bool running)
    {
        _isRunning = running;
        Progress.IsVisible = running;
        DecryptButton.IsEnabled = !running;
        foreach (var control in new Control[] { DropZone, InputList, AdvancedExpander, OverwriteCheck })
            control.IsEnabled = !running;
        UpdateState();
    }
}
