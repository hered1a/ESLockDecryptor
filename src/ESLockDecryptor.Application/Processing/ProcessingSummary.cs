namespace ESLockDecryptor.Application.Processing;

/// <summary>Counters describing the outcome of one <see cref="EslockProcessor.Execute"/> run.</summary>
public sealed record ProcessingSummary(
    int FilesProcessed,
    int FilesDecrypted,
    int FilesSkipped,
    int Warnings,
    int Errors)
{
    public bool HasErrors => Errors > 0;
}
