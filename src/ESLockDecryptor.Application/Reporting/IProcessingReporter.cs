namespace ESLockDecryptor.Application.Reporting;

public interface IProcessingReporter
{
    IProcessingReportScope BeginScope();

    /// <summary>Begins a scope for messages about one input file.</summary>
    /// <param name="filePath">Full path of the file the scope's messages are about.</param>
    IProcessingReportScope BeginScope(string filePath) => BeginScope();
    void Info(string message);
    void Success(string message);
    void Warning(string message);
    void Error(string message);
}

public interface IProcessingReportScope : IDisposable
{
    void Info(string message);
    void Success(string message);
    void Warning(string message);
    void Error(string message);
}