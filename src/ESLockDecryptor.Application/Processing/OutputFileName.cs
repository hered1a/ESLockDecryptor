namespace ESLockDecryptor.Application.Processing;

/// <summary>
/// Turns the original file name stored in an .eslock footer into a safe output file name.
/// The stored name is untrusted (it may be crafted, corrupted, or decrypted with a wrong key),
/// so it must never be able to point outside the output directory.
/// </summary>
public static class OutputFileName
{
    /// <summary>Returns a file name that is safe to combine with the output directory.</summary>
    /// <param name="storedName">The decrypted original name from the footer, if any.</param>
    /// <param name="inputFileName">The name of the .eslock input file, used as a fallback.</param>
    public static string Resolve(string? storedName, string inputFileName)
    {
        return Sanitize(storedName)
            ?? Sanitize(Path.GetFileNameWithoutExtension(inputFileName))
            ?? "decrypted";
    }

    private static string? Sanitize(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        // Treat both separators as separators on every platform, then keep only the last segment.
        name = name.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];

        var invalid = Path.GetInvalidFileNameChars();
        var chars = name.Select(c => char.IsControl(c) || invalid.Contains(c) ? '_' : c).ToArray();
        name = new string(chars).Trim().TrimEnd('.');

        if (name.Length == 0 || name == "." || name == "..")
            return null;

        return name;
    }
}
