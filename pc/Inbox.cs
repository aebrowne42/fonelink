using System.Globalization;
using System.Text;

namespace Fonelink;

/// <summary>Saves received files. Everything the other device says about a file is treated as hostile.</summary>
sealed class Inbox(string folder)
{
    static readonly string[] Reserved = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"];
    static readonly char[] Invalid = Path.GetInvalidFileNameChars();

    public string Folder { get; } = folder;

    public async Task<string> SaveAsync(string untrustedName, long size, Func<Stream, Task> receive)
    {
        Directory.CreateDirectory(Folder);
        if (size > new DriveInfo(Path.GetFullPath(Folder)).AvailableFreeSpace) throw new IOException("Not enough disk space");

        var part = Path.Combine(Folder, $"{Guid.NewGuid():N}.part");
        try
        {
            await using (var file = new FileStream(part, FileMode.CreateNew, FileAccess.Write))
                await receive(file);
            MarkAsDownloaded(part);
            return MoveToFreeName(part, CleanName(untrustedName));
        }
        finally
        {
            File.Delete(part); // does nothing once the file has been moved
        }
    }

    /// <summary>Reduces any string to a harmless file name with no path.</summary>
    public static string CleanName(string name)
    {
        name = name[(name.LastIndexOfAny(['/', '\\']) + 1)..];
        var clean = new StringBuilder();
        foreach (var c in name)
        {
            // Format characters include right-to-left overrides, which can make "gpj.exe" display as "exe.jpg".
            if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format) continue;
            clean.Append(char.IsControl(c) || Invalid.Contains(c) ? '_' : c);
        }
        name = clean.ToString().Trim().TrimEnd('.', ' ');

        var extension = Path.GetExtension(name);
        if (extension.Length > 20) extension = "";
        var stem = name[..^extension.Length];
        if (stem.Length > 120) stem = stem[..120];
        name = stem + extension;

        return name.Length == 0 ? "file" : IsReserved(name) ? "_" + name : name;
    }

    static bool IsReserved(string name)
    {
        var stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        return Reserved.Contains(stem)
            || (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "0123456789¹²³".Contains(stem[3]));
    }

    // Same marker browsers add, so SmartScreen and Office Protected View still apply to received files.
    static void MarkAsDownloaded(string path)
    {
        try { File.WriteAllText(path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n"); }
        catch (Exception e) when (e is IOException or NotSupportedException or ArgumentException) { } // drive isn't NTFS
    }

    string MoveToFreeName(string part, string name)
    {
        var stem = Path.GetFileNameWithoutExtension(name);
        var extension = Path.GetExtension(name);
        for (int i = 1; ; i++)
        {
            var target = Path.Combine(Folder, i == 1 ? name : $"{stem} ({i}){extension}");
            try
            {
                File.Move(part, target, overwrite: false);
                return target;
            }
            catch (IOException) when (Path.Exists(target) && i < 10_000) { }
        }
    }
}
