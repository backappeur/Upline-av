using Microsoft.Win32;

namespace Upline.Security.Desktop.Infrastructure;

/// <summary>Sélecteurs Windows standard. L'interface ne fait que transmettre les chemins choisis au service.</summary>
public interface IFileDialogs
{
    IReadOnlyList<string> PickFolders(string title);

    string? PickFile(string title);

    string? PickSaveFile(string title, string fileName, string filter);
}

public sealed class WindowsFileDialogs : IFileDialogs
{
    public IReadOnlyList<string> PickFolders(string title)
    {
        var dialog = new OpenFolderDialog { Title = title, Multiselect = true };
        return dialog.ShowDialog() == true ? dialog.FolderNames : [];
    }

    public string? PickFile(string title)
    {
        var dialog = new OpenFileDialog { Title = title, CheckFileExists = true, Multiselect = false };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }

    public string? PickSaveFile(string title, string fileName, string filter)
    {
        var dialog = new SaveFileDialog { Title = title, FileName = fileName, Filter = filter, AddExtension = true, OverwritePrompt = true };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }
}
