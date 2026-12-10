using System.IO;
using System.Windows;
using System.Windows.Input;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Dialogs;

public partial class RenameMoveDialog : Window
{
    private readonly string _sourcePath;
    private readonly bool _isDirectory;

    public RenameMoveDialog(string sourcePath, bool isDirectory)
    {
        InitializeComponent();

        _sourcePath = sourcePath;
        _isDirectory = isDirectory;

        Title = isDirectory ? Loc.T("Rename or move folder") : Loc.T("Rename or move file");
        SourceText.Text = sourcePath;
        PathBox.Text = sourcePath;
    }

    public string? NewPath { get; private set; }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        PathBox.Focus();

        int lastSeparator = PathBox.Text.LastIndexOf(Path.DirectorySeparatorChar);
        if (lastSeparator >= 0 && lastSeparator < PathBox.Text.Length - 1)
        {
            PathBox.SelectionStart = lastSeparator + 1;
            PathBox.SelectionLength = PathBox.Text.Length - lastSeparator - 1;
        }
        else
        {
            PathBox.SelectAll();
        }
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        string? currentDirectory = Path.GetDirectoryName(_sourcePath);

        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = Loc.T("Select the destination folder"),
            UseDescriptionForTitle = true,
            ShowNewFolderButton = true,
            SelectedPath = currentDirectory ?? string.Empty
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            string fileName = Path.GetFileName(_sourcePath.TrimEnd(Path.DirectorySeparatorChar));
            PathBox.Text = Path.Combine(dialog.SelectedPath, fileName);
            PathBox.CaretIndex = PathBox.Text.Length;
            HideError();
        }
    }

    private void Move_Click(object sender, RoutedEventArgs e)
    {
        HideError();

        string destination = PathBox.Text.Trim().Trim('"');

        if (string.IsNullOrWhiteSpace(destination))
        {
            ShowError(Loc.T("Enter a new name or a full destination path."));
            return;
        }

        string source;
        string target;

        try
        {
            source = Path.GetFullPath(_sourcePath);
            target = Path.GetFullPath(destination);
        }
        catch (Exception ex)
        {
            ShowError(Loc.T("Invalid path: ") + ex.Message);
            return;
        }

        if (string.Equals(source, target, StringComparison.OrdinalIgnoreCase))
        {
            DialogResult = false;
            Close();
            return;
        }

        if (File.Exists(target) || Directory.Exists(target))
        {
            ShowError(Loc.T("The destination already exists. Choose another name."));
            return;
        }

        string? parent = Path.GetDirectoryName(target);
        if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
        {
            ShowError(Loc.T("The destination folder does not exist."));
            return;
        }

        if (_isDirectory &&
            target.TrimEnd(Path.DirectorySeparatorChar).StartsWith(
                source.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase))
        {
            ShowError(Loc.T("A folder cannot be moved inside itself."));
            return;
        }

        NewPath = target;
        DialogResult = true;
        Close();
    }

    private void PathBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            DialogResult = false;
            Close();
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }

    private void HideError()
    {
        ErrorText.Visibility = Visibility.Collapsed;
    }
}
