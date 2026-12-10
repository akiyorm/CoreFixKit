using System.IO;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Dialogs;

public partial class QuarantineConfirmDialog : Window
{
    public QuarantineConfirmDialog(string filePath)
    {
        InitializeComponent();

        string safePath = filePath?.Trim() ?? string.Empty;
        string name = string.IsNullOrWhiteSpace(safePath) ? Loc.T("Unknown file") : Path.GetFileName(safePath);

        FileNameText.Text = name;
        PathText.Text = safePath;
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        var rise = new DoubleAnimation(8, 0, TimeSpan.FromMilliseconds(220))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        var scale = new DoubleAnimation(0.985, 1.0, TimeSpan.FromMilliseconds(220))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        DialogRoot.BeginAnimation(OpacityProperty, fade);
        DialogSlide.BeginAnimation(TranslateTransform.YProperty, rise);
        DialogScale.BeginAnimation(ScaleTransform.ScaleXProperty, scale);
        DialogScale.BeginAnimation(ScaleTransform.ScaleYProperty, scale);
    }

    private void Window_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left)
        {
            return;
        }

        try
        {
            DragMove();
        }
        catch (InvalidOperationException)
        {
        }
    }

    private void Window_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            DialogResult = false;
            Close();
        }
    }

    private void Quarantine_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}