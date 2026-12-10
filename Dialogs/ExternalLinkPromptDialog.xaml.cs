using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Dialogs;

public partial class ExternalLinkPromptDialog : Window
{
    public ExternalLinkPromptDialog(string pageName, string url)
    {
        InitializeComponent();

        string name = string.IsNullOrWhiteSpace(pageName) ? Loc.T("Official download page") : pageName.Trim();
        string safeUrl = url?.Trim() ?? string.Empty;

        PageNameText.Text = name;
        UrlText.Text = safeUrl;
        InfoText.Text = Loc.T("Continue to open this page in your default browser?");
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

    private void Open_Click(object sender, RoutedEventArgs e)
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