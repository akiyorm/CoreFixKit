using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Dialogs;

public partial class ElevationPromptDialog : Window
{
    public ElevationPromptDialog(string componentName)
    {
        InitializeComponent();

        string component = string.IsNullOrWhiteSpace(componentName)
            ? "The selected runtime component"
            : componentName.Trim();

        ComponentText.Text = component;
        MessageText.Text = component + " has to be installed by an elevated process.\n\n" +
                           Loc.T("Restart CoreFixKit as Administrator to continue with the current target.");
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
            // The window was released between the mouse event and DragMove.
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

    private void Elevate_Click(object sender, RoutedEventArgs e)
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