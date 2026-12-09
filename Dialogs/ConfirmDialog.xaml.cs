using System.Windows;
using System.Windows.Input;

namespace WhyCantIDelete.Dialogs;

public partial class ConfirmDialog : Window
{
    public ConfirmDialog(string title, string message, string primaryText, bool danger, string? detail = null)
    {
        InitializeComponent();

        Title = title;
        TitleText.Text = title;
        MessageText.Text = message;
        PrimaryButton.Content = primaryText;

        if (!string.IsNullOrWhiteSpace(detail))
        {
            DetailText.Text = detail;
            DetailBorder.Visibility = Visibility.Visible;
        }

        if (danger)
        {
            PrimaryButton.Style = (Style)Application.Current.Resources["DangerButton"];
        }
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

    private void Primary_Click(object sender, RoutedEventArgs e)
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
