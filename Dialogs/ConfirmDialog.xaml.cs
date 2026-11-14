using System.Windows;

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
