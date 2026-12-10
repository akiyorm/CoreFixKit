using System.Globalization;
using System.Windows.Data;

namespace WhyCantIDelete.Services.Localization;

/// <summary>
/// Shows the short language code (TR, EN) next to the language name in the Settings list,
/// following the compact badge used in the language menu.
/// </summary>
public sealed class LanguageCodeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is string name && name.StartsWith("Türk", StringComparison.Ordinal)
            ? "TR"
            : "EN";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}
