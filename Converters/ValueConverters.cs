using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Converters;

/// <summary>Maps a risk level to a saturated badge color.</summary>
public sealed class RiskToBrushConverter : IValueConverter
{
    private static readonly Brush UserBrush = Create("#2D8CFF");
    private static readonly Brush ShellBrush = Create("#E5A93C");
    private static readonly Brush ElevatedBrush = Create("#B07CFF");
    private static readonly Brush CriticalBrush = Create("#E05252");

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value switch
        {
            RiskLevel.WindowsShell => ShellBrush,
            RiskLevel.ElevatedSystem => ElevatedBrush,
            RiskLevel.CriticalSystem => CriticalBrush,
            _ => UserBrush
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static Brush Create(string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }
}
