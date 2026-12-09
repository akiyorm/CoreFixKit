using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Converters;

/// <summary>Maps a risk level to a saturated badge color.</summary>
public sealed class RiskToBrushConverter : IValueConverter
{
    private static readonly Brush UserBrush = Create("#3B82F6");
    private static readonly Brush ShellBrush = Create("#F59E0B");
    private static readonly Brush ElevatedBrush = Create("#8B5CF6");
    private static readonly Brush CriticalBrush = Create("#EF4444");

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

/// <summary>Shows an element only when a boolean is false (folder/file icon switching).</summary>
public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool flag = value is bool boolean && boolean;
        return flag ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>Inverts a boolean, useful for IsEnabled bindings.</summary>
public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is not bool flag || !flag;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is not bool flag || !flag;
}

/// <summary>Collapses an element when the bound value is null.</summary>
public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is null ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>Shows a fallback element when the bound value is null.</summary>
public sealed class NullToInverseVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is null ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>Returns the uppercased first letter of a process name for icon fallbacks.</summary>
public sealed class InitialConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        string? text = value as string;

        if (string.IsNullOrWhiteSpace(text))
        {
            return "?";
        }

        return char.ToUpperInvariant(text.Trim()[0]).ToString();
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}
