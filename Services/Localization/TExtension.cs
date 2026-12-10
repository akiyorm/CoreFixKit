using System.Windows.Markup;

namespace WhyCantIDelete.Services.Localization;

/// <summary>
/// XAML shorthand for <see cref="Loc.T(string)"/>.
/// Usage: <c>Text="{loc:T &quot;Back&quot;}"</c>. The English text is the key, so an untranslated
/// string still renders its English source instead of an empty label.
/// </summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class TExtension : MarkupExtension
{
    public TExtension()
    {
    }

    public TExtension(string text) => Text = text;

    [ConstructorArgument("text")]
    public string Text { get; set; } = string.Empty;

    public override object ProvideValue(IServiceProvider serviceProvider) => Loc.T(Text);
}
