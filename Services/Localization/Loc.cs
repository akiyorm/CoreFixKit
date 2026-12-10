using System.Collections.Generic;
using System.Globalization;

namespace WhyCantIDelete.Services.Localization;

/// <summary>User-interface language of CoreFixKit. English is the source language.</summary>
public enum AppLanguage
{
    English = 0,
    Turkish = 1
}

/// <summary>
/// Text lookup for the user interface. English is the source language, so the English text
/// itself is the lookup key: a missing translation falls back to that English text.
/// The same table is used by XAML through <see cref="TExtension"/> and by code through
/// <see cref="T(string)"/>, so one place per language holds every translation.
/// </summary>
public static class Loc
{
    public const string EnglishCode = "en";
    public const string TurkishCode = "tr";

    public static AppLanguage Language { get; private set; } = AppLanguage.English;

    public static string LanguageCode => Language == AppLanguage.Turkish ? TurkishCode : EnglishCode;

    /// <summary>
    /// Resolves the active language before any window is created. A saved user preference wins;
    /// without one the Windows display language decides (Turkish → Turkish, anything else → English).
    /// </summary>
    public static void Initialize(string? savedLanguageCode) => Language = ResolveLanguage(savedLanguageCode);

    public static AppLanguage ResolveLanguage(string? savedLanguageCode)
    {
        if (string.Equals(savedLanguageCode, TurkishCode, StringComparison.OrdinalIgnoreCase))
        {
            return AppLanguage.Turkish;
        }

        if (string.Equals(savedLanguageCode, EnglishCode, StringComparison.OrdinalIgnoreCase))
        {
            return AppLanguage.English;
        }

        return DetectWindowsLanguage();
    }

    /// <summary>Reads the Windows display language without changing the process culture.</summary>
    public static AppLanguage DetectWindowsLanguage()
    {
        try
        {
            string code = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
            return string.Equals(code, TurkishCode, StringComparison.OrdinalIgnoreCase)
                ? AppLanguage.Turkish
                : AppLanguage.English;
        }
        catch
        {
            return AppLanguage.English;
        }
    }

    /// <summary>Returns the text for the active language, or the English source text when it has no translation.</summary>
    public static string T(string english)
    {
        if (string.IsNullOrEmpty(english))
        {
            return string.Empty;
        }

        if (Language == AppLanguage.Turkish &&
            TurkishTranslations.Map.TryGetValue(english, out string? translated) &&
            !string.IsNullOrEmpty(translated))
        {
            return translated;
        }

        return english;
    }

    /// <summary>Formats an English template that may contain numeric placeholders.</summary>
    public static string Format(string englishTemplate, params object?[] arguments)
        => string.Format(CultureInfo.CurrentCulture, T(englishTemplate), arguments);

    /// <summary>Test/design-time hook: forces a language without touching the saved preference.</summary>
    internal static void SetLanguageForTesting(AppLanguage language) => Language = language;

    internal static IReadOnlyDictionary<string, string> Translations => TurkishTranslations.Map;
}
