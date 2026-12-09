namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Versioned JSON schema identifiers. CoreFixLib and CrashFix share the CoreFix schema family;
/// the DeleteFix payload keeps its frozen legacy version so automation never sees a shape change.
/// </summary>
public static class CoreFixSchema
{
    /// <summary>CoreFixLib dependency audit, launch monitor trace and CrashFix crash analysis.</summary>
    public const string Version = "1.2";

    /// <summary>Frozen DeleteFix lock-scan report schema.</summary>
    public const string DeleteFixVersion = "1.1";

    /// <summary>Stable <c>reportType</c> discriminator used by the CrashFix payloads.</summary>
    public const string CrashAnalysisReportType = "crashAnalysis";

    public const string CrashListReportType = "crashInventory";
}
