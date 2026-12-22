namespace FastACME.Updates;

// The dashboard and the console opened by the Windows tray use the same warnings.
internal static class UpdateWarnings
{
    public const string Collector = "Back up the entire Collector data directory before installing. " +
        "The Collector and dashboard will be briefly unavailable. Everyone will need to sign in again. " +
        "Paired hosts retry missed reports. Update FastACME on those hosts separately after the Collector.";

    public static string Hosts(bool rollbackSafe) =>
        "Back up the FastACME configuration folder on each selected host before queuing the update. " +
        "Reporting pauses and new renewals wait during installation." +
        (rollbackSafe ? "" : " Rollback is unavailable after this update. The previous version may not be able to read the new data.");
}
