using System;

namespace LobbyLock.Core
{
    /// <summary>Which addresses LobbyLock may open in the user's browser (issue #012). Only fixed addresses the app itself
    /// chooses; the WebView page can never open an address of its own (navigation away and new windows are cancelled).</summary>
    public static class ExternalLinks
    {
        /// <summary>Microsoft's WebView2 runtime download page, offered when the runtime is missing.</summary>
        public const string WebView2Download = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

        /// <summary>True only for an exact, known address (no prefix or pattern matching).</summary>
        public static bool IsAllowed(string? url) =>
            url is not null && (string.Equals(url, AppController.DonateUrl, StringComparison.Ordinal)
                                || string.Equals(url, WebView2Download, StringComparison.Ordinal));

        /// <summary>WebView navigation: stay only inside the app's own virtual host; everything else is cancelled and
        /// NOT opened anywhere.</summary>
        public static bool IsAppNavigation(string? uri, string host) =>
            uri is not null && Uri.TryCreate(uri, UriKind.Absolute, out var u)
            && u.Scheme == Uri.UriSchemeHttps && string.Equals(u.Host, host, StringComparison.OrdinalIgnoreCase)
            && u.IsDefaultPort && string.IsNullOrEmpty(u.UserInfo);
    }
}
